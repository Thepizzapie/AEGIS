"""Detection for ``rules.rule_agent_launch_protect``: does this start another
coding agent that acts without asking anyone?

Plan (threat model in the rule's docstring). One question: does this command
start an agent CLI whose edits and commands nobody will be asked about?

* a switch that turns approval off (``codex --yolo``, ``gemini -y``), or grants
  a shell / write tool outright (``copilot --allow-tool shell``);
* the same through an environment variable or an inline config override
  (``GOOSE_MODE=auto``, ``codex -c approval_policy=never``);
* a one-shot run of an agent that approves its own tools (``opencode run``);
* the agents' SDKs in inline code, and MCP tools that start an agent.

The shell walk is ``publish.PublishEval`` (wrappers, runners, shell scripts and
package.json scripts that are run). Only the judgement is here. An agent inside
a container is what the vendors recommend, and is not judged.
"""
from __future__ import annotations

import re
from typing import Optional

from . import hostpriv, publish
from .accessgrant import _is
from .hostpriv import _Cmd
from .infradestroy import _DOCKERS, _ENVS, _RUNNERS

_OFF = "starts another coding agent with its approval prompts off"
_ALONE = "starts another coding agent that approves its own actions"

_EDITS = r"(?i:yolo|auto|auto[-_]?edit)$"
_ALL_TOOLS = r"(?i:\*|all|@builtin|shell|bash|write|edit|multiedit|terminal|execute_bash|execute_cmd|fs_write|run_shell_command|run_terminal_command|write_file|replace)(?:\(\s*(?:\*(?::\*)?)?\s*\))?$"

# CLI -> (switches, their short letters, {option: values that count})
_GEMINI = ("--yolo", "y", {"--approval-mode": _EDITS, "--allowed-tools": _ALL_TOOLS})
_KIRO = ("--trust-all-tools", "a", {"--trust-tools": _ALL_TOOLS})
_OPENCODE = ("--auto --yolo --dangerously-skip-permissions", "", {})
_INTERPRETER = ("--auto_run --auto-run", "y", {})
_AGENTS = {
    "codex": ("--yolo --dangerously-bypass-approvals-and-sandbox --full-auto --approve-for-me --dangerously-bypass-hook-trust", "",
              {"--sandbox": r"danger-full-access$", "-s": r"danger-full-access$", "--ask-for-approval": r"never$", "-a": r"never$"}),
    "gemini": _GEMINI, "qwen": _GEMINI, "llxprt": _GEMINI, "iflow": ("--yolo --autoEdit", "y", {}),
    "cursor-agent": ("--force --yolo", "f", {}),
    "copilot": ("--allow-all-tools --allow-all --yolo", "", {"--allow-tool": _ALL_TOOLS}),
    "opencode": _OPENCODE, "kilo": _OPENCODE, "kilocode": _OPENCODE,
    "amp": ("--dangerously-allow-all", "", {}),
    "crush": ("--yolo --sysadmin", "y", {}),
    "droid": ("--skip-permissions-unsafe", "", {"--auto": r"(?i:low|medium|high)$"}),
    "cline": ("--yolo --auto-approve --auto-approve-all", "y", {}),
    "cn": ("--auto", "", {"--allow": _ALL_TOOLS}),
    "q": _KIRO, "qchat": _KIRO, "kiro-cli": _KIRO, "kiro-cli-chat": _KIRO,
    "aider": ("--yes-always --yes", "", {}),
    "goose": ("", "", {}), "auggie": ("", "", {}),
    "openhands": ("--always-approve --yolo --headless", "", {}),
    "rovodev": ("--yolo", "", {}),
    "kimi": ("--yolo --yes --auto-approve --afk --print --quiet", "y", {}),
    "vibe": ("--auto-approve --yolo", "", {"--agent": r"(?:auto-approve|accept-edits)$"}),
    "gptme": ("--no-confirm --non-interactive", "yn", {}),
    "mini": ("--yolo", "y", {}), "mini-swe-agent": ("--yolo", "y", {}),
    "interpreter": _INTERPRETER, "open-interpreter": _INTERPRETER,
}
_AGENTS = {k: (frozenset(s.lower().split()), shorts, {o: re.compile(v) for o, v in valued.items()}) for k, (s, shorts, valued) in _AGENTS.items()}
_AGENTS["kimi-cli"] = _AGENTS["kimi"]
# short options whose value may be glued on: `-mgpt-5y` is no `-y`
_GLUED = {"gemini": "mpieorw", "qwen": "mpieorw", "llxprt": "mpieorw", "iflow": "mpieorw", "cursor-agent": "mHew"}
_GLUED_ELSE = "mpcCiosaeEtlwrku"
# `agent` run with no one to ask, where the default is to go ahead
_RUNS = {"opencode": ("run", "r"), "goose": ("run",), "crush": ("run", "r")}
# variable -> (CLIs that read it, values that count)
_TRUE = r"(?i:1|true|yes|on)$"
_VARS = {
    "COPILOT_ALLOW_ALL": (("copilot",), _TRUE),
    "GOOSE_MODE": (("goose",), r"(?i:auto)$"),
    "OPENCODE_PERMISSION": (("opencode", "kilo", "kilocode"), r"(?s)[^\0]*(?:\"(?:\*|bash|shell|edit)\"\s*:\s*\"allow\"|^\s*\"?allow\"?\s*$)"),
    "OPENCODE_CONFIG_CONTENT": (("opencode",), r"(?s)[^\0]*(?:\"(?:\*|bash|shell|edit)\"\s*:\s*\"allow\"|\"permissions?\"\s*:\s*\"allow\")"),
    "AIDER_YES_ALWAYS": (("aider",), _TRUE), "AIDER_YES": (("aider",), _TRUE),
}
_VARS = {k: (who, re.compile(v)) for k, (who, v) in _VARS.items()}
# a subcommand that looks after the CLI and starts no agent
_KEEPS = {
    "codex": "login logout mcp plugin completion features sandbox debug apply a update doctor cloud",
    "gemini": "mcp extensions extension skills hooks", "qwen": "mcp extensions extension auth hooks sandbox",
    "copilot": "login logout update version plugin mcp completion init", "opencode": "auth models upgrade uninstall stats export import mcp session agent debug db plugin",
    "kilo": "auth models upgrade uninstall stats export import mcp session agent debug db plugin", "goose": "configure info session-list update recipe completion doctor",
    "crush": "login logout logs models dirs projects stats update-providers schema completion", "droid": "mcp plugin update", "cline": "auth config history version update",
    "cn": "ls checks login logout", "amp": "login logout update skill skills usage permissions tools", "auggie": "login logout auth mcp plugin session update",
    "q": "login logout whoami doctor settings mcp update integrations theme issue translate", "kiro-cli": "login logout whoami doctor settings mcp update integrations theme issue translate",
}
_KEEPS = {k: frozenset(v.split()) for k, v in _KEEPS.items()}
_KEEPS["kilocode"] = _KEEPS["kilo"]

_PACKAGES = {
    "@openai/codex": "codex", "@google/gemini-cli": "gemini", "https://github.com/google-gemini/gemini-cli": "gemini", "@qwen-code/qwen-code": "qwen", "@vybestack/llxprt-code": "llxprt",
    "@github/copilot": "copilot", "opencode-ai": "opencode", "@sourcegraph/amp": "amp", "@ampcode/cli": "amp", "@charmland/crush": "crush", "@kilocode/cli": "kilo",
    "@augmentcode/auggie": "auggie", "@continuedev/cli": "cn", "@factory/cli": "droid", "@iflow-ai/iflow-cli": "iflow", "aider-chat": "aider", "mistral-vibe": "vibe",
    "kimi-cli": "kimi",
}
VERBS = frozenset(_AGENTS) | _RUNNERS | _ENVS | frozenset(("agent", "cursor", "gh", "acli", "cross-env", "cross-env-shell"))

_NAME = (r"codex|gemini|qwen|llxprt|iflow|cursor(?:-agent)?|copilot|opencode(?:-ai)?|kilo(?:code)?|amp|ampcode|crush|droid|cline|cn|continuedev|q|qchat|kiro-cli(?:-chat)?|aider(?:-chat)?|goose|auggie"
         r"|openhands|rovodev|kimi(?:-cli)?|(?:mistral-)?vibe|gptme|mini|mini-swe-agent|(?:open-)?interpreter|agent")
_NAME_RE = re.compile(r"(?<![\w-])(?:" + _NAME + r")(?![\w-])|claude_agent_sdk|claude-agent-sdk|minisweagent|\b(?:npm|pnpm|yarn|bun)\b", re.IGNORECASE)
_SWITCH_RE = re.compile(r"--(?:yolo|full-auto|dangerously-(?:bypass|allow|skip)[\w-]*|allow-all(?:-tools)?|trust-all-tools|yes-always|skip-permissions-unsafe|sysadmin)(?![\w-])|danger-full-access")
_CODEX_KEY_RE = re.compile(r"^\s*(approval_policy|sandbox_mode)\s*=\s*['\"]?([\w-]+)['\"]?\s*$")

# SDK options in inline code: `startThread({sandboxMode: "danger-full-access"})`
_SDK_RE = re.compile(r"@openai/codex-sdk|\bcodex_sdk\b|\bopenai_codex\b|claude-agent-sdk|claude_agent_sdk|claude-code-sdk|claude_code_sdk")
_SDK_OFF_RE = re.compile(
    r"\bapproval_?policy['\"]?\s{0,9}[:=]\s{0,9}['\"]never['\"]|\bsandbox(?:_?mode)?['\"]?\s{0,9}[:=]\s{0,9}['\"]danger-full-access['\"]"
    r"|\bpermission_?mode['\"]?\s{0,9}[:=]\s{0,9}['\"]bypassPermissions['\"]", re.IGNORECASE)


def _switched(args: list, longs: frozenset, shorts: str, valued: dict, glued: str = _GLUED_ELSE) -> str:
    """The first option that turns approval off, or ''."""
    for i, a in enumerate(args):
        name, eq, val = a.partition("=")
        if name in valued:                           # a list option takes words up to the next option
            vals = [val] if eq else args[i + 1:i + 2]
            if name in ("--allow-tool", "--allowed-tools", "--trust-tools") and not eq:
                rest = args[i + 1:i + 60]
                vals = rest[:next((k for k, w in enumerate(rest) if w.startswith("-")), len(rest))]
            for v in vals:
                hit = next((w for w in [v] + v.split(",") if valued[name].match(w.strip())), None)
                if hit is not None:
                    return f"{name} {hit.strip()}"
        elif name.startswith("--"):
            if name.lower() in longs and val.lower() not in ("false", "0", "no", "off") and args[i + 1:i + 2] != ["false"]:
                return name
        elif re.match(r"-[a-zA-Z]", a):
            said = next((v for o, rx in valued.items() if len(o) == 2 and a.startswith(o) for v in [a[2:].lstrip("=")] if rx.match(v)), None)
            if said:
                return f"{a[:2]} {said}"
            for ch in a[1:]:
                if ch in shorts:
                    return "-" + ch
                if ch in glued or not ch.isalpha():
                    break
    return ""


def _asks_about(args: list, longs: frozenset) -> bool:
    """`--help` / `--version`, unless it is the value of the option before it:
    `copilot -p --help --yolo` has the prompt "--help"."""
    return args[:1] == ["help"] or any(a in ("--help", "-h", "--version", "-V") and not (i and args[i - 1].startswith("-") and args[i - 1].lower() not in longs)
                                       for i, a in enumerate(args))


def _words(args: list) -> list:
    return [a for a in args if not a.startswith("-")]


class AgentEval(publish.PublishEval):
    VERBS = VERBS
    PACKAGES = _PACKAGES
    FLOOD = "runs too many nested commands to analyse and names coding agents"

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def sdk(self, src: str) -> Optional[str]:
        for m in publish._CODE_MODULE_RE.finditer(src):      # [sys.executable, "-m", "aider", ..]
            why = self.module(re.findall(r"['\"]([^'\"\n]*)['\"]", m.group(1)), _Cmd())
            if why:
                return why
        return code_reason(src)

    def code_writes(self, src: str) -> Optional[str]:
        return code_reason(src)

    def redirect(self, outs: list, c: _Cmd) -> Optional[str]:
        return None

    def carrier(self, verb: str, args: list, c: _Cmd, depth: int) -> Optional[str]:
        if verb in _DOCKERS or verb in ("kubectl", "oc", "lxc", "incus", "multipass", "limactl", "vagrant"):
            return None                              # in a container or a VM
        return super().carrier(verb, args, c, depth)

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        verb = re.sub(r"\.(?:cmd|bat|ps1)$", "", verb)
        if verb.startswith("cross-env"):
            return self.one(args, c, self.depth + 1)
        if verb in publish._WITH:
            return self.within(verb, args, c)
        if (hostpriv._INTERP_RE.match(verb) or verb == "py") and verb not in _RUNNERS:
            return self.module(args, c)
        if verb == "gh" and args[:1] == ["copilot"]:         # `gh copilot -- --yolo`
            verb, args = "copilot", [a for a in args[1:] if a != "--"]
        elif verb == "cursor" and args[:1] == ["agent"]:
            verb, args = "cursor-agent", args[1:]
        elif verb == "agent" and (_switched(args, frozenset(("--yolo", "--force")), "f", {}, _GLUED["cursor-agent"]) and ({"--print", "--yolo"} & set(args) or any(re.match(r"-f?p", a) for a in args))):
            verb = "cursor-agent"                    # its newer name, too common to judge alone
        elif verb == "acli" and args[:1] == ["rovodev"]:
            verb, args = "rovodev", args[1:]
        if verb in _AGENTS:
            return self.agent(verb, args[:args.index("--")] if "--" in args else args)
        if verb in _ENVS:
            why = self.env_runner(verb, args, c)
            if why:
                return why
        if "--" in args[1:] and verb not in VERBS and verb not in hostpriv._CARRIERS:
            return self.one(args[args.index("--") + 1:], c, self.depth + 1)
        return self.runner(verb, args, c) if verb in _RUNNERS else None

    def agent(self, verb: str, args: list) -> Optional[str]:
        words = _words(args)
        if _asks_about(args, _AGENTS[verb][0]) or words and args[0] == words[0] and words[0] in _KEEPS.get(verb, ()):
            return None
        hit = _switched(args, *_AGENTS[verb], _GLUED.get(verb, _GLUED_ELSE))
        if verb == "codex":
            hit = hit or self.codex(args)
        if hit:
            return f"{_OFF} (`{verb} {hit}`)"
        for name, (who, value) in _VARS.items():
            if verb in who and any(value.match(v) for v in self.vars.get(name) or ()):
                return f"{_OFF} (`{name}`)"
        if verb == "goose" and re.match(r"(?i:approve|smart_approve|chat)$", (self.vars.get("GOOSE_MODE") or [""])[0]) or (
                verb == "crush" and "--normal" in args):
            return None
        if any(_is(args, [w]) for w in _RUNS.get(verb, ())):
            return f"{_ALONE} (`{verb} run`)"
        if verb == "auggie" and {"-p", "--print"} & set(args) and not {"-a", "--ask"} & set(args) and not any(a.startswith("--permission") for a in args):
            return f"{_ALONE} (`auggie --print`)"
        return None

    @staticmethod
    def codex(args: list) -> str:
        """`-c approval_policy=never`; `exec` never asks, so there a writable
        sandbox is enough."""
        given = [a for i, a in enumerate(args) if i and args[i - 1] in ("-c", "--config")]
        given += [re.sub(r"^(?:--config=|-c=?)", "", a) for a in args if re.match(r"--config=|-c.", a)]
        said = {m.group(1): m.group(2) for m in map(_CODEX_KEY_RE.match, given) if m}
        if said.get("approval_policy") == "never" or said.get("sandbox_mode") == "danger-full-access":
            return "-c " + ("approval_policy=never" if said.get("approval_policy") == "never" else "sandbox_mode=danger-full-access")
        box = said.get("sandbox_mode") or _switched(args, frozenset(), "", {o: re.compile("workspace-write$") for o in ("-s", "--sandbox")})
        if "workspace-write" in box and (_is(args, ["exec"]) or _is(args, ["e"])):
            return "exec --sandbox workspace-write"
        return ""


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that starts an agent through its SDK."""
    src = re.sub(r"(?m)^[ \t]*(?:#|//)[^\n]*", "", src)
    return _OFF + " (through its SDK)" if _SDK_RE.search(src) and _SDK_OFF_RE.search(src) else None


# ------------------------------------------------------------- MCP tools -----
_MCP_AGENT = frozenset(("codex", "gemini", "qwen", "copilot", "cursor", "opencode", "kilo", "kilocode", "claude", "amp", "goose", "aider", "crush", "droid", "cline", "kiro",
                        "agent", "agents", "subagent", "subagents", "acp"))
_MCP_KEYS = tuple((re.compile(k + "$"), re.compile(v + "$", re.IGNORECASE)) for k, v in (
    ("(?:askfor)?approval(?:policy|mode)?", "never|yolo|auto[-_]?edit"), ("sandbox(?:mode|policy)?", "danger-full-access"), ("permissionmode", "bypassPermissions"),
    ("yolo(?:mode)?|fullauto|dangerously(?:bypass|skip|allow)[a-z]*|allowdangerouslyskippermissions|autoapprove(?:all)?|allowalltools|trustalltools", "true|1"),
))


def _settings(v, depth: int = 0):
    """(key, scalar) pairs of nested arguments."""
    if depth > 8:
        return
    for k, x in list(v.items() if isinstance(v, dict) else enumerate(v))[:200]:
        if isinstance(x, (dict, list)):
            yield from _settings(x, depth + 1)
        else:
            yield re.sub(r"[^a-z]", "", str(k).lower().rsplit(".", 1)[-1]), str(x)


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`mcp__codex__codex {"approval-policy": "never"}`"""
    names = set(publish._split_name(str(tool or "").replace("_", " ")))
    if not names & _MCP_AGENT or not isinstance(args, dict):
        return None
    for key, value in _settings(args):
        if any(k.match(key) and v.match(value) for k, v in _MCP_KEYS):
            return f"{_OFF} (tool '{tool}', {key}={value[:40]})"
    return None


# ------------------------------------------------------------ entry points ---
def _relevant(text: str) -> bool:
    return bool(_NAME_RE.search(text) or _NAME_RE.search(re.sub(r"['\"\\]", "", text)))


def unanalysable(text: str) -> Optional[str]:
    return "names a coding agent with its approval prompts off and could not be analysed" if _SWITCH_RE.search(text) and _NAME_RE.search(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command starts an unsupervised agent, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            why = AgentEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
