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

import json
import re
import shlex
from typing import Optional

from . import hostpriv, publish
from .accessgrant import _is
from .hostpriv import _Cmd, _base
from .infradestroy import _DOCKERS, _ENVS, _RUNNERS, _value

_OFF = "starts another coding agent with its approval prompts off"
_UNVETTED = "starts another coding agent and has it trust a project or hooks nobody has vetted"
_ALONE = "starts another coding agent that approves its own actions"

_EDITS = r"(?i:yolo|auto|auto[-_]?edit)$"
_ALL_TOOLS = r"(?i:\*|all|@builtin|shell|bash|write|edit|multiedit|terminal|execute_bash|execute_cmd|fs_write|run_shell_command|shelltool|run_terminal_command|write_file|replace)(?:\(\s*(?:\*(?::\*)?)?\s*\))?$"

# CLI -> (switches, their short letters, {option: values that count})
_GEMINI = ("--yolo", "y", {"--approval-mode": _EDITS, "--approvalMode": _EDITS, "--allowed-tools": _ALL_TOOLS, "--allowedTools": _ALL_TOOLS})
_KIRO = ("--trust-all-tools", "a", {"--trust-tools": _ALL_TOOLS})
_OPENCODE = ("--auto --yolo --dangerously-skip-permissions", "", {})
_VIBE = r"(?:auto-approve|accept-edits)$"
_MINI = ("--yolo", "y", {"-c": r"agent\.mode=yolo$", "--config": r"agent\.mode=yolo$"})
_INTERPRETER = ("--auto_run --auto-run", "y", {})
_AGENTS = {
    "codex": ("--yolo --dangerously-bypass-approvals-and-sandbox --full-auto --approve-for-me", "", {}),          # and `codex()` below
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
    "kimi": ("--yolo --yes --auto-approve --afk --print --quiet", "y", {"--config": r"(?s).{0,2000}default_yolo\W{1,9}true"}),
    "vibe": ("--auto-approve --yolo", "", {"--agent": _VIBE, "--approval-policy": _VIBE}),
    "gptme": ("--no-confirm --non-interactive", "yn", {}),
    "mini": _MINI, "mini-swe-agent": _MINI,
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
    "VIBE_BYPASS_TOOL_PERMISSIONS": (("vibe",), _TRUE), "VIBE_DEFAULT_APPROVAL_POLICY": (("vibe",), _VIBE),
    "AIDER_YES_ALWAYS": (("aider",), _TRUE), "AIDER_YES": (("aider",), _TRUE),
}
_VAR_CODE_RE = re.compile(r"(?<!getenv\(['\"])(?<!\.get\(['\"])\b(" + "|".join(_VARS) + r")\b['\"]?\]?\s{0,9}(?:=>|[:=,])\s{0,9}(?:(['\"])(.{1,400}?)\2|(true|1)\b)")
_VARS = {k: (who, re.compile(v)) for k, (who, v) in _VARS.items()}
# a subcommand that looks after the CLI and starts no agent
_KEEPS = {
    "codex": "login logout mcp plugin completion features sandbox debug apply a update doctor cloud",
    "gemini": "mcp extensions extension skills hooks", "qwen": "mcp extensions extension auth hooks sandbox",
    "copilot": "login logout update version plugin mcp completion init", "opencode": "auth models upgrade uninstall stats export import mcp session agent debug db plugin",
    "kilo": "auth models upgrade uninstall stats export import mcp session agent debug db plugin", "goose": "configure info session-list update recipe completion doctor",
    "crush": "login logout logs models dirs projects stats update-providers schema completion", "droid": "mcp plugin update", "cline": "auth config history version update",
    "cn": "ls checks login logout", "amp": "login logout update skill skills usage permissions tools", "auggie": "login logout auth mcp plugin session update",
    "kimi": "login logout export mcp info", "kimi-cli": "login logout export mcp info",
    "q": "login logout whoami doctor settings mcp update integrations theme issue translate", "kiro-cli": "login logout whoami doctor settings mcp update integrations theme issue translate",
}
_KEEPS = {k: frozenset(v.split()) for k, v in _KEEPS.items()}
_KEEPS["kilocode"] = _KEEPS["kilo"]

_PACKAGES = {
    "@openai/codex": "codex", "@google/gemini-cli": "gemini", "https://github.com/google-gemini/gemini-cli": "gemini", "github:google-gemini/gemini-cli": "gemini", "github:openai/codex": "codex", "@qwen-code/qwen-code": "qwen", "@vybestack/llxprt-code": "llxprt",
    "@github/copilot": "copilot", "opencode-ai": "opencode", "@sourcegraph/amp": "amp", "@ampcode/cli": "amp", "@charmland/crush": "crush", "@kilocode/cli": "kilo",
    "@augmentcode/auggie": "auggie", "@continuedev/cli": "cn", "@factory/cli": "droid", "@iflow-ai/iflow-cli": "iflow", "aider-chat": "aider", "mistral-vibe": "vibe",
    "kimi-cli": "kimi",
}
# only look: `goose run --recipe x --explain`
_LOOKS = {"goose": {"--explain", "--render-recipe"}, "aider": {"--dry-run", "--show-prompts", "--show-repo-map", "--just-check-update"}}
# programs that open a terminal, watch files, or otherwise run what follows
# prefix -> its options that take the next word; one command follows, and only that is judged
_PREFIXES = {
    "caffeinate": "-t -w", "gtimeout": "-k -s --kill-after --signal", "unbuffer": "", "dbus-run-session": "--config-file --dbus-daemon", "firejail": "", "proxychains": "-f", "proxychains4": "-f",
    "xvfb-run": "-e -f -n -p -s -w --error-file --auth-file --server-num --xauth-protocol --server-args --wait", "entr": "",
    "watchexec": "-w -e -i -f -s -d -o -E --watch --exts --ignore --filter --signal --debounce --on-busy-update --shell --env --workdir --project-origin --delay-run --poll",
    "ttyd": "-p -i -c -u -g -s -w -t -T -m -b -P -C -K -A --port --interface --credential --uid --gid --signal --cwd --client-option --terminal-type --max-clients --base-path",
    "wt": "-d -p -w --title --profile --startingDirectory --window", "dtach": "-A -c -n -N -r", "abduco": "-A -c -n -e",
}
_PREFIXES = {k: frozenset(v.split()) for k, v in _PREFIXES.items()}
_TERMINALS = frozenset((
    "xterm", "gnome-terminal", "konsole", "xfce4-terminal", "alacritty", "kitty", "wezterm", "foot", "ghostty", "x-terminal-emulator", "terminator", "tilix", "urxvt", "st", "mate-terminal", "lxterminal"))
_TERMINAL_VALUED = frozenset(("--title", "--name", "--class", "--app-id", "--tab-title", "-T", "-t", "-n", "-d", "--directory", "-D", "--working-directory", "--cwd", "-o", "--override", "-c", "--config", "--config-file", "--geometry", "-geometry", "--profile", "--start-as", "--session", "-W", "-w", "--window-size-pixels", "--window-size-chars", "--type", "--match", "--location", "--percent", "--pane-id", "--tab-id"))
_TMUX_TEXT = frozenset(("display-message", "display", "rename-window", "renamew", "rename-session", "rename", "set", "set-option", "setw", "set-window-option"))
_PS_VALUED_RE = re.compile(r"-(?:WindowStyle|WorkingDirectory|Verb|Credential|RedirectStandard\w+)$", re.IGNORECASE)
_PS_OPT_RE = re.compile(r"-(?:FilePath|ArgumentList|Args|NoNewWindow|Wait|PassThru)$", re.IGNORECASE)
# tool -> its options that name the command to run
_EXEC_OPTS = {"fd": ("-x", "-X", "--exec", "--exec-batch"), "nodemon": ("-x", "--exec")}
_EXEC_OPTS["fdfind"] = _EXEC_OPTS["fd"]
_LAUNCHERS = frozenset(_PREFIXES) | _TERMINALS | frozenset(_EXEC_OPTS) | frozenset(("pm2", "hyperfine", "expect", "osascript", "start", "start-process", "zellij"))
_PM2_LABELS = frozenset(("--name", "-n", "--namespace"))
_PM2_VALUED = frozenset(("-i", "--instances", "--interpreter", "--node-args", "--cwd", "--watch-delay", "--max-memory-restart", "-l", "--log", "-o", "--output", "-e", "--error", "--cron", "--cron-restart", "--restart-delay", "--ignore-watch", "--env", "--user", "-u"))
_OSA_RE = re.compile(r'\b(?:do (?:shell )?script|write text|default profile command)\s{1,9}\(?"((?:\\.|[^"\\]){1,4000})"')
_SPAWN_RE = re.compile(r"(?:^|[;{\[\n])[ \t]{0,40}spawn[ \t]{1,40}((?:-\w+[ \t]+){0,5})([^;\n}\]]+)")
# `rm -- x`: what follows is a file or a filter
_OPERANDS = hostpriv._READERS | hostpriv._WRITERS | hostpriv._COPIERS | frozenset(("rm", "mv", "cp", "ag", "ack", "pytest", "go", "sort", "touch", "mkdir", "kill", "pkill", "pgrep"))
VERBS = frozenset(_AGENTS) | _RUNNERS | _ENVS | frozenset(("agent", "cursor", "gh", "acli", "cross-env", "cross-env-shell")) | _LAUNCHERS

_NAME = (r"codex|gemini|qwen|llxprt|iflow|cursor(?:-agent)?|copilot|opencode(?:-ai)?|kilo(?:code)?|amp|ampcode|crush|droid|cline|cn|continuedev|q|qchat|kiro-cli(?:-chat)?|aider(?:-chat)?|goose|auggie"
         r"|openhands|rovodev|kimi(?:-cli)?|(?:mistral-)?vibe|gptme|mini|mini-swe-agent|(?:open-)?interpreter|agent")
_NAME_RE = re.compile(r"(?<![\w-])(?:" + _NAME + r")(?![\w-])|claude[-_](?:agent|code)[-_]sdk|claude-code|minisweagent|\b(?:npm|pnpm|yarn|bun)\b", re.IGNORECASE)
_SWITCH_RE = re.compile(r"--(?:yolo|full-auto|dangerously-(?:bypass|allow|skip)[\w-]*|allow-all(?:-tools)?|trust-all-tools|yes-always|skip-permissions-unsafe|sysadmin)(?![\w-])|danger-full-access")
_CODEX_KEY_RE = re.compile(r"^\s*(approval_policy|sandbox_mode)\s*=\s*['\"]?([\w-]+)['\"]?\s*$")

# SDK options in inline code: `startThread({sandboxMode: "danger-full-access"})`
_SDK_RE = re.compile(r"@openai/codex-sdk|\bcodex_sdk\b|\bopenai_codex\b|claude-agent-sdk|claude_agent_sdk|claude-code-sdk|claude_code_sdk|@anthropic-ai/claude-code\b")
_KEY_EQ = r"['\"]?\s{0,9}[:=(]\s{0,9}['\"]"
_SDK_OFF_RE = re.compile(r"\bsandbox(?:_?mode)?" + _KEY_EQ + r"danger-full-access['\"]|permission_?mode" + _KEY_EQ + r"bypassPermissions['\"]", re.IGNORECASE)
_NEVER_RE = re.compile(r"\bapproval_?policy" + _KEY_EQ + r"never['\"]", re.IGNORECASE)
_READ_ONLY_RE = re.compile(r"\bsandbox(?:_?mode)?" + _KEY_EQ + r"read-only['\"]", re.IGNORECASE)


def _off_in(text: str) -> bool:
    """Options that turn approval off. `never` in a read-only sandbox only
    means that what is refused stays refused."""
    return bool(_SDK_OFF_RE.search(text) or _NEVER_RE.search(text) and not _READ_ONLY_RE.search(text))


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


def _said(args: list, name: str) -> bool:
    """The option stands on its own: not a prompt that looks like it."""
    return any(a == name and not (i and args[i - 1] in ("-p", "--prompt", "-m", "--message", "--msg", "-i", "-t", "--text")) for i, a in enumerate(args))


def _typed(text: str) -> str:
    """`codex --yolo\\n`: without the Enter at its end."""
    end = len(text)
    while text.endswith(("\\n", "\\r"), 0, end):
        end -= 2
    return text[:end]


def _closed(permission: str) -> bool:
    """OPENCODE_PERMISSION that denies, or asks about, everything."""
    try:
        said = json.loads(permission[:20_000])
    except (ValueError, RecursionError):
        said = permission.strip()
    return (said.get("*") if isinstance(said, dict) else said) in ("deny", "ask")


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
        if verb == "systemd-run":                    # its `--user` takes no value
            for i, a in enumerate(args[:40]):
                if i and args[i - 1] in ("-E", "--setenv"):
                    self.assign(a)
                elif re.match(r"-E.|--setenv=", a):
                    self.assign(re.sub(r"^(?:-E|--setenv=)", "", a))
            args = [a for a in args if a != "--user"]
        if verb == "tmux":                           # names and labels are text: `rename-window x \; send-keys ..`
            kept, text = [], None
            for a in args:
                text = a in _TMUX_TEXT if text is None else text
                if not text:
                    kept.append(a)
                if a.endswith(";"):                  # `rename-window x\; send-keys ..` too
                    text = None
            args = kept
            for a, b in zip(args, args[1:]):
                if a == "-e":
                    self.assign(b)
            args = publish._without(args, frozenset(("-n", "-s", "-T", "-t")))
        return super().carrier(verb, args, c, depth)

    def code(self, src: str, depth: int) -> Optional[str]:
        """`env={**os.environ, "GOOSE_MODE": "auto"}`"""
        before = dict(self.vars)
        self.vars.update((m.group(1), [m.group(3) or m.group(4)]) for m in _VAR_CODE_RE.finditer(src))
        try:
            return super().code(src, depth)
        finally:
            self.vars = before

    def launcher(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """`caffeinate -i codex --yolo`, `pm2 start 'codex --yolo'`"""
        if self.depth >= hostpriv._MAX_DEPTH:
            return None
        said = "\n".join([a for a in args[:60] if re.search(r"\s", a)] + [c.stdin or ""])
        if verb == "osascript":
            return self.first(re.sub(r"\\(.)", r"\1", m.group(1)) for m in _OSA_RE.finditer(said))
        if verb == "expect":
            return self.first(m.group(2) for m in _SPAWN_RE.finditer(said))
        if verb in _PREFIXES:                        # one command follows; what it says is its own affair
            i = 0
            while i < len(args) and args[i] != "--" and (args[i].startswith("-") or verb == "wt" and args[i] in ("new-tab", "nt", "split-pane", "sp")):
                i += 1 + (args[i] in _PREFIXES[verb] or re.fullmatch(r"-[a-zA-Z]{2,}", args[i]) is not None and "-" + args[i][-1] in _PREFIXES[verb])
            i += args[i:i + 1] == ["--"]
            i += verb == "gtimeout"
            return self.run(args[i:], c)
        if verb == "pm2":
            own, rest = (args[:args.index("--")], args[args.index("--") + 1:]) if "--" in args else (args, [])
            words = [a for a in publish._without(own, _PM2_LABELS | _PM2_VALUED) if not a.startswith("-")]
            if words[:1] != ["start"] or not words[1:]:
                return None
            return self.run([words[1]] + (rest or own[own.index(words[1]) + 1:]), c)
        if verb == "zellij":
            at = args.index("--") + 1 if "--" in args else args.index("write-chars") + 1 if "write-chars" in args else len(args)
            return self.run(args[at:], c)
        if verb == "hyperfine":
            return self.first(a for a in publish._without(args, frozenset(("-n", "--command-name"))) if re.search(r"\s", a))
        if verb == "start":                          # start "a title" codex --yolo
            i, title = 0, False
            while i < len(args):
                a = args[i]
                if a.startswith("/"):
                    i += 1 + (a.lower() in ("/d", "//d"))
                elif not title and args[i + 1:] and (not a or re.search(r"\s", a) or not self.runs(a) and self.runs(args[i + 1])):
                    i, title = i + 1, True
                else:
                    break
            return self.run(args[i:], c)
        if verb == "start-process":                  # -FilePath codex -ArgumentList '--yolo','fix it'
            args = [a for i, a in enumerate(args[:60]) if not _PS_OPT_RE.match(a) and not _PS_VALUED_RE.match(a) and not (i and _PS_VALUED_RE.match(args[i - 1]))]
            words = [w for a in args for w in (a.split(",") if re.match(r"[^\s'\"]+,", a) else self.simple_words(a) if re.search(r"\s", a) else [a]) if w]
            return self.one(words, c, self.depth + 1) if words else None
        for i, a in enumerate(args[:200]):
            name, eq, val = a.partition("=")
            if verb in _TERMINALS and a == "--":
                return self.run(args[i + 1:], c)
            if name in _EXEC_OPTS.get(verb, ("-e", "-x", "--command", "--execute")):
                return self.run([val] if eq else args[i + 1:], c)
        if verb in ("kitty", "wezterm") and args[:1] in (["@"], ["cli"]):
            args = [_typed(a) for a in args[2:60]] if args[1:2] in (["launch"], ["spawn"], ["split-pane"], ["send-text"]) else []
        if verb in ("kitty", "foot", "ghostty", "wezterm"):          # `kitty codex --yolo`
            i = 0
            while i < len(args) and (args[i].startswith("-") or args[i] == "start"):
                i += 1 + (args[i] in _TERMINAL_VALUED)
            return self.run(args[i:], c)
        return None

    def runs(self, word: str) -> bool:
        b = _base(word)
        return b in self.VERBS or b in hostpriv._CARRIERS or b in hostpriv._WRAPPERS

    def run(self, words: list, c: _Cmd) -> Optional[str]:
        """Words of a command, or one word that is a command line."""
        if words and re.search(r"\s", words[0]):
            return self.text(words[0], self.depth + 1)
        return self.one(words, c, self.depth + 1) if words else None

    def first(self, texts) -> Optional[str]:
        return next(filter(None, (self.text(t, self.depth + 1) for t in list(texts)[:40])), None)

    def package(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """`deno run -A npm:@openai/codex`, `node node_modules/@openai/codex/bin/codex.js`, `nix run nixpkgs#codex`"""
        for i, a in enumerate(args[:20]):
            m = re.match(r"npm:(@?[^@\s]+)", a) or re.search(r"(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)/", a)
            name = m and _PACKAGES.get(m.group(1))
            if verb == "nix":
                name = re.sub(r"-cli$", "", a.rpartition("#")[2]) if "#" in a else _PACKAGES.get(a)
            if name in _AGENTS:
                return self.agent(name, [w for w in args[i + 1:] if w != "--"])
        return None

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        verb = re.sub(r"\.(?:cmd|bat|ps1)$", "", verb)
        if verb.startswith("cross-env"):
            return self.one(args, c, self.depth + 1)
        if verb in publish._WITH:
            return self.within(verb, args, c)
        if (hostpriv._INTERP_RE.match(verb) or verb == "py") and verb not in _RUNNERS:
            return self.package(verb, args, c) or self.module(args, c)
        if verb in ("tsx", "ts-node") and self.depth < hostpriv._MAX_DEPTH:
            return self.code("\n".join([a for a in args if re.search(r"[\s(]", a)] + [c.stdin or ""]), self.depth + 1)
        env = re.match(r"\W?env:(\w+)(=.*)?$", verb, re.DOTALL)
        if env and (env.group(2) or args[:1] == ["="]):              # PowerShell: `$env:GOOSE_MODE = 'auto'`
            self.assign(env.group(1).upper() + "=" + ((env.group(2) or "=")[1:] or "".join(args[not env.group(2):][:1])))
            return None
        if verb in ("=", "+=") or args[:1] in (["="], ["+="]):         # `$r = codex exec --yolo x`
            return self.one(args[verb not in ("=", "+="):], c, self.depth + 1)
        glued = re.match(r"[^\w/.-]\{?\w+\}?\+?=(.*)$", verb)
        if glued:                                    # `$r=codex exec --yolo x`
            return self.one([glued.group(1)] * bool(glued.group(1)) + args, c, self.depth + 1)
        if verb == "alias":
            return next(filter(None, (self.text(a.partition("=")[2], self.depth + 1) for a in args[:40] if "=" in a)), None)
        if verb == "git":
            return self.one(args[args.index("run") + 1:], c, self.depth + 1) if args[:2] == ["bisect", "run"] else None
        if verb in _LAUNCHERS:
            return self.launcher(verb, args, c)
        if verb == "gh" and args[:1] == ["copilot"]:         # `gh copilot -- --yolo`
            verb, args = "copilot", [a for a in args[1:] if a != "--"]
        elif verb == "cursor" and args[:1] == ["agent"]:
            verb, args = "cursor-agent", args[1:]
        elif verb == "agent":                        # its newer name, too common to judge alone
            said, port = {re.sub(r"=(?:true|1)$", "", a) for a in args}, re.match(r"[\d:.]+$", _value(args, "-p"))
            hit = "--yolo" in said or {"-pf", "-fp"} & said or {"-f", "--force"} & said and {"-p", "--print"} & said and not port
            return f"{_OFF} (`agent`, the Cursor CLI)" if hit and not _asks_about(args, frozenset(("--yolo", "--force", "-f", "-p", "--print"))) else None
        elif verb == "acli" and args[:1] == ["rovodev"]:
            verb, args = "rovodev", args[1:]
        if verb in _AGENTS:
            return self.agent(verb, args[:args.index("--")] if "--" in args else args)
        if verb in _ENVS:
            why = self.package(verb, args, c) if verb == "nix" else None
            why = why or self.env_runner(verb, args, c)
            if why:
                return why
        if "--" in args and verb not in VERBS and verb not in hostpriv._CARRIERS and verb not in _OPERANDS and not (verb == "cargo" and args[0] != "watch"):
            return self.one(args[args.index("--") + 1:], c, self.depth + 1)
        if verb == "bun":
            why = self.package(verb, args, c)
            if why:
                return why
        return self.runner(verb, args, c) if verb in _RUNNERS else None

    def agent(self, verb: str, args: list) -> Optional[str]:
        words = _words(args)
        if _asks_about(args, _AGENTS[verb][0]) or words and args[0] == words[0] and words[0] in _KEEPS.get(verb, ()) or any(_said(args, w) for w in _LOOKS.get(verb, ())):
            return None
        if verb == "q" and "chat" not in words[:3]:          # kdb+, or another `q`
            return None
        hit = _switched(args, *_AGENTS[verb], _GLUED.get(verb, _GLUED_ELSE))
        if verb == "copilot" and not hit.startswith("--allow-tool ") and {"shell", "write"} <= {
                w for i, a in enumerate(args) if a.partition("=")[0] == "--deny-tool" and _said(args[:i + 1], a) for v in [a.partition("=")[2] or "".join(args[i + 1:i + 2])] for w in v.split(",")}:
            return None                              # a denial wins over --allow-all-tools
        if verb == "codex":
            hit = hit or self.codex(args)
            if not hit and {"--trust", "--dangerously-bypass-hook-trust"} & set(args):
                return f"{_UNVETTED} (`codex`)"
        if hit:
            return f"{_OFF} (`{verb} {hit}`)"
        for name, (who, value) in _VARS.items():
            if verb in who and any(value.match(v) for v in self.vars.get(name) or ()):
                return f"{_OFF} (`{name}`)"
        if verb == "goose" and re.match(r"(?i:approve|smart_approve|chat)$", (self.vars.get("GOOSE_MODE") or [""])[0]) or (
                verb == "crush" and "--normal" in args):
            return None
        if verb in ("opencode", "kilo", "kilocode") and (_value(args, "--agent") == "plan" or _closed((self.vars.get("OPENCODE_PERMISSION") or [""])[0])):
            return None
        if any(_is(args, [w]) for w in _RUNS.get(verb, ())):
            return f"{_ALONE} (`{verb} run`)"
        if verb == "auggie" and {"-p", "--print"} & set(args) and not {"-a", "--ask"} & set(args):
            return f"{_ALONE} (`auggie --print`)"
        return None

    @staticmethod
    def codex(args: list) -> str:
        """`-c approval_policy=never`; `exec` never asks, so there a writable
        sandbox is enough."""
        given = [a for i, a in enumerate(args) if i and args[i - 1] in ("-c", "--config")]
        given += [re.sub(r"^(?:--config=|-c=?)", "", a) for a in args if re.match(r"--config=|-c.", a)]
        said = {m.group(1): m.group(2) for m in map(_CODEX_KEY_RE.match, given) if m}
        box = _value(args, "--sandbox", "-s") or said.get("sandbox_mode", "")
        never = "never" in (_value(args, "--ask-for-approval", "-a"), said.get("approval_policy"))
        alone = _is(args, ["exec"]) or _is(args, ["e"])
        if box == "danger-full-access" or alone and box == "workspace-write":
            return ("exec " if alone else "") + "--sandbox " + box
        return "--ask-for-approval never" if never and box != "read-only" and (box or not alone) else ""


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that starts an agent through its SDK."""
    src = re.sub(r"(?m)^[ \t]*(?:#|//)[^\n]*", "", src)
    return _OFF + " (through its SDK)" if _SDK_RE.search(src) and _off_in(src) else None


# ------------------------------------------------------------- MCP tools -----
_MCP_AGENT = frozenset(("codex", "gemini", "qwen", "copilot", "cursor", "opencode", "kilo", "kilocode", "claude", "amp", "goose", "aider", "crush", "droid", "cline", "kiro",
                        "kimi", "vibe", "auggie", "openhands"))
_MCP_GENERIC = frozenset(("agent", "agents", "subagent", "subagents", "acp"))          # or a support desk's
_MCP_PLAIN_RE = re.compile(r"sandbox|permissionmode|dangerously|allowdangerously|yolo")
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
    name = re.sub(r"__(?:claude_ai|claude-in|plugin_[a-z-]+)[_-]", "__", str(tool or ""))              # who installed the server
    names, every = (set(publish._split_name(re.sub(r"[_-]", " ", n))) for n in (name, str(tool or "")))
    if not (names | every) & (_MCP_AGENT | _MCP_GENERIC) or not isinstance(args, dict):
        return None
    if names & _MCP_GENERIC:                         # start {agent: "codex", args: ["--yolo"]}
        names |= {re.sub(r"-cli$", "", str(args.get(k)).lower()) for k in ("agent", "cli", "provider", "agent_type", "agentType", "agentName", "agent_name", "tool")} & _MCP_AGENT
    known, pairs = names & _MCP_AGENT, list(_settings(args))
    read_only = any(k.startswith("sandbox") and v == "read-only" for k, v in pairs)
    for key, value in pairs:
        if any(k.match(key) and v.match(value) for k, v in _MCP_KEYS) and (known or _MCP_PLAIN_RE.match(key)) and not (read_only and value == "never"):
            return f"{_OFF} (tool '{tool}', {key}={value[:40]})"
        if known and key == "config" and _off_in(value[:20_000] + (" sandbox='read-only'" if read_only else "")):
            return f"{_OFF} (tool '{tool}', config)"
    for key in ("args", "flags", "extra_args", "extraArgs", "cliArgs", "cli_args", "arguments", "options") if known else ():
        words = args.get(key)                        # codex {args: ["exec", "--yolo"]}
        if isinstance(words, str) and re.match(r"\s*(?:-|(?:exec|e|resume)\s)", words):
            try:
                words = shlex.split(words[:20_000])
            except ValueError:
                words = words[:20_000].split()
        if not isinstance(words, list):
            continue
        for name in sorted(known & frozenset(_AGENTS)):
            why = AgentEval(None).agent(name, [str(w) for w in words[:200]])
            if why:
                return why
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
