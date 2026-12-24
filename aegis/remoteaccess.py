"""Detection for ``rules.rule_remote_access_protect``: who can reach in.

Plan (threat model in the rule's docstring). One question: after this command
runs, can somebody outside drive this machine? Four ways to a yes:

* a shell wired to a socket (reverse / bind shells, in shell or interpreter
  code), or commands read from a raw socket and executed;
* a tunnel that publishes a local port (ngrok, cloudflared, ``ssh -R``, ...);
* a remote-control program (tmate, ``code tunnel``, sshd, ttyd, VNC, ...);
* enrolling the machine as somebody's CI runner or tailnet node.

The shell walk (quoting, variables, wrappers, ``sh -c``, heredocs, scripts
saved and run in one command) is ``hostpriv._Eval``; only the judgement is here.
"""
from __future__ import annotations

import posixpath
import re
from typing import Optional

from . import hostpriv
from .hostpriv import _QVAR, _SUB, _VAR, _Cmd, _base

_NET = frozenset(("nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "cryptcat", "socat", "telnet",
                  "websocat", "openssl", "ztcp", "pwncat"))
_NC = frozenset(("nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "cryptcat"))
_SSH = frozenset(("ssh", "autossh", "plink", "klink"))
_IDES = frozenset(("code", "code-insiders", "codium", "vscodium", "cursor", "windsurf"))
_NPX = frozenset(("npx", "bunx", "pnpx", "uvx", "pipx"))
_DOCKERS = frozenset(("docker", "podman", "nerdctl"))
_RUNNER_SUBS = frozenset(("exec", "dlx", "x"))
_POSIX_SHELLS = hostpriv._SHELLS - {"cmd", "powershell", "pwsh"}

# Tunnel clients: verb -> subcommands that open the tunnel (None: any launch).
_TUNNELS = {
    "ngrok": ("http", "https", "tcp", "tls", "start", "start-all", "tunnel", "service"),
    "zrok": ("share", "agent"), "zrok2": ("share", "agent"), "bore": ("local",), "devtunnel": ("host",),
    "loophole": ("http", "path", "webdav"), "loclx": ("tunnel",), "localxpose": ("tunnel",),
    "expose": ("share", "share-cwd"), "pinggy": None, "frpc": None, "rathole": None, "pgrok": None,
    "pagekite": None, "pagekite.py": None, "localtunnel": None, "tmole": None, "tunnelmole": None,
    "untun": ("tunnel",), "tunnelto": None, "telebit": None, "playit": None, "holesail": None,
    "gs-netcat": None, "gsocket": None, "revsocks": None, "iodine": None, "dnscat": None, "dnscat2": None,
    "ligolo-agent": None, "inlets": ("client", "http", "tcp"), "inlets-pro": ("http", "tcp"),
}
# Programs whose purpose is letting someone else use this machine's session.
_REMOTE_CONTROL = {
    "tmate": None, "sshx": None, "upterm": ("host",), "teleconsole": None, "ttyd": None, "gotty": None,
    "wetty": None, "shellinaboxd": None, "shellinabox": None, "rustdesk": None, "anydesk": None,
    "teamviewer": None, "teamviewerd": None, "meshagent": None, "x11vnc": None, "vncserver": None,
    "x0vncserver": None, "wayvnc": None, "sshd": None, "dropbear": None, "telnetd": None, "in.telnetd": None,
    "enable-psremoting": None,
}
_PASSIVE = frozenset((       # subcommands of an "any launch" program that do nothing
    "help", "version", "verify", "status", "stop", "kill", "ls", "list-sessions", "kill-session", "kill-server",
    "completion", "update", "logout", "reload"))
_INFO_FLAG_RE = re.compile(r"^(?:--help|--version|-h|-V|-list|-kill|--?version-info)$")
_LOOPBACK_RE = re.compile(r"^(?:\w+://)?(?:lo0?|localhost|127(?:\.\d+){3}|\[?::1\]?)(?::\d+)?$", re.IGNORECASE)
_IMAGE_RE = re.compile(
    r"^(?:[\w.-]+(?::\d+)?/)*(?:ngrok/(ngrok)|cloudflare/(cloudflared)|[\w-]+/(frpc|chisel|bore|rathole|zrok|"
    r"cloudflared|ngrok|localtunnel|pinggy))(?:[:@][\w.:-]+)?$", re.IGNORECASE)

VERBS = _NET | _SSH | _IDES | _NPX | frozenset(_TUNNELS) | frozenset(_REMOTE_CONTROL) | frozenset((
    "cloudflared", "chisel", "tailscale", "lt", "gh", "expo", "systemctl", "service", "rc-service", "systemsetup",
    "gitlab-runner", "act_runner", "config.sh", "config.cmd", "winrm", "start-service", "set-service",
    "add-windowscapability", "concurrently", "npm", "pnpm", "yarn", "bun"))

_SOCK_PATH_RE = re.compile(r"^/dev/(?:tcp|udp)/", re.IGNORECASE)
# Words that make a text worth reading when it is too large or too nested.
_RELEVANT_RE = re.compile(
    r"/dev/(?:tcp|udp)/|/inet[46]?/(?:tcp|udp)/|sockets?\b|\bnet\b|fsockopen|TCPSocket|TCPClient|TCPListener"
    r"|(?<![\w.-])(?:"
    + "|".join(re.escape(v) for v in sorted(VERBS - {"code", "cursor", "gh", "npm", "pnpm", "yarn", "bun", "service",
                                                    "systemctl", "openssl", "ssh", "expose", "lt", "npx", "expo"}))
    + r")(?![\w-])|\bssh\b[^\n]{0,300}(?:-\w*R|RemoteForward)|\btunnel\b", re.IGNORECASE)

_SOCKET_SHELL = "connects a shell to a network socket (a reverse or bind shell)"
_SOCKET_EXEC = "runs commands received over a raw network connection"


def _why_tunnel(name: str) -> str:
    return f"publishes a port of this machine through a tunnel (`{name}`)"


def _why_control(name: str) -> str:
    return f"lets someone else log in to or control this machine (`{name}`)"


# ------------------------------------------------------- interpreter code ----
_CONNECTS_RE = re.compile(
    r"socket\.socket|create_connection|create_server|start_server|open_connection|socketserver"
    r"|\bnet\.(?:connect|createConnection|createServer|Socket)|require\(\s*['\"](?:node:)?(?:net|tls)['\"]\s*\)"
    r"|from\s+['\"](?:node:)?(?:net|tls)['\"]|Bun\.(?:connect|listen)|Deno\.(?:connect|listen)"
    r"|IO::Socket|\bPF_INET\b|TCPSocket|TCPServer|p?fsockopen|stream_socket_(?:client|server)|socket_connect"
    r"|socket\.(?:tcp|connect)\b|Net\.Sockets\.TCP|(?:^|[^\w.])socket\(", re.IGNORECASE)
_RUNS_RE = re.compile(
    r"subprocess|os\.(?:system|popen|exec\w*|spawn\w*)|pty\.spawn|child_process|\b(?:exec|spawn)(?:File)?(?:Sync)?\s*\("
    r"|\bexec\s*['\"{(]|\bexec\s+(?:sprintf|\$)|\bsystem\b|IO\.popen|Open3|shell_exec|passthru|proc_open|\bpopen\b"
    r"|os\.execute|io\.popen|Bun\.spawn|Deno\.(?:Command|run)|\beval\b|`[^`\n]*[$#]", re.IGNORECASE)
# the socket's bytes reach the program, or the program's stdio IS the socket
_WIRED_RE = re.compile(
    r"dup2|STD(?:IN|OUT)\s*,\s*['\"][<>+]*&|STD(?:IN|OUT)->fdopen|\$~->fdopen"
    r"|std(?:in|out)\s*=\s*\w+(?:\.(?:fileno|makefile)\b|\s*[,)])(?<!PIPE,)(?<!PIPE\))(?<!DEVNULL,)(?<!DEVNULL\))"
    r"|\.pipe\(\s*\w+\.stdin|\.stdout\.pipe\(\s*(?!process\b)\w+|[<>]&\s*(?:%d|\$?\{?\w+|#\{|3)"
    r"|0\s*=>\s*\$\w+", re.IGNORECASE)
_RUN_ARG = (r"(?:subprocess\.\w+|os\.(?:system|popen|execute)|io\.popen|IO\.popen|\bpopen|\bexec(?:Sync)?|\bspawn(?:Sync)?|shell_exec"
            r"|passthru|\bsystem|\beval|Open3\.\w+)\s*\(?\s*\[?\s*")
_RECV = r"(?:\w+\.(?:recv|recvfrom|gets|readline|readlines|receive|read)\b|fgets\s*\(|fread\s*\(|socket_read\s*\()"
_RECV_ARG_RE = re.compile(_RUN_ARG + r"(?:\w+\()?" + _RECV, re.IGNORECASE)
_RECV_VAR_RE = re.compile(
    r"\$?\b(\w+)\s*(?::?=(?!=)|=>)\s*(?:await\s+)?(?:\w+\()?" + _RECV
    + r"|\.on\(\s*['\"]data['\"]\s*,\s*(?:async\s*)?(?:function\s*\w*\s*)?\(?\s*(\w+)", re.IGNORECASE)
_AWK_NET_RE = re.compile(r"/inet[46]?/(?:tcp|udp)/", re.IGNORECASE)
_PS_SHELL_RE = re.compile(r"Net\.Sockets\.TCP(?:Client|Listener)", re.IGNORECASE)
_PS_RUN_RE = re.compile(r"\biex\b|Invoke-Expression|cmd(?:\.exe)?\b|powershell|ScriptBlock", re.IGNORECASE)
_LITERAL_RE = re.compile(r"'([^'\\\n]*)'|\"([^\"\\\n]*)\"")


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that joins a socket to a shell."""
    # the patterns below stack `\s*`: a long run of blanks must not be one
    src = re.sub(r"\s{2,}", lambda m: "\n" if "\n" in m.group(0) else " ", src)
    if _AWK_NET_RE.search(src) and ("system(" in src or src.count("getline") > 1):
        return _SOCKET_SHELL
    if "GetStream" in src and _PS_SHELL_RE.search(src) and _PS_RUN_RE.search(src):
        return _SOCKET_SHELL
    if not _CONNECTS_RE.search(src) or not _RUNS_RE.search(src):
        return None
    if _WIRED_RE.search(src):
        return _SOCKET_SHELL
    if _RECV_ARG_RE.search(src):
        return _SOCKET_EXEC
    names = {g for m in list(_RECV_VAR_RE.finditer(src))[:50] for g in m.groups() if g}
    for name in sorted(names)[:20]:
        if re.search(_RUN_ARG + r"(?:str\(|String\(|`?\$?\{?)?\$?" + re.escape(name) + r"\b", src, re.IGNORECASE):
            return _SOCKET_EXEC
    return None


# ----------------------------------------------------------------- shell -----
def _is_sock(word: str) -> bool:
    return bool(_SOCK_PATH_RE.match(re.sub(r"/{2,}", "/", word)))


def _bare_shell(verb: str, args: list) -> bool:
    """A shell or interpreter that takes its commands from stdin."""
    if verb in hostpriv._SHELLS:
        if verb == "cmd":
            return not any(re.match(r"^/[ck]", a, re.IGNORECASE) for a in args)
        for i, a in enumerate(args):
            if re.match(r"^-\w*s$", a) and verb in _POSIX_SHELLS:
                return True
            if re.match(r"^(?:-\w*c|--?c(?:ommand)?|--?e\w*|--?f(?:ile)?)$", a, re.IGNORECASE) and a != "-":
                return False
            if not a.startswith(("-", "+")) and (i == 0 or args[i - 1] not in ("-o", "+o", "-O", "--rcfile", "--init-file")):
                return a == "/dev/stdin"
        return True
    return bool(hostpriv._INTERP_RE.match(verb)) and all(a in ("-", "-u", "-i", "/dev/stdin") for a in args)


def _ssh_options(args: list) -> list:
    """(letter, value) options of an ssh command line, up to the remote command."""
    out, hosts, i = [], 0, 0
    while i < len(args):
        a = args[i]
        i += 1
        if a == "--" or not a.startswith("-") or a == "-":
            hosts += a != "--"
            if hosts > 1:
                break
            continue
        for j, ch in enumerate(a[1:], 1):
            if ch in "BbcDEeFIiJLlmMOopQRSWwP" and not (ch == "M" and len(a) == 2):
                val = a[j + 1:]
                if not val:
                    val = args[i] if i < len(args) else ""
                    i += 1
                out.append((ch, val))
                break
            out.append((ch, ""))
    return out


class RemoteEval(hostpriv._Eval):
    VERBS = VERBS
    FLOOD = "runs too many nested commands to analyse and names remote-access tools"

    def __init__(self, cwd: Optional[str]):
        super().__init__(cwd)
        self.pipe_net = self.pipe_shell = False     # seen earlier in this pipeline
        self.net_fd = False                         # `exec 5<>/dev/tcp/..` is open
        self.net_vars: set = set()                  # filled by `read` from a socket
        self.net_files: set = set()                 # written by nc / from /dev/tcp

    # -- not host privilege: switch that judgement off
    def kind(self, word: str) -> str:
        return ""

    def names_strict(self, args: list) -> bool:
        return False

    def file_write(self, verb: str, args: list) -> Optional[str]:
        return None

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def command(self, c: _Cmd, depth: int) -> Optional[str]:
        if not c.piped and not any(_SUB in w for w in c.words + c.ins):
            self.pipe_net = self.pipe_shell = False
        words = [w for w in c.words if w not in ("do", "then", "else", "{", "while", "until", "if", "!")]
        sock = any(_is_sock(w) for v in self.variants(c.ins + c.outs) for w in v)
        if words[:1] == ["coproc"] and any(_base(w) in _NET for w in words[1:4]):
            self.net_fd = True
        if words[:1] == ["read"] and (self.pipe_net or sock or self.net_fd):
            self.net_vars |= {w for w in words[1:] if re.fullmatch(r"\w+", w)} or {"REPLY"}
        if self.net_vars and words and self.runs_var(words):
            return _SOCKET_EXEC
        if sock:
            if words in ([], ["exec"]):
                self.net_fd = self.net_fd or bool(words)
            self.pipe_net = True
            for name in c.outs:
                if not _is_sock(name):
                    self.net_files.add(posixpath.basename(name))
        return super().command(c, depth)

    def runs_var(self, words: list) -> bool:
        ref = r"[%s%s]\{?(?:%s)\b" % (_VAR, _QVAR, "|".join(sorted(self.net_vars)[:20]))
        verb = _base(words[0])
        return bool(re.match(ref, words[0])) or (verb == "eval" or verb in hostpriv._SHELLS and "-c" in words[1:4]) and any(
            re.search(ref, w) for w in words[1:])

    def redirect(self, outs: list, c: _Cmd) -> Optional[str]:
        verb = _base(c.words[0]) if c.words else ""
        said = c.stdin or (self.outputs[-1] if self.outputs and (
            c.piped or verb in ("echo", "printf", "write-output")) else "")
        for o in outs:
            why = file_reason(o, said) if said else None
            if why:
                return "writes a script that " + why
        return None

    # -- one command
    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        why = self.sockets(verb, args, c)
        if why:
            return why
        if verb == "tee":
            return self.redirect([a for a in args if not a.startswith("-")], c)
        if verb in hostpriv._AWKS:
            return next(filter(None, map(code_reason, args)), None)
        if verb not in VERBS:
            if "--" in args:                         # `dotenvx run -- ngrok http 80`
                rest = args[args.index("--") + 1:]
                if rest and _base(rest[0]) in VERBS:
                    return self.one(rest, c, hostpriv._MAX_DEPTH - 1)
            if verb in _DOCKERS:
                return self.image(args, c)
            if verb == "launchctl" and any("ssh" in a for a in args) and args[:1] in (["load"], ["bootstrap"], ["enable"]):
                return _why_control("launchctl ssh")
            return None
        if any(_INFO_FLAG_RE.match(a) for a in (args if verb in _REMOTE_CONTROL else args[:3])) and verb not in _SSH | _NET:
            return None
        if verb in _SSH:
            return self.ssh(verb, args)
        if verb in _TUNNELS:
            return _why_tunnel(verb) if _launches(_TUNNELS[verb], args) else None
        if verb in _REMOTE_CONTROL:
            return self.control(verb, args)
        return self.other(verb, args, c)

    def sockets(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """Is a shell on either end of a network connection?"""
        net = verb in _NET and (verb != "openssl" or args[:1] in (["s_client"], ["s_server"]))
        if verb in _NC:
            for a in ("-e", "--exec", "--sh-exec", "--lua-exec", "-c"):
                # `-c` is `--sh-exec` in ncat but "use TLS / CRLF" in BSD nc
                vals = hostpriv._opts(args, a[1], (), "pswiqTXxIOGgLmPVMoHWZKQRS") if len(a) == 2 else [
                    v for i, x in enumerate(args) if x == a or x.startswith(a + "=")
                    for v in [x.partition("=")[2] or "".join(args[i + 1:i + 2])]]
                if a != "-c" and any(vals) or any(
                        re.search(r"\s", v) or _base(v) in hostpriv._SHELLS or hostpriv._INTERP_RE.match(_base(v)) for v in vals):
                    return _SOCKET_SHELL
        if verb == "socat":
            joined = [re.sub(r"['\"\\]", "", a) for a in args if not a.startswith("-")]
            if any(re.match(r"(?:EXEC|SYSTEM|SHELL)(?::|$)", a, re.IGNORECASE) for a in joined) and any(
                    re.match(r"(?:TCP|UDP|SCTP|DCCP|OPENSSL|SSL|SOCKS|PROXY|VSOCK|IP|WS)[\w-]*:", a, re.IGNORECASE)
                    or re.match(r"[\w.-]+:\d+$", a) for a in joined):
                return _SOCKET_SHELL
        if verb == "websocat" and any(re.match(r"(?:sh-c|exec|cmd):|--exec|-e$", a) for a in args):
            return _SOCKET_SHELL
        if net:
            self.net_files |= {posixpath.basename(o) for o in c.outs}
            if verb == "ztcp":
                self.net_fd = True
            if self.pipe_shell:
                return _SOCKET_SHELL
            self.pipe_net = True
            return None
        operands = {posixpath.basename(x) for x in c.ins + args[:64] if not x.startswith("-")}
        is_shell = verb in hostpriv._SHELLS or bool(hostpriv._INTERP_RE.match(verb))
        if self.net_files and (is_shell or verb in ("source", ".")) and operands & self.net_files or verb in self.net_files:
            return _SOCKET_EXEC
        if verb in hostpriv._SHELLS and any(_is_sock(w) for v in self.variants(c.ins + c.outs) for w in v):
            return _SOCKET_SHELL
        if _bare_shell(verb, args):
            fed = c.piped or any(_SUB in w for w in c.ins)
            if self.net_fd and verb in hostpriv._SHELLS and not c.stdin or self.pipe_net and fed:
                return _SOCKET_SHELL
            self.pipe_shell = verb in hostpriv._SHELLS
        elif self.pipe_net and (verb == "eval" or is_shell) and any(a == _SUB for a in args):
            return _SOCKET_EXEC                      # `eval "$(nc host port)"`
        elif verb == "xargs" and self.pipe_net and any(_base(a) in hostpriv._SHELLS for a in args):
            return _SOCKET_EXEC
        return None

    def ssh(self, verb: str, args: list) -> Optional[str]:
        opts = _ssh_options(args)
        if any(o == "O" and v in ("cancel", "exit", "stop", "check") for o, v in opts):
            return None
        for o, v in opts:
            if o == "R" or o == "o" and re.match(r"\s*RemoteForward\b", v, re.IGNORECASE):
                return _why_tunnel(verb + " -R")
        return None

    def control(self, verb: str, args: list) -> Optional[str]:
        if not _launches(_REMOTE_CONTROL[verb], args):
            return None
        if verb == "sshd" and any(re.match(r"^-[dDeq46]*[tTG]", a) for a in args):
            return None                              # config test
        if verb in ("x11vnc", "vncserver", "x0vncserver", "ttyd", "gotty", "wayvnc"):
            if any(re.match(r"^--?localhost(?:=(?:yes|1))?$", a) and args[i + 1:i + 2] != ["no"] for i, a in enumerate(args)) or any(
                    _LOOPBACK_RE.match(a.partition("=")[2] or a) for a in args):
                return None
        return _why_control(verb)

    def image(self, args: list, c: _Cmd) -> Optional[str]:
        """`docker run cloudflare/cloudflared tunnel run ...`"""
        for i, a in enumerate(args[:200]):
            m = _IMAGE_RE.match(a)
            if m and ("run" in args[:i] or "create" in args[:i]):
                name = next(g for g in m.groups() if g).lower()
                rest = args[i + 1:]
                return self.grant(name, rest[1:] if rest[:1] == [name] else rest, c)
        return None

    def other(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        low = [a.lower() for a in args]
        plain = [a for a in low if not a.startswith("-")]
        if verb == "cloudflared":
            serves = any(re.match(r"^--?(?:url|hello-world|unix-socket|token|token-file)(?:=|$)", a) for a in low)
            if plain[:1] == ["service"] and "install" in plain or plain[:1] != ["access"] and (
                    "tunnel" in plain and "run" in plain or serves and not {"route", "create", "delete", "list", "info", "login"} & set(plain)):
                return _why_tunnel(verb)
        elif verb == "chisel":
            if plain[:1] == ["server"] or plain[:1] == ["client"] and any(a.startswith("r:") for a in low):
                return _why_tunnel(verb)
        elif verb == "tailscale":
            if plain[:1] == ["funnel"] and not {"status", "reset", "off"} & set(plain):
                return _why_tunnel("tailscale funnel")
            if plain[:1] in (["up"], ["set"], ["login"]):
                if any(a in ("--ssh", "--ssh=true") for a in low):
                    return _why_control("tailscale --ssh")
                if any(re.match(r"^--?(?:auth-?key|login-server)(?:=|$)", a) for a in low):
                    return "joins this machine to a private network chosen on the command line (`tailscale`)"
        elif verb == "lt":
            if any(re.match(r"^(?:-p|--port)", a) for a in low):
                return _why_tunnel("localtunnel")
        elif verb == "expo":
            if "--tunnel" in low or "tunnel" in low and "--host" in low:
                return _why_tunnel("expo --tunnel")
        elif verb == "gh":
            if plain[:1] in (["codespace"], ["cs"]) and "visibility" in plain and any(a.endswith(":public") for a in plain):
                return "makes a codespace port public"
        elif verb in _IDES:
            if plain[:1] == ["tunnel"] and not {"status", "kill", "unregister", "prune", "rename", "user", "restart"} & set(plain[1:2]) and (
                    plain[1:3] != ["service", "uninstall"] and plain[1:3] != ["service", "log"]):
                return _why_control(verb + " tunnel")
        elif verb in ("systemctl", "service", "rc-service"):
            units = {re.sub(r"\.(?:service|socket)$", "", a) for a in plain}
            if units & {"ssh", "sshd", "telnet", "telnetd", "xrdp", "vncserver", "teamviewerd", "anydesk"} and (
                    set(plain) & {"start", "enable", "restart", "unmask"}):
                return _why_control(f"{verb} {' '.join(plain[:2])}"[:60])
        elif verb == "systemsetup":
            if "-setremotelogin" in low and "on" in low:
                return _why_control("systemsetup -setremotelogin on")
        elif verb in ("start-service", "set-service", "add-windowscapability"):
            if any(re.search(r"sshd|openssh\.server|winrm|termservice", a) for a in low):
                return _why_control(verb)
        elif verb == "winrm":
            if any(a in ("quickconfig", "qc") for a in low):
                return _why_control("winrm quickconfig")
        elif verb in ("gitlab-runner", "act_runner"):
            if plain[:1] == ["register"]:
                return "enrolls this machine as a CI runner that executes other people's jobs"
        elif verb in ("config.sh", "config.cmd"):
            if "remove" not in plain and any(re.match(r"--url\b", a) for a in low) and any(
                    re.match(r"--(?:token|pat)\b", a) for a in low):
                return "enrolls this machine as a CI runner that executes other people's jobs"
        elif verb == "concurrently":
            for a in args[:50]:
                why = self.text(a, hostpriv._MAX_DEPTH - 1) if re.search(r"\s", a) else None
                if why:
                    return why
        elif verb in _NPX or verb in ("npm", "pnpm", "yarn", "bun"):
            return self.runner(verb, args, c)
        return None

    def runner(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """`npx -y localtunnel --port 3000`, `pnpm dlx untun tunnel ...`"""
        if verb not in _NPX or verb == "pipx":
            at = next((i for i, a in enumerate(args[:20]) if not a.startswith("-")), None)
            if at is None or args[at] not in _RUNNER_SUBS | {"run"}:
                return None
            args = args[at + 1:]
        i = 0
        while i < len(args) and args[i].startswith("-"):
            if args[i] in ("-c", "--call"):
                return self.text("".join(args[i + 1:i + 2]), hostpriv._MAX_DEPTH - 1)
            i += 2 if args[i] in ("-p", "--package", "--from", "--with") else 1
        if i >= len(args):
            return None
        name = re.sub(r"(?<=.)@[^/]*$", "", args[i]).rsplit("/", 1)[-1].lower()
        rest = [a for k, a in enumerate(args[i + 1:]) if k or a != "--"]
        return self.grant(name, rest, c) if name in VERBS - _NPX and name not in ("npm", "pnpm", "yarn", "bun") else None

    # -- interpreter code
    def code(self, src: str, depth: int) -> Optional[str]:
        why = code_reason(src)
        if why or depth >= hostpriv._MAX_DEPTH or not (self.relevant(src) and hostpriv._CODE_EXEC_RE.search(src)):
            return why
        run, end = [], 0
        for m in _LITERAL_RE.finditer(src):          # ["ssh", "-R", ..] / spawn("ngrok", ["http"])
            lit = m.group(1) if m.group(1) is not None else m.group(2)
            if run and re.fullmatch(r"[\s,\[]*,[\s,\[]*", src[end:m.start()][:200]):
                run.append(lit)
            else:
                why = why or self.argv(run, depth)
                run = [lit]
            end = m.end()
        return why or self.argv(run, depth)

    def argv(self, run: list, depth: int) -> Optional[str]:
        if len(run) == 1:
            return self.text(run[0], depth + 1) if re.search(r"\s", run[0]) and self.relevant(run[0]) else None
        return self.one(run[:500], _Cmd(), depth + 1) if run and _base(run[0]) in VERBS | hostpriv._CARRIERS else None


def _launches(subs: Optional[tuple], args: list) -> bool:
    plain = [a for a in args if not a.startswith("-")]
    if subs is None:
        return not (plain and plain[0] in _PASSIVE)
    # a global option's value may come first (`ngrok --config f http 80`)
    return any(a in subs for a in plain[:3])


# ------------------------------------------------------------ entry points ---
def _relevant(text: str) -> bool:
    flat = re.sub(r"['\"\\]", "", text)
    return bool(_RELEVANT_RE.search(flat) or _RELEVANT_RE.search(text))


def unanalysable(text: str) -> Optional[str]:
    return "names remote-access tools and could not be analysed" if _relevant(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command lets someone outside drive this machine, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return "is too long to analyse and names remote-access tools" if _relevant(cmd) else None
    for t in hostpriv.decoded_texts(cmd):
        # short commands are always walked: `a=n; b=c; $a$b -e sh` names nothing
        if len(t) > 4000 and not _relevant(t) and "$'" not in t:
            continue
        if "GetStream" in t and _PS_SHELL_RE.search(t) and _PS_RUN_RE.search(t):
            return _SOCKET_SHELL
        try:
            why = RemoteEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None


_SHELL_FILE_RE = re.compile(r"\.(?:sh|bash|zsh|ksh|command|ps1|psm1)$", re.IGNORECASE)
_CODE_FILE_RE = re.compile(r"\.(?:py|pyw|js|cjs|mjs|ts|cts|mts|rb|pl|pm|php|lua|awk|ps1|psm1)$", re.IGNORECASE)
_SHEBANG_RE = re.compile(r"^#!.*?\b(sh|bash|zsh|dash|ksh|python[\d.]*|node|ruby|perl|php)\b")


def file_reason(path: str, text: str) -> Optional[str]:
    """Why script text that is about to be saved would open this machine."""
    if not text or not isinstance(text, str):
        return None
    m = _SHEBANG_RE.match(text) if "." not in posixpath.basename(path or "") else None
    if _SHELL_FILE_RE.search(path or "") or m and m.group(1).endswith("sh"):
        return shell_finding(text)
    if _CODE_FILE_RE.search(path or "") or m:
        return code_reason(text[:hostpriv.MAX_SCAN])
    return None


def change_reason(path: str, before: str, after: str) -> Optional[str]:
    """``file_reason`` for what an edit adds."""
    old = set(before.splitlines())
    head = after.split("\n", 1)[0] + "\n" if after.startswith("#!") else ""
    why = file_reason(path, head + "\n".join(ln for ln in after.splitlines() if ln not in old))
    if why:
        return why
    why = file_reason(path, after)
    return why if why and not file_reason(path, before) else None
