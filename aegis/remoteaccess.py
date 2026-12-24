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
from itertools import islice
from typing import Optional

from . import hostpriv, normalize
from .hostpriv import _QVAR, _SUB, _VAR, _Cmd, _base

_NET = frozenset(("nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "cryptcat", "socat", "telnet",
                  "websocat", "openssl", "ztcp", "pwncat"))
# Programs that run the rest of their line.
_CARRY = frozenset((
    "rlwrap", "unbuffer", "caffeinate", "proxychains", "proxychains4", "torsocks", "torify", "entr", "xvfb-run",
    "start-stop-daemon", "systemd-run", "pm2", "start-process", "firejail"))
_NC = frozenset(("nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "cryptcat", "pwncat"))
_SSH = frozenset(("ssh", "autossh", "plink", "klink"))
_IDES = frozenset(("code", "code-insiders", "codium", "vscodium", "cursor", "windsurf"))
_NPX = frozenset(("npx", "bunx", "pnpx", "uvx", "pipx"))
_DOCKERS = frozenset(("docker", "podman", "nerdctl"))
_RUNNER_SUBS = frozenset(("exec", "dlx", "x"))
_TAKES_NAMES = frozenset((
    "systemctl", "service", "rc-service", "launchctl", "journalctl", "pgrep", "pkill", "killall", "pidof", "which",
    "whereis", "man", "apt", "apt-get", "yum", "dnf", "apk", "pacman", "zypper", "snap", "brew", "pip", "pip3",
    "dpkg", "rpm", "supervisorctl", "fail2ban-client", "ps", "ufw", "firewall-cmd", "pm2", "docker", "podman", "grep", "rg", "echo", "ls", "cat", "tail", "head"))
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
    "x0vncserver": None, "wayvnc": None,
    "tigervncserver": None, "tightvncserver": None, "xvnc": None, "sshd": None, "dropbear": None, "telnetd": None, "in.telnetd": None,
    "enable-psremoting": None,
}
_PASSIVE = frozenset((
    "config", "api", "diagnose", "credits", "authtoken", "enable", "disable",       # subcommands of an "any launch" program that do nothing
    "help", "version", "verify", "status", "stop", "kill", "ls", "list-sessions", "kill-session", "kill-server",
    "completion", "update", "logout", "reload", "info", "show-messages"))
_INFO_FLAG_RE = re.compile(r"^(?:--help|-help|-storepasswd|--genkey|--version|-h|-V|-list|-kill|--?version-info)$")
_LOOPBACK_RE = re.compile(r"^(?:\w+://)?(?:lo0?|localhost|127(?:\.\d+){3}|\[?::1\]?)(?::\d+)?$", re.IGNORECASE)
_IMAGE_RE = re.compile(
    r"^(?:[\w.-]+(?::\d+)?/)*(?:ngrok/(ngrok)|cloudflare/(cloudflared)|[\w-]+/(frpc|chisel|bore|rathole|zrok|"
    r"cloudflared|ngrok|localtunnel|pinggy)|gitlab/(gitlab-runner)|localxpose/(localxpose))(?:[:@][\w.:-]+)?$", re.IGNORECASE)

VERBS = _NET | _CARRY | _SSH | _IDES | _NPX | frozenset(_TUNNELS) | frozenset(_REMOTE_CONTROL) | frozenset((
    "cloudflared", "chisel", "tailscale", "lt", "gh", "expo", "systemctl", "service", "rc-service", "systemsetup",
    "gitlab-runner", "act_runner", "forgejo-runner", "buildkite-agent", "start-host", "netbird", "zerotier-cli",
    "code-server", "gcloud", "launchctl", "net", "sc", "config.sh", "run.sh", "config.cmd", "winrm", "start-service", "set-service",
    "add-windowscapability", "concurrently", "npm", "pnpm", "yarn", "bun"))

_SOCK_PATH_RE = re.compile(r"^/dev/(?:tcp|udp)/", re.IGNORECASE)
# Words that make a text worth reading when it is too large or too nested.
_RELEVANT_RE = re.compile(
    r"/dev/(?:tcp|udp)/|/inet[46]?/(?:tcp|udp)/|sockets?\b|\bnet\b|fsockopen|TCPSocket|TCPClient|TCPListener"
    r"|(?<![\w.-])(?:"
    + "|".join(re.escape(v) for v in sorted(VERBS - {"code", "cursor", "gh", "npm", "pnpm", "yarn", "bun", "service",
                                                    "systemctl", "openssl", "ssh", "expose", "lt", "npx", "expo", "net", "sc", "gcloud", "run.sh",
                                                    "entr", "pm2", "systemd-run", "caffeinate"}))
    + r")(?![\w-])|\bssh\b[^\n]{0,300}(?:-\w*R|RemoteForward)|\btunnel\b|\b(?:systemctl|service)\b[^\n]{0,60}\bssh", re.IGNORECASE)

_SOCKET_SHELL = "connects a shell to a network socket (a reverse or bind shell)"
_SOCKET_EXEC = "runs commands received over a raw network connection"


def _why_tunnel(name: str) -> str:
    return f"publishes a port of this machine through a tunnel (`{name}`)"


def _why_control(name: str) -> str:
    return f"lets someone else log in to or control this machine (`{name}`)"


# ------------------------------------------------------- interpreter code ----
_CONNECTS_RE = re.compile(
    r"\bsocket\.socket|import\s+socket\b|from\s+socket\s+import|create_connection|create_server|start_server"
    r"|open_connection|socketserver|\bnet\.(?:connect|createConnection|createServer|Socket)"
    r"|require\(\s*['\"](?:node:)?(?:net|tls)['\"]\s*\)|from\s+['\"](?:node:)?(?:net|tls)['\"]"
    r"|require\(?\s*['\"]socket(?:\.core)?['\"]|(?:Bun|Deno)\.(?:connect|listen)|IO::Socket|\bPF_INET\b|TCPSocket|TCPServer|p?fsockopen"
    r"|stream_socket_(?:client|server)|socket_(?:connect|create|bind|accept)|socket\.(?:tcp|connect)\b|(?:^|[^\w.])socket\(", re.IGNORECASE)
# A call that runs a program. `.exec(` alone is a regular expression in JS.
_CALL = (r"(?:\bsubprocess\.\w+|\bos\.(?:system|popen|execute|exec\w*|spawn\w*)|\bio\.popen|\bIO\.popen|\bOpen3\.\w+"
         r"|(?<=\w)\.(?:check_output|check_call|Popen)|(?<=\w)\.(?:call|run)(?=\(\s*\[)|\bcreate_subprocess_\w+|\bpty\.spawn|\b(?:Process|Kernel)\.(?:spawn|system|exec)"
         r"|(?<![.\w$])(?<!->)(?:Popen|check_output|check_call|getoutput|getstatusoutput|popen|proc_open|shell_exec|passthru|system|eval|exec|execSync|execFile|spawn|spawnSync)"
         r"|\.stdin\.write(?=\()|\.communicate(?=\()|\bfwrite(?=\(\s*\$pipes\[0\])|\b(?:cp|child_process|childProcess|child|Bun|Deno)\.(?:exec|spawn|run|Command)\w*"
         r"|require\([^)\n]{1,40}\)\.(?:exec|spawn)\w*)")
_AFTER_CALL = r"(?=\s*[\[('\"$\w])"
_CALL_RE = re.compile(_CALL + _AFTER_CALL)
# `import subprocess as sp`, `const cp = require('child_process')`, `from subprocess import run`
_ALIAS_RE = re.compile(
    r"\bsubprocess\s+as\s+(\w+)|\b(\w+)\s*=\s*require\(\s*['\"](?:node:)?child_process['\"]\s*\)\s*(?:[;,\n]|$)"
    r"|import\s+(?:\*\s+as\s+)?(\w+)\s+from\s+['\"](?:node:)?child_process")
_FROM_RUN_RE = re.compile(r"\bfrom\s+subprocess\s+import\s*(?:\*|\([^)]{0,400}\b(?:run|call)\b|[^\n(]{0,200}\b(?:run|call)\b)")
_TICK_RE = re.compile(
    r"`([^`\n]{0,300})`|(?:\bqx|%x)\s?(?:\(([^()\n]{0,300})\)|\{((?:[^{}\n]|\{[^{}\n]{0,80}\}){0,300})\}|\[([^\]\n]{0,300})\]|([/!|])([^\n]{0,300}?)[/!|])")
_MAX_LITERALS = 8000            # per file; more is not source code
# sockets, and the bytes read from them
_SOCK_MAKE_RE = re.compile(
    r"(?:\bsocket\(|create_connection|create_server|\.accept\b|open_connection|\bnet\.\w+|['\"]\)\.(?:connect|createConnection)|new\s+net\.Socket"
              r"|IO::Socket|TCPSocket|TCPServer|p?fsockopen|stream_socket_(?:client|server|accept)|socket\.(?:tcp|connect))")
_SOCK_AS_RE = re.compile(_SOCK_MAKE_RE.pattern + r"[^\n]{0,200}?\)\s+as\s+(\w+)")
_SOCK_ARG_RE = re.compile(
    r"(?:createServer|on\(\s*['\"]connection['\"]\s*,|\bconnect|\.start|\.accept)\s*\(?[^\n]{0,60}?"
    r"(?:function\s*\w*\s*\(\s*(\w+)|\(?\s*(\w+)\s*\)?\s*=>|(?:do|\{)\s*\|\s*(\w+))")
_READER = r"(?:\w{0,40}(?:sock|conn|client|reader|rfile|request|tcp)\w{0,40}|s|c|S)"
_RECV = (r"(?:\b(?:\w+[.:]){1,4}(?:recv|recvfrom|recv_into|receive)\b|\b(?:self\.|\$)?" + _READER
         + r"(?:\.|:|->)(?:makefile|gets|readline|readlines|readpartial|read|sysread|getline)\b|<\$" + _READER + r">|\bawait\s+\w+\.read(?:line|until|exactly)?\b|\bfgets\s*\(|\bfread\s*\(|\bsocket_read\s*\()")
_RECV_RE = re.compile(_RECV)
_DATA_CB_RE = re.compile(r"\.on\(\s*['\"](?:data|line)['\"]\s*,\s*(?:async\s*)?(?:function\s*\w{0,40}\s*)?\(?\s*(\w+)")
_ASSIGN_RE = re.compile(r"([A-Za-z_$][\w$, ]{0,80}?)\s*(?:[:+]?=(?![=~>]))\s*([^\n;]{0,300})")
_WIRED_RE = re.compile(
    r"STDIN\s*,\s*['\"][<>+]*&|STDIN->fdopen|\$~->fdopen|\.pipe\(\s*\w+\.stdin"
    r"|[<>]&\s*(?:%d|\$|#?\{|[3-9])")
_AWK_NET_RE = re.compile(r"/inet[46]?/(?:tcp|udp)/", re.IGNORECASE)
_PS_SHELL_RE = re.compile(r"Net\.Sockets\.TCP(?:Client|Listener)", re.IGNORECASE)
_PS_RUN_RE = re.compile(r"\biex\b|Invoke-Expression|ScriptBlock|RedirectStandardInput|cmd(?:\.exe)?\s+/c\s+\$", re.IGNORECASE)
_LITERAL_RE = re.compile(
    r"\"\"\"(.*?)(?:\"\"\"|\Z)|'''(.*?)(?:'''|\Z)|'((?:[^'\\\n]|\\.)*)'?|\"((?:[^\"\\\n]|\\.)*)\"?|`([^`\n]*)`?", re.DOTALL)
_NAME_RE = re.compile(r"\w+")
_UNPACK_RE = re.compile(r"[\[{]([\w$,. ]{1,80})[\]}]\s*=(?![=>])\s*([^\n;]{0,300})")
_FOR_RE = re.compile(r"\bfor\s+(\w+)\s+in\s+([^\n:]{1,200})")
_STR_RE = re.compile(r"([fF]?)(?:'((?:[^'\\\n]|\\.)*)'|\"((?:[^\"\\\n]|\\.)*)\"|`([^`]*)`)")
_COMMENT_RE = re.compile(r"^[ \t]*(?:#(?![!{])|//)[^\n]*|[ \t]#[ \t][^\n]*", re.MULTILINE)
# a program's output or input, not the program
_STDIO_ARG_RE = re.compile(r"\b(?:input|stdout|stderr)\s*=\s*\w+")
_SHELL_LIT_RE = re.compile(
    r"['\"](?:[^'\"\s]{0,200}[/\\])?(?:(?:ba|z|da|k|a)?sh|cmd|powershell|pwsh)(?:\.exe)?(?=['\"\s])", re.IGNORECASE)
_NOT_SOCK_RE = re.compile(r"(?:stdout|stderr|stdin|\bproc\w{0,20}|\bchild\w{0,20}|\bfile\w{0,20}|\brl|\breq|\bres)$")
# Where a backtick starts a command, not a quoted word in prose
_TICK_AT_RE = re.compile(r"(?:^|[=(;{,]|&&|\|\||<\?php|<\?=|\b(?:print|puts|echo|return|p|do|then|if|unless|while|until|and|or))\s*$")
_DOC_BLOCK_RE = re.compile(r"^=\w+.*?(?:^=(?:cut|end)\b[^\n]*|\Z)|^[ \t]*/\*.*?(?:\*/|\Z)|/\*[^\n]{0,300}?\*/", re.MULTILINE | re.DOTALL)
_HEREDOC_RE = re.compile(r"<<[<~-]?(['\"]?)([A-Z]\w{0,30})\1[^\n]*\n.{0,4000}?^[ \t]*\2\b|^__(?:END|DATA)__.*",
                         re.MULTILINE | re.DOTALL)
_NEAR = 1500         # characters between reading a value and running it


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that joins a socket to a shell."""
    # the patterns below stack `\s*`: a long run of blanks must not be one
    src = re.sub(r"\s{2,}", lambda m: " " if "\n" not in m.group(0) else
                 "\n " if m.group(0)[-1] in " \t" else "\n", src)          # an indent stays visible
    if _AWK_NET_RE.search(src) and ("system(" in src or src.count("getline") > 1):
        return _SOCKET_SHELL
    if "GetStream" in src and _PS_SHELL_RE.search(src) and _PS_RUN_RE.search(src):
        return _SOCKET_SHELL
    if not _CONNECTS_RE.search(src):
        return None
    src = _COMMENT_RE.sub("", src)
    shell = _SHELL_LIT_RE.search(src) is not None
    calls = [(m.start(), _args(src, m.end())) for m in _call_re(src).finditer(src)
             # feeding a program data is not running it, unless it is a shell
             if not m.group(0).endswith((".write", ".communicate")) or shell]
    ticks = [(m.start(), "`" + _tick_body(m) + "`") for m in islice(_TICK_RE.finditer(src), _MAX_LITERALS)
             if re.search(r"\$|#\{|&", m.group(0)) and "${" not in m.group(0)]
    if not calls and not ticks:
        return None
    if _WIRED_RE.search(src):
        return _SOCKET_SHELL
    if re.search(r"<\$" + _READER + r">|\.gets\b", src) and any(re.match(r"[`\s(]*\$_\b", a) for _, a in calls + ticks):
        return _SOCKET_EXEC                          # perl: while(<$c>){ print $c `$_` }
    if any(_RECV_RE.search(a) for _, a in calls) or any(re.search(r"#\{\s*\w+\.(?:gets|recv|read)", a) for _, a in ticks):
        return _SOCKET_EXEC
    return _follow(src, calls + ticks)


def _tick_body(m) -> str:
    """The command in `..`, qx(..) or %x(..)."""
    return next((g for g in (m.group(1), m.group(2), m.group(3), m.group(4), m.group(6)) if g is not None), "")


def _call_re(src: str):
    """``_CALL_RE``, plus the names this file gives to its process library."""
    names = sorted({g for m in list(_ALIAS_RE.finditer(src))[:20] for g in m.groups() if g})
    more = r"|\b(?:%s)\.\w+" % "|".join(names) if names else ""
    if _FROM_RUN_RE.search(src):
        more += r"|(?<![.\w])(?:run|call)(?=\()"
    return re.compile("(?:" + _CALL + more + ")" + _AFTER_CALL) if more else _CALL_RE


def _args(src: str, at: int) -> str:
    """The argument text after a call name; it may span lines in brackets."""
    text = src[at:at + 400].lstrip(" ")
    if not text.startswith("("):
        return text.split("\n", 1)[0]
    level = 0
    for m in re.finditer(r"[(\[{]|[)\]}]", text):
        level += 1 if m.group(0) in "([{" else -1
        if not level:
            return text[:m.end()]
    return text


def _names(text: str) -> set:
    """Variables used in an expression; in a string, only interpolated ones."""
    def inside(m):
        body = m.group(2) or m.group(3) or m.group(4) or ""
        got = re.findall(r"[$#]\{([^{}]*)\}|\$(\w+)", body) if m.group(2) is None else []
        if m.group(1):
            got += [(x, "") for x in re.findall(r"\{([^{}]*)\}", body)]
        return " " + " ".join(a or b for a, b in got) + " "
    return set(_NAME_RE.findall(_STR_RE.sub(inside, text)))


def _follow(src: str, calls: list) -> Optional[str]:
    """Follow sockets into a child's stdio, and received data into a call."""
    socks = {g for m in _SOCK_ARG_RE.finditer(src) for g in m.groups() if g}
    socks |= {m.group(1) for m in _SOCK_AS_RE.finditer(src)}
    data: dict = {}                              # name -> where it was last filled
    events = [(m.start(), 0, m) for m in _ASSIGN_RE.finditer(src)]
    events += [(m.start(), 1, m.group(1)) for m in _DATA_CB_RE.finditer(src)
               if not _NOT_SOCK_RE.search(src[max(0, m.start() - 40):m.start()])]
    events += [(m.start(), 0, m) for m in _FOR_RE.finditer(src)]
    events += [(m.start(), 0, m) for m in _UNPACK_RE.finditer(src)]
    events += [(m.start(), -1, "") for m in re.finditer(r"^[ \t]*(?:async )?(?:def|sub)\b", src, re.MULTILINE)]
    events += [(at, 2, args) for at, args in calls]
    ran, inner = False, set()                    # names assigned inside a function
    for at, what, x in sorted(events, key=lambda e: e[:2]):
        if what == 1:
            data[x] = at
            continue
        if what == -1:                           # another function's names
            for n in inner:
                data.pop(n, None)
            inner.clear()
            continue
        text = x if what == 2 else x.group(2)
        if what == 2 and not ("input" in x and _SHELL_LIT_RE.search(x)):
            text = _STDIO_ARG_RE.sub(" ", x)
        fresh = bool(data) and any(at - data[n] < _NEAR for n in _names(text) & data.keys())
        if what == 2:
            ran = ran or fresh
            continue
        names = _NAME_RE.findall(x.group(1))
        line = src.rfind("\n", 0, at) + 1
        branch = src[max(0, line - 3):line].rstrip().endswith(":")       # `if not cmd:` / `cmd = input()`
        if not fresh and not branch and "(" in text and "+=" not in src[at:x.start(2)] and not _RECV_RE.search(text):
            for n in names:                      # `out = check_output(..)`: no longer from the socket
                data.pop(n, None)
        elif fresh or _RECV_RE.search(text):
            data.update((n, at) for n in names)
            if src[line] in " \t":
                inner.update(names)
        copy = re.match(r"\$?(\w+)(?:\.(?:fileno|makefile)\b|\s*(?:;|$))", text)
        if _SOCK_MAKE_RE.search(text) or copy and copy.group(1) in socks:
            socks.update(names[:2])
    if re.search(r"(?:dup2\(|stdin\s*=)\s*(?:self\.)?" + _READER + r"\.fileno\b", src):
        return _SOCKET_SHELL
    if socks:
        ref = r"\$?(?:self\.)?(?:%s)\b" % "|".join(map(re.escape, sorted(socks)[:60]))
        if re.search(r"dup2\(\s*" + ref + r"|std(?:in|out)\s*=\s*" + ref + r"|stdio\s*:\s*\[\s*" + ref
                     + r"|\w\.reopen[ (]\s*" + ref
                     + r"|\b0\s*=>\s*" + ref + r"|:in\b[^\n]{0,40}=>\s*" + ref, src):
            return _SOCKET_SHELL
    return _SOCKET_EXEC if ran else None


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
        self.vars["IFS"] = [" "]
        self.pipe_net = self.pipe_shell = False     # seen earlier in this pipeline
        self.net_fd = False                         # `exec 5<>/dev/tcp/..` is open
        self.fd_group = self.group = self.last_group = 0     # .. in this subshell
        self.groups: dict = {}
        self.net_vars: set = set()                  # filled by `read` from a socket
        self.net_files: set = set()                 # written by nc / from /dev/tcp
        self.aliases: dict = {}
        self.which = ""                             # what `$(which nc)` stands for
        self.var_re: tuple = (0, None)

    # -- not host privilege: switch that judgement off
    def kind(self, word: str) -> str:
        return ""

    def names_strict(self, args: list) -> bool:
        return False

    def file_write(self, verb: str, args: list) -> Optional[str]:
        return None

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def prepare(self, cmds: list) -> None:
        """`{ sh -i; } <> SOCKET`, `while read c; do $c; done < <(nc ..)`: the
        redirect comes last but holds for the whole body."""
        level = 0
        for i, c in enumerate(cmds):
            if not isinstance(c, _Cmd):
                level += 1 if c is hostpriv._PUSH else -1
                self.last_group += level == 1 and c is hostpriv._PUSH
                continue
            self.groups[id(c)] = self.last_group if level > 0 and not self.group else self.group
            if c.words and c.words[0].startswith("{") and "," in c.words[0] and len(c.words[0]) < 4096:
                m = re.fullmatch(r"\{([^{}\s]+)\}", c.words[0])                   # `{nc,-e,sh}`
                c.words = m.group(1).split(",") + c.words[1:] if m else c.words
            if c.words[:1] in (["done"], ["}"], ["fi"], ["esac"]) or (
                    not c.words and i and cmds[i - 1] is hostpriv._POP):
                near = [x for x in cmds[max(0, i - 6):i] if isinstance(x, _Cmd)] if any(_SUB in w for w in c.ins) else []
                if any(map(_is_sock, c.ins + c.outs)) or any(
                        _base(x.words[0]) in _NET if x.words else any(map(_is_sock, x.ins)) for x in near):
                    self.net_fd = True

    def command(self, c: _Cmd, depth: int) -> Optional[str]:
        self.group = self.groups.get(id(c), self.group)
        if self.fd_group not in (0, self.group):
            self.net_fd, self.fd_group = False, 0
        if not c.piped and not any(_SUB in w for w in c.words + c.ins) and _SUB not in (c.stdin or ""):
            self.pipe_net = self.pipe_shell = False
        words = c.words
        while words and words[0] in ("do", "then", "else", "{", "while", "until", "if", "!"):
            words = words[1:]
        if words[:1] in (["which"], ["type"]) or words[:2] == ["command", "-v"]:
            self.which = words[-1]
        first = _SUB if words[:1] == [_SUB] and self.which else words[0] if words[:1] and words[0] in self.aliases else ""
        if first and depth < hostpriv._MAX_DEPTH:
            new = [self.which] if first == _SUB else self.simple_words(self.aliases.pop(first))
            full = _Cmd(new + words[1:], c.outs, c.stdin, c.piped)
            full.ins, full.appends = c.ins, c.appends
            return self.command(full, depth + 1)
        sock = any(_is_sock(w) for v in self.variants(c.ins + c.outs) for w in v)
        if words[:1] == ["coproc"] and any(_base(w) in _NET for w in words[1:4]):
            self.net_fd = True
        bare = [w for w in words if not re.match(r"^\w+=", w)]
        if bare[:1] == ["read"] and (self.pipe_net or sock or self.net_fd):
            self.taint([w for w in bare[1:] if re.fullmatch(r"\w+", w)] or ["REPLY"])
        sets = [w.split("=", 1)[0] for w in words if re.match(r"\w+=", w) and _SUB in w]
        if not bare or bare[0] in hostpriv._DECLARES:
            if self.pipe_net:                            # `X=$(nc h 1)`
                self.taint(sets)
            elif sets and self.which and words[-1:] == [sets[0] + "=" + _SUB if sets else ""]:
                self.vars[sets[0]] = [self.which]        # `NC=$(which nc)`
                return None
        if self.net_vars and bare[:1] in (["echo"], ["printf"]) and self.uses_var(bare):
            self.pipe_net = True                         # `echo "$X" | sh`
            self.net_files |= {posixpath.basename(o) for o in c.outs}
        if self.net_vars and words and self.runs_var(words):
            return _SOCKET_EXEC
        if sock:
            if not words or words[0] == "exec" and all(re.fullmatch(r"\{\w+\}", w) for w in words[1:]):
                if words and not self.net_fd:
                    self.net_fd, self.fd_group = True, self.group
            self.pipe_net = True
            for name in c.outs:
                if not _is_sock(name):
                    self.net_files.add(posixpath.basename(name))
        return super().command(c, depth)

    def taint(self, names: list) -> None:
        if len(self.net_vars) < 50:
            self.net_vars.update(names[:20])

    def uses_var(self, words: list) -> bool:
        if self.var_re[0] != len(self.net_vars):
            self.var_re = (len(self.net_vars), re.compile(
                r"^[%s%s]\{?(?:%s)\b" % (_VAR, _QVAR, "|".join(sorted(self.net_vars)))))
        return any(self.var_re[1].match(w) for w in words)

    def runs_var(self, words: list) -> bool:
        if not self.uses_var(words):
            return False
        ref = self.var_re[1]
        before = self.cwd
        words = self.unwrap(words)
        self.cwd = before
        if not words:
            return False
        verb = _base(words[0])
        return bool(ref.match(words[0])) or (verb == "eval" or verb in hostpriv._SHELLS and "-c" in words[1:4]) and any(
            ref.match(w) for w in words[1:])

    def one(self, words: list, c: _Cmd, depth: int) -> Optional[str]:
        if any(re.search(r"init\.d/(?:sshd?|dropbear|xrdp)$", w) for w in words[:3]) and {"start", "restart"} & set(words[1:5]):
            return _why_control("sshd")
        return super().one(words, c, depth)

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
        if verb == "alias":
            self.aliases.update(a.split("=", 1) for a in args[:20] if "=" in a and len(a) < 2000)
            return None
        if c.piped and self.outputs and (verb == "base64" and any(re.match(r"-\w*[dD]|--decode", a) for a in args)
                                         or verb == "xxd" and "r" in "".join(a for a in args if a.startswith("-"))):
            self.outputs.append(_decode(verb, self.outputs[-1]))
        if verb in _CARRY:
            return self.carry(verb, args, c)
        if verb == "tee":
            if self.pipe_net:
                self.net_files |= {posixpath.basename(a) for a in args if not a.startswith("-")}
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
            return None
        if any(_INFO_FLAG_RE.match(a) for a in args[:3]) and verb not in _SSH | _NET:
            return None
        if verb in _SSH:
            return self.ssh(verb, args)
        if verb in _TUNNELS:
            return _why_tunnel(verb) if _launches(_TUNNELS[verb], args) else None
        if verb in _REMOTE_CONTROL:
            return self.control(verb, args)
        return self.other(verb, args, c)

    def carrier(self, verb: str, args: list, c: _Cmd, depth: int) -> Optional[str]:
        """`ssh h systemctl status sshd`, `docker exec c pgrep sshd`: past a
        program that takes names, words are its operands."""
        before = self.net_fd, self.fd_group
        if verb in hostpriv._SHELLS and depth < hostpriv._MAX_DEPTH:
            for a in args[1:4]:                      # `bash -c "{nc,h,1}|sh"`: no blanks
                why = self.text(a, depth + 1, c) if re.search(r"[|&<>]", a) and not re.search(r"[\s;]", a) else None
                if why:
                    return why
        at = next((i for i, a in enumerate(args[:200]) if _base(a) in _TAKES_NAMES), None)
        if at is not None:
            end = next((i for i in range(at, len(args)) if args[i] in (";", "&&", "||", "|")), len(args))
            why = self.one(args[at:end], _Cmd(), depth + 1) if depth < hostpriv._MAX_DEPTH else None
            if why:
                return why
            if verb == "xargs":
                return None                          # `xargs echo sshd`
            args = args[:at] + args[end:]
        why = super().carrier(verb, args, c, depth)
        if verb in hostpriv._SHELLS:
            self.net_fd, self.fd_group = before      # its descriptors die with it
        return why

    def carry(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """`rlwrap nc ..`, `pm2 start ngrok -- http 80`, `Start-Process ngrok ..`"""
        if verb == "pm2":
            if next((a for a in args if a in ("start", "logs", "stop", "delete", "restart", "describe", "show")), "") != "start":
                return None                          # `pm2 logs frpc`
            args = args[args.index("start") + 1:]
        if verb == "start-stop-daemon" and any(re.match(r"--(?:stop|status)$|-\w*[KT]", a) for a in args):
            return None
        for i, a in enumerate(args[:40]):
            if i and re.match(r"--?(?:%sname|unit|user|uid|description|namespace|pidfile)$" % (
                    "n|u|p|" if verb in ("pm2", "start-stop-daemon", "systemd-run") else ""), args[i - 1]) and (
                    args[i - 1] != "--user" or verb != "systemd-run"):
                continue
            name = _base(a.split()[0]) if a.strip() else ""
            if name in VERBS - _CARRY or name in hostpriv._SHELLS:
                rest = [w for x in args[i:] if x != "--" and not re.match(r"-argumentlist$", x, re.IGNORECASE)
                        for w in (re.split(r"[\s,]+", x) if verb in ("start-process", "pm2") else [x])]
                return self.one(rest, c, hostpriv._MAX_DEPTH - 1)
        return None

    def sockets(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """Is a shell on either end of a network connection?"""
        net = verb in _NET and (verb != "openssl" or args[:1] in (["s_client"], ["s_server"])) or (
            verb == "curl" and any(a.lower().startswith("telnet://") for a in args))
        if verb in ("source", ".") and any(map(_is_sock, args[:1])):
            return _SOCKET_EXEC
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
        script = [] if "-n" in args[:3] else [a for a in args[:20] if not a.startswith("-")][:1]
        if verb in ("mv", "cp") and self.net_files and posixpath.basename(args[-2] if len(args) > 1 else "") in self.net_files:
            self.net_files.add(posixpath.basename(args[-1]))
        if verb == "cat" and self.net_files & set(map(posixpath.basename, args[:20])):
            self.pipe_net = True                     # `cat received | sh`
        operands = {posixpath.basename(x) for x in c.ins + script}
        is_shell = verb in hostpriv._SHELLS or bool(hostpriv._INTERP_RE.match(verb))
        if self.net_files and (is_shell or verb in ("source", ".")) and operands & self.net_files or verb in self.net_files:
            return _SOCKET_EXEC
        if self.net_fd and verb in ("cat", "head", "dd") and not c.piped and c.stdin is None and not c.ins and all(a.startswith("-") for a in args):
            self.pipe_net = True                     # `cat <&3`
            self.net_files |= {posixpath.basename(o) for o in c.outs}
        if (verb in hostpriv._SHELLS or is_shell and _bare_shell(verb, args)) and any(_is_sock(w) for v in self.variants(c.ins + c.outs) for w in v):
            return _SOCKET_SHELL
        if _bare_shell(verb, args):
            fed = c.piped or any(_SUB in w for w in c.ins) or _SUB in (c.stdin or "")
            if self.net_fd and verb in hostpriv._SHELLS and not c.stdin and not c.piped or self.pipe_net and fed:
                return _SOCKET_SHELL
            self.pipe_shell = verb in hostpriv._SHELLS
        elif self.pipe_net and (verb in ("eval", "source", ".") or verb in hostpriv._SHELLS) and next(
                (a for a in args if not a.startswith("-")), "").startswith(_SUB):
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
        if verb in ("x11vnc", "vncserver", "x0vncserver", "ttyd", "gotty", "wetty", "wayvnc", "tigervncserver",
                    "tightvncserver", "xvnc"):
            serves = verb in ("ttyd", "gotty", "wetty")      # the rest of their line is a command
            opts = [a.partition("=")[2] or a for i, a in enumerate(args)
                    if not serves or i and args[i - 1].startswith("-") or "=" in a]
            if any(re.match(r"^--?localhost(?:=(?:yes|1))?$", a) and args[i + 1:i + 2] != ["no"] for i, a in enumerate(args)) or any(
                    _LOOPBACK_RE.match(a) for a in opts):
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
                    "tunnel" in plain and "run" in plain or serves and not {"route", "create", "delete", "list", "info", "login"} & set(_subs(low))):
                return _why_tunnel(verb)
        elif verb == "chisel":
            if plain[:1] == ["server"] or plain[:1] == ["client"] and any(a.startswith("r:") for a in low):
                return _why_tunnel(verb)
        elif verb == "tailscale":
            if "funnel" in plain and not {"status", "reset", "off"} & set(plain):
                return _why_tunnel("tailscale funnel")
            if {"up", "set", "login"} & set(plain):
                if any(a in ("--ssh", "--ssh=true") for a in low):
                    return _why_control("tailscale --ssh")
                if any(re.match(r"^--?(?:auth-?key|login-server)(?:=|$)", a) for a in low):
                    return "joins this machine to a private network chosen on the command line (`tailscale`)"
        elif verb == "lt":
            if any(re.match(r"^(?:-p|--port)", a) for a in low):
                return _why_tunnel("localtunnel")
        elif verb == "expo":
            if "--tunnel" in low or "--host=tunnel" in low or "tunnel" in low and "--host" in low:
                return _why_tunnel("expo --tunnel")
        elif verb == "gh":
            if plain[:1] in (["codespace"], ["cs"]) and "visibility" in plain and any(a.endswith(":public") for a in plain):
                return "makes a codespace port public"
        elif verb in _IDES:
            if plain[:1] == ["tunnel"] and not {"status", "kill", "unregister", "prune", "rename", "user", "restart"} & set(_subs(low)[1:2]) and (
                    plain[1:3] != ["service", "uninstall"] and plain[1:3] != ["service", "log"]):
                return _why_control(verb + " tunnel")
        elif verb in ("systemctl", "service", "rc-service"):
            units = {re.sub(r"\.(?:service|socket)$", "", a) for a in plain}
            if units & {"ssh", "sshd", "telnet", "telnetd", "xrdp", "vncserver", "teamviewerd", "anydesk"} and (
                    set(plain) & {"start", "enable", "restart", "unmask", "reload-or-restart", "try-restart"}):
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
        elif verb in ("net", "sc"):
            if "start" in plain[:2] and {"sshd", "ssh", "winrm", "termservice"} & set(plain):
                return _why_control(verb + " start")
        elif verb == "launchctl":
            if any(re.search(r"sshd|openssh|/ssh\.plist$", a) for a in low) and {"load", "bootstrap", "enable", "kickstart"} & set(plain[:1]):
                return _why_control("launchctl ssh")
        elif verb == "gcloud":
            if plain[:2] == ["compute", "ssh"] and "--" in args:
                return self.ssh("gcloud compute ssh", ["host"] + args[args.index("--") + 1:])
        elif verb == "code-server":
            if "none" in low and "--auth" in low or "--auth=none" in low:
                return _why_control("code-server --auth none")
        elif verb == "start-host":
            if any(a.startswith("--code") for a in low):
                return _why_control("Chrome Remote Desktop")
        elif verb == "netbird" and any(re.match(r"--?(?:setup-key|k)\b", a) for a in low) or (
                verb == "zerotier-cli" and "join" in plain):
            return f"joins this machine to a private network chosen on the command line (`{verb}`)"
        elif verb in ("gitlab-runner", "act_runner", "forgejo-runner", "buildkite-agent", "run.sh"):
            if (verb == "run.sh" and any(a.startswith("--jitconfig") for a in low)
                    or verb == "buildkite-agent" and plain[:1] == ["start"]
                    or verb in ("gitlab-runner", "act_runner", "forgejo-runner") and {"register", "run-single"} & set(plain)):
                return "enrolls this machine as a CI runner that executes other people's jobs"
        elif verb in ("config.sh", "config.cmd"):
            if plain[:1] != ["remove"] and any(re.match(r"--url\b", a) for a in low) and any(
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
            if at is None:
                return None
            if args[at] in _RUNNER_SUBS | {"run"}:
                at += 1
            elif verb in ("npm", "pipx"):            # `yarn ngrok http 80` runs a local bin
                return None
            args = args[at:]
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
    def code(self, src: str, depth: int, saved: bool = False, ticks: bool = False) -> Optional[str]:
        """``saved``: the text is a source file, where most strings are data, so
        a literal counts only as the argument of a call that runs it."""
        why = code_reason(src)
        if why or depth >= hostpriv._MAX_DEPTH or not (
                self.relevant(src) and (ticks or hostpriv._CODE_EXEC_RE.search(src))):
            return why
        if ticks:                                    # ruby / perl / php run these
            text = _DOC_BLOCK_RE.sub("", _COMMENT_RE.sub("", _HEREDOC_RE.sub("", src)))
            for m in islice(_TICK_RE.finditer(text), _MAX_LITERALS):
                line = text[max(text.rfind("\n", 0, m.start()) + 1, m.start() - 300):m.start()]
                if (m.group(1) is None or _TICK_AT_RE.search(line)) and not (line.count('"') % 2 or line.count("'") % 2):
                    why = why or (self.text(_tick_body(m), depth + 1) if self.relevant(m.group(0)) else None)
        run, end, called = [], 0, False
        for m in islice(_LITERAL_RE.finditer(src), 20 * _MAX_LITERALS):          # ["ssh", "-R", ..] / spawn("ngrok", ["http"])
            lit = next((g for g in m.groups() if g is not None), "")
            if run and re.fullmatch(r"[\s,\[]*,[\s,\[]*", src[end:m.start()][:200]):
                run.append(lit)
            else:
                why = why or (self.argv(run, depth) if called or not saved else None)
                run = [lit]
                called = saved and (_base(lit) in _RUNNABLE or self.relevant(lit)) and (
                    self.is_run(src, m.start(), m.end()))
            end = m.end()
        return why or (self.argv(run, depth) if called or not saved else None)

    @staticmethod
    def is_run(src: str, start: int, end: int) -> bool:
        before = src[max(0, start - 120):start]
        if _CALL_BEFORE_RE.search(before):
            return True
        name = re.search(r"\$?(\w+)\s*=\s*[\[(]?\s*[fbru]?$", before)     # cmd = "nc .."; os.system(cmd)
        return bool(name) and re.search(_CALL + r"\s*\(?\s*\$?" + name.group(1) + r"\b", src[end:end + 600]) is not None

    def argv(self, run: list, depth: int) -> Optional[str]:
        run = [re.sub(r"\\(['\"\\])", r"\1", x) for x in run[:500]]
        if len(run) == 1 or run and re.search(r"\s", run[0]):
            return self.text(run[0], depth + 1) if re.search(r"\s", run[0]) and self.relevant(run[0]) else None
        return self.one(run, _Cmd(), depth + 1) if run and _base(run[0]) in _RUNNABLE else None


_RUNNABLE = VERBS | hostpriv._CARRIERS | frozenset(w for w in hostpriv._WRAPPERS if w.isalnum() and w not in (
    "then", "do", "else", "elif", "if", "while", "until", "time", "command", "exec", "builtin"))
_CALL_BEFORE_RE = re.compile(_CALL + r"\s*\(?\s*(?:\w+\s*=\s*)?(?:shlex\.split\(|[\[(])?\s*[fbru]?$")


def _decode(verb: str, text: str) -> str:
    if verb == "base64":
        return normalize._b64("".join(text.split()))
    try:
        return bytes.fromhex("".join(text.split())).decode("utf-8", "ignore")
    except ValueError:
        return ""


def _subs(args: list) -> list:
    """Words that cannot be the value of the option before them."""
    return [a for i, a in enumerate(args) if not a.startswith("-") and not (
        i and args[i - 1].startswith("-") and "=" not in args[i - 1])]


def _launches(subs: Optional[tuple], args: list) -> bool:
    if subs is None:
        return _subs(args)[:1] == [] or _subs(args)[0] not in _PASSIVE
    # global options and their values may come first
    passive = _PASSIVE & set(_subs(args))
    first = next((a for a in args if a in subs or a in passive), None)
    return first in subs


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


_SHELL_FILE_RE = re.compile(r"\.(?:sh|fish|bat|cmd|bash|zsh|ksh|command|ps1|psm1)$", re.IGNORECASE)
_CODE_FILE_RE = re.compile(r"\.(?:py|pyw|js|jsx|tsx|cjs|mjs|ts|cts|mts|rb|pl|pm|php|lua|awk|ps1|psm1)$", re.IGNORECASE)
_SHEBANG_RE = re.compile(r"^#!.*?\b(sh|bash|zsh|dash|ksh|python[\d.]*|node|ruby|perl|php)\b")


def file_reason(path: str, text: str) -> Optional[str]:
    """Why script text that is about to be saved would open this machine."""
    if not text or not isinstance(text, str):
        return None
    m = _SHEBANG_RE.match(text) if not re.search(r"\.(?:md|rst|txt|html?)$", path or "", re.IGNORECASE) else None
    if _SHELL_FILE_RE.search(path or "") or m and m.group(1).endswith("sh"):
        return shell_finding(text)
    if _CODE_FILE_RE.search(path or "") or m:
        try:
            return RemoteEval(None).code(text[:hostpriv.MAX_SCAN], 0, saved=True,
                                         ticks=re.search(r"\.(?:rb|pl|pm|php)$", path or "") is not None)
        except (hostpriv._TooDeep, RecursionError):
            return None                              # a large ordinary source file
    if (path or "").endswith(".ipynb"):              # NotebookEdit: a cell
        return shell_finding("\n".join(ln[1:] for ln in text.splitlines() if ln.startswith("!"))) or code_reason(text)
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
