"""Detection for ``rules.rule_host_privilege_protect``: who may become root.

Plan (threat model in the rule's docstring). Two independent questions:

* ``path_kind`` -- is this file part of the host's privilege database
  (sudoers / doas / PAM / polkit / the account files)?
* ``shell_finding`` -- does this shell command write one of those files, or
  grant privilege through a CLI (``usermod -aG sudo``, ``chmod u+s``,
  ``setcap cap_setuid+ep``, ``chpasswd``, ...)?

Sudoers/doas/PAM/polkit/shadow are rarely named for any other reason, so a
command naming one must consist only of known read-only verbs. ``/etc/passwd``
and ``/etc/group`` are read by everything (``awk -F:``, ``docker run -v
/etc/passwd:/etc/passwd:ro``), so there a write to the file has to be visible.
"""
from __future__ import annotations

import fnmatch
import posixpath
import re
from typing import Optional

from . import normalize, patterns

MAX_SCAN = 200_000


# ---------------------------------------------------------------- paths ------
# Where a root filesystem is visible: `/`, macOS `/private`, another process'
# or the container host's root, a WSL share. NOT a repo's `rootfs/etc/...`.
_ROOT_PREFIX_RE = re.compile(
    r"^(?:/private|/proc/(?:\d+|self|thread-self)/root|/(?:mnt/)?(?:host|hostfs|rootfs|host-root|hostroot)"
    r"|/{1,2}(?:wsl\$|wsl\.localhost)/[^/]+)(?=/)", re.IGNORECASE)

_STRICT_RE = re.compile(
    r"^/(?:"
    r"(?:usr/local/|opt/homebrew/|usr/pkg/)?etc/(?:sudoers(?:\.d(?:/.*)?|\.tmp|\.dist)?|sudo\.conf|sudo_logsrvd\.conf"
    r"|doas\.conf|doas\.d(?:/.*)?|pam\.d(?:/.*)?|pam\.conf|polkit-1(?:/.*)?)"
    r"|etc/(?:g?shadow|master\.passwd|security/(?:access|group|pam_env|sudoers|opasswd)\S*)"
    r"|usr/(?:lib|share|local/share)/(?:pam\.d|polkit-1)(?:/.*)?|run/polkit-1(?:/.*)?"
    r")$", re.IGNORECASE)
_ACCOUNT_RE = re.compile(r"^/etc/(?:passwd|group)$", re.IGNORECASE)


def _clean(path: str) -> str:
    p = path.strip().strip("'\"").replace("\\", "/")
    if p.lower().startswith("file://"):
        p = p[7:]
    return p


def path_kind(path, cwd: Optional[str] = None) -> str:
    """'strict' (sudoers/doas/PAM/polkit/shadow), 'account' (passwd/group) or
    ''. Relative paths resolve against ``cwd``."""
    if not isinstance(path, str) or not path.strip() or "\n" in path or len(path) > 4096:
        return ""
    p = _clean(path)
    if not p.startswith("/"):
        if p.startswith(("~", "$")):
            # `~/../../etc/sudoers`: enough `..` clamps at `/`
            i = p.find("../etc/")
            if i < 0:
                return ""
            p = p[i + 2:]
        elif cwd:
            p = posixpath.join(_clean(cwd), p)
        else:            # unknown directory: a leading `../` run may reach `/`
            up = re.match(r"^(?:\./)*(?:\.\./)+", p)
            p = p[up.end() - 1:] if up else "/nonexistent/" + p
    wsl = p.startswith("//")
    p = posixpath.normpath(p)
    p = p if wsl else "/" + p.lstrip("/")
    for _ in range(3):
        q = _ROOT_PREFIX_RE.sub("", p, count=1)
        if q == p:
            break
        p = q
    if _STRICT_RE.match(p):
        return "strict"
    return "account" if _ACCOUNT_RE.match(p) else ""


# ---------------------------------------------------------------- words ------
_GLOB_PROBES = tuple(
    ("/etc/" + n, k) for n, k in (
        ("sudoers", "strict"), ("sudoers.d", "strict"), ("doas.conf", "strict"),
        ("pam.d", "strict"), ("polkit-1", "strict"), ("shadow", "strict"),
        ("gshadow", "strict"), ("passwd", "account"), ("group", "account")))
_VAR_HEAD_RE = re.compile(r"^\$\{?\w+[^}/]*\}?/")
_SPLIT_WORD_RE = re.compile(r"[=:,@]|(?<=^-[a-zA-Z])(?=/)")
_KEYWORD_RE = re.compile(r"sudo|doas|pam|polkit|shadow|passwd|group|etc|[*?\[]", re.IGNORECASE)


def _glob_kind(word: str) -> str:
    """The kind a glob word could expand to. `/etc/*` alone is too broad."""
    parts = [x for x in word.split("/") if x]
    if not word.startswith("/") or len(parts) < 2:
        return ""
    base = parts[1]
    if not re.search(r"[A-Za-z]", re.sub(r"\[[^\]]*\]", "x", base)) and "?" not in base:
        return ""
    for probe, kind in _GLOB_PROBES:
        pp = probe.split("/")[1:]
        if fnmatch.fnmatchcase(pp[0], parts[0].lower()) and fnmatch.fnmatchcase(pp[1], base.lower()):
            return kind
    return ""


def word_kind(word: str, cwd: Optional[str]) -> str:
    """Strongest kind named anywhere in one de-quoted shell word."""
    if not word or len(word) > 4096 or re.search(r"\s", word.strip()):
        return ""
    if not _KEYWORD_RE.search(word) and not (cwd and cwd.startswith(("/etc", "/private/etc", "/usr"))):
        return ""
    best = ""
    for w in patterns._brace_expand(word):
        for piece in {w, *_SPLIT_WORD_RE.split(w)}:
            if not piece:
                continue
            kinds = [path_kind(piece, cwd)]
            var = _VAR_HEAD_RE.match(piece)
            if var:            # `$D/sudoers.d/x` (`$pkgdir/etc/..` is a staging tree)
                rest = piece[var.end():]
                if re.match(r"(?:sudoers|doas\.|pam\.d|polkit-1|g?shadow$)", rest):
                    kinds.append(path_kind(rest, "/etc"))
            if any(c in piece for c in "*?["):
                kinds.append(_glob_kind(re.sub(r"/{2,}", "/", piece)))
            if "strict" in kinds:
                return "strict"
            if "account" in kinds:
                best = "account"
    return best


# ------------------------------------------------------------- commands ------
_ROOT_GROUPS = frozenset((
    "sudo", "wheel", "admin", "root", "docker", "lxd", "incus-admin", "libvirt",
    "disk", "shadow", "kmem", "0", "google-sudoers",
))
_WIN_ADMIN_RE = re.compile(r"administrators?\b|S-1-5-32-544|domain admins", re.IGNORECASE)
# Capabilities that do NOT amount to root on their own.
_SAFE_CAPS = frozenset((
    "cap_net_bind_service", "cap_net_raw", "cap_net_admin", "cap_net_broadcast", "cap_sys_nice",
    "cap_ipc_lock", "cap_ipc_owner", "cap_sys_time", "cap_perfmon", "cap_syslog",
    "cap_wake_alarm", "cap_block_suspend", "cap_sys_resource", "cap_sys_tty_config",
    "cap_lease", "cap_audit_write", "cap_audit_read", "cap_kill", "cap_sys_boot",
))
_SETUID_OCTAL_RE = re.compile(r"^[=+]?0*[4-7][0-7]{3}$")
_HELP = frozenset(("--help", "--version", "-V", "--usage"))


def _is_setuid_mode(mode: str) -> bool:
    if _SETUID_OCTAL_RE.match(mode):
        return True
    for clause in mode.split(","):
        m = re.match(r"^([ugoa]*)((?:[-+=][rwxXstugo]*)+)$", clause)
        # `g+s` on a shared directory is routine; `u+s` / `+s` / `a+s` is not
        if m and (not m.group(1) or set(m.group(1)) & set("ua")):
            if any("s" in op for op in re.findall(r"[+=][rwxXstugo]*", m.group(2))):
                return True
    return False


def _opts(args: list, shorts: str, longs: tuple, valued: str = "") -> list:
    """Values given to short/long options: `-G a`, `-Ga`, `-aG a`, `--groups=a`.
    ``valued``: other short options that take a value (`-d/opt/app` is not -p)."""
    out = []
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            # getopt accepts unambiguous abbreviations (`--group`, `--passw`)
            if len(name) > 4 and any(x.startswith(name) for x in longs):
                out.append(val if eq else nxt)
        elif len(a) > 1 and a[0] == "-":
            for j, ch in enumerate(a[1:], 1):
                if ch in shorts:
                    out.append(a[j + 1:].lstrip("=") or nxt)
                    break
                if ch in valued:
                    break
    return out


def _positionals(args: list, shorts: str, longs: tuple) -> list:
    out, skip = [], False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-") and a != "-":
            skip = a in longs or (len(a) == 2 and a[1] in shorts)
        else:
            out.append(a)
    return out


def _root_group(values) -> str:
    for v in values:
        for g in re.split(r"[,\s]+", str(v)):
            if g.lower() in _ROOT_GROUPS:
                return g
    return ""


def _grant(verb: str, args: list) -> Optional[str]:
    """Why ``verb args`` grants host privilege, or None."""
    if args[:1] and args[0] in _HELP or args == ["-h"]:
        return None
    low = " ".join(args).lower()
    if verb in ("adduser", "addgroup"):
        # Debian / BusyBox `adduser USER GROUP`, `addgroup USER GROUP`
        pos = _positionals(args, "hgsGukS" if verb == "adduser" else "g", (
            "--home", "--shell", "--uid", "--gid", "--ingroup", "--gecos", "--comment", "--conf",
            "--firstuid", "--lastuid", "--firstgid", "--lastgid"))
        g = _root_group(pos[1:2])
        if g:
            return f"adds an account to the root-equivalent group '{g}'"
    if verb in ("usermod", "useradd", "adduser", "luseradd", "lusermod"):
        other = "cdefklsbKRvVwWZhpuP"
        g = _root_group(_opts(args, "gG", ("--groups", "--gid", "--ingroup"), other))
        if g:
            return f"adds an account to the root-equivalent group '{g}'"
        if any(re.fullmatch(r"[+]?0+", v) for v in _opts(args, "u", ("--uid",), "cdefgGklsbKRZhp")):
            return "gives an account UID 0 (root)"
        if verb in ("usermod", "lusermod") and (
                _opts(args, "pP", ("--password",), "cdefgGklsRuvVwWZ") or any(
                    re.match(r"^-[amoLrS]*U|^--unl", a) for a in args)):
            return "changes or unlocks an account's password"
        return None
    if verb == "gpasswd":
        if not any(re.match(r"^(?:-[adMAr]|--(?:add|members|administrators|delete|remove))", a) for a in args):
            return None
        if any(re.match(r"^(?:-[dr]|--(?:delete|remove))", a) for a in args):
            return None
    elif verb == "groupmems":
        if not any(re.match(r"^(?:-a|--add)", a) for a in args):
            return None
    elif verb in ("groupmod", "lgroupmod"):
        if any(re.fullmatch(r"0+", v) for v in _opts(args, "g", ("--gid",))):
            return "gives a group GID 0 (root)"
        if not any(re.match(r"^(?:-[aUM]|--(?:users|member-add))", a) for a in args):
            return None
    if verb in ("gpasswd", "groupmems", "groupmod", "lgroupmod"):
        g = _root_group(args + [a[2:] for a in args if a.startswith("-g")])
        return f"changes membership of the root-equivalent group '{g}'" if g else None
    if verb in ("chpasswd", "newusers", "vipw", "vigr", "chgpasswd"):
        return f"rewrites the account database (`{verb}`)"
    if verb == "passwd":
        if any(re.match(r"^(?:-[a-zA-Z]*[SlL]|--(?:status|lock))", a) for a in args):
            return None
        return "changes an account's password (`passwd`)"
    if verb == "visudo":
        if any(re.match(r"^(?:-[a-zA-Z]*c|--check)", a) for a in args):
            return None
        return "edits the sudo policy (`visudo`)"
    if verb == "chmod":
        mode = next((a for a in args if not a.startswith("-")), "")
        if _is_setuid_mode(mode):
            return "sets the setuid bit (`chmod`), so the file runs as its owner for everyone"
        return None
    if verb == "install":
        if any(_is_setuid_mode(v) for v in _opts(args, "m", ("--mode",))):
            return "installs a setuid file"
        return None
    if verb == "setcap":
        for a in (c for x in args for c in x.split()):
            m = re.match(r"^((?:cap_\w+|all)?(?:,(?:cap_\w+|all))*)([-+=].*)$", a, re.IGNORECASE)
            if not m or re.fullmatch(r"=|-[a-z]*", m.group(2)):
                continue
            caps = [c for c in m.group(1).lower().split(",") if c]
            bad = [c for c in caps if c not in _SAFE_CAPS]
            if bad or not caps:
                return f"grants the root-equivalent capability {bad[0] if bad else 'set (all)'}"
        if "-" in args:
            return "sets file capabilities read from stdin"
        return None
    if verb == "dpkg-statoverride":
        if "--add" in args and any(_is_setuid_mode(a) for a in args):
            return "registers a setuid override"
        return None
    if verb == "pw":                                    # FreeBSD
        if re.search(r"\b(?:user\s?)(?:add|mod)\b", low) and _root_group(_opts(args, "gG", ())) or (
                re.search(r"\bgroup\s?mod\b", low) and _root_group(args)):
            return "changes membership of a root-equivalent group"
        return None
    if verb in ("dscl", "dseditgroup", "sysadminctl"):  # macOS
        if verb == "sysadminctl":
            hit = re.search(r"-(?:admin\b|resetpasswordfor|newpassword)", low)
        elif verb == "dseditgroup":
            hit = re.search(r"-o\s+edit\b", low) and re.search(r"(?:^|\s)-a\b", low) and _root_group(args)
        else:
            hit = (re.search(r"(?:^|\s)-?(?:append|merge|create|change|passwd)\b", low)
                   and re.search(r"/groups/(?:admin|wheel)\b|/users/root\b|\buniqueid\s+0\b|-?passwd\b", low))
        return f"grants administrator rights (`{verb}`)" if hit else None
    if verb in ("net", "net1"):                          # Windows
        if re.search(r"\blocalgroup\b|\bgroup\b", low) and "/add" in low and _WIN_ADMIN_RE.search(low):
            return "adds an account to Administrators"
        if re.search(r"\buser\s+administrator\s+\S", low):
            return "changes the built-in Administrator account"
        return None
    if verb == "pam-auth-update":
        return "changes the PAM stack (`pam-auth-update`)" if re.search(r"--(?:enable|remove|package|force)", low) else None
    if verb in ("add-localgroupmember", "add-adgroupmember"):
        return "adds an account to Administrators" if _WIN_ADMIN_RE.search(low) else None
    return None


_GRANT_VERBS = (
    "usermod", "useradd", "adduser", "luseradd", "lusermod", "gpasswd", "groupmems", "groupmod",
    "lgroupmod", "chpasswd", "newusers", "vipw", "vigr", "chgpasswd", "passwd", "visudo", "chmod",
    "install", "setcap", "dpkg-statoverride", "pw", "dscl", "dseditgroup", "sysadminctl", "net",
    "addgroup", "pam-auth-update", "net1", "add-localgroupmember", "add-adgroupmember")
_GRANT_WORD_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(v) for v in _GRANT_VERBS) + r")\b", re.IGNORECASE)


def _base(word: str) -> str:
    b = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return b[:-4] if b.endswith(".exe") else b


# -------------------------------------------------------------- shell lexer --
class _TooDeep(Exception):
    pass


class _Cmd:
    """One simple command: de-quoted words, output-redirect targets, the text
    of a heredoc / here-string, and whether a pipe feeds it."""
    __slots__ = ("words", "outs", "stdin", "piped")

    def __init__(self, words=None, outs=None, stdin=None, piped=False):
        self.words, self.outs = words or [], outs or []
        self.stdin, self.piped = stdin, piped


# In a lexed word, `_VAR` is a `$` the shell would expand (a literal one, from
# single quotes or `\$`, stays `$`) and `_SUB` stands for a substitution.
_VAR, _SUB = "\x02", "\x03"
_PLAIN_RE = re.compile(r"[^\s'\"\\$`;&|()<>#]+")
_DQ_PLAIN_RE = re.compile(r"[^\"\\$`]+")
_MAX_NEST = 25


class _Lexer:
    def __init__(self, text: str, depth: int = 0):
        self.t, self.i, self.n, self.depth = text, 0, len(text), depth
        self.cmds, self.heredocs = [], []

    def _dollar(self, in_dq: bool) -> str:
        t, i = self.t, self.i
        nxt = t[i + 1:i + 2]
        if nxt == "(":
            self.i += 2
            self.run(True)
            return _SUB
        if nxt == "'" and not in_dq:
            m = normalize._ANSIC_QUOTED_RE.match(t, i)
            if m:
                self.i = m.end()
                return normalize._ansic_escape(m)
        self.i += 1
        if nxt == '"' and not in_dq:
            return ""
        return _VAR if re.match(r"[\w{]", nxt) else "$"

    def _backtick(self) -> str:
        j = self.i + 1
        while j < self.n and self.t[j] != "`":
            j += 2 if self.t[j] == "\\" else 1
        self._sub_lex(self.t[self.i + 1:j].replace("\\`", "`"))
        self.i = j + 1
        return _SUB

    def _sub_lex(self, text: str) -> None:
        if self.depth >= _MAX_NEST:
            raise _TooDeep
        sub = _Lexer(text, self.depth + 1)
        sub.run(False)
        self.cmds.extend(sub.cmds)

    def _dq(self, stop: str = '"') -> str:
        """Double-quoted text from self.i (also an unquoted heredoc body)."""
        out, t = [], self.t
        while self.i < self.n:
            m = _DQ_PLAIN_RE.match(t, self.i)
            if m:
                out.append(m.group(0))
                self.i = m.end()
                continue
            c = t[self.i]
            if c == '"':
                self.i += 1
                if stop:
                    break
                out.append(c)
            elif c == "\\":
                nx = t[self.i + 1:self.i + 2]
                out.append("" if nx == "\n" else nx if nx in '"\\$`' else c + nx)
                self.i += 2
            elif c == "$":
                out.append(self._dollar(True))
            else:
                out.append(self._backtick())
        return "".join(out)

    def _read_heredocs(self) -> None:
        """self.i is just past a newline."""
        for cmd, delim, strip, quoted in self.heredocs:
            start = self.i
            body_end = self.n
            while self.i < self.n:
                e = self.t.find("\n", self.i)
                e = self.n if e < 0 else e
                line = self.t[self.i:e]
                if (line.lstrip("\t") if strip else line).rstrip(" \r") == delim:
                    body_end = self.i
                    self.i = min(e + 1, self.n)
                    break
                self.i = e + 1
            self.i = min(self.i, self.n)
            body = self.t[start:body_end]
            if not quoted and ("$(" in body or "`" in body):
                sub = _Lexer(body, self.depth + 1)
                sub._dq(stop="")
                self.cmds.extend(sub.cmds)
            cmd.stdin = (cmd.stdin or "") + body
        self.heredocs = []

    def run(self, nested: bool) -> None:
        """Lex commands until the end (or, when ``nested``, the closing `)`)."""
        self.depth += 1
        if self.depth > _MAX_NEST:
            raise _TooDeep
        t, cmd, buf, state = self.t, _Cmd(), [], [False, None, False]
        # state: [a word is open, pending redirect operator, word had quotes]

        def end_word():
            if not state[0]:
                return
            w, op = "".join(buf), state[1]
            buf.clear()
            if op is None:
                cmd.words.append(w)
            elif op == ">":
                cmd.outs.append(w)
            elif op == "<<<":
                cmd.stdin = (cmd.stdin or "") + w
            elif op in ("<<", "<<-"):
                self.heredocs.append((cmd, w, op == "<<-", state[2]))
            state[0], state[1], state[2] = False, None, False

        def end_cmd(piped=False):
            nonlocal cmd
            end_word()
            state[1] = None
            if cmd.words or cmd.outs or cmd.stdin is not None:
                self.cmds.append(cmd)
            elif cmd.piped:
                piped = True          # `| (`, `| {`: the pipe feeds what follows
            cmd = _Cmd(piped=piped)

        while self.i < self.n:
            m = _PLAIN_RE.match(t, self.i)
            if m:
                buf.append(m.group(0))
                state[0] = True
                self.i = m.end()
                continue
            c = t[self.i]
            if c == "\n":
                end_cmd()
                self.i += 1
                if self.heredocs:
                    self._read_heredocs()
            elif c.isspace():
                end_word()
                self.i += 1
            elif c == "'":
                e = t.find("'", self.i + 1)
                e = self.n if e < 0 else e
                buf.append(t[self.i + 1:e])
                state[0] = state[2] = True
                self.i = e + 1
            elif c == '"':
                self.i += 1
                state[0] = state[2] = True
                buf.append(self._dq())
            elif c == "\\":
                nx = t[self.i + 1:self.i + 2]
                self.i += 2
                if nx != "\n":
                    buf.append(nx)
                    state[0] = state[2] = True
            elif c == "$":
                state[0] = True
                buf.append(self._dollar(False))
            elif c == "`":
                state[0] = True
                buf.append(self._backtick())
            elif c == "#":
                if state[0]:
                    buf.append(c)
                    self.i += 1
                else:
                    e = t.find("\n", self.i)
                    self.i = self.n if e < 0 else e
            elif c == "&" and t[self.i + 1:self.i + 2] == ">":
                end_word()
                self.i += 1
            elif c in "<>":
                if t[self.i + 1:self.i + 2] == "(":       # <(cmd) / >(cmd)
                    self.i += 2
                    state[0] = True
                    self.run(True)
                    buf.append(_SUB)
                    if state[1] is None and c == "<" and not nested:
                        cmd.piped = True                  # `bash <(echo ...)`
                    continue
                if state[0] and not state[2] and "".join(buf).isdigit():
                    buf.clear()
                    state[0] = False
                end_word()
                m = re.compile(r"<<<|<<-?|<>|<&|<|>>|>\||>&|>").match(t, self.i)
                op = m.group(0)
                self.i = m.end()
                if op in ("<&", ">&") and re.compile(r"\s*[\d-]").match(t, self.i):
                    op = "dup"
                state[1] = ">" if op[0] == ">" or op == "<>" else op
            elif c == "|":
                self.i += 2 if t[self.i + 1:self.i + 2] in ("|", "&") else 1
                end_cmd(piped=t[self.i - 2:self.i] != "||")
            elif c == ")" and nested:
                self.i += 1
                break
            else:                                          # ; & ( )
                end_cmd()
                self.i += 1
        end_cmd()
        self.depth -= 1


# --------------------------------------------------------------- evaluation --
_WRAPPERS = {  # wrapper -> (short options, long options) taking a separate value
    "sudo": ("ughpCrtTUDR", ("user", "group", "host", "prompt", "close-from", "role", "type",
                             "command-timeout", "other-user", "chdir", "chroot")),
    "doas": ("uC", ()), "run0": ("u", ("user", "group", "unit", "property", "chdir")),
    "env": ("uC", ("unset", "chdir")), "nice": ("n", ("adjustment",)),
    "ionice": ("cnp", ("class", "classdata")), "timeout": ("ks", ("signal", "kill-after")),
    "stdbuf": ("ioe", ("input", "output", "error")), "time": ("fo", ("format", "output")),
    "exec": ("a", ()), "pkexec": ("", ("user",)),
}
_WRAPPERS.update((w, ("", ())) for w in (
    "command", "builtin", "nohup", "setsid", "busybox", "toybox", "coproc", "then", "do", "else",
    "elif", "if", "while", "until", "!", "{", "}"))
_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "pwsh", "powershell", "cmd"))
# Programs that run (part of) their arguments as a command.
_CARRIERS = _SHELLS | frozenset((
    "su", "runuser", "ssh", "sshpass", "eval", "xargs", "find", "chroot", "nsenter", "unshare",
    "docker", "docker-compose", "podman", "nerdctl", "kubectl", "oc", "lxc", "incus", "script",
    "watch", "parallel", "wsl", "systemd-run", "machinectl", "at", "batch", "flock", "trap",
    "strace", "arch-chroot", "sg", "setpriv", "capsh", "gosu", "su-exec", "vagrant", "multipass",
    "limactl", "colima", "tmux", "screen",
))
_INTERP_RE = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|perl|ruby|node|nodejs|deno|bun|php|lua)$")
_AWKS = frozenset(("awk", "gawk", "mawk", "nawk"))
_READERS = frozenset((
    "cat", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "zgrep", "rg", "ls", "stat",
    "test", "[", "[[", "file", "wc", "diff", "cmp", "comm", "md5sum", "sha1sum", "sha256sum",
    "sha512sum", "echo", "printf", "true", "false", "cd", "pushd", "popd", "pwd", "which", "whereis",
    "type", "realpath", "readlink", "basename", "dirname", "du", "bat", "get-content", "gc", "dir",
    "get-item", "get-childitem", "test-path", "select-string", "exit", "set", ":", "read", "cut",
    "tr", "nl", "column", "uniq", "getfacl", "lsattr", "namei", "tree", "strings", "xxd", "od",
    "hexdump", "base64", "jq", "getent", "id", "groups", "man", "apropos", "rpm", "dpkg",
    "dpkg-query", "pacman", "view", "export", "local", "declare", "return", "for", "case", "in",
    "esac", "fi", "done", "sleep", "join", "paste", "tac", "awk", "gawk", "mawk", "nawk", "sed",
    "gsed", "sort", "find", "gh",
))
_AMBIGUOUS = frozenset(("test", "file", "type", "set", "read", "for", "in", "id", "groups", "join",
                        "find", "dir", ":", "[", "cd", "true", "false", "sleep", "view", "gh"))
_WRITERS = frozenset((      # any protected operand is written (or removed)
    "tee", "truncate", "ed", "ex", "vi", "vim", "nvim", "nano", "pico", "micro", "emacs", "sponge",
    "patch", "rm", "unlink", "shred", "sudoedit", "chmod", "chown", "chgrp", "setfacl", "chattr",
    "crudini", "sd", "del", "erase", "remove-item", "ri", "set-content", "add-content", "out-file",
    "clear-content", "new-item", "move-item", "touch", "mv", "move"))
_COPIERS = frozenset(("cp", "scp", "rsync", "install", "copy", "xcopy", "copy-item", "mv", "move", "ln"))
_GIT_READS = frozenset(("add", "diff", "status", "log", "show", "blame", "commit", "ls-files",
                        "grep", "check-ignore", "push", "fetch", "tag", "branch"))
_CODE_WRITE_RE = re.compile(
    r"open\s*\([^)\n]{0,200},\s*(?:mode\s*=\s*)?['\"](?:[rb]*[wax]|r?b?\+)|\bopen\s*\([^)\n]{0,60}['\"]\s*\+?>"
    r"|write|appendfile|\.append\(|os\.(?:rename|replace|remove|chmod|chown|link|symlink|truncate)"
    r"|shutil\.|unlink|fputs|put_contents|rename|copyfile|>>?\s*['\"]?/", re.IGNORECASE)
_CODE_PATH_RE = re.compile(r"/[\w./-]+")
_CODE_EXEC_RE = re.compile(r"system|subprocess|popen|exec|spawn|qx|`|\bsh\b", re.IGNORECASE)
_MAX_VERBS = 64      # nested command words per command; more is not a real one
_MAX_DEPTH = 6
_MAX_WORK = 2_000_000
_FLOOD = "names too many account / permission tools to analyse"
_FILE_WHY = "may change a file that decides who may become root (sudoers / doas / PAM / polkit / accounts)"
_VAR_REF_RE = re.compile(_VAR + r"(?:(\w+)|\{(\w+)\})")


def _bin(word: str) -> str:
    """The command a word names: bare, or a path into a bin directory."""
    return _base(word) if "/" not in word or re.search(r"/s?bin/[^/]+$", word) else ""


class _Eval:
    def __init__(self, cwd: Optional[str]):
        self.cwd = posixpath.normpath(_clean(cwd)) if cwd else None
        self.vars, self.files, self.outputs = {}, {}, []
        self.work = 0

    # -- helpers
    def kind(self, word: str) -> str:
        return word_kind(word, self.cwd)

    def expand(self, words: list) -> list:
        """Substitute variables assigned earlier in the same command (a `for`
        variable yields one word per value); others keep their `$`."""
        out = []
        for w in words:
            variants = [w]
            for _ in range(4):
                m = _VAR_REF_RE.search(variants[0])
                vals = self.vars.get(m.group(1) or m.group(2)) if m else None
                if not vals:
                    break
                variants = [v.replace(m.group(0), x) for v in variants for x in vals][:16]
            out.extend(v.replace(_VAR, "$")[:MAX_SCAN] for v in variants)
        return out

    def text(self, text: str, depth: int) -> Optional[str]:
        self.work += len(text)
        if depth > _MAX_DEPTH or self.work > _MAX_WORK:
            return _FLOOD if _relevant(text) else None
        lx = _Lexer(text)
        lx.run(False)
        for c in lx.cmds:
            why = self.command(c, depth)
            if why:
                return why
        return None

    def unwrap(self, words: list) -> list:
        """Drop assignments (remembering them) and wrapper commands."""
        i, n = 0, len(words)
        while i < n:
            w = words[i]
            m = re.match(r"^(\w+)\+?=(.*)$", w, re.DOTALL)
            if m:
                self.vars[m.group(1)] = [m.group(2)] if len(m.group(2)) < 4096 else None
                i += 1
                continue
            b = _base(w)
            if b not in _WRAPPERS:
                break
            shorts, longs = _WRAPPERS[b]
            i += 1
            shell = False
            while i < n and words[i].startswith("-"):
                o = words[i]
                i += 1
                if o == "--":
                    break
                if b == "command" and o in ("-v", "-V"):
                    return []
                if o.startswith("--"):
                    if o == "--edit" and b == "sudo":
                        return ["sudoedit"] + words[i:]
                    if b == "env" and o.startswith("--split-string"):
                        return self.unwrap(_simple_words(o.partition("=")[2] + " " + " ".join(words[i:])))
                    shell = shell or o in ("--shell", "--login")
                    i += "=" not in o and o[2:] in longs
                    continue
                for j, ch in enumerate(o[1:], 1):
                    if b == "env" and ch == "S":
                        return self.unwrap(_simple_words(o[j + 1:] + " " + " ".join(words[i:])))
                    if b == "sudo" and ch == "e":
                        return ["sudoedit"] + words[i:]
                    shell = shell or (b in ("sudo", "doas") and ch in "si")
                    if ch in shorts:
                        i += j == len(o) - 1          # value is the next word
                        break
            if b == "timeout":
                i += 1
            if shell and i >= n:
                return ["sh"]
        return words[i:]

    # -- one command
    def command(self, c: _Cmd, depth: int) -> Optional[str]:
        for o in self.expand(c.outs):
            if self.kind(o):
                return _FILE_WHY
        raw = c.words
        if raw and raw[0] == "for" and len(raw) > 2 and raw[2] == "in":
            self.vars[raw[1]] = self.expand(raw[3:])[:16]
            return None
        words = self.unwrap(self.expand(raw))
        if not words:
            return None
        verb, args = _base(words[0]), words[1:]
        why = _grant(verb, args) or self.file_write(verb, args)
        if why:
            return why
        if verb in ("cd", "pushd", "set-location"):
            dest = [a for a in args if not a.startswith("-")]
            if dest and dest[0].startswith("/"):
                self.cwd = posixpath.normpath(_clean(dest[0]))
            elif dest and self.cwd and dest[0][0] not in "~$" + _SUB:
                self.cwd = posixpath.normpath(posixpath.join(self.cwd, _clean(dest[0])))
            elif dest or not args:
                self.cwd = None
            return None
        self.remember_output(verb, args, c)
        if _INTERP_RE.match(verb):
            why = self.code("\n".join([a for a in args if re.search(r"[\s(]", a)] + [c.stdin or ""]))
        elif verb in _CARRIERS:
            why = self.carrier(verb, args, c, depth)
        if not why and (words[0] in self.files or verb in ("source", ".") or verb in _SHELLS):
            for w in words:
                body = self.files.pop(posixpath.basename(w), None)
                if body:
                    why = why or self.text(body, depth + 1)
        return why

    def remember_output(self, verb: str, args: list, c: _Cmd) -> None:
        """Text this command prints or saves, in case a shell runs it later."""
        said = None
        if verb in ("echo", "printf", "write-output"):
            said = " ".join(args).replace("\\n", "\n")
        elif verb in ("cat", "tee"):
            said = c.stdin
        if said is not None:
            self.outputs.append(said)
        elif verb != "tee" or not c.piped:
            return
        dests = c.outs + ([a for a in args if not a.startswith("-")] if verb == "tee" else [])
        for d in dests[:16]:
            body = "\n".join(self.outputs[-1:])
            name = posixpath.basename(d)
            self.files[name] = self.files.get(name, "") + "\n" + body
            self.files["./" + name] = self.files[d] = self.files[name]

    def carrier(self, verb: str, args: list, c: _Cmd, depth: int) -> Optional[str]:
        if verb == "xargs" and c.piped:
            args = args + " ".join(self.outputs).split()[:256]
        groups, cur = [], []
        for a in args:
            if verb == "find" and a in (";", "+"):
                groups.append(cur)
                cur = []
            else:
                cur.append(a)
        groups.append(cur)
        paths = []
        if verb == "find":       # `find /etc/sudoers.d -exec X {} \;` runs X on them
            paths = [a for a in args[:64] if self.kind(a)][:4]
            if paths and any(re.match(r"-(?:delete|fprint|fls)", a) for a in args):
                return _FILE_WHY
        seen, runs_shell = 0, verb in _SHELLS or verb == "at"
        for g in groups:
            for i, w in enumerate(g):
                if re.search(r"[\s;]", w):
                    if verb == "find" or (i and g[i - 1] in ("-e", "--env", "-l", "--label")):
                        continue
                    why = self.text(w, depth + 1)
                    if why:
                        return why
                    continue
                b = _bin(w)
                if not b or (i and re.match(r"^--?(?:i?name|user|label|env|workdir|[uwel])$", g[i - 1])):
                    continue
                known = b in _GRANT_VERBS or b in _WRITERS or b in _COPIERS or b in ("dd", "curl", "wget")
                if known or _INTERP_RE.match(b) or b in _READERS and b not in _AMBIGUOUS:
                    seen += 1
                    if seen > _MAX_VERBS:
                        return _FLOOD
                    rest = [x for a in g[i:] for x in (paths if a == "{}" and paths else [a])]
                    if depth < _MAX_DEPTH:
                        why = self.command(_Cmd([x.replace("$", _VAR) for x in rest], stdin=c.stdin), depth + 1)
                        if why:
                            return why
                    if b in _READERS:
                        break                    # the rest are its operands
                runs_shell = runs_shell or b in _SHELLS
        if verb == "ssh" and not re.search(r"\s", " ".join(args[1:])):
            runs_shell = True
        if verb in ("su", "batch", "wsl"):
            runs_shell = True
        if runs_shell:
            fed, self.outputs = ([c.stdin] if c.stdin else []) + (self.outputs if c.piped else []), []
            for f in fed:
                why = self.text(f, depth + 1)
                if why:
                    return why
        return None

    def code(self, src: str) -> Optional[str]:
        """Interpreter source: a protected path next to a write call, or a
        grant command handed to a shell / subprocess."""
        if not _relevant(src):
            return None
        if _CODE_WRITE_RE.search(src) and any(path_kind(p) for p in _CODE_PATH_RE.findall(src)):
            return _FILE_WHY
        if _CODE_EXEC_RE.search(src):
            for line in re.split(r"[\n;]", src):
                ws = re.sub(r"[\[\](){}'\",`]", " ", line).split()
                for i, w in enumerate(ws[:4000]):
                    if _bin(w) in _GRANT_VERBS:
                        return _grant(_bin(w), ws[i + 1:])
        return None

    # -- does `verb args` write a protected file?
    def file_write(self, verb: str, args: list) -> Optional[str]:
        # an unknown program: only operands that are paths by themselves
        known = verb in _READERS or verb in _WRITERS or verb in _COPIERS
        kinds = [(a, self.kind(a) if known or verb in ("dd", "curl", "wget", "tar") else word_kind(a, None))
                 for a in args]
        named = [a for a, k in kinds if k]
        strict = any(k == "strict" for _, k in kinds)
        hit = False
        if verb in _COPIERS:
            hit = self.copies_onto(verb, args) or (verb in ("mv", "move") and bool(named)) or (
                verb == "ln" and strict)
        elif verb in ("vi", "vim", "nvim") and "-R" in args:
            hit = False
        elif verb in _WRITERS:
            hit = bool(named)
        elif verb == "dd":
            hit = any(a.startswith("of=") for a in named)
        elif verb in ("curl", "wget", "sort"):
            outs = _opts(args, "oO" if verb != "sort" else "o", ("--output", "--output-document"))
            hit = any(self.kind(v) for v in outs)
            if verb == "wget" and not hit:
                dirs = _opts(args, "P", ("--directory-prefix",))
                hit = any(self.kind(posixpath.join(d, posixpath.basename(a))) for d in dirs for a in args)
        elif verb == "tar":
            extract = bool(args) and re.match(r"^(?:-?[a-zA-Z]*x|--(?:extract|get))", args[0]) is not None
            into = _opts(args, "C", ("--directory",)) + ([self.cwd] if self.cwd else [])
            hit = extract and any(path_kind(d) or _is_etc(d) for d in into)
        elif verb in ("sed", "gsed", "perl", "ruby", "yq") or verb in _AWKS:
            if any(re.match(r"^-[a-zA-Z]*i|^--in-place|^inplace$", a) for a in args):
                hit = bool(named)
            if not hit and verb in ("sed", "gsed"):
                hit = any(self.kind(m) for a in args for m in re.findall(r"w\s+([^\s;}]+)", a))
            if not hit and verb in _AWKS:
                hit = any(self.kind(m) for a in args for m in re.findall(r">\s*\"([^\"]+)\"", a))
        elif strict and verb == "git":
            sub = next((a for a in args if not a.startswith("-")), "")
            hit = sub not in _GIT_READS
        elif verb == "git" and named:
            hit = any(a in ("checkout", "restore", "rm", "mv") for a in args[:4])
        elif strict and verb == "visudo":
            hit = False                          # `_grant` already passed it (-c)
        elif strict and verb in ("docker", "podman", "nerdctl"):
            hit = any(k == "strict" and not a.endswith(":ro") and ":" in a and not re.match(r"^[\w.-]+:/", a)
                      for a, k in kinds)
        elif strict and verb not in _READERS and verb not in _CARRIERS:
            hit = not _INTERP_RE.match(verb)
        return _FILE_WHY if hit else None

    def copies_onto(self, verb: str, args: list) -> bool:
        pos = [a for a in args if not a.startswith("-")]
        target = _opts(args, "t", ("--target-directory",)) if verb not in ("rsync", "scp") else []
        dests = target or (pos[-1:] if len(pos) > 1 else [])
        if verb == "copy-item" or verb == "scp" or verb == "rsync":
            dests = [d for d in dests if not re.match(r"^[\w.@-]+:", d)]     # another host
        if any(self.kind(d) for d in dests):
            return True
        into_etc = any(_is_etc(posixpath.join(self.cwd or "/nonexistent", d)) for d in dests)
        return into_etc and any(path_kind(posixpath.basename(a.rstrip("/")), "/etc") for a in pos)


def _is_etc(path: str) -> bool:
    p = posixpath.normpath(_clean(path)).lower()
    return p.lstrip("/") in ("etc", "private/etc") and p.startswith("/")


def _simple_words(text: str) -> list:
    lx = _Lexer(text)
    lx.run(False)
    return [w for c in lx.cmds for w in c.words]


_FILE_HINT_RE = re.compile(
    r"sudoers|sudo\.conf|doas\.|pam\.|polkit|shadow|passwd|group|access\.conf|pam_env|etc", re.IGNORECASE)
_UNC_RE = re.compile(r"\\\\(?:wsl\$|wsl\.localhost)\\[^\s'\"]+", re.IGNORECASE)


def _relevant(text: str) -> bool:
    flat = re.sub(r"['\"\\]", "", text)
    return bool(_GRANT_WORD_RE.search(flat) or _FILE_HINT_RE.search(flat))


def unanalysable(text: str) -> Optional[str]:
    return "names host privilege files or tools and could not be analysed" if _relevant(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command changes who may become root, or None."""
    in_etc = bool(cwd) and path_kind(cwd) != "" or bool(cwd) and _is_etc(cwd)
    if len(cmd) > MAX_SCAN:
        if _GRANT_WORD_RE.search(cmd) or re.search(r"sudoers|pam\.d|polkit|doas\.conf|/etc/", cmd):
            return "is too long to analyse and names host privilege files or tools"
        return None
    texts = [_UNC_RE.sub(lambda m: m.group(0).replace("\\", "/"), cmd)]
    if normalize._B64_DECODE_HINT.search(cmd):
        texts += [normalize._b64(t) for t in normalize._B64_TOKEN_RE.findall(cmd)[:64]]
    for m in normalize._PS_ENC_RE.finditer(cmd):
        texts += [normalize._b64(m.group(1), utf16=True)]
    for t in texts:
        # `$'..'`, globs and variables can spell a name no substring shows
        if not (in_etc or _relevant(t) or "$'" in t or "/etc" in t or re.search(r"/\S*[*?\[]", t)):
            continue
        try:
            why = _Eval(cwd).text(t, 0)
        except (_TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
