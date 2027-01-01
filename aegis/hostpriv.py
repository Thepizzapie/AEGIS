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
import functools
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
        p = re.sub(r"^localhost(?=/)", "", p[7:], flags=re.IGNORECASE)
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
            p = posixpath.join(_clean(str(cwd)), p)
        else:            # unknown directory: a leading `../` run may reach `/`
            up = re.match(r"^(?:\./)*(?:\.\./)+", p)
            p = p[up.end() - 1:] if up else "/nonexistent/" + p
    wsl = p.lower().startswith("//wsl")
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
    if not word or len(word) > 4096:
        return ""
    if re.search(r"\s", word.strip()):       # prose or code, unless it is one path
        return path_kind(word) if word.startswith("/") else ""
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
        other = "cdefksbKRZhpuP" + ("lvVwW" if "usermod" in verb else "")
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
    of a heredoc / here-string, `<` files, and whether a pipe feeds it.
    ``errs``: the targets in ``outs`` that are not stdout's (`2>x`), and `&`
    when stdout is sent to another descriptor (`>&2`)."""
    __slots__ = ("words", "outs", "stdin", "piped", "ins", "appends", "errs")

    def __init__(self, words=None, outs=None, stdin=None, piped=False):
        self.words, self.outs, self.ins, self.errs = words or [], outs or [], [], []
        self.stdin, self.piped, self.appends = stdin, piped, False

    def copy(self) -> "_Cmd":
        c = _Cmd(self.words[:], self.outs[:], self.stdin, self.piped)
        c.ins, c.appends, c.errs = self.ins[:], self.appends, self.errs[:]
        return c


# In a lexed word, `_VAR` / `_QVAR` is a `$` the shell would expand outside /
# inside double quotes (a literal one, from single quotes or `\$`, stays `$`)
# and `_SUB` stands for a substitution. `_PUSH` / `_POP` in the command list
# bracket a subshell, whose `cd` does not leak.
_VAR, _SUB, _QVAR = "\x02", "\x03", "\x04"
_PUSH, _POP = "(", ")"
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
            if t.startswith("((", i + 1) and self._arith(i + 1):
                return _SUB
            self.i += 2
            self._nested()
            return _SUB
        if nxt == "[":                          # `$[1<<2]`
            m = re.compile(r"\$\[[^\]\n`$]{0,200}\]").match(t, i)
            if m:
                self.i = m.end()
                return _SUB
        if nxt == "'" and not in_dq:
            m = normalize._ANSIC_QUOTED_RE.match(t, i)
            if m:
                self.i = m.end()
                return normalize._ansic_escape(m)
        self.i += 1
        if nxt == '"' and not in_dq:
            return ""
        return (_QVAR if in_dq else _VAR) if re.match(r"[\w{]", nxt) else "$"

    def _nested(self) -> None:
        self.cmds.append(_PUSH)
        self.run(True)
        self.cmds.append(_POP)

    def _arith(self, i: int) -> bool:
        """Skip `((...))` starting at ``i``: its `<<` / `>` are operators."""
        level, end = 0, min(self.n, i + 2000)
        for j in range(i, end):
            c = self.t[j]
            if c == "\n" or level > 20:
                break
            level += (c == "(") - (c == ")")
            if level == 0:
                if self.t[j - 1] != ")":
                    break
                body = self.t[i + 2:j - 1]
                if "$(" in body or "`" in body:
                    break
                self.i = j + 1
                return True
        return False

    def _backtick(self) -> str:
        j = self.i + 1
        m = re.compile(r"[ \t]*\r?\n").match(self.t, j)
        if m:                                   # PowerShell line continuation
            self.i = m.end()
            return " "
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
        self.cmds += [_PUSH, *sub.cmds, _POP]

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
            else:
                # no terminator: maybe a misread `<<`, so its text counts too
                self._sub_lex(self.t[start:])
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
        t, cmd, buf, state = self.t, _Cmd(), [], [False, None, False, ""]
        # state: [a word is open, pending redirect operator, word had quotes, its descriptor]
        parens = cases = 0

        def end_word():
            nonlocal cases
            if not state[0]:
                return
            w, op = "".join(buf), state[1]
            buf.clear()
            if op is None:
                if not cmd.words:
                    cases += (w == "case") - (w == "esac")
                cmd.words.append(w)
            elif op == "<":
                cmd.ins.append(w)
            elif op in (">", ">>"):
                cmd.outs.append(w)
                if state[3] not in ("", "1"):
                    cmd.errs.append(w)
                cmd.appends = cmd.appends or op == ">>"
            elif op == "<<<":
                cmd.stdin = (cmd.stdin or "") + w
            elif op in ("<<", "<<-"):
                self.heredocs.append((cmd, w, op == "<<-", state[2]))
            state[0], state[1], state[2] = False, None, False

        def end_cmd(piped=False):
            nonlocal cmd
            end_word()
            state[1] = None
            if cmd.words or cmd.outs or cmd.ins or cmd.stdin is not None:
                self.cmds.append(cmd)
            elif cmd.piped:
                piped = True          # `| (`, `| {`: the pipe feeds what follows
            cmd = _Cmd(piped=piped)

        def closes():
            end_word()                   # an `esac` right before the `)`
            return nested and not parens and cases <= 0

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
                got = self._backtick()
                if got == " ":
                    end_word()
                else:
                    state[0] = True
                    buf.append(got)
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
                    self._nested()
                    buf.append(_SUB)
                    if state[1] is None and c == "<" and not nested:
                        cmd.piped = True                  # `bash <(echo ...)`
                    continue
                fd = ""
                if state[0] and not state[2] and "".join(buf).isdigit():
                    fd = "".join(buf)
                    buf.clear()
                    state[0] = False
                end_word()
                m = re.compile(r"<<<|<<-?|<>|<&|<|>>|>\||>&|>").match(t, self.i)
                op = m.group(0)
                self.i = m.end()
                if op in ("<&", ">&") and re.compile(r"\s*[\d-]").match(t, self.i):
                    op = "dup"
                    if m.group(0) == ">&" and fd in ("", "1"):
                        cmd.errs.append("&")
                state[1] = op if op == ">>" else ">" if op[0] == ">" or op == "<>" else op
                state[3] = fd
            elif c == "|":
                self.i += 2 if t[self.i + 1:self.i + 2] in ("|", "&") else 1
                end_cmd(piped=t[self.i - 2:self.i] != "||")
            elif c == ")" and closes():
                self.i += 1
                break
            elif c == "(" and t.startswith("((", self.i) and not state[0] and self._arith(self.i):
                end_cmd()
            elif c == ")" and cases > 0 and not parens:
                end_word()
                cmd = _Cmd()                               # a `case` label
                self.i += 1
            elif c in "()":
                fed = cmd.piped and not cmd.words
                end_cmd(piped=fed and c == "(")
                self.i += 1
                if c == "(":
                    parens += 1
                    self.cmds.append(_PUSH)
                elif parens:
                    parens -= 1
                    self.cmds.append(_POP)
            else:                                          # ; &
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
    "command", "builtin", "nohup", "setsid", "busybox", "toybox", "coproc", "&", "then", "do", "else",
    "elif", "if", "while", "until", "!", "{", "}"))
_SHELLS = frozenset(("sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "pwsh", "powershell", "cmd"))
# Programs that run (part of) their arguments as a command.
_CARRIERS = _SHELLS | frozenset((
    "su", "runuser", "ssh", "sshpass", "eval", "xargs", "find", "chroot", "nsenter", "unshare",
    "docker", "docker-compose", "podman", "nerdctl", "kubectl", "oc", "lxc", "incus", "script",
    "watch", "parallel", "wsl", "systemd-run", "machinectl", "at", "batch", "flock", "trap",
    "strace", "arch-chroot", "sg", "setpriv", "capsh", "gosu", "su-exec", "vagrant", "multipass",
    "limactl", "colima", "tmux", "screen", "taskset", "chrt", "numactl", "fakeroot", "proot",
    "invoke-command", "icm", "invoke-expression", "iex",
))
_CONTAINER = frozenset(("docker", "docker-compose", "podman", "nerdctl", "kubectl", "oc", "tmux"))
_RUNS_RE = re.compile(r"(?:^|\s)(?:exec|run|new|neww|new-session|new-window|send-keys|debug|create)(?:\s|$)")
_TMUX_RUNS_RE = re.compile(r"(?:^|\s)(?:send|split-window|splitw|respawn-pane|respawnp|respawn-window|respawnw|display-popup|popup|run-shell|if-shell|if|pipe-pane|pipep)(?:\s|$)")
_DECLARES = frozenset(("export", "local", "readonly", "declare", "typeset"))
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
    "esac", "fi", "done", "ausearch", "xmllint", "apt-file", "semgrep", "sleep", "join", "paste", "tac", "awk", "gawk", "mawk", "nawk", "sed",
    "gsed", "sort", "find", "gh",
))
_AMBIGUOUS = frozenset(("test", "file", "type", "set", "read", "for", "in", "id", "groups", "join",
                        "dir", ":", "[", "cd", "true", "false", "sleep", "view", "gh"))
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
# a string literal that IS a path (not prose that mentions one), after plain
# reads of it are removed
_CODE_PATH_RE = re.compile(r"['\"`][<>+\s]{0,4}(/[\w./{}$-]+)['\"`]")
_CODE_READ_RE = re.compile(
    r"(?:\bopen|readFileSync|readFile|File\.read|file_get_contents)\(\s*['\"]/[\w./-]+['\"]"
    r"(?:\s*,\s*['\"](?:r|rb|rt|utf-?8)['\"])?\s*\)(?!\s*\.\s*(?:write|open|unlink|chmod|rename|replace|touch))"
    r"|Path\(\s*['\"]/[\w./-]+['\"]\s*\)(?=\s*\.\s*(?:read_|exists|is_|stat))")
# the closing quote is optional, so an unterminated literal is consumed once
_CODE_STR_RE = re.compile(
    r"\"\"\"(.*?)\"\"\"|\'\'\'(.*?)\'\'\'|\"((?:\\.|[^\"\\\n])*)\"?|'((?:\\.|[^'\\\n])*)'?|`([^`]*)`", re.DOTALL)
_CODE_EXEC_RE = re.compile(r"system|subprocess|popen|exec|spawn|qx|`|\bsh\b", re.IGNORECASE)
_MAX_VERBS = 24      # nested command words per command; more is not a real one
_MAX_DEPTH = 6
_MAX_WORK = 2_000_000
_FLOOD = "names too many account / permission tools to analyse"
_FILE_WHY = "may change a file that decides who may become root (sudoers / doas / PAM / polkit / accounts)"
_VAR_REF_RE = re.compile(r"[\x02\x04](?:(\w+)|\{(\w+)(?::?[-=]([^{}]*))?\})")


def _bin(word: str) -> str:
    """The command a word names: bare, or a path into a bin directory."""
    return _base(word) if "/" not in word or re.search(r"/s?bin/[^/]+$", word) else ""


@functools.lru_cache(maxsize=16)
def _lexed(text: str) -> tuple:
    """The commands of a shell text. Every guard on this walk reads the same
    one in turn, so it is parsed once."""
    lx = _Lexer(text)
    lx.run(False)
    return tuple(lx.cmds)


class _Eval:
    """Walks lexed shell commands. ``container.ContainerEval`` reuses the walk
    with its own ``VERBS`` / ``grant`` / ``file_write`` / ``redirect`` /
    ``code_writes`` / ``relevant``."""
    VERBS, FLOOD = _GRANT_VERBS, _FLOOD

    def __init__(self, cwd: Optional[str]):
        self.cwd = posixpath.normpath(_clean(cwd)) if cwd else None
        self.vars, self.files, self.outputs, self.dirs = {}, {}, [], []
        self.work = 0

    # -- what is being looked for
    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        return _grant(verb, args)

    def redirect(self, outs: list, c: _Cmd) -> Optional[str]:
        return _FILE_WHY if any(self.kind(o) for o in outs) else None

    def names_strict(self, args: list) -> bool:
        return any(word_kind(a, None) == "strict" for a in args)

    def code_writes(self, src: str) -> Optional[str]:
        if _CODE_WRITE_RE.search(src) and any(
                path_kind(p) for p in _CODE_PATH_RE.findall(_CODE_READ_RE.sub(" ", src))):
            return _FILE_WHY
        return None

    def prepare(self, cmds: list) -> None:
        """Look over a text's commands before they are evaluated."""

    def scope(self):
        """What a subshell cannot change for the commands after it."""
        return self.cwd

    def unscope(self, before) -> None:
        self.cwd = before

    # -- helpers
    def kind(self, word: str) -> str:
        return word_kind(word, self.cwd)

    def variants(self, words: list) -> list:
        """``words`` with variables assigned earlier in the same command filled
        in (and split, when unquoted): one word list per `for` value."""
        names = [m.group(1) or m.group(2) for w in words if _VAR in w or _QVAR in w for m in _VAR_REF_RE.finditer(w)]
        count = max([len(self.vars.get(n) or ()) for n in names[:200]] or [1])
        return [self._fill(words, k) for k in range(max(1, min(count, 16)))]

    def _fill(self, words: list, k: int) -> list:
        def value(m):
            vals = self.vars.get(m.group(1) or m.group(2))
            if vals:
                return vals[k % len(vals)]
            return m.group(3) if m.group(3) is not None else m.group(0)
        out = []
        for w in words:
            if _VAR not in w and _QVAR not in w and len(w) <= MAX_SCAN:          # most words: nothing to fill in
                self.work += len(w)
                if self.work > _MAX_WORK:
                    raise _TooDeep
                out.append(w)
                continue
            new = w
            for _ in range(4):
                nxt = _VAR_REF_RE.sub(value, new)[:MAX_SCAN]
                if nxt == new:
                    break
                new = nxt
            self.work += len(new)
            if self.work > _MAX_WORK:
                raise _TooDeep
            pieces = [new] if new == w or _VAR not in w or "=" in w.split(_VAR)[0] else new.split()
            out += [p.replace(_VAR, "$").replace(_QVAR, "$") for p in pieces]
        return out

    def assign(self, word: str) -> bool:
        m = re.match(r"^(\w+)\+?=(.*)$", word, re.DOTALL)
        if m:
            self.vars[m.group(1)] = [m.group(2)] if len(m.group(2)) < 4096 else None
        return bool(m)

    def text(self, text: str, depth: int, outer: Optional[_Cmd] = None) -> Optional[str]:
        """Evaluate shell text; ``outer`` is the command whose stdin it reads."""
        self.work += len(text)
        if depth > _MAX_DEPTH or self.work > _MAX_WORK:
            return self.FLOOD if self.relevant(text) else None
        cmds = [c.copy() if isinstance(c, _Cmd) else c for c in _lexed(text)]        # a walk changes them
        self.prepare(cmds)
        saved = []
        for c in cmds:
            if c is _PUSH:
                saved.append(self.scope())
            elif c is _POP:
                if saved:
                    self.unscope(saved.pop())
            else:
                if outer is not None:
                    c.stdin = outer.stdin if c.stdin is None else c.stdin
                    c.piped = c.piped or outer.piped
                why = self.command(c, depth)
                if why:
                    return why
        return None

    def unwrap(self, words: list) -> list:
        """Drop assignments (remembering them) and wrapper commands."""
        i, n = 0, len(words)
        while i < n:
            w = words[i]
            if self.assign(w):
                i += 1
                continue
            b = _base(w)
            if i + 1 < n and re.fullmatch(_SUB + r"|\$(?:\w+|\{[^}/]*\})", w):
                if re.search(r"su|do|root|priv", w, re.IGNORECASE) or (
                        w == _SUB and re.fullmatch(r"-[EnHSiu]", words[i + 1])):
                    b = "sudo"          # `$SUDO -E usermod`, `$(which sudo) -u root usermod`
                elif not words[i + 1].startswith("-"):
                    i += 1              # `$RUN usermod`, but not `$CC -o passwd passwd.c`
                    continue
            if b not in _WRAPPERS:
                break
            shorts, longs = _WRAPPERS[b]
            i += 1
            shell = False
            while i < n and words[i].startswith("-"):
                o = words[i]
                i += 1
                self.work += 1 + len(o)
                into = re.match(r"^(?:--chdir=|-%s)(.+)$" % ("D" if b == "sudo" else "C"), o)
                if into or o in ("--chdir", "-D" if b == "sudo" else "-C"):
                    self.cwd = into.group(1) if into else "".join(words[i:i + 1])
                if o == "--":
                    break
                if b == "command" and o in ("-v", "-V"):
                    return []
                if o.startswith("--"):
                    if o == "--edit" and b == "sudo":
                        return ["sudoedit"] + words[i:]
                    if b == "env" and o.startswith("--split-string"):
                        return self.unwrap(self.simple_words(o.partition("=")[2] + " " + " ".join(words[i:])))
                    shell = shell or o in ("--shell", "--login")
                    i += "=" not in o and o[2:] in longs
                    continue
                for j, ch in enumerate(o[1:], 1):
                    if b == "env" and ch == "S":
                        return self.unwrap(self.simple_words(o[j + 1:] + " " + " ".join(words[i:])))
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

    def simple_words(self, text: str) -> list:
        self.work += len(text)
        if self.work > _MAX_WORK:
            raise _TooDeep
        lx = _Lexer(text)
        lx.run(False)
        return [w for c in lx.cmds if isinstance(c, _Cmd) for w in c.words]

    # -- one command
    def command(self, c: _Cmd, depth: int) -> Optional[str]:
        raw = c.words
        skip = 0
        while skip < len(raw) and raw[skip] in ("do", "then", "else", "{"):
            skip += 1
        raw = raw[skip:]
        if raw and raw[0] in ("for", "select") and len(raw) > 2 and raw[2] == "in":
            self.vars[raw[1]] = self._fill(raw[3:], 0)[:16]
            return None
        for words in self.variants(raw):
            why = self.one(words, c, depth)
            if why:
                return why
        for outs in self.variants(c.outs):
            why = self.redirect(outs, c)
            if why:
                return why
        return None

    def one(self, words: list, c: _Cmd, depth: int) -> Optional[str]:
        self.work += 20 * len(words)
        if self.work > _MAX_WORK:
            raise _TooDeep
        before = self.cwd
        words = self.unwrap(words)
        if words and words[0].startswith("{") and len(words[0]) > 1:      # `& {Add-...}`
            words = [words[0][1:]] + words[1:]
        if not words or path_kind(words[0]):      # `/etc/passwd` is no command
            return None
        verb, args = _base(words[0]), words[1:]
        if verb in _DECLARES:
            for a in args:
                self.assign(a)
            return None
        why = self.grant(verb, args, c) or self.file_write(verb, args)
        if why:
            return why
        if verb in ("cd", "pushd", "popd", "set-location"):
            self.chdir(verb, args)
            return None
        self.remember_output(verb, args, c)
        if _INTERP_RE.match(verb):
            why = self.code("\n".join(
                [a for a in args if re.search(r"[\s(]", a)] + [c.stdin or ""] + self.saved(args + c.ins)
                + (self.outputs if c.piped else [])), depth)
        elif verb in _AWKS:
            for a in args:
                if "system" in a or "|" in a:
                    for m in re.findall(r'"([^"]*)"', a):
                        why = why or self.text(m, depth + 1)
        elif verb in _CARRIERS:
            why = self.carrier(verb, args, c, depth)
        if not why and ("/" in words[0] or verb in ("source", ".") or verb in _SHELLS):
            for body in self.saved(words + c.ins):
                why = why or self.text(body, depth + 1)
        if not why:              # `function f { usermod ..`, `try { Add-..`
            for i, w in enumerate(args):
                if w.startswith("{") and "," not in w and w != "{}" and not re.search(r"\s", w):
                    rest = ([w[1:]] if len(w) > 1 else []) + args[i + 1:]
                    return self.one(rest, c, depth + 1) if depth < _MAX_DEPTH else self.FLOOD
        self.cwd = before
        return why

    def chdir(self, verb: str, args: list) -> None:
        dest = next((a for a in args if a and not a.startswith("-")), "")
        if verb == "popd":
            self.cwd = self.dirs.pop() if self.dirs else None
            return
        if verb == "pushd":
            self.dirs.append(self.cwd)
        if dest.startswith("/"):
            self.cwd = posixpath.normpath(_clean(dest))
        elif dest and self.cwd and dest[0] not in "~$" + _SUB:
            self.cwd = posixpath.normpath(posixpath.join(self.cwd, _clean(dest)))
        else:
            self.cwd = None

    def saved(self, names: list) -> list:
        """Contents of files written earlier in this command, by name."""
        if not self.files:
            return []
        got = [self.files.pop(posixpath.basename(w), None) for w in names]
        return [g for g in got if g]

    def remember_output(self, verb: str, args: list, c: _Cmd) -> None:
        """Text this command prints or saves, in case something runs it later."""
        said = None
        if verb in ("echo", "printf", "write-output"):
            i = 0
            while verb == "echo" and i < len(args) and re.fullmatch(r"-[neE]+", args[i]):
                i += 1
            said = ("\n" if verb == "printf" else " ").join(args[i:]).replace("\\n", "\n")
        elif verb in ("cat", "tee"):
            said = c.stdin
        elif verb in ("find", "ls"):
            said = " ".join(a for a in args[:64] if self.kind(a)) or None
        elif verb in ("cp", "mv", "install") and self.files:
            pos = [posixpath.basename(a) for a in args if not a.startswith("-")]
            if len(pos) > 1 and pos[0] in self.files:
                self.files[pos[-1]] = self.files[pos[0]]
        if said is not None:
            self.outputs = self.outputs[-7:] + [said]
        elif verb != "tee" or not c.piped:
            return
        for d in (c.outs + ([a for a in args if not a.startswith("-")] if verb == "tee" else []))[:16]:
            name = posixpath.basename(d)
            self.files[name] = self.files.get(name, "") + "\n" + (self.outputs[-1] if self.outputs else "")

    def carrier(self, verb: str, args: list, c: _Cmd, depth: int) -> Optional[str]:
        """A program that runs its arguments (or stdin) as a command."""
        if depth >= _MAX_DEPTH:
            return self.FLOOD if self.relevant(" ".join(args)) else None
        if verb == "xargs" and c.piped:
            args = args + " ".join(o[:4096] for o in self.outputs).split()[:256]
            self.outputs = []
        paths = []
        if verb == "find":       # `find /etc/sudoers.d -exec X {} \;` runs X on them
            paths = [a for a in args[:64] if self.kind(a)][:4]
            if paths and any(re.match(r"-(?:delete|fprint|fls)", a) for a in args):
                return _FILE_WHY
        groups, cur = [], []
        for a in args:
            if a in (";", "&&", "||") or (verb == "find" and a == "+"):
                groups.append(cur)
                cur = []
            else:
                cur.append(a)
        groups.append(cur)
        if verb == "find":
            for g in groups[:_MAX_VERBS]:
                at = next((i for i, a in enumerate(g) if re.fullmatch(r"-(?:exec|ok)(?:dir)?", a)), None)
                run = [x for a in g[at + 1:] for x in (paths if a == "{}" and paths else [a])] if at is not None else []
                why = self.one(run, _Cmd(), depth + 1)
                if why:
                    return why
            return self.FLOOD if len(groups) > _MAX_VERBS and self.relevant(" ".join(args)) else None
        seen, inner, script = 0, False, False
        if verb in _CONTAINER and not _RUNS_RE.search(" ".join(args[:64])) and not (verb == "tmux" and _TMUX_RUNS_RE.search(" ".join(args[:64]))):
            groups = []                          # `docker logs passwd`
        for g in groups:
            for i, w in enumerate(g):
                prev = g[i - 1] if i else ""
                if re.search(r"[\s;]", w):
                    if prev in ("-e", "--env", "-l", "--label") and verb not in _SHELLS:          # `sh -c -e ".."`
                        continue
                    script = True
                    why = self.text(w, depth + 1, c)
                    if why:
                        return why
                    continue
                b = _bin(w)
                if not b or re.match(r"^--?(?:i?name|user|label|env|workdir)$", prev) or (
                        verb in _CONTAINER and re.match(r"^-[uwels]$", prev)):
                    continue
                reader = b in _READERS and (b not in _AMBIGUOUS or (      # `ssh h test -f X`
                    b == "test" and i + 1 < len(g) and re.fullmatch(r"-[a-zA-Z]|!", g[i + 1]) is not None))
                if not (reader or b in self.VERBS or b in _WRITERS or b in _COPIERS or b in _SHELLS
                        or b in ("dd", "curl", "wget") or _INTERP_RE.match(b)):
                    continue
                seen += 1
                if seen > _MAX_VERBS:
                    return self.FLOOD
                sub = _Cmd(stdin=c.stdin, piped=c.piped)
                sub.ins = c.ins
                why = self.one(g[i:], sub, depth + 1)
                if why:
                    return why
                inner = inner or reader or b in _SHELLS
                if reader or b in _SHELLS:
                    break                        # the rest are its operands
        if not seen and not script and verb not in _CONTAINER and self.names_strict(args):
            return _FILE_WHY                     # `ssh host ./edit /etc/sudoers`
        fed = []
        if verb in _SHELLS or verb in ("at", "batch", "su", "wsl", "eval") or (
                verb == "ssh" and not inner and not script):
            fed = [c.stdin or ""] + self.saved(c.ins)
            if c.piped or any(_SUB in a for a in args):
                fed += self.outputs
                self.outputs = []
        for f in fed:
            why = self.text(f, depth + 1) if f else None
            if why:
                return why
        return None

    def code(self, src: str, depth: int) -> Optional[str]:
        """Interpreter source: a protected path next to a write call, or a
        command handed to a shell / subprocess."""
        if not self.relevant(src):
            return None
        why = self.code_writes(src)
        if why:
            return why
        if not _CODE_EXEC_RE.search(src) or depth >= _MAX_DEPTH:
            return None
        for m in _CODE_STR_RE.finditer(src):         # os.system('echo x >> ..')
            lit = next((g for g in m.groups() if g), "")
            if re.search(r"\s", lit) and self.relevant(lit):
                why = self.text(re.sub(r"\\(['\"])", r"\1", lit), depth + 1)
                if why:
                    return why
        seen = 0
        src = re.sub(r"([,\[(])\s*\n\s*", r"\1 ", src)       # multi-line argument lists
        for line in re.split(r"[\n;]", src):
            ws = re.sub(r"[\[\](){}'\",`]", " ", line).split()
            for i, w in enumerate(ws[:4000]):
                b = _bin(w)
                if b in self.VERBS or b in _WRITERS or b in _COPIERS:
                    seen += 1
                    why = self.FLOOD if seen > 4 * _MAX_VERBS else self.one(ws[i:], _Cmd(), depth + 1)
                    if why:
                        return why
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
            outs += _opts(args, "", ("--output-dir",))
            hit = any(self.kind(v) or (v and _is_etc(v)) for v in outs)
            if verb == "wget" and not hit:
                dirs = _opts(args, "P", ("--directory-prefix",))
                hit = any(self.kind(posixpath.join(d, posixpath.basename(a))) for d in dirs for a in args)
        elif verb == "tar":
            extract = bool(args) and (re.match(r"^[a-zA-Z]*x", args[0]) is not None or any(
                re.match(r"^-(?:[a-zA-Z]*x[a-zA-Z]*$|-extract|-get)", a) for a in args))
            into = _opts(args, "C", ("--directory",)) + ([self.cwd] if self.cwd else [])
            hit = extract and any(path_kind(d) or _is_etc(d) for d in into)
        elif verb in ("sed", "gsed", "perl", "ruby", "yq") or verb in _AWKS:
            if any(re.match(r"^-[0-9a-zA-LN-Z]*i|^--in-place|^inplace$", a) for a in args):
                hit = bool(named)
            if not hit and verb in ("sed", "gsed"):
                hit = any(self.kind(m) for a in args for m in re.findall(r"w\s+([^\s;}]+)", a))
            if not hit and verb in ("perl", "ruby") and not any(re.match(r"^-\w*[eE]", a) for a in args):
                hit = any(k == "strict" for _, k in kinds)       # a script given the file
            if not hit and verb in _AWKS:
                hit = any(self.kind(m) for a in args for m in re.findall(r">\s*\"([^\"]+)\"", a))
        elif strict and verb == "git":
            sub = next((a for a in args if not a.startswith("-")), "")
            hit = sub not in _GIT_READS or any(a.startswith("--output") for a in args)
        elif verb == "git" and named:
            hit = any(a in ("checkout", "restore", "rm", "mv") for a in args[:4])
        elif strict and verb == "visudo":
            hit = False                          # `_grant` already passed it (-c)
        elif strict and verb in ("docker", "podman", "nerdctl"):
            hit = any(k == "strict" and not a.endswith(":ro") and ":" in a and not re.match(r"^[\w.-]+:/", a)
                      for a, k in kinds)
        elif verb in ("uniq", "xxd"):
            hit = any(self.kind(a) for a in [a for a in args if not a.startswith("-")][1:])
        elif verb == "tree":
            hit = any(self.kind(v) for v in _opts(args, "o", ()))
        elif strict and verb not in _READERS and verb not in _CARRIERS:
            # an interpreter's inline code is judged by `code`
            hit = not _INTERP_RE.match(verb) or any(k == "strict" and not re.search(r"\s", a) for a, k in kinds)
        return _FILE_WHY if hit else None

    def copies_onto(self, verb: str, args: list) -> bool:
        pos = [x for a in _positionals(args, *_COPY_VALUED.get(verb, ("", ()))) for x in reversed(patterns._brace_expand(a))]
        target = _opts(args, "t", ("--target-directory",)) if verb not in ("rsync", "scp") else []
        dests = target or (pos[-1:] if len(pos) > 1 else [])
        if verb == "copy-item" or verb == "scp" or verb == "rsync":
            dests = [d for d in dests if not re.match(r"^[\w.@-]+:", d)]     # another host
        if any(self.kind(d) for d in dests):
            return True
        into_etc = any(_is_etc(posixpath.join(self.cwd or "/nonexistent", d)) for d in dests)
        return into_etc and any(path_kind(posixpath.basename(a.rstrip("/")), "/etc") for a in pos)


_COPY_VALUED = {
    "install": ("mogtS", ("--mode", "--owner", "--group", "--target-directory", "--suffix")),
    "cp": ("tS", ("--target-directory", "--suffix")), "mv": ("tS", ("--target-directory", "--suffix")),
    "ln": ("tS", ("--target-directory", "--suffix")), "scp": ("iPFoJlcS", ()),
    "rsync": ("efTBM", ("--exclude", "--include", "--exclude-from", "--include-from", "--files-from",
                        "--rsh", "--filter", "--chmod", "--chown", "--log-file", "--backup-dir",
                        "--rsync-path", "--bwlimit", "--temp-dir", "--password-file")),
}


def _is_etc(path: str) -> bool:
    p = _ROOT_PREFIX_RE.sub("", posixpath.normpath(_clean(path)).lower())
    return p.lstrip("/") in ("etc", "private/etc") and p.startswith("/")


_FILE_HINT_RE = re.compile(
    r"sudoers|sudo\.conf|doas\.|pam\.|polkit|shadow|passwd|group|access\.conf|pam_env|etc", re.IGNORECASE)
_UNC_RE = re.compile(r"\\\\(?:wsl\$|wsl\.localhost)\\[^\s'\"]+", re.IGNORECASE)


def _relevant(text: str) -> bool:
    # `printf '..\nusermod ..'`: an escape is a separator, not part of the word
    flat = re.sub(r"['\"\\]", "", text) + " " + re.sub(r"\\[nrt]", " ", text)
    return bool(_GRANT_WORD_RE.search(flat) or _FILE_HINT_RE.search(flat))


def unanalysable(text: str) -> Optional[str]:
    return "names host privilege files or tools and could not be analysed" if _relevant(text) else None


def decoded_texts(cmd: str) -> list:
    """The command, plus what its base64 / ``-EncodedCommand`` parts decode to."""
    texts = [_UNC_RE.sub(lambda m: m.group(0).replace("\\", "/"), cmd)]
    if normalize._B64_DECODE_HINT.search(cmd):
        texts += [normalize._b64(t) for t in normalize._B64_TOKEN_RE.findall(cmd)[:64]]
    for m in normalize._PS_ENC_RE.finditer(cmd):
        texts += [normalize._b64(m.group(1), utf16=True)]
    return texts


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command changes who may become root, or None."""
    in_etc = bool(cwd) and path_kind(cwd) != "" or bool(cwd) and _is_etc(cwd)
    if len(cmd) > MAX_SCAN:
        if _GRANT_WORD_RE.search(cmd) or re.search(r"sudoers|pam\.d|polkit|doas\.conf|/etc/", cmd):
            return "is too long to analyse and names host privilege files or tools"
        return None
    for t in decoded_texts(cmd):
        # `$'..'`, globs and variables can spell a name no substring shows
        if not (in_etc or _relevant(t) or "$'" in t or "/etc" in t or re.search(r"/[^\s*?\[]{0,60}[*?\[]", t)):
            continue
        try:
            why = _Eval(cwd).text(t, 0)
        except (_TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
