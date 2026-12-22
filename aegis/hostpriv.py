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
import shlex
from typing import Optional

from . import normalize, patterns

MAX_SCAN = 200_000
_MAX_DEPTH = 4
_MAX_VERBS = 64      # per simple command; more is not a real command line
_FLOOD = "names too many account / permission tools to analyse"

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
_CD_ETC_RE = re.compile(r"(?:\b(?:cd|pushd)\s+|\s-C\s*|--(?:chdir|directory)[= ])/+etc(?:/|\b)", re.IGNORECASE)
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


def word_kind(word: str, cwd: Optional[str], in_etc: bool = False) -> str:
    """Strongest kind named anywhere in one de-quoted shell word."""
    if not word or len(word) > 4096 or not _KEYWORD_RE.search(word):
        return ""
    best = ""
    for w in patterns._brace_expand(word):
        for piece in {w, *_SPLIT_WORD_RE.split(w)}:
            if not piece:
                continue
            kinds = [path_kind(piece, cwd)]
            if in_etc:
                kinds.append(path_kind(piece, "/etc"))
            var = _VAR_HEAD_RE.match(piece)
            if var:            # `$D/sudoers.d/x`, `$ROOT/etc/sudoers`
                rest = piece[var.end():]
                kinds.append(path_kind("/" + rest))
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
_WRAPPERS = {  # wrapper -> options that take a separate value
    "sudo": "ughpCrtTUDR", "doas": "uC", "env": "uCS", "command": "", "builtin": "",
    "exec": "a", "nohup": "", "time": "fo", "nice": "n", "ionice": "cnp", "setsid": "",
    "stdbuf": "ioe", "timeout": "ks", "busybox": "", "toybox": "", "then": "", "do": "",
    "else": "", "elif": "", "if": "", "while": "", "until": "", "!": "", "pkexec": "",
}
# Programs that run (part of) their arguments as a command: look anywhere.
_CARRIERS = frozenset((
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "su", "runuser", "ssh", "eval", "xargs",
    "find", "chroot", "nsenter", "unshare", "docker", "podman", "nerdctl", "kubectl", "oc",
    "lxc", "incus", "script", "watch", "parallel", "wsl", "cmd", "powershell", "pwsh",
    "systemd-run", "machinectl", "at", "batch", "flock", "trap", "strace", "arch-chroot",
    "sg", "setpriv", "capsh", "gosu", "su-exec", "vagrant", "multipass", "limactl", "colima",
))
_ASSIGN_RE = re.compile(r"^\w+\+?=")

_ROOT_GROUPS = frozenset((
    "sudo", "wheel", "admin", "root", "docker", "lxd", "incus-admin", "libvirt",
    "disk", "shadow", "kmem", "0", "adm0",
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
_HELP = frozenset(("--help", "-h", "--version", "-V", "--usage"))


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


def _opts(args: list, shorts: str, longs: tuple) -> list:
    """Values given to short/long options: `-G a`, `-Ga`, `-aG a`, `--groups=a`.
    A value-less trailing option yields ''."""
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
    return out


def _root_group(values) -> str:
    for v in values:
        for g in re.split(r"[,\s]+", str(v)):
            if g.lower() in _ROOT_GROUPS:
                return g
    return ""


def _grant(verb: str, args: list) -> Optional[str]:
    """Why ``verb args`` grants host privilege, or None."""
    if any(a in _HELP for a in args[:1]):
        return None
    pos = [a for a in args if not a.startswith("-")]
    low = " ".join(args).lower()
    if verb in ("usermod", "useradd", "adduser", "luseradd", "lusermod"):
        g = _root_group(_opts(args, "gG", ("--groups", "--gid", "--ingroup")))
        if not g and verb == "adduser" and len(pos) >= 2:
            g = _root_group(pos[-1:])          # Debian `adduser USER GROUP`
        if g:
            return f"adds an account to the root-equivalent group '{g}'"
        if any(re.fullmatch(r"[+]?0+", v) for v in _opts(args, "u", ("--uid",))):
            return "gives an account UID 0 (root)"
        if verb in ("usermod", "lusermod") and (
                _opts(args, "pP", ("--password",)) or any(
                    re.match(r"^-[a-zA-Z]*U|^--unl", a) for a in args)):
            return "changes or unlocks an account's password"
        return None
    if verb in ("gpasswd", "groupmems", "groupmod", "lgroupmod"):
        if verb == "gpasswd" and not re.search(r"(?:^|\s)(?:-[a-z]*[amr]|--(?:add|members|admin))", low.replace("-r", "")):
            return None
        if verb == "groupmems" and not re.search(r"(?:^|\s)(?:-a|--add)", low):
            return None
        if verb in ("groupmod", "lgroupmod"):
            if not (re.search(r"(?:^|\s)-[a-zA-Z]*[UgM]|--(?:users|gid)", " ".join(args))):
                return None
            if any(re.fullmatch(r"0+", v) for v in _opts(args, "g", ("--gid",))):
                return "gives a group GID 0 (root)"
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
        for a in args:
            if _is_setuid_mode(a):
                return "sets the setuid bit (`chmod`), so the file runs as its owner for everyone"
        return None
    if verb == "install":
        if any(_is_setuid_mode(v) for v in _opts(args, "m", ("--mode",))):
            return "installs a setuid file"
        return None
    if verb == "setcap":
        for a in args:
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
        if re.search(r"\b(?:user|group)?(?:add|mod)\b", low) and _root_group(args):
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
    if verb in ("add-localgroupmember", "add-adgroupmember"):
        return "adds an account to Administrators" if _WIN_ADMIN_RE.search(low) else None
    return None


_GRANT_VERBS = (
    "usermod", "useradd", "adduser", "luseradd", "lusermod", "gpasswd", "groupmems", "groupmod",
    "lgroupmod", "chpasswd", "newusers", "vipw", "vigr", "chgpasswd", "passwd", "visudo", "chmod",
    "install", "setcap", "dpkg-statoverride", "pw", "dscl", "dseditgroup", "sysadminctl", "net",
    "net1", "add-localgroupmember", "add-adgroupmember")
_GRANT_WORD_RE = re.compile(
    r"\b(?:" + "|".join(re.escape(v) for v in _GRANT_VERBS) + r")\b", re.IGNORECASE)


def _base(word: str) -> str:
    b = word.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return b[:-4] if b.endswith(".exe") else b


def _words(seg: str) -> list:
    try:
        return shlex.split(seg, comments=False, posix=True)
    except ValueError:
        return re.sub(r"['\"\\]", "", seg).split()


def _strip_wrappers(words: list) -> list:
    i, n = 0, len(words)
    while i < n:
        w = words[i]
        if _ASSIGN_RE.match(w):
            i += 1
            continue
        b = _base(w)
        if b not in _WRAPPERS:
            break
        valued = _WRAPPERS[b]
        i += 1
        while i < n and (words[i].startswith("-") or (b == "timeout" and words[i][:1].isdigit())):
            o = words[i]
            i += 1
            if o == "--":
                break
            if len(o) == 2 and o[1] in valued and o[0] == "-":
                if o == "-S":            # `env -S "cmd args"`
                    return _words(" ".join(words[i:]))
                i += 1
    return words[i:]


def _segments(text: str) -> list:
    """Simple commands of ``text``. Quote-aware when the text can be parsed;
    otherwise (substitutions, `$'..'`, odd quotes) quotes are dropped first,
    which can only expose more commands."""
    segs = patterns.shell_segments(text)
    if segs is not None:
        return segs
    flat = re.sub(r"['\"\\]", "", normalize._ANSIC_MARKER_RE.sub("", normalize._decode_ansic(text)))
    return re.split(r"\$\(|[;&|\n(){}`]", flat)


_HEREDOC_RE = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1([^\n]*)\n")
_HEREDOC_WRITER_RE = re.compile(r"^\s*(?:sudo\s+)?(?:cat|tee)\b[^|;&()`$]*$")
_OUT_FILE_RE = re.compile(r"(?:>{1,2}|\btee\s+(?:-a\s+)?)\s*['\"]?([\w./~+-]+)")


def _drop_inert_heredocs(text: str) -> str:
    """Remove the body of `cat > FILE <<EOF` when FILE is not used again in
    the command: it is file content, exactly like a Write tool call."""
    out, pos = [], 0
    for m in _HEREDOC_RE.finditer(text):
        if m.start() < pos:
            continue
        end = re.compile(r"^\t*" + re.escape(m.group(2)) + r"[ \t]*$", re.MULTILINE).search(text, m.end())
        if not end:
            break
        line0 = text.rfind("\n", 0, m.start()) + 1
        head = re.split(r"&&|\|\||;", text[line0:m.start()])[-1]
        whole = head + m.group(3)
        dest = _OUT_FILE_RE.search(whole)
        if not (_HEREDOC_WRITER_RE.match(head) and dest and not re.search(r"[|`$(]", m.group(3))):
            continue
        rest = text[:line0] + text[end.end():] + re.sub(r"^[^;&]*", "", m.group(3))
        if posixpath.basename(dest.group(1)) in rest or re.search(r"[*?]", rest):
            continue
        out.append(text[pos:m.end()])
        pos = end.start()
    out.append(text[pos:])
    return "".join(out)


_FEEDS_SHELL_RE = re.compile(
    r"\|&?\s*(?:[\w/.-]*/)?(?:sudo\s+(?:-\S+\s+)*|env\s+)?(?:[\w/.-]*/)?(?:ba|z|da|k|a|fi)?sh\b"
    r"|\|\s*(?:sudo\s+)?(?:at|batch|xargs|parallel|ssh|su|docker|podman|kubectl)\b|<<<|<\(")


def _grant_in(text: str, depth: int = 0) -> Optional[str]:
    if depth > _MAX_DEPTH or not _GRANT_WORD_RE.search(re.sub(r"['\"\\]", "", text)):
        return None
    for seg in _segments(text):
        words = _strip_wrappers(_words(seg))
        if not words:
            continue
        verb = _base(words[0])
        why = _grant(verb, words[1:])
        if why:
            return why
        if verb not in _CARRIERS:
            continue
        seen = 0
        for i, w in enumerate(words[1:], 1):
            if re.search(r"\s|;", w):
                why = _grant_in(w, depth + 1)
            elif _base(w) in _GRANT_VERBS:
                seen += 1
                why = _grant(_base(w), words[i + 1:]) if seen <= _MAX_VERBS else _FLOOD
            if why:
                return why
    if depth == 0:
        flat = re.sub(r"['\"\\]", "", text)
        if _FEEDS_SHELL_RE.search(flat):
            # `echo "usermod -aG sudo x" | sh`: read quoted text as commands
            for seg in re.split(r"[;&|\n(){}`]", flat):
                words = seg.split()
                seen = 0
                for i, w in enumerate(words):
                    if _base(w) in _GRANT_VERBS:
                        seen += 1
                        why = _grant(_base(w), words[i + 1:]) if seen <= _MAX_VERBS else _FLOOD
                        if why:
                            return why
    return None


# ----------------------------------------------------- writes to the files ---
_SAFE_REDIR_RE = re.compile(r"(?:\d|&)?>{1,2}\|?\s*(['\"]?)([\w./+-]+)\1(?=[\s;&|)]|$)")
_VISUDO_CHECK_RE = re.compile(r"\bvisudo\s+(?:-[a-zA-Z]{1,8}\s+){0,4}(?:-[a-zA-Z]*c[a-zA-Z]*|--check)\b(?:\s+-[a-zA-Z]{1,8}){0,4}(?:\s+[\w./-]+)?")
_REMOVERS = frozenset(("rm", "unlink", "del", "erase", "remove-item", "touch"))
_ACCOUNT_WRITERS = frozenset((
    "tee", "cp", "mv", "install", "ln", "rsync", "scp", "truncate", "ed", "ex", "vi", "vim", "nvim",
    "nano", "emacs", "sponge", "patch", "curl", "wget", "rm", "unlink", "shred", "sudoedit", "chmod",
    "chown", "chgrp", "setfacl", "chattr", "socat", "crudini", "lineinfile", "mount", "sd"))
_CODE_WRITE_RE = re.compile(
    r"open\s*\([^)]*,\s*(?:mode\s*=\s*)?['\"]?[rb]?[wax+]|['\"][rb]*[wax]\+?b?['\"]|write|append"
    r"|rename|replace\(|copy|unlink|chmod|fputs|>>?\s*['\"]?/", re.IGNORECASE)
_INTERP_RE = re.compile(r"^(?:python[\d.]*|pypy[\d.]*|perl|ruby|node|nodejs|deno|bun|php|lua)$")


def _account_write(text: str, cwd: Optional[str], in_etc: bool) -> bool:
    """A visible write to /etc/passwd or /etc/group."""
    flat = re.sub(r"['\"\\]", "", normalize._decode_ansic(text))
    for m in re.finditer(r">{1,2}\|?\s*([^\s;&|<>()]+)", flat):
        if word_kind(m.group(1), cwd, in_etc):
            return True
    for seg in _segments(text):
        words = _strip_wrappers(_words(seg))
        if not words:
            continue
        verb, args = _base(words[0]), words[1:]
        named = [w for w in args if word_kind(w, cwd, in_etc)]
        if verb in ("cp", "scp", "rsync", "install"):
            if _copies_onto(args, cwd, in_etc):
                return True
        elif verb in ("curl", "wget"):
            if any(word_kind(v, cwd, in_etc) for v in _opts(args, "oO", ("--output", "--output-document"))):
                return True
        elif verb == "dd":
            if any(a.startswith("of=") for a in named):
                return True
        elif verb in ("sed", "gsed", "perl", "awk", "gawk", "ruby", "yq") and named and any(
                re.match(r"^-[a-zA-Z]*i|^--in-place|^inplace$", a) for a in args):
            return True
        elif verb in _ACCOUNT_WRITERS and named:
            return True
        if _INTERP_RE.match(verb) or verb in ("awk", "gawk", "mawk", "nawk"):
            if any(re.search(r"/etc/(?:passwd|group)\b", a) and _CODE_WRITE_RE.search(a) for a in args):
                return True
        elif verb in _CARRIERS:
            for w in args:
                if re.search(r"\s", w) and _account_write(w, cwd, in_etc):
                    return True
            seen = 0
            for i, w in enumerate(args):
                if _base(w) in _ACCOUNT_WRITERS or _base(w) in ("sed", "dd"):
                    seen += 1
                    if seen > _MAX_VERBS or _account_write(shlex.join(args[i:]), cwd, in_etc):
                        return True
    return False


def _strict_write(text: str, cwd: Optional[str], in_etc: bool) -> bool:
    """Writes the shared read-only check lets through: `cp X <file>` (it only
    knows Ruby targets), removal and `touch`."""
    for seg in _segments(text):
        words = _strip_wrappers(_words(seg))
        verb = _base(words[0]) if words else ""
        if verb in _REMOVERS and any(word_kind(w, cwd, in_etc) for w in words[1:]):
            return True
        if verb == "cp" and _copies_onto(words[1:], cwd, in_etc):
            return True
    return False


def _copies_onto(args: list, cwd: Optional[str], in_etc: bool) -> bool:
    pos = [a for a in args if not a.startswith("-")]
    dests = pos[-1:] + _opts(args, "t", ("--target-directory",))
    if any(word_kind(d, cwd, in_etc) for d in dests):
        return True
    into_etc = any(re.fullmatch(r"/+(?:private/+)?etc/*\.?", d) for d in dests) or (
        in_etc and any(re.fullmatch(r"\.?/?", d) for d in dests))
    return into_etc and any(path_kind(posixpath.basename(a.rstrip("/")), "/etc") for a in pos)


def _file_finding(text: str, cwd: Optional[str]) -> Optional[str]:
    low = text.lower()
    if not _KEYWORD_RE.search(low):
        return None
    flat = re.sub(r"['\"\\]", "", normalize._ANSIC_MARKER_RE.sub("", normalize._decode_ansic(text)))
    in_etc = bool(_CD_ETC_RE.search(flat)) or (
        bool(cwd) and posixpath.normpath(_clean(cwd)).lower() in ("/etc", "/private/etc"))
    kinds, etc_dest, basenames = set(), False, set()
    for w in re.split(r"[\s;&|<>()`]+", flat):
        k = word_kind(w, cwd, in_etc)
        if k:
            kinds.add(k)
        if re.fullmatch(r"/+(?:private/+)?etc/*\.?", w):
            etc_dest = True
        basenames.add(path_kind(posixpath.basename(w.rstrip("/")), "/etc"))
    if etc_dest:                            # `cp ./sudoers /etc/`
        kinds |= basenames - {""}
    if "strict" in kinds:
        reads = _VISUDO_CHECK_RE.sub(" true ", text)
        reads = _SAFE_REDIR_RE.sub(
            lambda m: m.group(0) if (".." in m.group(2) or word_kind(m.group(2), cwd, in_etc)) else " ", reads)
        if not patterns.ruby_exec_shell_only_reads(reads) or _strict_write(reads, cwd, in_etc):
            return "changes a file that decides who may become root (sudoers / doas / PAM / polkit / shadow)"
    if "account" in kinds and _account_write(text, cwd, in_etc):
        return "writes the system account database (/etc/passwd or /etc/group)"
    return None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command changes who may become root, or None."""
    if len(cmd) > MAX_SCAN:
        if _GRANT_WORD_RE.search(cmd) or re.search(r"sudoers|pam\.d|polkit|doas\.conf|/etc/", cmd):
            return "is too long to analyse and names host privilege files or tools"
        return None
    text = _drop_inert_heredocs(normalize._LINE_CONT_RE.sub(" ", cmd))
    views = [text]
    if normalize._B64_DECODE_HINT.search(cmd) or normalize._PS_ENC_RE.search(cmd):
        views.append(normalize.scan_surface(cmd, sep="\n"))
    for v in views:
        why = _grant_in(v) or _file_finding(v, cwd)
        if why:
            return why
    return None
