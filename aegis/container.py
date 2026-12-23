"""Detection for ``rules.rule_container_escape_protect``: containers that are
not a boundary.

Plan (threat model in the rule's docstring). One question -- does this give
code inside a container control of the host? -- asked of three surfaces:

* ``shell_finding`` -- commands: ``docker run --privileged``, ``-v /:/host``,
  the runtime's socket, ``nsenter -t 1``, raw disks, kernel hooks.
* ``doc_findings`` -- YAML/JSON a runtime will act on: Compose, Kubernetes,
  devcontainer.json, daemon.json.
* ``struct_findings`` -- the same walk over an MCP tool's arguments.

``mount_reason`` is the shared judgement of a bind-mount source. Shell text is
walked by ``hostpriv._Eval`` (lexer, ``cd``, variables, nested shells).
"""
from __future__ import annotations

import json
import os
import posixpath
import re
import textwrap
from collections import Counter
from typing import Optional

from . import hostpriv, patterns

MAX_YAML = 400_000
MAX_TEXT = 2_000_000
_MAX_NODES = 100_000

# ---------------------------------------------------------------- mounts -----
_SOCK_RE = re.compile(
    r"(?:docker|containerd|crio|podman|cri-?dockerd|buildkitd|k3s|dockershim)(?:\.raw)?\.sock(?!\.?\w)"
    r"|pipe[/\\]+(?:docker_engine|podman|containerd)", re.IGNORECASE)
_HOME = r"(?:~[\w.-]*|/root|/(?:var/)?home/[^/]+|/users/[^/]+|[a-z]:/users/[^/]+)"
_HOME_RE = re.compile(rf"^{_HOME}$", re.IGNORECASE)
# writable: code or credentials the user's next session trusts
_HOME_SENSITIVE_RE = re.compile(
    rf"^{_HOME}/\.(?:ssh|gnupg|claude|config|local(?:/bin)?|bashrc|bash_profile|profile|zshrc|zshenv"
    r"|config/(?:systemd|autostart|fish|git)(?:/.*)?)$", re.IGNORECASE)
_ROOT_FS_RE = re.compile(r"^(?:/|[a-z]:/?|(?:/host_mnt)?/[cd]|/mnt/[c-h]|/host_mnt|/run/desktop/mnt/host(?:/[a-z])?)$",
                         re.IGNORECASE)
# control of these is control of the host; `:ro` does not help
_SYS_ANY_RE = re.compile(r"^/(?:etc|home|users|var|run|var/run|run/(?:docker|containerd|podman|user/\d+)|var/run/docker"
                         r"|proc/(?:1|self)(?:/.*)?)$", re.IGNORECASE)
_SYS_RW_RE = re.compile(
    r"^/(?:"
    r"proc(?:/sys(?:/.*)?|/sysrq-trigger)?|sys(?:/(?:fs(?:/cgroup.*)?|kernel.*))?|dev|boot(?:/.*)?|usr(?:/local)?"
    r"|(?:usr/(?:local/)?)?(?:s?bin|lib(?:32|64|exec)?)(?:/(?:systemd|modules)(?:/.*)?)?"
    r"|etc/(?:cron[^/]*|systemd|sudoers|sudoers\.d|pam\.d|ssh|profile|profile\.d|ld\.so\.[^/]*|init\.d|rc[^/]*"
    r"|docker|containerd|kubernetes|passwd|shadow|group|udev|modprobe\.d|polkit-1)(?:/.*)?"
    r"|var/(?:lib(?:/(?:docker|containerd|containers|kubelet|etcd|rancher|systemd)(?:/.*)?)?|spool(?:/cron.*)?)"
    r"|(?:system|library|library/launch(?:daemons|agents)|applications)"
    r")$", re.IGNORECASE)
_DEVICE_RE = re.compile(
    r"^/dev(?:/(?:sd[a-z]+|x?vd[a-z]+|hd[a-z]+|nvme\d+n\d+|mmcblk\d+|dm-|md\d|mapper/(?!control)|disk/|r?disk\d"
    r"|root$|mem$|kmem$|port$|nbd\d|zd\d)[^:]*)?$", re.IGNORECASE)
_VAR_DEFAULT_RE = re.compile(r"\$\{\w+:?[-=]([^{}$]*)\}")


def _val(v) -> str:
    """``v`` as text, with ``${VAR:-default}`` (also nested) at its default."""
    s = str(v)
    for _ in range(5):
        new = _VAR_DEFAULT_RE.sub(r"\1", s)
        if new == s:
            break
        s = new
    return s


def _norm(src: str, cwd: Optional[str]) -> str:
    p = src.strip().strip("'\"").replace("\\", "/")
    p = _val(p)
    p = re.sub(r"^\$(?:HOME\b|\{HOME\}|\{?(?:env:)?USERPROFILE\}?|\{localEnv:(?:HOME|USERPROFILE)[^}]*\})", "~", p)
    p = re.sub(r"^(?:\$PWD\b|\$\{PWD\}|\$\{localWorkspaceFolder\})", ".", p)
    if p.startswith("file://"):
        p = p[7:]
    if re.match(r"^[A-Za-z]:", p):
        return re.sub(r"^([A-Za-z]):+/*", r"\1:/", p.rstrip("/") + "/").rstrip("/") + ("/" if len(p.rstrip("/")) < 3 else "")
    if p == "~" or p.startswith("~/"):
        rest = posixpath.normpath("/h/u/" + p[2:])
        # enough `..` leaves the home directory
        if rest.startswith("/h/u"):
            return ("~" + rest[4:]).rstrip("/")
        return "/home" if rest == "/h" else "/" if rest == "/" else "/" + rest.lstrip("/")
    if p.startswith("."):
        if not cwd:
            return ""
        p = posixpath.join(cwd.replace("\\", "/"), p)
        if re.match(r"^[A-Za-z]:/", p):
            return posixpath.normpath(p)
    if not p.startswith("/"):
        return ""                                   # a named volume, `$DATA/x`
    p = "/" + posixpath.normpath(p).lstrip("/")
    p = re.sub(r"^/(?:private(?=/(?:etc|var)\b)|proc/(?:1|self)/root(?=/|$)|host_mnt(?=/\w{2}))", "", p) or "/"
    return p


_SOCK_WHY = "mounts the container runtime's socket, which is root on the host"


# What one tool call has read so far (see `reset`): every analysis below is
# charged to it, so no input can keep the hook busy until its timeout.
_MAX_PARSED = 800_000          # characters given to the YAML parser
_MAX_READ = 400_000            # characters read by line before only changed lines are
_MAX_READ_HARD = 2_500_000     # ... before giving up
_MAX_COMPARED = 30_000_000     # characters of file versions compared
_MAX_MOUNTS = 20_000           # different mount sources
_parse_state: dict = {"spent": 0, "read": 0, "compared": 0, "memo": {}, "mounts": {}}
_TOO_MUCH = "names or edits too many container definitions to analyse in one call"


def reset() -> None:
    """Start a new tool call: forget what was read and its budgets."""
    _parse_state.update(spent=0, read=0, compared=0, memo={}, mounts={})


def mount_reason(src, ro: bool = False, cwd: Optional[str] = None) -> Optional[str]:
    """Why bind-mounting host path ``src`` hands the host over, or None."""
    if not isinstance(src, str) or not src.strip() or len(src) > 4096:
        return None
    memo, key = _parse_state["mounts"], (src, bool(ro), cwd)
    if key not in memo:
        if len(memo) >= _MAX_MOUNTS:
            return _TOO_MUCH
        memo[key] = _mount_reason(src, ro, cwd)
    return memo[key]


def _mount_reason(src: str, ro: bool, cwd: Optional[str]) -> Optional[str]:
    if _SOCK_RE.search(src) or re.search(r"/\.docker/run/?$", src):
        return _SOCK_WHY
    forms = [_norm(src, cwd)]
    if forms[0].startswith("/"):
        try:                                        # a symlink to `/`
            if os.path.lexists(forms[0]):
                forms.append(_norm(os.path.realpath(forms[0]), None))
        except (OSError, ValueError):
            pass
    for p in forms:
        if not p:
            continue
        if _SOCK_RE.search(p):
            return _SOCK_WHY
        if _ROOT_FS_RE.match(p):
            return f"mounts the host's whole filesystem ({p[:80]})"
        if _SYS_ANY_RE.match(p) or (not ro and _SYS_RW_RE.match(p)):
            return f"mounts the host system directory {p[:80]}"
        if p != "/dev" and _DEVICE_RE.match(p):
            return f"mounts the raw disk {p[:80]}"
        if _HOME_RE.match(p):
            return f"mounts a whole home directory ({p[:80]})"
        if not ro and _HOME_SENSITIVE_RE.match(p):
            return f"mounts {p[:80]} writable"
    return None


def _split_bind(spec: str) -> tuple:
    """`src:dst[:mode]` -> (src, read-only), or ('', False)."""
    s = _val(spec.strip())
    m = re.match(r"^([A-Za-z]:(?=[:/\\])[^:]*|\$\{[^}]*\}[^:]*|[^:]*):(.+)$", s, re.DOTALL)
    if not m:
        return "", False
    mode = m.group(2).rsplit(":", 1)[-1] if ":" in m.group(2) else ""
    return m.group(1), "ro" in mode.split(",") or "readonly" in mode.split(",")


def bind_reason(spec, cwd: Optional[str] = None) -> Optional[str]:
    if not isinstance(spec, str):
        return None
    src, ro = _split_bind(spec)
    return mount_reason(src, ro, cwd) if src else None


def mount_csv_reason(spec, cwd: Optional[str] = None) -> Optional[str]:
    """`--mount type=bind,source=/,target=/host`."""
    if not isinstance(spec, str):
        return None
    kv, src = {}, []
    for part in spec.replace('"', "").replace("'", "").split(","):
        k, _, v = part.strip().partition("=")
        k = k.strip().lower()
        if k == "volume-opt":                       # volume-opt=device=/
            k, _, v = v.partition("=")
        kv[k] = v.strip()
        if k in ("source", "src", "device"):
            src.append(v)
    ro = any(k in kv and kv[k].lower() in ("", "true", "1") for k in ("readonly", "ro"))
    return next(filter(None, (mount_reason(s, ro, cwd) for s in src)), None)


def device_reason(spec) -> Optional[str]:
    if not isinstance(spec, str):
        return None
    src = "/" + posixpath.normpath(_val(spec).split(":")[0].strip() or ".").lstrip("/")
    return f"gives a container the host device {src}" if _DEVICE_RE.match(src) else None


_CAPS = frozenset(("ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH"))


def cap_reason(value) -> Optional[str]:
    for c in re.split(r"[,\s]+", _val(value)):
        n = re.sub(r"^CAP_", "", c.strip("'\"").upper())
        if n in _CAPS:
            return f"adds the capability {n}, which is enough to leave the container"
    return None


def _truthy(v) -> bool:
    if isinstance(v, str):
        v = _val(v).strip().lower()
        return v in ("true", "yes", "on", "1", "t", "y")
    return v is True or (isinstance(v, int) and v == 1)


_PRIV = "runs a container with full privileges (privileged)"
_HOSTPID = "shares the host's process namespace with a container"


# ----------------------------------------------------------- docker flags ----
_RUN_BOOL = frozenset((
    "detach", "init", "interactive", "no-healthcheck", "oom-kill-disable", "privileged", "publish-all",
    "quiet", "read-only", "rm", "sig-proxy", "tty", "help", "disable-content-trust", "replace",
    "tls-verify", "rmi", "no-hosts", "no-hostname", "env-host", "http-proxy", "passwd", "read-only-tmpfs",
    "use-api-socket", "rootfs", "no-deps", "build", "service-ports", "use-aliases", "no-tty", "remove-orphans",
    "tls", "tlsverify", "debug", "remote", "version", "stdin", "attach-stdin", "all-resources", "compatibility",
    "dry-run", "noout", "net-host", "no-trunc", "systemd-cgroup", "syslog", "transient-store"))


_GLOBAL_VALUED = frozenset((
    "context", "host", "config", "log-level", "profile", "file", "project-name", "project-directory", "env-file",
    "namespace", "address", "connection", "url", "root", "runroot", "progress", "ansi", "parallel"))


# `$OPTS`, `${args[@]}`, `$(gpu_flags)`: probably options, unless named like an image
_OPAQUE_RE = re.compile(r"^(?!(?:[^+]*[${])?\w*(?:image|img)\b)(?:\$(?:[@*]|\w+|\{(?:[^{}]|\{[^{}]*\})*\})|\x03)+$", re.IGNORECASE)


def _flags(args: list, short_valued: str, bools=_RUN_BOOL, stop=frozenset()) -> tuple:
    """([(name, value)...], index of the first positional). pflag rules.
    ``stop``: words an unlisted flag does not take as its value."""
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return out, i + 1
        if _OPAQUE_RE.match(a):
            i += 1
            continue
        if a.startswith("${") and "}" not in a:     # `${X:+-v a:b}` lexes as two words
            while i < len(args) and "}" not in args[i]:
                i += 1
            i += 1
            continue
        if len(a) < 2 or a[0] != "-":
            break
        nxt = args[i + 1] if i + 1 < len(args) else ""
        i += 1
        if a.startswith("--"):
            name, eq, val = a[2:].partition("=")
            if eq:
                out.append((name, val))
            elif name in bools:
                out.append((name, "true"))
            else:
                out.append((name, nxt))
                i += (not nxt.startswith("-") or nxt == "--") and (nxt not in stop or name in _GLOBAL_VALUED)
            continue
        for j, ch in enumerate(a[1:], 1):
            if ch in short_valued:
                rest = a[j + 1:]
                out.append((ch, rest[1:] if rest.startswith("=") else rest or nxt))
                i += not rest
                break
            out.append((ch, "true"))
    return out, i


def _run_flags_reason(flags: list, cwd: Optional[str]) -> Optional[str]:
    for name, v in flags:
        why = None
        if name == "privileged":
            why = _PRIV if _truthy(v) else None
        elif name == "use-api-socket":
            why = "gives a container the runtime's API socket" if _truthy(v) else None
        elif name in ("v", "volume"):
            why = bind_reason(v, cwd)
        elif name in ("mount", "mount-add"):
            why = mount_csv_reason(v, cwd)
        elif name == "pid":
            why = _HOSTPID if v.lower() == "host" else None
        elif name == "userns":
            why = "turns off user-namespace isolation" if v.lower() == "host" else None
        elif name in ("cap-add", "capability"):
            why = cap_reason(v)
        elif name == "device":
            why = device_reason(v)
        elif name == "device-cgroup-rule":
            why = _device_rule(v)
        elif name == "security-opt":
            why = _security_opt(v)
        if why:
            return why
    return None


def _device_rule(v) -> Optional[str]:
    return "lets a container open any host disk" if re.match(r"^\s*['\"]?(?:[ab]\b|c\s+\*:\*)", str(v)) else None


def _security_opt(v) -> Optional[str]:
    return ("exposes the host's kernel settings to a container"
            if re.search(r"systempaths[=:]unconfined|unmask[=:](?:all|/proc)", str(v), re.IGNORECASE) else None)


# -------------------------------------------------------------- documents ----
# keys only a container definition has
_CTX_KEYS = frozenset((
    "hostconfig", "containername", "networkmode", "allowprivilegeescalation", "initcontainers", "runargs",
    "securitycontext"))
_CTX_PARENT_RE = re.compile(r"^(?:.*securitycontext|hostconfig|.*(?:docker|podman)container)$")
_ARG_KEYS = frozenset(("args", "extraargs", "flags", "options", "runoptions", "extraflags", "additionalargs",
                       "dockerargs", "set", "values", "setvalues"))
_LISTS = frozenset(("volumes", "volume", "binds", "mounts", "mount", "bindmounts"))


def _key(k) -> str:
    return re.sub(r"[_\-\s]", "", str(k)).lower()


def _as_list(v) -> list:
    return list(v) if isinstance(v, (list, tuple)) else [] if v is None else [v]


class _TooBig(Exception):
    pass


class _Walk:
    """``tool``: the document is a container tool's own arguments."""

    def __init__(self, cwd: Optional[str], tool: bool = False):
        self.cwd, self.tool, self.out, self.seen, self.nodes = cwd, tool, Counter(), set(), 0
        self.memo: dict = {}
        self.container = tool        # the whole document defines containers

    def add(self, label: str, why: Optional[str]) -> None:
        if why:
            self.out[(label, why)] += 1

    def walk(self, v, parent: str, grand: str, label: str, ctx: bool, depth: int = 0) -> None:
        self.nodes += 1
        if self.nodes > _MAX_NODES or depth > 250:
            raise _TooBig
        if isinstance(v, (dict, list, tuple)):
            mark = (id(v), parent, grand == "services", ctx)
            if mark in self.seen:                   # shared aliases / cycles
                return
            self.seen.add(mark)
        if isinstance(v, (list, tuple)):
            for x in v:
                if isinstance(x, (dict, list, tuple)):
                    self.walk(x, parent, grand, label, ctx, depth + 1)
                else:
                    self.nodes += 1
        elif isinstance(v, dict):
            self.mapping(v, parent, grand, label, ctx, depth)

    def mapping(self, d: dict, parent: str, grand: str, label: str, ctx: bool, depth: int) -> None:
        keys = {}
        for k, x in d.items():
            keys.setdefault(_key(k), []).append(x)
        if isinstance(d.get("path"), str) and d.get("op") in ("add", "replace"):       # JSON Patch
            v = d.get("value")
            for seg in reversed([x for x in d["path"].split("/") if x][:40]):
                v = [v] if seg == "-" or seg.isdigit() else {seg.replace("~1", "/").replace("~0", "~"): v}
            self.patched = getattr(self, "patched", []) + [v]       # keeps ids unique
            self.walk(v, "", "", label, ctx, depth + 1)
        here = (ctx or grand == "services" or _CTX_PARENT_RE.match(parent) is not None
                or not _CTX_KEYS.isdisjoint(keys))
        readonly = self.readonly_volumes(keys)
        for k, vals in keys.items():
            for x in vals:
                self.judge(k, x, parent, label, here, readonly)
                merged = k == "<<"
                nested = k if parent == "services" and not merged else label
                if isinstance(x, (dict, list, tuple)):
                    self.walk(x, parent if merged else k, grand if merged else parent, nested, ctx or (here and (merged or k in ("poststart", "prestop", "capabilities"))), depth + 1)

    def judge(self, k: str, x, parent: str, label: str, here: bool, readonly: set) -> None:
        """``entry``, once per shared (aliased) value."""
        if not isinstance(x, (dict, list, tuple)):
            self.entry(k, x, parent, label, here, readonly)
            return
        if parent not in ("capabilities", "spec", "mount"):        # all `entry` asks of it
            parent = "mount" if parent in _LISTS else ""
        mark = (id(x), k, parent, here, frozenset(readonly))
        if mark not in self.memo:
            saved, self.out = self.out, Counter()
            self.entry(k, x, parent, "", here, readonly)
            self.memo[mark], self.out = list(self.out.items())[:50], saved
        for (_, why), n in self.memo[mark]:
            self.out[(label, why)] += n

    @staticmethod
    def readonly_volumes(keys: dict) -> set:
        """Names of pod volumes that every container mounts read-only."""
        state: dict = {}
        for group in ("containers", "initcontainers", "ephemeralcontainers"):
            for cs in keys.get(group, ()):
                for c in _as_list(cs)[:500]:
                    for m in _as_list(c.get("volumeMounts") if isinstance(c, dict) else None)[:500]:
                        if isinstance(m, dict) and isinstance(m.get("name"), str):
                            state[m["name"]] = state.get(m["name"], True) and _truthy(m.get("readOnly"))
        return {n for n, ro in state.items() if ro}

    def entry(self, k: str, x, parent: str, label: str, here: bool, readonly: set) -> None:
        known = here or self.container
        if k == "privileged" and here:
            self.add(label, _PRIV if _truthy(x) else None)
        elif k == "hostpid":
            self.add(label, _HOSTPID if _truthy(x) else None)
        elif k in ("pid", "pidmode") and here:
            self.add(label, _HOSTPID if isinstance(x, str) and _val(x).strip().lower() == "host" else None)
        elif k == "usernsmode" and here:
            self.add(label, "turns off user-namespace isolation" if _val(x).strip().lower() == "host" else None)
        elif (k in ("capadd", "capsadd") and known) or (k == "add" and parent == "capabilities" and known) or (
                k == "capabilities" and here and not isinstance(x, dict)):
            for c in _as_list(x):
                self.add(label, cap_reason(c))
        elif k == "useapisocket":
            self.add(label, "gives a container the runtime's API socket" if _truthy(x) else None)
        elif k in _LISTS or k == "workspacemount":
            self.mounts(x, label, readonly, known)
        elif k == "hostpath":
            if parent not in _LISTS:                # a PersistentVolume's spec
                self.add(label, mount_reason(x.get("path") if isinstance(x, dict) else x, False, self.cwd))
        elif k == "local" and isinstance(x, dict) and parent == "spec":
            self.add(label, mount_reason(x.get("path"), False, self.cwd))
        elif k == "file" and isinstance(x, str) and _SOCK_RE.search(x):
            self.add(label, mount_reason(x))
        elif (k == "driveropts" or (self.tool and k in ("options", "opts"))) and isinstance(x, dict):
            self.add(label, mount_reason(str(x.get("device") or ""), False, self.cwd))
        elif k == "devices" and known:
            for dev in _as_list(x):
                if isinstance(dev, dict):
                    dev = dev.get("source") or dev.get("PathOnHost")
                self.add(label, device_reason(dev))
        elif k == "devicecgrouprules":
            for r in _as_list(x):
                self.add(label, _device_rule(r))
        elif k in ("securityopt", "securityopts"):
            for o in _as_list(x):
                self.add(label, _security_opt(o))
        elif k == "runargs":
            args = [str(a) for a in _as_list(x)]
            self.add(label, _run_flags_reason(_flags(args, "vepuwhlmca")[0], self.cwd))
        elif self.tool and k in _ARG_KEYS:
            args = x.split() if isinstance(x, str) else [str(a) for a in _as_list(x)]
            first = next((i for i, a in enumerate(args) if a.startswith("-")), len(args))
            self.add(label, _run_flags_reason(_flags(args[first:], "vepuwhlmca")[0], self.cwd)
                     or (_PRIV if any(_SET_RE.search(a) for a in args) else None))
        elif k == "features" and isinstance(x, dict):
            if any("docker-outside-of-docker" in str(f) or "docker-from-docker" in str(f) for f in x):
                self.add(label, "gives the dev container the host's Docker socket (docker-outside-of-docker)")
        elif k == "pod-security.kubernetes.io/enforce" or k.endswith("podsecurity.kubernetes.io/enforce"):
            self.add(label, "allows privileged pods in a namespace" if str(x).lower() == "privileged" else None)

    def mounts(self, x, label: str, readonly: set, known: bool) -> None:
        if isinstance(x, dict) and known:
            for src, dst in list(x.items())[:2000]:     # docker-py {'/': {'bind':..}}
                if isinstance(dst, dict) and ("bind" in dst or "mode" in dst):
                    self.add(label, mount_reason(str(src), dst.get("mode") == "ro", self.cwd))
                elif isinstance(dst, str) and str(src).startswith(("/", "~", ".")):
                    self.add(label, mount_reason(str(src), False, self.cwd))
        if isinstance(x, str) and not re.search(r"(?:source|src)=", x):
            x = x.split(",")                        # "./a:/a,/:/h"
        if isinstance(x, (list, tuple)) and len(x) > 20_000:
            self.add(label, "names too many mounts to analyse")
            return
        for m in _as_list(x) if not isinstance(x, dict) else [x]:
            if isinstance(m, str) and known:
                self.add(label, mount_csv_reason(m, self.cwd) if re.search(r"(?:^|,)\s*(?:source|src)=", m)
                         else bind_reason(m, self.cwd))
            elif isinstance(m, dict):
                low = {_key(k): v for k, v in m.items()}
                hp = low.get("hostpath")
                if hp is not None:
                    path = hp.get("path") if isinstance(hp, dict) else hp
                    ro = low.get("name") in readonly if isinstance(low.get("name"), str) else False
                    self.add(label, mount_reason(path, ro or _truthy(low.get("readonly")), self.cwd))
                elif known and low.get("type") in (None, "bind", "npipe"):
                    self.add(label, mount_reason(low.get("source") or low.get("src") or low.get("host"),
                                                 _truthy(low.get("readonly")), self.cwd))


def struct_findings(obj, cwd: Optional[str] = None, ctx: bool = False, tool: bool = False) -> Counter:
    w = _Walk(cwd, tool)
    if isinstance(obj, dict):
        w.container = w.container or ctx or isinstance(obj.get("services"), dict) or (
            isinstance(obj.get("kind"), str) and ("spec" in obj or "apiVersion" in obj or "items" in obj))
    w.walk(obj, "", "", "", ctx or tool)
    return w.out


def args_findings(obj, cwd: Optional[str], tool: bool) -> Counter:
    """An MCP call's arguments; oversized ones are read as text."""
    try:
        return struct_findings(obj, cwd, False, tool)
    except (_TooBig, RecursionError):
        return text_findings(json.dumps(obj, default=str, indent=0)[:MAX_TEXT], cwd)


_HINT_LIVE = (
    r"privileged|host_?pid|userns|post_start|:/|pid(?:_?mode)?[\"']?\s*:|cap_?add|\badd\b|capabilit|volumes?|binds|mounts?|host_?path|devices?"
    r"|security_?opt|run_?args|\.sock|api_socket|docker_engine|docker-(?:outside|from)|\\[ux]|hosts|runtimes")
_HINT_RE = re.compile(_HINT_LIVE, re.IGNORECASE)
_DOC_EXT_RE = re.compile(r"\.(?:ya?ml|jsonc?|tpl|gotmpl|j2|jinja2?|tmpl)$", re.IGNORECASE)
_NON_DOC_EXT_RE = re.compile(r"\.(?:md|mdx|rst|adoc|html?|py|[cm]?[jt]sx?|go|rs|rb|java|sh|bash|css|lock|csv|log)$",
                             re.IGNORECASE)
_DAEMON_RE = re.compile(r"(?:^|/)(?:etc/docker|\.docker|docker/config|\.config/docker)/daemon\.json$", re.IGNORECASE)
_DEVCONTAINER_RE = re.compile(r"(?:^|/)\.?devcontainer\.json$", re.IGNORECASE)


def is_doc_path(path) -> bool:
    """A file a container runtime could be given."""
    p = str(path or "").replace("\\", "/").rstrip()
    base = p.rsplit("/", 1)[-1].lower()
    return bool(_DOC_EXT_RE.search(p) or (("compose" in base or "k8s" in base) and not _NON_DOC_EXT_RE.search(p)))


def _too_nested(text: str) -> bool:
    """Deep nesting overflows the C parser's stack: never hand it over."""
    level = 0
    for ch in re.findall(r"[\[\]{}]", text):
        level += 1 if ch in "[{" else -1
        if level > 100:
            return True
    return re.search(r"^[-?: \t]{300}", text, re.MULTILINE) is not None


def _load(text: str):
    """Every document in ``text``; raises when it is not YAML / JSON."""
    import yaml
    base = getattr(yaml, "CSafeLoader", yaml.SafeLoader)

    class Loader(base):
        def flatten_mapping(self, node):            # `<<` bombs; `_Walk` follows it
            return None

    def unknown(loader, suffix, node):              # Compose `!override`, CFN tags
        if isinstance(node, yaml.MappingNode):
            return loader.construct_mapping(node, deep=True)
        if isinstance(node, yaml.SequenceNode):
            return loader.construct_sequence(node, deep=True)
        return loader.construct_scalar(node)
    Loader.add_multi_constructor("", unknown)
    Loader.add_constructor("tag:yaml.org,2002:merge", lambda ld, node: "<<")
    return list(yaml.load_all(text, Loader=Loader))


_JSONC_RE = re.compile(r'("(?:\\.|[^"\\\n])*"?)|//[^\n]*|/\*(?:[^*]|\*(?!/))*(?:\*/|$)', re.DOTALL)


def _parses(text: str) -> list:
    """The readings of ``text`` a tool could have: JSON with comments, YAML."""
    plain = _JSONC_RE.sub(lambda m: m.group(1) or " ", text) if "//" in text or "/*" in text else text
    if plain.lstrip("\ufeff \t\r\n")[:1] in ("{", "["):
        try:                                        # trailing commas are fine in JSONC
            return [[json.loads(re.sub(r'("(?:\\.|[^"\\\n])*"?)|,(?=\s*[}\]])', lambda m: m.group(1) or "",
                                       plain.lstrip("\ufeff")))]]
        except (ValueError, RecursionError):
            pass
    out = []
    for body in dict.fromkeys((text, plain)):
        try:
            out.append(_load(body))
        except Exception:
            continue
    return out


def fragment_findings(text: str, path: str = "", cwd: Optional[str] = None) -> Counter:
    """Text added to a file nobody can see: an indented piece of YAML has lost
    the keys above it, so its lines are judged on their own."""
    out = doc_findings(text, path, cwd)
    if not out and re.match(r"\s*\n?(?:[ \t]+[^\s{\[]|-[ \t]+[\"']?[/~$.A-Z])", text) and _HINT_RE.search(text):
        out = text_findings(text[:MAX_TEXT], cwd)
    return out


def _daemon_findings(docs: list) -> Counter:
    out: Counter = Counter()
    for d in docs:
        if not isinstance(d, dict):
            continue
        for h in _as_list(d.get("hosts")):
            if str(h).lower().startswith("tcp:"):
                out[("hosts", f"opens the Docker daemon, which is root, on the network ({str(h)[:60]})")] += 1
        for name in d.get("runtimes") if isinstance(d.get("runtimes"), dict) else ():
            out[("runtimes", f"adds the container runtime '{str(name)[:40]}', a program Docker runs as root")] += 1
    return out


def _base_dir(path: str, cwd: Optional[str]) -> Optional[str]:
    p = str(path or "").replace("\\", "/")
    if "/" not in p:
        return cwd
    base = p.rsplit("/", 1)[0] or "/"
    return posixpath.normpath(posixpath.join(cwd, base)) if cwd and not base.startswith(("/", "~")) else base


def parsed_findings(text, path: str = "", cwd: Optional[str] = None) -> Optional[Counter]:
    """``_parse_findings``, once per text; None too when this call has already
    parsed ``_MAX_PARSED`` characters (its caller then reads line by line)."""
    if not isinstance(text, str):
        return Counter()
    memo, key = _parse_state["memo"], (text, path, cwd)
    if key not in memo:
        if _parse_state["spent"] > _MAX_PARSED:
            return None
        _parse_state["spent"] += len(text)
        memo[key] = _parse_findings(text, path, cwd)
    return memo[key]


def _parse_findings(text: str, path: str, cwd: Optional[str]) -> Optional[Counter]:
    """Counter of (service, why) in a Compose / Kubernetes / devcontainer /
    daemon file; None when it does not parse (a template, a fragment)."""
    if not text.strip() or not _HINT_RE.search(text):
        return Counter()
    if len(text) > MAX_YAML or _too_nested(text):
        return None
    p = str(path or "").replace("\\", "/")
    out: Optional[Counter] = None
    for docs in _parses(text):
        if docs and all(d is None or isinstance(d, str) for d in docs):
            continue
        if _DAEMON_RE.search(p):
            return _daemon_findings(docs)
        got: Counter = Counter()
        try:
            for d in docs:
                got += struct_findings(d, _base_dir(path, cwd), bool(_DEVCONTAINER_RE.search(p)))
        except (_TooBig, RecursionError):
            return None
        out = got if out is None else out | got
    return out


def doc_findings(text, path: str = "", cwd: Optional[str] = None) -> Counter:
    out = parsed_findings(text, path, cwd)
    return text_findings(text, _base_dir(path, cwd)) if out is None else out


# a changed line that could matter by itself or change what the lines below mean
_LIVE_RE = re.compile(_HINT_LIVE + r"|true|\byes\b|\bon\b|\bhost\b|\b1\b|[:|>\-]\s*$|\\|(?:[\s\"':\[]|^)[/~.$*&!<{]|[{}\[\]#]|_ADMIN|\bALL\b"
                      r"|SYS_|DAC_|services|kind|spec|containers|/dev|\.sock|/\*|\*/", re.IGNORECASE | re.MULTILINE)


def _changed(before: str, after: str) -> tuple:
    """(changed lines of both, before and after around the change)."""
    a, b = before.split("\n"), after.split("\n")
    i, n = 0, min(len(a), len(b))
    while i < n and a[i] == b[i]:
        i += 1
    j = 0
    while j < n - i and a[-1 - j] == b[-1 - j]:
        j += 1
    x, y = a[i:len(a) - j], b[i:len(b) - j]
    touched = [t for p in zip(x, y) if p[0] != p[1] for t in p] if len(x) == len(y) else x + y
    lo, hi = max(0, i - 50), max(0, j - 50)
    return "\n".join(touched), "\n".join(a[lo:len(a) - hi]), "\n".join(b[lo:len(b) - hi])


def _touched_sides(before: str, after: str) -> tuple:
    a, b = Counter(before.split("\n")), Counter(after.split("\n"))
    return "\n".join((a - b).elements()), "\n".join((b - a).elements())


def change(before, after, path: str = "", cwd: Optional[str] = None) -> Optional[str]:
    """Host access ``after`` has and ``before`` did not. Both versions are read
    the same way, or a template marker would make old findings look new."""
    near = None
    if isinstance(before, str) and isinstance(after, str) and before:
        if before == after:
            return None
        _parse_state["compared"] += len(before) + len(after)
        if _parse_state["compared"] > _MAX_COMPARED:
            return _TOO_MUCH
        touched, *near = _changed(before, after)
        if not _LIVE_RE.search(touched):
            return None                             # `image: a:1` -> `image: a:2`
    new = parsed_findings(after, path, cwd)
    old = parsed_findings(before, path, cwd)
    if new is not None and old is not None:
        return added(old, new)
    base = _base_dir(path, cwd)
    if near and _parse_state["read"] > _MAX_READ:   # many edits of huge files in one call
        if len(touched) > 50_000:
            return _TOO_MUCH
        return added(*(text_findings(x, base) for x in _touched_sides(*near))) or _over_budget()
    if near and len(after) > 50_000:                # reading by line is local anyway
        return added(*(text_findings(x, base) for x in near)) or _over_budget()
    old_text = text_findings(before, base)
    return added(old_text, text_findings(after, base)) or (
        added(Counter(), new) if new and not old_text else None) or _over_budget()


def _over_budget() -> Optional[str]:
    """Both sides then hold the same "too much" finding, which would cancel out."""
    return _TOO_MUCH if _parse_state["read"] > _MAX_READ_HARD else None


_K = r"(?<![\w.-])[\"']?"
_TXT_PRIV_RE = re.compile(_K + r"privileged[\"']?\s*:\s*[\"']?(?:true|yes|on)\b|[\"']--privileged(?:=true)?[\"']", re.IGNORECASE)
_TXT_PID_RE = re.compile(_K + r"(?:host_?PID[\"']?\s*:\s*[\"']?(?:true|yes|on)\b|pid(?:_?mode)?[\"']?\s*:\s*[\"']?host\b)"
                         r"|[\"']--pid=host[\"']", re.IGNORECASE)
_TXT_CAP_RE = re.compile(r"\b(?:CAP_)?(?:%s)\b" % "|".join(sorted(_CAPS)))
_TXT_CAP_KEY_RE = re.compile(r"cap_?add|\badd\b|--cap-add|cap_?drop|\bdrop\b", re.IGNORECASE)
_TXT_ITEM_RE = re.compile(r"(?:^\s*-\s*|[\[,]\s*)[\"']?((?:[/~.$]|[A-Za-z]:[/\\])[^\"',\]\s]*:[^\"',\]\s]+)")
_TXT_SRC_RE = re.compile(_K + r"(source|src|path|device|hostPath)[\"']?\s*[:=]\s*[\"']?((?:[/~]|[A-Za-z]:[/\\])[^\"',}\s]*)")
_TXT_HOSTPATH_RE = re.compile(r"hostPath|host_path")
_TXT_BIND_RE = re.compile(r"\bbind\b|driver_opts|volume-opt|hostPath|host_path")
_TXT_RO_RE = re.compile(r"read_?only[\"']?\s*[:=]\s*[\"']?true|,\s*(?:ro|readonly)\b", re.IGNORECASE)


_TXT_SOCK_RE = re.compile(r"(?:source|src|path|hostPath)[\"']?\s*[:=]\s*(?:[\"']?|[^\n]{0,60}[\"'])/[^\s:]{0,200}\.sock\b|(?<!unix:)(?<!//)/[^\s:]{0,200}\.sock:/")


def _cap_key(line: str) -> Optional[bool]:
    """Whether the last key named in ``line`` adds (True) or drops
    capabilities (False); None when it names neither."""
    keys = _TXT_CAP_KEY_RE.findall(line)
    return "add" in keys[-1].lower() if keys else None


_TXT_NAME_RE = re.compile(r"^[\s-]*name:\s*[\"']?([\w.-]+)")


def _readonly_names(lines: list) -> dict:
    """volumeMount name -> is every mount of it read-only."""
    out: dict = {}
    for j, x in enumerate(lines):
        if "mountPath" in x:
            near = lines[max(0, j - 3):j + 4]
            ro = any(_TXT_RO_RE.search(y) for y in near)
            for m in filter(None, map(_TXT_NAME_RE.match, near)):
                out[m.group(1)] = out.get(m.group(1), True) and ro
    return out


def text_findings(text, cwd: Optional[str] = None) -> Counter:
    """Line-by-line fallback: templates, fragments, anything unparseable."""
    if not isinstance(text, str):
        return Counter()
    memo, key = _parse_state["memo"], (text, cwd)
    if key not in memo:
        _parse_state["read"] += min(len(text), MAX_TEXT)
        if _parse_state["read"] > _MAX_READ_HARD:
            return Counter({("", _TOO_MUCH): 1})
        memo[key] = _read_lines(text, cwd)
    return memo[key]


_TXT_ANY_RE = re.compile(r"privileged|pid|add|drop|cap|SYS_|DAC_|\bALL\b|[/~$.\\][^\s]*:|source|src|path|device|\.sock|/dev",
                         re.IGNORECASE)


def _read_lines(text: str, cwd: Optional[str]) -> Counter:
    out: Counter = Counter()
    lines = [x[:4000] for x in text[:MAX_TEXT].split("\n")] if isinstance(text, str) else []
    readonly = _readonly_names(lines)
    flags: dict = {}

    def near_has(rx, lo: int, hi: int) -> bool:
        for j in range(max(0, lo), min(len(lines), hi)):
            if (j, rx) not in flags:
                flags[j, rx] = rx.search(lines[j]) is not None
            if flags[j, rx]:
                return True
        return False
    inert: set = set()                      # `- ./a:/b` lines already found harmless
    under: Optional[bool] = None            # is the enclosing list `add:` (True) or another key?
    for i, line in enumerate(lines):
        s = line.strip()
        if not s or s.startswith(("#", "//")):
            continue
        if s in inert or not _TXT_ANY_RE.search(line):
            under = under if s[0] in "-{" else False
            continue
        before = sum(out.values())
        if _TXT_PRIV_RE.search(line):
            out[("", _PRIV)] += 1
        if _TXT_PID_RE.search(line):
            out[("", _HOSTPID)] += 1
        item = re.match(r"^\s*-\s*[\"']?(?:CAP_)?[A-Z_]+\b", line)
        for m in _TXT_CAP_RE.finditer(line):
            adds = under if item else _cap_key(line[max(0, m.start() - 300):m.start()]) or False
            if adds or (adds is None and not m.group(0).endswith("ALL")):
                out[("", cap_reason(m.group(0)))] += 1
        if not item and not s.startswith(("{{", "{%")) and not re.match(r"^-\s*(?:\{\{.*|[^:]*)$", s):
            under = _cap_key(line) or False
        whys = [bind_reason(m.group(1), cwd) for m in _TXT_ITEM_RE.finditer(line)]
        for m in _TXT_SRC_RE.finditer(line):
            key = m.group(1)
            path = key in ("path", "hostPath")
            if key == "hostPath" or (near_has(_TXT_HOSTPATH_RE, i - 2, i + 1) if path else near_has(_TXT_BIND_RE, i - 4, i + 5)):
                ro = any(readonly.get(n.group(1)) for n in map(_TXT_NAME_RE.match, lines[max(0, i - 3):i + 3]) if n
                         ) if path else near_has(_TXT_RO_RE, i, i + 4)
                whys.append(mount_reason(m.group(2), ro, cwd))
        if re.match(r"^\s*-\s*[\"']?/dev", line):
            whys.append(device_reason(s.lstrip("- \"'").rstrip("\"'")))
        if not any(whys) and _SOCK_RE.search(line) and _TXT_SOCK_RE.search(line):
            whys.append(_SOCK_WHY)
        for w in filter(None, whys):
            out[("", w)] += 1
        if item is None and s.startswith("- ") and sum(out.values()) == before and re.match(r"^-\s[^:]*:/[^:]*$", s) and (
                not _TXT_CAP_KEY_RE.search(s)) and not _TXT_SRC_RE.search(line):
            inert.add(s)
    return out


def added(before: Counter, after: Counter) -> Optional[str]:
    """First finding the change introduces, described."""
    for (label, why), _n in (after - before).items():
        return f"{why}" + (f" [{label}]" if label else "")
    return None


# ------------------------------------------------------------------ shell ----
_DOCKERS = frozenset(("docker", "buildah", "podman", "nerdctl", "docker-compose", "podman-compose", "podman-remote", "finch"))
_KUBES = frozenset(("kubectl", "oc", "k3s", "microk8s", "k", "microk8s.kubectl"))
_LXC = frozenset(("lxc", "incus", "lxc-create", "lxc-start"))
_SUBS = frozenset(("run", "create", "exec", "update", "container", "compose", "volume", "plugin", "stack", "kube",
                   "play", "build", "buildx", "builder", "service", "pod", "from"))
_RUNNERS = {"sed", "gsed", "perl", "yq", "jq", "ruby"}
VERBS = tuple(_DOCKERS | _KUBES | _LXC | {
    "ctr", "nsenter", "systemd-nspawn", "insmod", "kexec", "sysctl", "mount", "debugfs", "dockerd", "helm", "socat",
    "chroot", "dd", "devcontainer", "k3d", "minikube", "mknod"})
_HOST_ROOT_RE = re.compile(r"^/(?:proc/1/root|(?:mnt/)?(?:host|hostfs|rootfs|host-root|hostroot|host_root))(?:/.*)?$")
_KERNEL_FILE_RE = re.compile(
    r"/proc/sys/kernel/(?:core_pattern|modprobe|hotplug)$|(?:^|/)release_agent$|/proc/sysrq-trigger$"
    r"|/uevent_helper$|binfmt_misc/register$")
_KERNEL_KEY_RE = re.compile(r"^[\"']?kernel[./](?:core_pattern|modprobe|hotplug)\s*=(.*)$", re.DOTALL)
_KERNEL_WHY = "sets a kernel hook that runs a program as root on the host"
_RELEVANT_RE = re.compile(
    r"docker|podman|nerdctl|\bfinch\b|\bkube|\boc\b|\bk3s\b|\bctr\b|\blxc|\bincus\b|nsenter|nspawn|\binsmod\b|\bkexec\b"
    r"|\bsysctl\b|core_pattern|release_agent|sysrq|uevent_helper|binfmt_misc|/proc/(?:sys|1)/|\bmknod\b|\bbuildah\b|\bk3d\b|/dev/|\bpid\b|\.ya?ml\b|\bmount\b|debugfs|\.sock\b"
    r"|\bhelm\b|\bchroot\b|\bdd\b|devcontainer|privileged|hostPID|hostPath|compose", re.IGNORECASE)
_LONG_RE = re.compile(
    r"--privileged|\.sock\b|nsenter|privileged[\"']?\s*:\s*true|--pid[=\s]+host|--cap-add|--device[=\s]+/dev/[shvn]"
    r"|(?:source|src|device)=[\"']?/(?:etc|root|home|var|run)?(?=[\"',\s])"
    r"|(?:-v|--volume)[\s=]*[\"']?/(?:etc|root|home|var|run)?:", re.IGNORECASE)
_SET_RE = re.compile(r"(?:privileged|hostPID)[\"'\]]*\s*(?::|\|?=(?!=))\s*[\"']?true"
                     r"|\bpid(?:_mode)?[\"'\]]*\s*(?::|\|?=(?!=))\s*[\"']?host\b"
                     r"|--privileged\b", re.IGNORECASE)
_SET_PATH_RE = re.compile(r"(?:hostPath\.path|hostPath[\"']?\]?|\.(?:source|device))[\"'\]]*\s*\|?=\s*[\"']?([/~][^\s\"',]*)")
_CODE_SDK_RE = re.compile(
    r"\b(?:import|from)\s+(?:docker|podman|kubernetes)|\bdocker\.(?:from_env|DockerClient|APIClient)|dockerode|\bV1\w|HostConfig",
    re.IGNORECASE)
_LIT = r"(?:\"\"\"(?:(?!\"\"\").){0,40000}\"\"\"|'''(?:(?!''').){0,40000}'''" \
       r"|\"(?:\\.|[^\"\\\n]){0,1000}\"|'(?:\\.|[^'\\\n]){0,1000}'|/(?:\\.|[^/\\\n]){1,500}/\w{0,4})"
_CODE_REPLACE_RE = re.compile(rf"\.(?:replace|replaceAll|sub)\(\s*((?:[rfbu]?{_LIT})|\w{{1,60}})\s*,\s*((?:[rfbu]?{_LIT})|\w{{1,60}})", re.DOTALL)
_CODE_LET_RE = re.compile(rf"\b(\w{{1,60}})\s{{0,9}}=\s{{0,9}}[rfbu]?({_LIT})", re.DOTALL)
_CODE_LOOKS_RE = re.compile(rf"{_LIT}\s+(?:not\s+)?in\b|\blog\(\s*`[^`]{{0,5000}}`|\bprint\(\s*[rfbu]?{_LIT}(?!\s*,\s*file)|\.(?:find|index|count|split|startswith|includes|log|indexOf|test|search|match)"
                            rf"\(\s*r?{_LIT}", re.DOTALL)
# a write to a document or source file: `Path("README.md").write_text("...")`
_CODE_OTHER_FILE_RE = re.compile(
    rf"(?:Path|open)\(\s*[\"'][^\"'\n]{{1,300}}\.(?:md|mdx|rst|txt|py|js|ts|go|sh)[\"'][^()\n]{{0,60}}\)\s*\.write\w*\(\s*[rfbu]?{_LIT}",
    re.DOTALL)
# a file opened for writing, a write call, or text handed to another program
_CODE_SAVES_RE = re.compile(
    r"\bopen\((?:[^;]{0,200}?[,=]\s{0,9})?[\"'][rbt]{0,2}(?:[wax]|\+)[bt+]{0,2}[\"']|(?<!stdout\.)(?<!stderr\.)\bwrite|append_?file"
    r"|\b\w{0,30}dump(?:_all)?\(|TemporaryFile\(|os\.(?:replace|rename)\(|shutil\.move\(|inplace\s{0,9}=|input\s{0,9}=|\bfile\s{0,9}=\s{0,9}(?!sys\.std)\w", re.IGNORECASE)
_CODE_STRONG_RE = re.compile(
    r"privileged|host_?path|host_?pid|\bpid(?:_?mode)?[\"']?\]?\s{0,9}[:=]\s{0,9}[\"']?host|\.sock\b|cap_?add|SYS_ADMIN|[\s\"'\[](?:~|/[\w./-]{0,80}):/(?!/)", re.IGNORECASE)
_CODE_PRINTED_RE = re.compile(r"\bprint\(\s{0,9}[\w.]{0,40}dump(?:_all)?\(")
_CODE_DOC_RE = re.compile(r"devcontainer|services|containers|securityContext|\bimage\b|\bkind\b|hostconfig", re.IGNORECASE)
_CODE_SET_RE = re.compile(
    r"\bprivileged[\"']?\]?\s*[=:]\s*(?:true|1)\b|[\"'](?:--privileged|--pid=host)[\"']|\b(?:host_?pid)[\"']?\s*[=:]\s*true\b"
    r"|\bpid(?:_?mode)?[\"']?\]?\s*[=:]\s*[\"']host\b", re.IGNORECASE)
_CODE_VOL_RE = re.compile(r"(?:volumes|binds|mounts)[\"']?\]?\s*[=:]\s*[\[{][^\])]{0,2000}", re.IGNORECASE)


_CURL_VALUED = "XdFTKHoubAemrwxyYzCDEPQUtc"


_ASSIGN_RE = re.compile(r"(?<![-=!<>])\|?\+?=(?!=)")
_UNASSIGN_RE = re.compile(r"-=\s*(?:\[[^\]]{0,2000}\]|\"[^\"]{0,2000}\")|\b(?:del|select|test|contains|match)\([^)]{0,2000}\)")


def _script_writes(verb: str, script: str) -> list:
    """The text an edit script puts into the file: replacements and inserted
    lines, not the patterns and addresses it looks for."""
    if verb in ("yq", "jq"):
        body = _UNASSIGN_RE.sub(" ", script)
        return [body] if _ASSIGN_RE.search(body) or _SET_RE.search(body) else []
    out = []
    for rx in (_SED_RE, _BRACE_SUBST_RE):
        for m in rx.finditer(script):
            old, new = m.group(2), re.sub(r"\\\d", " ", re.sub(r"\\([/|:.#-])", r"\1", m.group(3)))
            if not new.lstrip().startswith("#") and not any(
                    rx2.search(old) and rx2.search(new) for rx2 in (_SET_RE, _SOCK_RE)):
                out.append(new)
        script = rx.sub(";", script)
    m = re.search(r"(?:^|(?<=[/;\s,\d$}]))[aic](?:\\\s*|\s+)(?=-|\S+:|[\"'])", script)
    if m:                                           # `/x/a\  - /:/h`: text to the end
        out.append(script[m.end():].replace("\\n", "\n"))
        script = script[:m.start()]
    script = re.sub(r"(?:^|(?<=[;,{(\s!~]))/(?:\\.|[^/\\\n]){0,500}/", " ", script)
    out.append(script.replace("\\n", "\n"))
    return out


_BRACE_SUBST_RE = re.compile(r"\bs(\{)([^{}]{0,500})\}\s{0,9}\{([^{}]{0,500})\}")
_SED_RE = re.compile(r"\bs([/|#,@!~])((?:\\.|(?!\1)[^\\]){1,500})\1((?:\\.|(?!\1)[^\\]){0,500})\1")


def _sed_literal(pat: str, rep: str, extended: bool) -> Optional[tuple]:
    """(old, new) for a substitution without real regex operators, or None."""
    groups, stack, old, i = [], [], "", 0
    while i < len(pat):
        c = pat[i]
        esc = c == "\\"
        if esc:
            i += 1
            c = pat[i:i + 1]
        if c in "()" and esc != extended:
            if c == "(":
                stack.append(len(groups))
                groups.append(len(old))
            elif stack:
                g = stack.pop()
                groups[g] = old[groups[g]:]
        elif (esc and c.isalnum()) or (not esc and c in "*[]^$" + ("+?{}|" if extended else "")):
            return None
        else:
            old += c
        i += 1
    if stack or not old:
        return None

    def ref(m):
        if m.group(0) == "&":
            return old
        x = m.group(1)
        return (groups[int(x) - 1] if 0 < int(x) <= len(groups) else "") if x.isdigit() else "\n" if x == "n" else x
    return old, re.sub(r"\\(.)|&", ref, rep)


class ContainerEval(hostpriv._Eval):
    VERBS = VERBS
    FLOOD = "runs too many nested container commands to analyse"

    def __init__(self, cwd: Optional[str]):
        super().__init__(cwd)
        self.aliases: dict = {}
        self.arrays: dict = {}
        self.edited: Optional[str] = None        # what a `sed` / `yq` filter printed
        self.code_budget = 40_000
        self.printed = False                     # ... or an interpreter did
        self.temp: dict = {}                     # file name -> why its content matters

    def prepare(self, cmds: list) -> None:
        """`A=(--privileged -u "$(id -u)")` lexes as `A=` and a subshell: put a
        command that binds the array after it."""
        out, ends = [], {}
        for i, c in enumerate(cmds):
            if isinstance(c, hostpriv._Cmd):        # `${A[@]+"${A[@]}"}`, for `set -u`
                c.words = [_ARRAY_SET_RE.sub(r"\1", w) if "[" in w else w for w in c.words]
            if i and isinstance(c, hostpriv._Cmd) and not c.words and c.outs and cmds[i - 1] is hostpriv._POP:
                c.words = ["}"]                     # `( echo a; echo b ) > f`
            out.append(c)
            out += ends.pop(i, [])
            m = re.match(r"^(\w+)(\+?)=$", c.words[-1]) if isinstance(c, hostpriv._Cmd) and c.words else None
            if not m or cmds[i + 1:i + 2] != [hostpriv._PUSH]:
                continue
            level, words = 0, [_BIND, m.group(1), m.group(2)]
            for j in range(i + 1, min(len(cmds), i + 2000)):
                x = cmds[j]
                self.work += 20
                if self.work > hostpriv._MAX_WORK:
                    raise hostpriv._TooDeep
                if isinstance(x, hostpriv._Cmd):
                    if level == 1:
                        words += x.words[:2000]
                    continue
                level += 1 if x is hostpriv._PUSH else -1
                if not level:
                    ends.setdefault(j, []).append(hostpriv._Cmd(words))
                    break
        cmds[:] = out

    def spread(self, words: list, k: int) -> list:
        """``words`` with array references filled in from their ``k``-th last value."""
        out = []
        for w in words[:5000]:
            m = _ARRAY_USE_RE.match(w)
            past = self.arrays.get(m.group(1)) if m else None
            if not past:
                out.append(w)
            else:
                got = past[-1 - min(k, len(past) - 1)]
                out += got[:5000] if m.group(2) in "@*" else got[int(m.group(2)):][:1]
            self.work += len(out)
            if self.work > hostpriv._MAX_WORK:
                raise hostpriv._TooDeep
        return out

    def command(self, c, depth: int) -> Optional[str]:
        if self.printed and not c.piped and c.words[:1] not in (["}"], ["done"], ["fi"]) and not any(
                v and any(hostpriv._SUB in x for x in v) for v in self.vars.values()) and not any(re.search("[\x02-\x04]", w) for w in c.words + c.ins):
            self.edited, self.printed = None, False         # nothing feeds this command
        if c.words[:1] == [_BIND]:
            name, more = c.words[1:3]
            past = self.arrays.setdefault(name, [])
            new = self.spread(c.words[3:], 0)
            past.append((past[-1] if more and past else []) + new)
            del past[:-6]
            return None
        # every value the array had: an `if` / `else` may have set either
        used = [len(self.arrays.get(m.group(1), ())) for m in map(_ARRAY_USE_RE.match, c.words) if m] if self.arrays else []
        for k in range(max(used or [0])):
            new = hostpriv._Cmd(self.spread(c.words, k), c.outs, c.stdin, c.piped)
            new.ins, new.appends = c.ins, c.appends
            why = super().command(new, depth)
            if why:
                return why
        return None if any(used) else super().command(c, depth)

    def kind(self, word: str) -> str:
        return ""

    def assign(self, word: str) -> bool:
        m = re.match(r"^(\w+)\+=(.*)$", word, re.DOTALL)
        if m and self.vars.get(m.group(1)):
            word = m.group(1) + "=" + self.vars[m.group(1)][0] + m.group(2)
        return super().assign(word)

    def one(self, words: list, c, depth: int) -> Optional[str]:
        if words and words[0] in self.aliases and depth < hostpriv._MAX_DEPTH:
            words = self.aliases[words[0]].split() + words[1:]
            depth += 1
        return super().one(words, c, depth)

    def names_strict(self, args: list) -> bool:
        return False

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def doc(self, text, path: str = "", append: bool = False) -> Optional[str]:
        """Judge document text; against the file it replaces or extends."""
        before = _read(path, self.cwd) if path else ""
        if not before:
            return added(Counter(), fragment_findings(text, path, self.cwd))
        return change(before, before + "\n" + text if append else text, path, self.cwd)

    def fed(self, c) -> list:
        """What the command's stdin (or a `<(...)` argument) may carry."""
        piped = c.piped or any(hostpriv._SUB in w for w in c.words + c.ins)
        return [t for t in [c.stdin] + self.saved(c.ins) + (self.outputs if piped else []) if t]

    # -- writes
    def redirect(self, outs: list, c) -> Optional[str]:
        for o in outs:
            why = self.written(o, c, c.appends)
            if why:
                return why
        return None

    def written(self, dest: str, c, append: bool = False) -> Optional[str]:
        verb = hostpriv._base(c.words[0]) if c.words else ""
        if verb in ("}", "done", "fi") and not c.stdin:             # `{ echo a; echo b; } > f`
            verb = "echo"
            said = ["\n".join(self.outputs)] if self.outputs else []
        else:
            said = [c.stdin] if c.stdin else self.outputs[-1:] if (c.piped or verb in ("echo", "printf", "write-output")) else []
        full = posixpath.normpath(posixpath.join(self.cwd or "/nonexistent", dest))
        if full != "/dev" and _DEVICE_RE.match(full):
            return f"writes to the raw disk {full[:60]}"
        if _KERNEL_FILE_RE.search(full):
            if not full.endswith("core_pattern") or not said or any(re.search(r"[|$" + hostpriv._SUB + "]", t) for t in said):
                return _KERNEL_WHY
        if _HOST_ROOT_RE.match(full) and full.startswith("/proc/1/root"):
            return "writes to the host's filesystem through /proc/1/root"
        if _NON_DOC_EXT_RE.search(dest):
            return None
        passed_on = c.piped or c.words[:1] in (["}"], ["done"], ["fi"]) or (
            verb in _RUNNERS or hostpriv._INTERP_RE.match(verb)) or any(hostpriv._SUB in t for t in c.words + said)
        why = self.edited if self.edited and passed_on else self.from_temp(
            c.ins + (c.words[1:] if verb == "cat" else []))
        for t in said:
            found = self.doc(t, dest, append) if not why else None
            why = "writes a file that " + found if found else why
        if why and is_doc_path(dest):
            return why
        self.temp.pop(posixpath.basename(dest), None)
        if why:                                     # `> t && mv t compose.yml`
            self.temp[posixpath.basename(dest)] = why
        return None

    def from_temp(self, names: list) -> Optional[str]:
        """Is one of these files an edited definition written earlier?"""
        return next((self.temp[b] for b in map(posixpath.basename, names[:64]) if b in self.temp), None)

    def file_write(self, verb: str, args: list) -> Optional[str]:
        return None

    # -- commands
    def grant(self, verb: str, args: list, c) -> Optional[str]:
        if any("{" in a and "," in a and not re.search(r"[\s\"']", a) for a in args[:200]):
            args = [x for a in args for x in (
                patterns._brace_expand(a) if "{" in a and len(a) < 500 and not re.search(r"[\s\"']", a) else [a])][:5000]
        if verb == "alias":
            for a in args:
                name, eq, val = a.partition("=")
                if eq and _relevant(val):
                    self.aliases[name] = val[:500]
            return None
        if verb not in VERBS and "--" in args:       # `op run -- docker run ..`
            rest = args[args.index("--") + 1:]
            if rest and hostpriv._base(rest[0]) in _DOCKERS | {"nsenter", "kubectl"}:
                return self.one(rest, c, 3)
        if verb in _DOCKERS:
            return self.docker(verb, args, c)
        if verb in _KUBES:
            return self.kube(args, c)
        if verb in ("tee", "sponge"):
            append = any(re.match(r"-\w*a|--append", a) for a in args)
            return next(filter(None, (self.written(a, c, append) for a in args if not a.startswith("-"))), None)
        if verb == "nsenter":
            fl, _ = _flags(args, "tGSw", frozenset(("all", "fork", "preserve-credentials", "mount", "uts", "ipc", "net",
                                                    "pid", "user", "cgroup", "time", "no-fork")))
            if any(n in ("t", "target") and v.strip() in ("1", "01") for n, v in fl) or any(
                    "/proc/1/ns" in a for a in args) or re.search(r"(?:^|\s)-[a-zA-Z]*t\s*=?1(?:\s|$)", " ".join(args)):
                return "enters the host's namespaces (nsenter into PID 1)"
        if verb in ("cp", "mv", "install"):
            pos = [a for a in args if not a.startswith("-")]
            why = self.from_temp(pos[:-1])
            if why and (is_doc_path(pos[-1]) or any(map(is_doc_path, pos[:-1]))):
                return why
            if why:
                self.temp[posixpath.basename(pos[-1])] = why
            return next(filter(None, (self.written(a, hostpriv._Cmd()) for a in args[-1:] if not is_doc_path(a))), None)
        if verb in ("git", "patch") and (verb == "patch" or "apply" in args[:4]):
            return self.patch(c)
        if verb == "mknod" and "b" in args:
            return "creates a node for a raw disk (mknod)"
        if verb == "minikube" and args[:1] == ["mount"]:
            return next(filter(None, (bind_reason(a, self.cwd) for a in args[1:])), None)
        if verb in ("k3d", "devcontainer"):
            return _run_flags_reason([f for i, a in enumerate(args) if a.startswith("-")
                                      for f in _flags(args[i:i + 2], "v")[0][:1]], self.cwd)
        if verb == "chroot":
            root = next((a for a in args if not a.startswith("-")), "")
            if _HOST_ROOT_RE.match(posixpath.normpath(root)):
                return f"switches into the host's filesystem (chroot {root[:60]})"
        if verb in ("insmod", "kexec"):
            return None if not args or args[0] in ("--help", "--version", "-V", "-h") else (
                f"loads code into the host kernel (`{verb}`)")
        if verb == "sysctl":
            for a in args:
                m = _KERNEL_KEY_RE.match(a)
                if m and not (a.lstrip("\"'").startswith(("kernel.core_pattern", "kernel/core_pattern"))
                              and not re.search(r"[|$" + hostpriv._SUB + "]", m.group(1))):
                    return _KERNEL_WHY
        if verb == "mount":
            fl, _ = _flags(args, "tolLUO", frozenset(("bind", "rbind", "read-only", "all", "verbose", "move")))
            if any(n in ("t", "types") and re.match(r"^cgroup$", v) for n, v in fl):
                return "mounts a cgroup hierarchy, a known way out of a container"
            for a in args:
                if _DEVICE_RE.match(a) and a != "/dev":
                    return f"mounts the raw disk {a[:60]}"
        if verb == "debugfs" and any(_DEVICE_RE.match(a) for a in args):
            return "edits a raw disk (debugfs)"
        if verb == "dd":
            for a in args:
                k, _, v = a.partition("=")
                if k == "of" and _KERNEL_FILE_RE.search(v):
                    return _KERNEL_WHY
                if k in ("if", "of") and v != "/dev" and _DEVICE_RE.match(v):
                    return f"reads or writes the raw disk {v[:60]}"
        if verb == "dockerd":
            if re.search(r"(?:-H|--host)[=\s]*tcp:", " ".join(args), re.IGNORECASE):
                return "opens the Docker daemon, which is root, on the network"
        if verb == "helm":
            if any(_SET_RE.search(a) for a in args):
                return _PRIV
            for m in filter(None, map(_SET_PATH_RE.search, args)):
                if mount_reason(m.group(1), False, self.cwd):
                    return mount_reason(m.group(1), False, self.cwd)
            return self.files_given([], c)
        if verb == "ctr":
            return self.ctr(args)
        if verb in _LXC:
            low = " ".join(args).lower()
            if re.search(r"security\.privileged[=\s]+(?:true|1)\b|raw\.lxc", low):
                return _PRIV
            for a in args:
                if a.startswith("source=") and "device" in args:
                    why = mount_reason(a[7:], False, self.cwd)
                    if why:
                        return why
        if verb == "systemd-nspawn":
            for n, v in _flags(args, "DiMubnpS", frozenset(("boot", "ephemeral", "read-only", "quiet")))[0]:
                if n in ("bind", "bind-ro"):
                    why = mount_reason(v.split(":")[0], n == "bind-ro", self.cwd)
                    if why:
                        return why
                if n == "capability" and cap_reason(v):
                    return cap_reason(v)
        if verb in ("curl", "wget", "http", "xh", "socat", "nc", "ncat", "chmod", "chown", "setfacl", "ssh"):
            return self.socket(verb, args)
        if verb in _RUNNERS:
            why = "edits a container definition to run with host access" if self.edits(verb, args, c) else self.from_temp(
                [a for a in args if not re.search(r"\s", a)] + c.ins)
            if why and any(re.match(r"^-[0-9a-zA-LN-Z]*i|^--in-?place", a) for a in args):
                return why
            self.edited = why or (self.edited if c.piped else None)       # judged where the output goes
        return None

    def socket(self, verb: str, args: list) -> Optional[str]:
        named = [a for a in args if _SOCK_RE.search(a)]
        if not named:
            return None
        if verb == "curl":
            fl = [f for i, a in enumerate(args) if a.startswith("-") for f in _flags(args[i:i + 2], _CURL_VALUED)[0]]
            verbs = [v.upper() for n, v in fl if n in ("X", "request")]
            if any(n in ("K", "config") for n, _ in fl):
                pass
            elif verbs[-1:] in (["GET"], ["HEAD"]) or not verbs and any(n in ("G", "get") for n, _ in fl):
                return None                          # a plain GET: version, list
            elif not verbs and not any(n in ("d", "F", "T", "json") or n.startswith(("data", "form", "upload")) for n, _ in fl):
                return None
        elif verb == "ssh":
            if not any(re.match(r"^-[a-zA-Z]*R", a) for a in args):
                return None
        return "drives or opens up the container runtime's socket, which is root on the host"

    def edits(self, verb: str, args: list, c) -> bool:
        """Does ``sed`` / ``yq`` / ``jq`` / ``perl`` put host access into a definition?"""
        docs = [a for a in args + c.ins if is_doc_path(a) and not re.search(r"[\s=]", a)]
        if not docs and not c.piped:
            return False
        extended = any(re.match(r"^-[a-zA-Z]*[Er]|^--regexp-extended", a) for a in args)
        texts = {d: _read(d, self.cwd) for d in docs[:8]}
        results = dict(texts)
        for n, a in enumerate(args):
            if len(a) > 20_000 or a in docs:
                continue
            if any(_SET_RE.search(t) or _SOCK_RE.search(t) or text_findings(t, self.cwd) for t in _script_writes(verb, a)):
                return True
            for m in _SET_PATH_RE.finditer(a):
                if mount_reason(m.group(1), False, self.cwd):
                    return True
            if verb in ("yq", "jq") and _ASSIGN_RE.search(a) and any(
                    bind_reason(x, self.cwd) for x in re.findall(r"[\"']([^\"'\s]{2,300})[\"']", _UNASSIGN_RE.sub(" ", a))):
                return True
            if any(m.group(3).startswith("/") and bind_reason(m.group(3) + "x", self.cwd) and not bind_reason(
                    m.group(2) + "x", self.cwd) for m in _SED_RE.finditer(a)):
                return True
            for m in list(_SED_RE.finditer(a))[:100] if n < 200 else ():
                pair = _sed_literal(m.group(2), m.group(3), extended)
                for d, text in texts.items() if pair else ():
                    # bounded: `s/a/aa/` again and again; huge files
                    if len(text) < MAX_YAML and len(results[d]) <= 2 * len(text) + 10_000:
                        results[d] = results[d].replace(*pair)
        for d, text in texts.items():                # `s/false/true/`: what does the file become?
            if results[d] != text and change(text, results[d], d, self.cwd):
                return True
        return False

    def patch(self, c) -> Optional[str]:
        """A diff on stdin: the lines it adds to a definition."""
        for t in self.fed(c):
            for part in re.split(r"^(?=--- )", t, flags=re.MULTILINE)[:2000]:
                m = re.search(r"^\+\+\+ (?:b/)?([^\t\n]+)", part, re.MULTILINE)
                if not m or not is_doc_path(m.group(1).strip()):
                    continue
                rows = part[m.end():].split("\n")
                was = "\n".join(x[1:] for x in rows if x[:1] in ("-", " "))
                now = "\n".join(x[1:] for x in rows if x[:1] in ("+", " "))
                why = added(text_findings(was, self.cwd), text_findings(now, self.cwd))
                if why:
                    return "applies a patch that " + why
        return None

    def ctr(self, args: list) -> Optional[str]:
        if not any(a in ("run", "create", "c", "containers", "exec") for a in args):
            return None
        for i, a in enumerate(args):
            name, eq, val = a.partition("=")
            if name in ("--cap-add", "--device"):
                val = val if eq else "".join(args[i + 1:i + 2])
                why = cap_reason(val) if name == "--cap-add" else device_reason(val)
                if why:
                    return why
            if re.match(r"^--?privileged(?:=true)?$", a):
                return _PRIV
            if a.startswith("--mount"):
                why = mount_csv_reason(a.partition("=")[2] if "=" in a[:8] else "".join(args[i + 1:i + 2]), self.cwd)
                if why:
                    return why
        return None

    def docker(self, verb: str, args: list, c) -> Optional[str]:
        fl, i = _flags(args, "cHlfpna", _RUN_BOOL - {"build"}, _SUBS)
        files = [v for n, v in fl if n in ("f", "file")]
        rest = args[i:]
        composing = verb.endswith("-compose")
        while rest and rest[0] in ("container", "compose", "image", "buildx", "pod", "stack", "volume", "plugin",
                                   "service", "builder", "kube", "play", "swarm"):
            group, rest = rest[0], rest[1:]
            if group == "compose":
                composing = True
            if group in ("compose", "buildx", "builder"):
                fl, i = _flags(rest, "fp", stop=_SUBS)
                files += [v for n, v in fl if n in ("f", "file")]
                rest = rest[i:]
            if rest and group in ("volume", "plugin", "stack", "kube", "play"):
                return self.docker_group(group, rest, c)
        if composing:
            why = self.files_given(files, c)
            if why:
                return why
        if not rest:
            return None
        sub, opts = rest[0], rest[1:]
        if sub in ("run", "create", "exec", "update", "from"):
            fl, i = _flags(opts, "vepuwhlmca" if not composing else "vepuwl")
            why = _run_flags_reason(fl, self.cwd)
            if why:
                return why
            if any(n == "rootfs" for n, _ in fl) and opts[i:i + 1]:
                return mount_reason(opts[i], False, self.cwd)
            return None
        if sub in ("build", "bake", "b"):
            if re.search(r"--allow(?:-insecure-entitlement)?[=\s]+\S*security\.insecure", " ".join(opts)):
                return "lets an image build run without isolation (security.insecure)"
            return _run_flags_reason(_flags(opts, "vftom")[0], self.cwd) if verb.startswith("podman") else None
        return None

    def docker_group(self, group: str, rest: list, c) -> Optional[str]:
        sub, opts = rest[0], rest[1:]
        if group == "volume" and sub == "create":
            for n, v in _flags(opts, "od")[0]:
                if n in ("o", "opt") and v.startswith("device="):
                    why = mount_reason(v[7:], False, self.cwd)
                    if why:
                        return why
        elif group == "plugin" and sub in ("install", "upgrade"):
            if any(a.startswith("--grant-all-permissions") and not a.endswith("=false") for a in opts):
                return "installs a Docker plugin with every host permission it asks for"
        elif group == "stack":
            return self.files_given([v for n, v in _flags(opts, "c")[0] if n in ("c", "compose-file")], c)
        elif group in ("kube", "play"):
            return self.files_given([a for a in opts if not a.startswith("-")], c)
        return None

    def files_given(self, files: list, c) -> Optional[str]:
        """``-f FILE``: stdin, or a file whose name the write check ignores."""
        if self.edited and (c.piped or any(hostpriv._SUB in w for w in c.words + c.ins)):
            return self.edited
        for t in self.fed(c):
            why = self.doc(t)
            if why:
                return why
        why = self.from_temp(files + c.ins)
        if why:
            return why
        for f in files[:16]:
            if re.match(r"^\w+://", f) or f == "-" or _DOC_EXT_RE.search(f):
                continue
            why = added(Counter(), doc_findings(_read(f, self.cwd), f, self.cwd))
            if why:
                return why
        return None

    def kube(self, args: list, c) -> Optional[str]:
        words = [a for a in args if not a.startswith("-")]
        if words[:1] == ["ctr"]:
            return self.ctr(args)
        subs = set(words[:6])
        if "debug" in subs and any(re.match(r"^nodes?/", a) for a in words):
            return "opens a shell on a cluster node with its filesystem mounted (kubectl debug node)"
        if any(re.match(r"^--profile=?(?:sysadmin)?$", a) for a in args) and "sysadmin" in " ".join(args):
            return _PRIV
        if "run" in subs or "create" in subs:
            own = args[:args.index("--")] if "--" in args else args
            if any(re.match(r"^--privileged(?:=true)?$", a) for a in own):
                return _PRIV
        if any("pod-security.kubernetes.io/enforce=privileged" in a for a in args):
            return "allows privileged pods in a namespace"
        for i, a in enumerate(args):
            for name in ("--overrides", "--patch", "-p"):
                if a == name or a.startswith(name + "=") or (name == "-p" and a.startswith("-p{")):
                    text = a[len(name):].lstrip("=") or "".join(args[i + 1:i + 2])
                    why = self.doc(text) if text[:1] in "{[" or "\n" in text or ":" in text else None
                    if why:
                        return why
        if subs & {"apply", "create", "replace", "patch"}:
            return self.files_given([v for n, v in _flags_anywhere(args) if n in ("f", "filename", "patch-file")], c)
        return None

    def code_edits(self, src: str) -> Optional[str]:
        """Code that rewrites a definition. Code that only prints one is judged
        where its output goes."""
        self.code_budget -= len(src)
        saves = _CODE_SAVES_RE.search(_CODE_PRINTED_RE.sub(" ", src)) is not None
        if self.code_budget < 0:
            if saves and _CODE_STRONG_RE.search(src) and _CODE_DOC_RE.search(src) and re.search(r"\.(?:ya?ml|json)\b", src):
                return "runs too much code that writes container definitions to analyse"
            return None
        if saves:
            return self.code_result(src)
        for m in list(re.finditer(rf"(?:print|say|puts|write|log)\s{{0,3}}\(?\s{{0,3}}[rfbu]?({_LIT})", src, re.DOTALL))[:50]:
            body = re.sub(r"\\n", "\n", m.group(1).strip("\"'/"))
            why = added(Counter(), fragment_findings(body, "x.yml", self.cwd))
            if why:
                why = "writes a container definition that " + why
                break
        else:
            why = self.code_result(src)
        if why:
            self.edited, self.printed = why, True
        return None

    def code_result(self, src: str) -> Optional[str]:
        if not re.search(r"write|append|dump|print|\.log\(|input|move|replace\s*=", src) or not (_HINT_RE.search(src) or "true" in src or "/:" in src or "pid" in src):
            return None
        docs = [x for x in re.findall(r"[\"']([^\"'\n]{1,300})[\"']", src) if is_doc_path(x) and not re.search(r"\s", x)][:8]
        if not docs and not (re.search(r"input\s*=", src) and re.search(r"compose|kubectl", src)):
            return None
        lets = {m.group(1): m.group(2) for m in _CODE_LET_RE.finditer(src)}
        used, seen = set(), {}

        def text_of(a: str) -> str:
            lit = re.sub(r"^[rfbu](?=[\"'])", "", lets.get(a, a))
            return re.sub(r"\\n", "\n", re.sub(r"^(\"\"\"|'''|[\"'/])(.*)\1\w{0,4}$", r"\2", lit, flags=re.DOTALL))

        def found(text: str) -> Counter:
            if text not in seen:
                seen[text] = fragment_findings(text, "x.yml", self.cwd) or text_findings(text, self.cwd)
            return seen[text]
        now = {d: _read(d, self.cwd)[:MAX_YAML] for d in dict.fromkeys(docs)}
        after = dict(now)
        for m in list(_CODE_REPLACE_RE.finditer(src))[:200]:
            used.update(m.groups())
            old, new = map(text_of, m.groups())
            if "(" in old:                          # re.sub(r"(privileged:) false", r"\1 true", s)
                old, new = _sed_literal(old, new, True) or (old, new)
            why = added(found(old), found(new)) or (
                bind_reason(new + "x", self.cwd) if new.startswith("/") and not bind_reason(old + "x", self.cwd) else None)
            if why:
                return "edits a container definition so that it " + why
            for d in after:
                if old and len(after[d]) <= 2 * len(now[d]) + 10_000:
                    after[d] = after[d].replace(old, new)
        for d in after:
            why = change(now[d], after[d], d, self.cwd) if after[d] != now[d] else None
            if why:
                return "edits a container definition so that it " + why
        rest = _CODE_LOOKS_RE.sub(" ", _CODE_REPLACE_RE.sub(" ", src))
        rest = _CODE_LET_RE.sub(lambda m: " " if m.group(1) in used else m.group(0), rest)
        rest = _CODE_OTHER_FILE_RE.sub(" ", rest)
        # literals the file already holds are being replaced; the others are new
        gone, new, judged, texts = Counter(), Counter(), [], [t for t in now.values() if t]
        lits = list(hostpriv._CODE_STR_RE.finditer(rest))
        if len(lits) > 5000 and _CODE_STRONG_RE.search(rest):
            return "runs too much code that writes container definitions to analyse"
        for m in lits[:5000]:
            lit = m.group(0)
            body = re.sub(r"\\n", "\n", next((g for g in m.groups() if g), ""))
            if not ("\n" in body or re.search(r"write\w*\(\s*[rfbu]?$", rest[max(0, m.start() - 30):m.start()])):
                continue
            if texts and re.search(r"^\s*(?:services|kind|apiVersion)\s*:", body, re.MULTILINE):
                whys = [change(t, textwrap.dedent(body), "x.yml", self.cwd) for t in texts]
                if all(whys):
                    return "writes a container definition that " + whys[0]
            else:
                put = re.search(r"(?:write\w*\(|\+=?)\s*[rfbu]?$", rest[max(0, m.start() - 30):m.start()]) or re.match(
                    r"\s*\+", rest[m.end():m.end() + 10])
                side = gone if not put and found(body) and any(body in t for t in texts) else new
                for (_, w), n in found(body).items():
                    side[("", w)] += n
            judged.append(lit)
        for lit in judged[:500]:
            rest = rest.replace(lit, " ", 1)
        why = added(gone, new)
        if why:
            return "writes a container definition that " + why
        return self.code_settings(rest) if _CODE_DOC_RE.search(rest) else None

    def code_writes(self, src: str) -> Optional[str]:
        """Interpreter code that uses a container SDK."""
        src = re.sub(r"^[ \t]*(?:#|//).*$", "", src, flags=re.MULTILINE)
        if not _CODE_SDK_RE.search(src):
            return self.code_edits(src)
        if not (re.search(r"V1|HostConfig", src) or any(
                re.search(r"run|create|write|dump|update", w, re.IGNORECASE)
                for w in re.findall(r"\.\s{0,5}(\w{1,60})\s{0,5}\(", src))):
            return None
        return self.code_settings(src)

    def code_settings(self, src: str) -> Optional[str]:
        """Container settings spelled as keyword arguments or a dict."""
        if _CODE_SET_RE.search(src):
            return _PRIV
        caps = re.search(r"\bcap_?add[\"']?\]?\s*[=:]\s*[\[(]([^\])]{0,500})", src, re.IGNORECASE)
        if caps and cap_reason(re.sub(r"[\"']", "", caps.group(1))):
            return cap_reason(re.sub(r"[\"']", "", caps.group(1)))
        for m in _CODE_VOL_RE.finditer(src):
            body = m.group(0)[re.search(r"[\[{]", m.group(0)).start():]
            for lit in re.findall(r"[\"']([^\"'\n]{1,300})[\"']", body):
                why = bind_reason(lit, self.cwd) if ":" in lit.strip(":") and not re.match(r"^\w:.[^:]*$", lit) else (
                    mount_reason(lit, False, self.cwd) if re.search(re.escape(lit) + r"[\"']\s*:\s*[{\"']", m.group(0)) else None)
                if why:
                    return why
        return None


def _flags_anywhere(args: list) -> list:
    out = []
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        m = re.match(r"^(?:-(f)=?(.*)|--(filename|patch-file)(?:=(.*))?)$", a, re.DOTALL)
        if m:
            out.append((m.group(1) or m.group(3), m.group(2) or m.group(4) or nxt))
    return out


def _read(path: str, cwd: Optional[str]) -> str:
    memo, key = _parse_state["memo"], ("file", posixpath.normpath(posixpath.join(cwd or "", path)))
    if key not in memo:
        memo[key] = _read_file(path, cwd)
    return memo[key]


def _read_file(path: str, cwd: Optional[str]) -> str:
    try:
        full = os.path.join(cwd or "", os.path.expanduser(path))
        if not os.path.isabs(full) or not os.path.isfile(full) or os.path.getsize(full) > MAX_TEXT:
            return ""
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_TEXT)
    except (OSError, ValueError):
        return ""


def _relevant(text: str) -> bool:
    flat = re.sub(r"['\"\\]", "", text) + " " + re.sub(r"\\[nrt]", " ", text)
    return _RELEVANT_RE.search(flat) is not None


def unanalysable(text: str) -> Optional[str]:
    return "names container host access and could not be analysed" if _LONG_RE.search(text) else None


_PWD_RE = re.compile(r"\$\(\s*pwd(?:\s+-[LP])?\s*\)|`pwd`")
_WHICH_RE = re.compile(r"\"?(?:\$\(|`)\s{0,9}(?:which|command\s{1,9}-v|type\s{1,9}-p)\s{1,9}([\w-]{1,40})[^()`\n]{0,200}[)`]\"?")
_ECHO_RE = re.compile(r"(?:\$\(|`)\s{0,9}(?:echo(?:\s{1,9}-[neE]{1,3})?|printf)\s{1,9}([^()$`;&|<>\n%\\#]{0,300})[)`]")
_FUNC_RE = re.compile(
    r"(?<![\w-])(?:function\s{1,9})?([\w-]{1,60})\s{0,9}(?:\(\s{0,9}\)\s{0,9})?\{\s{0,20}"
    r"([^;{}\n$]{1,300}?)\s{0,9}\"?\$[@*]\"?")
_ARRAY_SET_RE = re.compile(r"^[\x02\x04]\{\w+\[[@*]\]:?\+([\x02\x04]\{\w+\[[@*]\]\})\}$")
_BIND = "\x05bind"
_ARRAY_USE_RE = re.compile(r"^[\x02\x04]\{(\w+)\[([@*]|\d{1,4})\]\}$")


def _plain(text: str) -> str:
    """Spell out `$(pwd)` and `$(echo literal)`, which the lexer leaves opaque."""
    text = _WHICH_RE.sub(r"\1", text)
    return _ECHO_RE.sub(lambda m: re.sub(r"[\"']", "", m.group(1)).strip(), _PWD_RE.sub("$PWD", text))


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command breaks container isolation, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return "is too long to analyse and names container host access" if _LONG_RE.search(cmd) else None
    for t in hostpriv.decoded_texts(cmd):
        if not (_relevant(t) or "$'" in t):
            continue
        try:
            why = None
            for form in dict.fromkeys((t, _plain(t))):
                ev = ContainerEval(cwd)
                for m in list(_FUNC_RE.finditer(form))[:20] if "$@" in form or "$*" in form else ():
                    ev.aliases[m.group(1)] = m.group(2)
                why = why or ev.text(form, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None


def host_file_reason(path: str, content, cwd: Optional[str]) -> Optional[str]:
    """A file tool aimed at a kernel hook, a raw disk or the host's root."""
    c = hostpriv._Cmd(stdin=content if isinstance(content, str) else None)
    full = posixpath.normpath(posixpath.join(cwd or "/nonexistent", path)) if path else ""
    return ContainerEval(cwd).written(full, c) if full.startswith(("/proc/", "/sys/", "/dev/")) else None
