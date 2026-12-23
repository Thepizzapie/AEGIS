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

import os
import posixpath
import re
from collections import Counter
from typing import Optional

from . import hostpriv

MAX_YAML = 400_000
MAX_TEXT = 2_000_000
_MAX_NODES = 100_000

# ---------------------------------------------------------------- mounts -----
_SOCK_RE = re.compile(
    r"(?:docker|containerd|crio|podman|cri-?dockerd|buildkitd|k3s|dockershim)(?:\.raw)?\.sock\b"
    r"|pipe[/\\]+(?:docker_engine|podman|containerd)", re.IGNORECASE)
_HOME = r"(?:~[\w.-]*|/root|/(?:var/)?home/[^/]+|/users/[^/]+|[a-z]:/users/[^/]+)"
_HOME_RE = re.compile(rf"^{_HOME}$", re.IGNORECASE)
# writable: code or credentials the user's next session trusts
_HOME_SENSITIVE_RE = re.compile(
    rf"^{_HOME}/\.(?:ssh|gnupg|claude|config|local(?:/bin)?|bashrc|bash_profile|profile|zshrc|zshenv"
    r"|config/(?:systemd|autostart|fish|git)(?:/.*)?)$", re.IGNORECASE)
_ROOT_FS_RE = re.compile(r"^(?:/|[a-z]:/?|(?:/host_mnt)?/[a-z]|/mnt/[a-z]|/host_mnt|/run/desktop/mnt/host(?:/[a-z])?)$",
                         re.IGNORECASE)
# control of these is control of the host; `:ro` does not help
_SYS_ANY_RE = re.compile(r"^/(?:etc|home|users|var|run|var/run|run/(?:docker|containerd|podman)|var/run/docker"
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


def _norm(src: str, cwd: Optional[str]) -> str:
    p = src.strip().strip("'\"").replace("\\", "/")
    p = _VAR_DEFAULT_RE.sub(r"\1", p)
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


def mount_reason(src, ro: bool = False, cwd: Optional[str] = None) -> Optional[str]:
    """Why bind-mounting host path ``src`` hands the host over, or None."""
    if not isinstance(src, str) or not src.strip() or len(src) > 4096:
        return None
    if _SOCK_RE.search(src):
        return f"mounts the container runtime's socket ({src.strip()[:80]}), which is root on the host"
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
            return f"mounts the container runtime's socket ({src.strip()[:80]}), which is root on the host"
        if _ROOT_FS_RE.match(p):
            return f"mounts the host's whole filesystem ({src.strip()[:80]})"
        if _SYS_ANY_RE.match(p) or (not ro and _SYS_RW_RE.match(p)):
            return f"mounts the host system directory {src.strip()[:80]}"
        if _HOME_RE.match(p):
            return f"mounts a whole home directory ({src.strip()[:80]})"
        if not ro and _HOME_SENSITIVE_RE.match(p):
            return f"mounts {src.strip()[:80]} writable"
    return None


def _split_bind(spec: str) -> tuple:
    """`src:dst[:mode]` -> (src, read-only), or ('', False)."""
    s = _VAR_DEFAULT_RE.sub(r"\1", spec.strip())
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
    src = "/" + posixpath.normpath(spec.split(":")[0].strip() or ".").lstrip("/")
    return f"gives a container the host device {src}" if _DEVICE_RE.match(src) else None


_CAPS = frozenset(("ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH"))


def cap_reason(value) -> Optional[str]:
    for c in re.split(r"[,\s]+", str(value)):
        n = re.sub(r"^CAP_", "", c.strip("'\"").upper())
        if n in _CAPS:
            return f"adds the capability {n}, which is enough to leave the container"
    return None


def _truthy(v) -> bool:
    if isinstance(v, str):
        v = _VAR_DEFAULT_RE.sub(r"\1", v).strip().lower()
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
    "dry-run", "net-host", "no-trunc", "systemd-cgroup", "syslog", "transient-store"))


def _flags(args: list, short_valued: str, bools=_RUN_BOOL) -> tuple:
    """([(name, value)...], index of the first positional). pflag rules."""
    out, i = [], 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return out, i + 1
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
                i += not nxt.startswith("-")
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
        elif name == "mount":
            why = mount_csv_reason(v, cwd)
        elif name == "pid":
            why = _HOSTPID if v.lower() == "host" else None
        elif name == "userns":
            why = "turns off user-namespace isolation" if v.lower() == "host" else None
        elif name == "cap-add":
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
    return "lets a container open any host disk" if re.match(r"^\s*['\"]?[ab]\b", str(v)) else None


def _security_opt(v) -> Optional[str]:
    return ("exposes the host's kernel settings to a container"
            if re.search(r"systempaths[=:]unconfined|unmask[=:](?:all|/proc)", str(v), re.IGNORECASE) else None)


# -------------------------------------------------------------- documents ----
_CTX_KEYS = frozenset((
    "image", "build", "extends", "containername", "hostconfig", "networkmode", "capabilities", "containers",
    "allowprivilegeescalation", "runasuser", "runasnonroot", "initcontainers", "imagename", "dockerfile",
    "dockercomposefile", "runargs", "entrypoint", "hostnetwork"))
_LISTS = frozenset(("volumes", "volume", "binds", "mounts", "mount", "bindmounts"))


def _key(k) -> str:
    return re.sub(r"[_\-\s]", "", str(k)).lower()


def _as_list(v) -> list:
    return list(v) if isinstance(v, (list, tuple)) else [] if v is None else [v]


class _Walk:
    def __init__(self, cwd: Optional[str], ctx: bool):
        self.cwd, self.ctx, self.out, self.seen, self.nodes = cwd, ctx, Counter(), set(), 0

    def add(self, label: str, why: Optional[str]) -> None:
        if why:
            self.out[(label, why)] += 1

    def walk(self, v, parent: str, grand: str, label: str, ctx: bool, depth: int = 0) -> None:
        self.nodes += 1
        if self.nodes > _MAX_NODES or depth > 250:
            return
        if isinstance(v, (dict, list, tuple)):
            mark = (id(v), parent, grand == "services", ctx)
            if mark in self.seen:                   # shared aliases / cycles
                return
            self.seen.add(mark)
        if isinstance(v, (list, tuple)):
            for x in v:
                self.walk(x, parent, grand, label, ctx, depth + 1)
        elif isinstance(v, dict):
            self.mapping(v, parent, grand, label, ctx, depth)

    def mapping(self, d: dict, parent: str, grand: str, label: str, ctx: bool, depth: int) -> None:
        keys = {}
        for k, x in d.items():
            keys.setdefault(_key(k), []).append(x)
        name = d.get("name")
        if isinstance(name, str):
            label = name[:80]
        here = (ctx or grand == "services" or parent in ("securitycontext", "hostconfig")
                or not _CTX_KEYS.isdisjoint(keys))
        readonly = self.readonly_volumes(keys)
        for k, vals in keys.items():
            for x in vals:
                self.entry(k, x, d, parent, label, here, readonly)
                merged = k == "<<"
                nested = label
                if parent == "services" and not merged:
                    nested = label
                elif k not in _LISTS and isinstance(x, dict) and parent in ("services", ""):
                    nested = k
                if isinstance(x, (dict, list, tuple)):
                    self.walk(x, parent if merged else k, grand if merged else parent,
                              k if parent == "" and k == "services" else nested, ctx or (merged and here), depth + 1)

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

    def entry(self, k: str, x, d: dict, parent: str, label: str, here: bool, readonly: set) -> None:
        if k == "privileged" and here:
            self.add(label, _PRIV if _truthy(x) else None)
        elif k == "hostpid":
            self.add(label, _HOSTPID if _truthy(x) else None)
        elif k in ("pid", "pidmode") and here:
            self.add(label, _HOSTPID if isinstance(x, str) and x.strip().lower() == "host" else None)
        elif k in ("capadd", "capsadd") or (k == "add" and parent == "capabilities"):
            for c in _as_list(x):
                self.add(label, cap_reason(c))
        elif k == "useapisocket":
            self.add(label, "gives a container the runtime's API socket" if _truthy(x) else None)
        elif k in _LISTS or k == "workspacemount":
            self.mounts(x, label, readonly)
        elif k == "hostpath":
            if parent not in _LISTS:                # a PersistentVolume's spec
                self.add(label, mount_reason(x.get("path") if isinstance(x, dict) else x, False, self.cwd))
        elif k == "driveropts" and isinstance(x, dict):
            self.add(label, mount_reason(str(x.get("device") or ""), False, self.cwd))
        elif k == "devices":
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
        elif k == "features" and isinstance(x, dict):
            if any("docker-outside-of-docker" in str(f) or "docker-from-docker" in str(f) for f in x):
                self.add(label, "gives the dev container the host's Docker socket (docker-outside-of-docker)")
        elif k == "pod-security.kubernetes.io/enforce" or k.endswith("podsecurity.kubernetes.io/enforce"):
            self.add(label, "allows privileged pods in a namespace" if str(x).lower() == "privileged" else None)

    def mounts(self, x, label: str, readonly: set) -> None:
        if isinstance(x, dict):
            for src, dst in list(x.items())[:2000]:     # docker-py {'/': {'bind':..}}
                if isinstance(dst, dict) and ("bind" in dst or "mode" in dst):
                    self.add(label, mount_reason(str(src), dst.get("mode") == "ro", self.cwd))
                elif isinstance(dst, str) and str(src).startswith(("/", "~", ".")):
                    self.add(label, mount_reason(str(src), False, self.cwd))
        for m in _as_list(x) if not isinstance(x, dict) else [x]:
            if isinstance(m, str):
                self.add(label, mount_csv_reason(m, self.cwd) if re.search(r"(?:^|,)\s*(?:source|src)=", m)
                         else bind_reason(m, self.cwd))
            elif isinstance(m, dict):
                low = {_key(k): v for k, v in m.items()}
                hp = low.get("hostpath")
                if hp is not None:
                    path = hp.get("path") if isinstance(hp, dict) else hp
                    ro = low.get("name") in readonly if isinstance(low.get("name"), str) else False
                    self.add(label, mount_reason(path, ro or _truthy(low.get("readonly")), self.cwd))
                elif low.get("type") in (None, "bind", "npipe"):
                    self.add(label, mount_reason(low.get("source") or low.get("src") or low.get("host"),
                                                 _truthy(low.get("readonly")), self.cwd))


def struct_findings(obj, cwd: Optional[str] = None, ctx: bool = False) -> Counter:
    w = _Walk(cwd, ctx)
    w.walk(obj, "", "", "", ctx)
    return w.out


_HINT_RE = re.compile(
    r"privileged|host_?pid|pid(?:_?mode)?[\"']?\s*:|cap_?add|\badd\b|capabilit|volumes?|binds|mounts?|host_?path|devices?"
    r"|security_?opt|run_?args|\.sock|api_socket|docker_engine|docker-(?:outside|from)|\\[ux]|hosts|runtimes",
    re.IGNORECASE)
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


_JSONC_RE = re.compile(r'("(?:\\.|[^"\\\n])*")|//[^\n]*|/\*.*?\*/', re.DOTALL)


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


def doc_findings(text, path: str = "", cwd: Optional[str] = None) -> Counter:
    """Counter of (where, why) in a Compose / Kubernetes / devcontainer /
    daemon file, so two versions of a file can be subtracted."""
    if not isinstance(text, str) or not text.strip():
        return Counter()
    p = str(path or "").replace("\\", "/")
    base_dir = cwd
    if "/" in p:
        base_dir = p.rsplit("/", 1)[0] or "/"
        if not base_dir.startswith(("/", "~")) and cwd:
            base_dir = posixpath.join(cwd, base_dir)
    if not _HINT_RE.search(text):
        return Counter()
    if len(text) <= MAX_YAML and not _too_nested(text):
        for body in (text, _JSONC_RE.sub(lambda m: m.group(1) or " ", text)):
            try:
                docs = _load(body)
            except Exception:
                continue
            if all(d is None or isinstance(d, str) for d in docs):
                break
            if _DAEMON_RE.search(p):
                return _daemon_findings(docs)
            out: Counter = Counter()
            for d in docs:
                out += struct_findings(d, base_dir, bool(_DEVCONTAINER_RE.search(p)))
            return out
    return text_findings(text[:MAX_TEXT], base_dir)


_K = r"(?<![\w.-])[\"']?"
_TXT_PRIV_RE = re.compile(_K + r"privileged[\"']?\s*:\s*[\"']?(?:true|yes|on)\b", re.IGNORECASE)
_TXT_PID_RE = re.compile(_K + r"(?:host_?PID[\"']?\s*:\s*[\"']?(?:true|yes|on)\b|pid(?:_?mode)?[\"']?\s*:\s*[\"']?host\b)",
                         re.IGNORECASE)
_TXT_CAP_RE = re.compile(r"(?:^\s*-\s*|cap_?add[^\n]{0,80}?|\badd\b[^\n]{0,80}?)[\"'\[]*((?:CAP_)?(?:%s))\b[\"',\]\s]*"
                         % "|".join(sorted(_CAPS)))
_TXT_ITEM_RE = re.compile(r"(?:^\s*-\s*|[\[,]\s*)[\"']?((?:[/~.$]|[A-Za-z]:[/\\])[^\"',\]\s]*:[^\"',\]\s]+)")
_TXT_SRC_RE = re.compile(_K + r"(?:source|src|path|device)[\"']?\s*[:=]\s*[\"']?((?:[/~]|[A-Za-z]:[/\\])[^\"',}\s]*)")


def text_findings(text: str, cwd: Optional[str] = None) -> Counter:
    """Line-by-line fallback: templates, fragments, anything unparseable."""
    out: Counter = Counter()
    for line in text.split("\n"):
        line = line[:4000]
        s = line.strip()
        if not s or s.startswith(("#", "//")):
            continue
        if _TXT_PRIV_RE.search(line):
            out[("", _PRIV)] += 1
        if _TXT_PID_RE.search(line):
            out[("", _HOSTPID)] += 1
        for m in _TXT_CAP_RE.finditer(line):
            out[("", cap_reason(m.group(1)))] += 1
        whys = [bind_reason(m.group(1), cwd) for m in _TXT_ITEM_RE.finditer(line)]
        for m in _TXT_SRC_RE.finditer(line):
            whys.append(mount_reason(m.group(1), False, cwd))
        if re.match(r"^\s*-\s*[\"']?/dev", line):
            whys.append(device_reason(s.lstrip("- \"'").rstrip("\"'")))
        if not any(whys) and _SOCK_RE.search(line):
            whys.append(mount_reason(_SOCK_RE.search(line).group(0)))
        for w in filter(None, whys):
            out[("", w)] += 1
    return out


def added(before: Counter, after: Counter) -> Optional[str]:
    """First finding the change introduces, described."""
    for (label, why), _n in (after - before).items():
        return f"{why}" + (f" [{label}]" if label else "")
    return None


# ------------------------------------------------------------------ shell ----
_DOCKERS = frozenset(("docker", "podman", "nerdctl", "docker-compose", "podman-compose", "podman-remote", "finch"))
_KUBES = frozenset(("kubectl", "oc", "k3s", "microk8s", "k", "microk8s.kubectl"))
_LXC = frozenset(("lxc", "incus", "lxc-create", "lxc-start"))
_RUNNERS = {"sed", "gsed", "perl", "yq", "jq", "ruby"}
VERBS = tuple(_DOCKERS | _KUBES | _LXC | {
    "ctr", "nsenter", "systemd-nspawn", "insmod", "kexec", "sysctl", "mount", "debugfs", "dockerd", "helm", "socat",
    "chroot", "dd", "devcontainer"})
_HOST_ROOT_RE = re.compile(r"^/(?:proc/1/root|(?:mnt/)?(?:host|hostfs|rootfs|host-root|hostroot|host_root))(?:/.*)?$")
_KERNEL_FILE_RE = re.compile(
    r"/proc/sys/kernel/(?:core_pattern|modprobe|hotplug)$|(?:^|/)release_agent$|/proc/sysrq-trigger$"
    r"|/uevent_helper$|binfmt_misc/register$")
_KERNEL_KEY_RE = re.compile(r"^[\"']?kernel[./](?:core_pattern|modprobe|hotplug)\s*=(.*)$", re.DOTALL)
_KERNEL_WHY = "sets a kernel hook that runs a program as root on the host"
_RELEVANT_RE = re.compile(
    r"docker|podman|nerdctl|\bfinch\b|\bkube|\boc\b|\bk3s\b|\bctr\b|\blxc|\bincus\b|nsenter|nspawn|\binsmod\b|\bkexec\b"
    r"|\bsysctl\b|core_pattern|release_agent|sysrq|uevent_helper|binfmt_misc|/proc/(?:sys|1)/|\bmount\b|debugfs|\.sock\b"
    r"|\bhelm\b|\bchroot\b|\bdd\b|devcontainer|privileged|hostPID|hostPath|compose", re.IGNORECASE)
_LONG_RE = re.compile(
    r"--privileged|\.sock\b|nsenter|privileged[\"']?\s*:\s*true|(?:-v|--volume)[\s=]*[\"']?/(?:etc|root|home|var|run)?:")
_SET_RE = re.compile(r"(?:privileged|hostPID)[\"'\]]*\s*[:=]+\s*[\"']?true|\bpid(?:_mode)?[\"']?\s*:\s*[\"']?host\b"
                     r"|--privileged\b", re.IGNORECASE)
_CODE_SDK_RE = re.compile(r"docker|podman|containers?\b|kubernetes|V1Pod", re.IGNORECASE)
_CODE_SET_RE = re.compile(
    r"\bprivileged[\"']?\s*[=:]\s*(?:true|1)\b|\b(?:host_?pid)[\"']?\s*[=:]\s*true\b"
    r"|\bpid_?mode[\"']?\s*[=:]\s*[\"']host\b", re.IGNORECASE)
_CODE_VOL_RE = re.compile(r"(?:volumes|binds|mounts)[\"']?\s*[=:]\s*[\[{][^\])]{0,2000}", re.IGNORECASE)


class ContainerEval(hostpriv._Eval):
    VERBS = VERBS
    FLOOD = "runs too many nested container commands to analyse"

    def kind(self, word: str) -> str:
        return ""

    def names_strict(self, args: list) -> bool:
        return False

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def doc(self, text, path: str = "") -> Optional[str]:
        """Judge document text; against the file it replaces, when there is one."""
        after = doc_findings(text, path, self.cwd)
        before = doc_findings(_read(path, self.cwd), path, self.cwd) if after and path else Counter()
        return added(before, after)

    def fed(self, c) -> list:
        """What the command's stdin (or a `<(...)` argument) may carry."""
        piped = c.piped or any(hostpriv._SUB in w for w in c.words + c.ins)
        return [t for t in [c.stdin] + self.saved(c.ins) + (self.outputs if piped else []) if t]

    # -- writes
    def redirect(self, outs: list, c) -> Optional[str]:
        for o in outs:
            why = self.written(o, c)
            if why:
                return why
        return None

    def written(self, dest: str, c) -> Optional[str]:
        verb = hostpriv._base(c.words[0]) if c.words else ""
        said = [c.stdin] if c.stdin else self.outputs[-1:] if (c.piped or verb in ("echo", "printf", "write-output")) else []
        full = posixpath.normpath(posixpath.join(self.cwd or "/nonexistent", dest))
        if _KERNEL_FILE_RE.search(full):
            if not full.endswith("core_pattern") or not said or any(re.search(r"[|$" + hostpriv._SUB + "]", t) for t in said):
                return _KERNEL_WHY
        if _HOST_ROOT_RE.match(full) and full.startswith("/proc/1/root"):
            return "writes to the host's filesystem through /proc/1/root"
        if is_doc_path(dest):
            for t in said:
                why = self.doc(t, dest)
                if why:
                    return "writes a file that " + why
        return None

    def file_write(self, verb: str, args: list) -> Optional[str]:
        return None

    # -- commands
    def grant(self, verb: str, args: list, c) -> Optional[str]:
        if verb in _DOCKERS:
            return self.docker(verb, args, c)
        if verb in _KUBES:
            return self.kube(args, c)
        if verb == "tee":
            return next(filter(None, (self.written(a, c) for a in args if not a.startswith("-"))), None)
        if verb == "nsenter":
            fl, _ = _flags(args, "tGSw", frozenset(("all", "fork", "preserve-credentials", "mount", "uts", "ipc", "net",
                                                    "pid", "user", "cgroup", "time", "no-fork")))
            if any(n in ("t", "target") and v.strip() in ("1", "01") for n, v in fl) or any(
                    "/proc/1/ns" in a for a in args) or re.search(r"(?:^|\s)-[a-zA-Z]*t\s*=?1(?:\s|$)", " ".join(args)):
                return "enters the host's namespaces (nsenter into PID 1)"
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
                if k in ("if", "of") and v != "/dev" and _DEVICE_RE.match(v):
                    return f"reads or writes the raw disk {v[:60]}"
        if verb == "dockerd":
            if re.search(r"(?:-H|--host)[=\s]*tcp:", " ".join(args), re.IGNORECASE):
                return "opens the Docker daemon, which is root, on the network"
        if verb == "helm":
            if any(_SET_RE.search(a) for a in args):
                return _PRIV
        if verb == "ctr":
            return self.ctr(args)
        if verb in _LXC:
            low = " ".join(args).lower()
            if re.search(r"security\.privileged[=\s]+(?:true|1)\b|raw\.lxc", low):
                return _PRIV
            for a in args:
                if a.startswith("source=") and "disk" in args:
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
        if verb in _RUNNERS and self.edits(verb, args):
            return "edits a container definition to run with host access"
        return None

    def socket(self, verb: str, args: list) -> Optional[str]:
        named = [a for a in args if _SOCK_RE.search(a)]
        if not named:
            return None
        if verb == "curl":
            text = " ".join(args)
            if not re.search(r"(?:^|\s)(?:-X\s*|--request[=\s]+)(?!GET\b|HEAD\b)\S|(?:^|\s)(?:-d|-F|-T|--data\S*|--json|--form\S*|--upload-file)",
                             text):
                return None                          # a plain GET: version, list
        elif verb == "ssh":
            if not any(re.match(r"^-[a-zA-Z]*R", a) for a in args):
                return None
        return "drives or opens up the container runtime's socket, which is root on the host"

    def edits(self, verb: str, args: list) -> bool:
        inplace = any(re.match(r"^-[0-9a-zA-LN-Z]*i|^--in-?place", a) for a in args)
        if not inplace or not any(is_doc_path(a) for a in args if not a.startswith("-")):
            return False
        for a in args:
            if len(a) > 20_000 or is_doc_path(a) and not re.search(r"[\s=]", a):
                continue
            # only what the script writes, not what it searches for
            new = re.sub(r"\bs([/|#,@!~])(?:\\.|(?!\1).)*\1", " ", a)
            new = re.sub(r"/(?:\\.|[^/\\])*/\s*[dp]\b", " ", new)
            new = re.sub(r"\bdel\([^)]*\)", " ", new)
            if _SET_RE.search(new) or _SOCK_RE.search(new) or text_findings(
                    re.sub(r"^\S*[aic]\\?\s*(?=-|\S+:)|\\n|/\w*$", "\n", new), self.cwd):
                return True
        return False

    def ctr(self, args: list) -> Optional[str]:
        if not any(a in ("run", "create", "c", "containers", "exec") for a in args):
            return None
        for i, a in enumerate(args):
            if re.match(r"^--?privileged(?:=true)?$", a):
                return _PRIV
            if a.startswith("--mount"):
                why = mount_csv_reason(a.partition("=")[2] if "=" in a[:8] else "".join(args[i + 1:i + 2]), self.cwd)
                if why:
                    return why
        return None

    def docker(self, verb: str, args: list, c) -> Optional[str]:
        fl, i = _flags(args, "cHlfp", _RUN_BOOL - {"build"})
        files = [v for n, v in fl if n in ("f", "file")]
        rest = args[i:]
        composing = verb.endswith("-compose")
        while rest and rest[0] in ("container", "compose", "image", "buildx", "pod", "stack", "volume", "plugin",
                                   "service", "builder", "kube", "play", "swarm"):
            group, rest = rest[0], rest[1:]
            if group == "compose":
                composing = True
            if group in ("compose", "buildx", "builder"):
                fl, i = _flags(rest, "fp")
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
        if sub in ("run", "create", "exec", "update"):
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
        for t in self.fed(c):
            why = self.doc(t)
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

    def code_writes(self, src: str) -> Optional[str]:
        """Interpreter code that uses a container SDK."""
        if not _CODE_SDK_RE.search(src):
            return None
        if _CODE_SET_RE.search(src):
            return _PRIV
        for m in _CODE_VOL_RE.finditer(src):
            for lit in re.findall(r"[\"']([^\"'\n]{1,300})[\"']", m.group(0)):
                why = bind_reason(lit, self.cwd) if ":" in lit[2:] else (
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


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command breaks container isolation, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return "is too long to analyse and names container host access" if _LONG_RE.search(cmd) else None
    for t in hostpriv.decoded_texts(cmd):
        if not (_relevant(t) or "$'" in t):
            continue
        try:
            why = ContainerEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
