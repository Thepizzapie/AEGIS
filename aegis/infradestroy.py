"""Detection for ``rules.rule_infra_destroy_protect``: is this gone for good?

Plan (threat model in the rule's docstring). One question: does this command
irreversibly remove infrastructure or stored data that no local undo (git, a
trash folder, a rebuild) brings back? Per tool:

* infrastructure-as-code teardown (``terraform destroy``, ``cdk destroy``);
* cloud / hosting / database-hosting CLIs and their REST or GraphQL APIs;
* Kubernetes objects that own data or other objects (namespaces, PVCs, CRDs);
* data stores (``dropdb``, ``FLUSHALL``, ``dropDatabase()``), container volumes,
  volume managers, backups and snapshots;
* hosted repositories and published packages.

The shell walk (quoting, variables, wrappers, ``sh -c``, heredocs, scripts
saved and run in one command) is ``hostpriv._Eval``; only the judgement is here.
"""
from __future__ import annotations

import os
import re
from typing import Optional

from . import hostpriv
from .hostpriv import _Cmd, _base

_D = "delete"
# CLI -> (words that destroy, words whose objects are cheap to recreate).
_CLIS = {
    "gcloud": ("delete destroy purge delete-instances", "configurations tags message acks"),
    "az": ("delete purge delete-batch", "message tag blob entity"),
    "heroku": ("destroy delete reset", "keys domains access members drains buildpacks labs"),
    "fly": ("destroy delete remove", "ips certs"), "flyctl": ("destroy delete remove", "ips certs"),
    "railway": ("delete remove rm", "variables variable domain"), "supabase": ("delete", "secrets"),
    "neonctl": (_D, ""), "neon": (_D, ""), "pscale": (_D, "password"), "turso": ("destroy", ""),
    "wrangler": (_D, "object key secret consumer"), "netlify": (_D, ""), "render": (_D, ""),
    "vercel": ("rm remove delete-store", "env alias domains dns certs git"), "now": ("rm remove delete-store", "env alias domains dns certs git"),
    "firebase": ("delete remove", "target"),
    "doctl": ("delete rm d", "tag record ssh-key"), "hcloud": (_D, "ssh-key context"),
    "linode-cli": ("delete rm", "sshkeys"), "vultr-cli": ("delete destroy", "ssh-key"),
    "scw": ("delete terminate", "ssh-key"), "oci": ("delete terminate bulk-delete", ""), "ibmcloud": ("delete rm", ""),
    "openstack": ("delete purge", "keypair"), "cf": ("delete", ""), "eb": ("terminate", ""),
    "copilot": (_D, "secret"), "eksctl": (_D, "iamidentitymapping"), "kops": (_D, ""), "civo": ("delete remove rm", "sshkey"),
    "exo": ("delete rm", ""), "upctl": ("delete terminate", ""), "atlas": ("delete terminate", "accesslists"),
    "confluent": (_D, "context"), "databricks": (_D, ""), "snow": ("drop", "connection"),
    "argocd": (_D, ""), "flux": ("uninstall delete", ""), "velero": (_D, ""), "helm": ("uninstall delete del un", ""),
    "helmfile": ("destroy delete", ""),
    "cdk": ("destroy", ""), "cdktf": ("destroy", ""), "sst": ("remove", "secret"), "serverless": ("remove", ""),
    "sls": ("remove", ""), "sam": (_D, ""), "amplify": (_D, ""), "pulumi": ("destroy down", ""),
    "talosctl": ("reset", ""), "kubeadm": ("reset", ""), "influx": (_D, ""),
    "rabbitmqctl": ("reset force_reset delete_vhost purge_queue delete_queue", ""),
    "zfs": ("destroy", ""), "zpool": ("destroy", ""), "borg": (_D, ""), "glab": (_D, "issue label mr note variable ssh-key"),
    "bq": ("rm", ""), "rclone": ("purge delete", "config"), "vssadmin": (_D, ""), "wbadmin": (_D, ""),
    "mysqladmin": ("drop", ""), "lvremove": None, "vgremove": None, "wipefs": None, "deletelocalsnapshots": None,
}
_CLIS = {k: v and (frozenset(v[0].split()), frozenset(v[1].split())) for k, v in _CLIS.items()}
# A subcommand that does something else: what follows it is a name or a payload.
_OTHER = frozenset((
    "list", "ls", "get", "show", "describe", "logs", "log", "help", "status", "read", "search", "create", "new", "add",
    "history", "info", "version", "diff", "preview", "template", "lint", "completion", "docs", "explain", "find",
    "deploy", "invoke", "run", "call", "serve", "upgrade", "install", "build", "set", "unset", "exec", "ssh", "apply", "start",
    "stop", "restart", "config", "edit", "update", "scale", "connect", "proxy", "open", "launch", "local", "test", "publish",
    "push", "pull", "sync", "tail", "dev", "up", "rollback", "submit", "execute", "plugin", "repo", "link", "init", "login"))
# CLIs shaped `group group verb name`: the first word is never the verb, and
# some groups are called what is a verb elsewhere (`gcloud logging logs delete`).
_GROUPED = frozenset(("gcloud", "az", "oci", "openstack", "ibmcloud", "scw", "doctl", "hcloud", "argocd", "databricks", "glab", "confluent"))
_GROUP_NOUNS = frozenset(("logs", "log", "repo", "config", "search", "test"))
_DASHED = frozenset(("cf", "ibmcloud", "databricks", "oci"))
_DESTROY_WORD_RE = re.compile(r"^(?:permanent-)?(?:delete|destroy|terminate|purge)(?:-[a-z][\w-]*)?$|^[\w-]+-(?:delete|destroy|rm)$")
_TEXT_OPT_RE = re.compile(r"^--?(?:filter|query|name|message|description|desc|tags?|labels?|format|output|title|comment|m)$")
_TF = frozenset(("terraform", "tofu", "terragrunt", "opentofu", "tf"))
_KUBE = frozenset(("kubectl", "oc", "k", "kubecolor"))
_RUNNERS = frozenset(("npx", "bunx", "pnpx", "uvx", "pipx", "npm", "pnpm", "yarn", "bun", "poetry", "uv", "pdm",
                      "hatch", "bundle", "mise", "devbox", "rye", "pipenv", "dotenv", "asdf", "microk8s", "k3s"))
_RUNNER_ENVS = frozenset(("mise", "asdf", "dotenv", "dotenv-cli", "env-cmd"))
_RUNNER_NAMES = {"aws-cdk": "cdk", "firebase-tools": "firebase", "netlify-cli": "netlify", "awscli": "aws"}
_RUNNER_VALUED = frozenset(("-C", "--dir", "--cwd", "--filter", "-F", "--prefix", "--workspace", "-p", "--package", "--from",
                            "--with", "--python", "--project", "--directory", "-e", "--env-file", "--group", "--extra"))
# Programs that run the rest of their line, or a string, in some environment.
_ENVS = frozenset(("direnv", "aws-vault", "aws-okta", "saml2aws", "nix", "nix-shell", "doppler", "op", "chamber", "infisical",
                   "teller", "dotenvx", "heroku", "railway", "fly", "flyctl", "gcloud"))
_LOCAL_CTX_RE = re.compile(r"^(?:kind-|k3d-|minikube$|docker-desktop$|rancher-desktop$|orbstack$|colima)")
_FETCH = frozenset(("curl", "wget", "http", "https", "xh", "xhs", "curlie", "invoke-restmethod", "invoke-webrequest", "irm", "iwr"))
_DOCKERS = frozenset(("docker", "podman", "nerdctl", "docker-compose", "podman-compose"))

VERBS = frozenset(_CLIS) | _TF | _KUBE | _RUNNERS | _FETCH | _DOCKERS | _ENVS | frozenset((
    "aws", "sail", "cross-env", "cross-env-shell", "gsutil", "mc", "mcli", "s3cmd", "s5cmd", "gh", "npm", "nomad", "consul", "vault", "etcdctl", "restic",
    "dropdb", "mongosh", "mongo", "redis-cli", "valkey-cli", "keydb-cli", "tmutil", "btrfs", "kafka-topics", "kafka-topics.sh",
    "mix", "artisan", "manage.py", "typeorm", "sequelize", "sequelize-cli"))

_HOSTS_RE = re.compile(
    r"^(?:https?://)?(?:[^/@]*@)?(?:api\.cloudflare\.com|api\.digitalocean\.com|backboard\.railway\.(?:app|com)|api\.heroku\.com"
    r"|api\.vercel\.com|api\.netlify\.com|api\.fly\.io|api\.machines\.dev|api\.hetzner\.cloud|api\.linode\.com|api\.vultr\.com"
    r"|api\.render\.com|console\.neon\.tech|api\.supabase\.com|api\.planetscale\.com|api\.turso\.tech|cloud\.mongodb\.com"
    r"|api\.scaleway\.com|management\.azure\.com"
    r"|(?:compute|container|sqladmin|cloudresourcemanager|run|cloudfunctions|spanner|redis|file|bigquery|dns)\.googleapis\.com)(?=[:/?]|$)", re.IGNORECASE)
_GH_REPO_RE = re.compile(r"^(?:https?://api\.github\.com)?/?repos/[^/?]+/[^/?]+/?$", re.IGNORECASE)
_GL_PROJECT_RE = re.compile(r"^(?:https?://[^/]+/api/v4)?/?projects/[^/?]+/?$", re.IGNORECASE)
_SEARCH_RE = re.compile(r"^(?:https?://)?(?:[^/@]*@)?([^/:]+):9200/(?:_all|[^_/?][^/?]*)/?(?:\?.*)?$")
_LOCAL_RE = re.compile(r"^(?:\w+://)?(?:[^/@]*@)?(?![^/?#]*@)(?:localhost|127(?:\.\d+){3}|\[?::1\]?|0\.0\.0\.0|localstack|host\.docker\.internal)(?=[:/]|$)", re.IGNORECASE)
_MUTATION_RE = re.compile(r"\bmutation\b", re.IGNORECASE)
_MUTATES_RE = re.compile(r"delete|destroy|remove|wipe", re.IGNORECASE)
_MONGO_RE = re.compile(
    r"\bdropDatabase\s*\(|\.drop\s*\(\s*(?:\{[^){]{0,300})?\)|\.deleteMany\s*\(\s*(?:\{\s*\}\s*)?[,)]|\.remove\s*\(\s*\{\s*\}\s*[,)]")
_REDIS_RE = re.compile(r"^[ \t]*(?:FLUSHALL|FLUSHDB)\b", re.IGNORECASE | re.MULTILINE)
_UNPROTECT_RE = re.compile(
    r"^--no-(?:enable-)?(?:deletion|termination)-protection(?:-enabled)?$|^--no-disable-api-termination$")
_AWS_SMALL_RE = re.compile(
    r"^terminate-session$|^delete-(?:change-set|function-concurrency|alias|parameters|message(?:-batch)?|item|object|tags?|tagging|alarms|log-stream|access-key|bucket-\w[\w-]*|object-tagging"
    r"|public-access-block|session|login-profile|dashboards?|parameter|route|rule|key-pair|scheduled-action|network-interface"
    r"|\w+-policy|\w+-tags|tags-\w+)$")
_AWS_VALUED = frozenset(("--region", "--profile", "--output", "--query", "--endpoint-url", "--color", "--ca-bundle",
                         "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format"))
_KUBE_VALUED = re.compile(r"^(?:-n|--namespace|--context|--kubeconfig|--cluster|--user|-l|--selector|-f|--filename|-k|--kustomize"
                          r"|-s|--server|--token|--as|--as-group|--as-uid|-v|--v|--vmodule|--request-timeout|--cache-dir|--certificate-authority"
                          r"|--client-key|--client-certificate|--tls-server-name|--username|--password|--profile|--log-\w+|--field-selector|--grace-period|--timeout|-o|--output|--cascade)$")
_KUBE_KINDS = {
    "ns": "a namespace and everything in it", "namespace": "a namespace and everything in it",
    "project": "a namespace and everything in it",
    "pvc": "a persistent volume and its data", "persistentvolumeclaim": "a persistent volume and its data",
    "pv": "a persistent volume and its data", "persistentvolume": "a persistent volume and its data",
    "crd": "a resource definition and every object of its kind",
    "customresourcedefinition": "a resource definition and every object of its kind",
    "volumesnapshot": "a volume snapshot", "volumesnapshotcontent": "a volume snapshot", "node": "a cluster node",
}
_KUBE_CHEAP = frozenset(("po", "pod", "job", "event", "ev", "replicaset", "rs", "cronjob", "cj"))
_FRAMEWORK_RE = re.compile(
    r"^(?:migrate:(?:fresh|reset|refresh)|db:(?:wipe|drop|drop:all)|ecto\.(?:drop|reset)|schema:drop|doctrine:(?:database|schema):drop)$")
_TESTISH_RE = re.compile(r"^(?:tests?|testing|tmp|scratch|ci)(?:[_-]|\d*$)|[_-](?:tests?|testing|tmp|scratch|ci)[_-]?\d*$", re.IGNORECASE)

# SDK calls in interpreter code
_SDK_RE = re.compile(r"\bboto3?\b|botocore|aws-sdk|google\.cloud|@google-cloud|azure\.|@azure/|kubernetes|pymongo|mongodb|mongoose|redis"
                     r"|digitalocean|cloudflare|requests|httpx|urllib|fetch\(|axios", re.IGNORECASE)
_SDK_CALL_RE = re.compile(
    r"\.(?:delete|terminate|purge|force_delete)_(?:bucket|table|db_\w+|cluster|cache_\w+|stack|instances|volume|snapshot|"
    r"backup|recovery_point|file_system|domain|hosted_zone|repository|namespace\w*|persistent_volume\w*|node|database|"
    r"replication_group|log_group|queue|stream|function|secret|user_pool|vault|project|service|server|droplet)\s*\("
    r"|\.object(?:s|_versions)\.(?:(?:all|filter)\([^)\n]{0,200}\)\.)?delete\s*\(|\.delete_objects\s*\("
    r"|\b(?:Bucket|Table|Instance|Cluster|Stack|Volume)\([^)\n]{0,200}\)\.(?:delete|terminate)\s*\("
    r"|\.(?:delete(?:Bucket|Table|DBInstance|DBCluster|Cluster|Stack|Volume|Snapshot)|terminateInstances)\s*\(|\.schedule_key_deletion\s*\("
    r"|\b(?:Delete(?:Bucket|Table|DB\w+|Cluster|Stack|Volume|Snapshot|FileSystem|HostedZone|Repository)|TerminateInstances)Command\s*\("
    r"|\.drop_database\s*\(|\bdropDatabase\s*\(|\.flush(?:all|db|All|Db)\s*\(")
_CODE_HTTP_RE = re.compile(
    r"\.delete\s*\(\s*(?:url\s*=\s*)?[fr]?['\"`]([^'\"`\s]+)|\brequest\s*\(\s*['\"]DELETE['\"]\s*,\s*(?:url\s*=\s*)?[fr]?['\"`]([^'\"`\s]+)"
    r"|\bfetch\s*\(\s*['\"`]([^'\"`\s]+)['\"`][^)]{0,300}?['\"]DELETE['\"]", re.IGNORECASE)

_RELEVANT_RE = re.compile(
    r"delet|destroy|terminat|purg|remov|uninstall|\brm\b|\brb\b|\bdel\b|\bun\b|\bd\b|\bdown\b|reset|drop|flush|wipe|prune|unpublish"
    r"|protection|disable|forget|--volumes|replace|refresh|mkfs|retention|fresh|\bstop\b|suspend|close-account", re.IGNORECASE)
_PS_RE = re.compile(r"^remove-(?:az|s3|ec2|rds|ddb|eks|ecs|efs|cfn|kms|lm|gc|r53|ecr|elc|es|azure)\w+$")
_MAX_SCRIPT = 64_000
_SHEBANG_SH_RE = re.compile(r"^#!.*?\b(?:ba|z|da|k|a)?sh\b")


def _mutates(text: str) -> bool:
    """A GraphQL mutation that deletes. Two linear searches, not one `.*?`."""
    m = _MUTATION_RE.search(text)
    return bool(m) and _MUTATES_RE.search(text, m.end()) is not None


def _plain(args: list) -> list:
    """Words that cannot be the value of the option before them."""
    return [a for i, a in enumerate(args) if not a.startswith("-") and not (
        i and args[i - 1].startswith("-") and "=" not in args[i - 1])]


def _value(args: list, *names: str) -> str:
    """The last value given to an option, as ``--x v`` or ``--x=v``."""
    got = ""
    for i, a in enumerate(args):
        for n in names:
            if a == n:
                got = args[i + 1] if i + 1 < len(args) else ""
            elif a.startswith(n + "=") and n.startswith("--"):
                got = a[len(n) + 1:]
            elif len(n) == 2 and a.startswith(n) and len(a) > 2:
                got = a[2:].lstrip("=")
            elif n == "-X" and re.match(r"-[sSfkLviIgNnjqOJ0-9#]+X", a):          # curl -sX DELETE, -sXDELETE
                got = a.partition("X")[2] or "".join(args[i + 1:i + 2])
    return got


def _dry(args: list) -> bool:
    flags = [a for a in args if re.match(r"--(?:no-)?dry-?run(?:=|$)|--preview-only$", a)]
    return bool(flags) and not re.search(r"--no-|=(?:none|false)$", flags[-1])


def _short(args: list, ch: str) -> bool:
    return any(re.fullmatch(r"-[a-zA-Z]*%s[a-zA-Z]*" % ch, a) for a in args)


def _cli(verb: str, args: list) -> bool:
    """A table CLI whose subcommand destroys something that matters."""
    spec = _CLIS[verb]
    if spec is None:
        return bool(args)
    words, cheap = spec
    plain, seen = set(_plain(args)), []
    for i, a in enumerate(args[:60]):
        if a.startswith("-") or i and _TEXT_OPT_RE.match(args[i - 1]):
            continue
        low = a.lower()
        parts = set(low.split(":"))
        if low in ("alpha", "beta") and not seen:
            continue
        if parts & words or verb in _DASHED and _DESTROY_WORD_RE.match(low) and not (seen and verb == "cf"):
            return low == "delete-batch" or not any(
                b in cheap or b.rstrip("s") in cheap for w in seen + [low] for b in w.split(":"))
        if a in plain:
            first, _ = not seen, seen.append(low)
            if parts & _OTHER and not (verb in _GROUPED and (first or low in _GROUP_NOUNS)):
                return False
    return False


_STDIN_PROGRAMS = hostpriv._SHELLS | {"mongosh", "mongo", "redis-cli", "valkey-cli", "keydb-cli"}
_FILTERS = frozenset(("cat", "sed", "head", "tail", "envsubst", "tr", "grep", "bat"))      # text in, text out
_ASSIGNS_RE = re.compile(r"(\w+)\+?=")
_KEYWORDS = frozenset(("if", "then", "do", "else", "elif", "while", "until", "!", "{", "}", "time", "command", "builtin"))
_EVALS = hostpriv._SHELLS | {"eval", "ssh"}


class InfraEval(hostpriv._Eval):
    VERBS = VERBS
    FLOOD = "runs too many nested commands to analyse and names destructive infrastructure tools"

    def __init__(self, cwd: Optional[str]):
        super().__init__(cwd)
        self.scripts = 0                             # files read because they will run
        self.depth = 0
        self.piping: list = []                       # files flowing down this pipeline
        if self.cwd:
            self.vars["PWD"] = [self.cwd]

    # -- not host privilege: switch that judgement off
    def kind(self, word: str) -> str:
        return ""

    def names_strict(self, args: list) -> bool:
        return False

    def file_write(self, verb: str, args: list) -> Optional[str]:
        return None

    def redirect(self, outs: list, c: _Cmd) -> Optional[str]:
        return None

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def code_writes(self, src: str) -> Optional[str]:
        return code_reason(src)

    def scoped(self, words: list) -> dict:
        """`A=1 cmd`, `env A=1 cmd`: A is set for that command only. The
        values to put back after it."""
        names = [m.group(1) for m in (_ASSIGNS_RE.match(w) for w in words[:20]) if m]
        i = 0                                        # `time A=1`, `function f { A=1`: not a command yet
        while names and i < len(words) and (words[i] in _KEYWORDS or words[i] == "function"):
            i += 1 + (words[i] == "function" or words[i:i + 2] == ["time", "-p"])
        rest = words[i:]
        if not rest or rest[0] in hostpriv._DECLARES or all(_ASSIGNS_RE.match(w) or w == "}" for w in rest):
            return {}
        return {n: self.vars.get(n) for n in names}

    def one(self, words: list, c: _Cmd, depth: int) -> Optional[str]:
        before, self.depth = self.depth, depth
        scoped = self.scoped(words)
        try:
            return super().one(words, c, depth) or self.script(words, depth)
        finally:
            self.depth = before
            self.vars.update(scoped)

    def command(self, c: _Cmd, depth: int) -> Optional[str]:
        """`bash < down.sh`, `cat down.sh | bash`: a file on stdin is judged
        only where stdin is a program; for anything else it is data."""
        scoped = self.scoped(c.words)
        try:
            return self.fed(c, depth)
        finally:
            self.vars.update(scoped)

    def fed(self, c: _Cmd, depth: int) -> Optional[str]:
        words = self._fill(c.words, 0) if c.ins or self.piping else c.words
        flowing = self.piping if c.piped else []
        if c.stdin is None and (c.ins or flowing) and self.runs_stdin(words):
            c.stdin = "\n".join(filter(None, map(self.read, (self._fill(c.ins, 0) or flowing)[:4]))) or None
        if self.piping and not c.piped and any(hostpriv._SUB in w for w in c.words) and _base(c.words[0]) in _EVALS:
            self.outputs = self.outputs[-7:] + list(filter(None, map(self.read, self.piping[:4])))       # `eval "$(cat down.sh)"`
        why = super().command(c, depth)
        if c.words != ["}"]:                         # `{ cat down.sh; } | bash`
            before = self.cwd
            words = self.unwrap(self._fill(c.words, 0)) if len(c.words) < 200 else c.words
            self.cwd = before
            self.piping = (_plain(words[1:])[-4:] + self._fill(c.ins, 0) + flowing)[:8] if (
                words and _base(words[0]) in _FILTERS and all(o in ("/dev/null", "/dev/stderr") for o in c.outs)) else []
        return why

    def runs_stdin(self, words: list) -> bool:
        before = self.cwd
        words = self.unwrap(list(words))
        self.cwd = before
        if not words:
            return False
        verb, args = _base(words[0]), words[1:]
        if (verb in hostpriv._CARRIERS or verb in _ENVS or verb in _RUNNERS and verb != "bun") and verb not in hostpriv._SHELLS:
            # `ssh h 'bash -s'`, `docker exec -i c sh`, `poetry run bash`
            if verb == "ssh" and sum(not a.startswith("-") and not (i and re.fullmatch(r"-\w*[bcDEeFIiJLlmOopQRSWw]", args[i - 1]))
                                     for i, a in enumerate(args[:40])) == 1:
                return True
            if verb == "heroku":                     # its own options may come last
                args = [a for i, a in enumerate(args) if not re.match(r"-[ar]$|--(?:app|remote|size)\b", a)
                        and not (i and args[i - 1] in ("-a", "-r", "--app", "--remote", "--size"))]
            args = [w for a in args[:40] for w in a.split()]
            at = next((i for i, a in enumerate(args) if _base(a) in _STDIN_PROGRAMS or hostpriv._INTERP_RE.match(_base(a))), None)
            return at is not None and self.runs_stdin(args[at:])
        if verb in hostpriv._SHELLS:
            i = 0
            while i < len(args) and args[i][:1] in ("-", "+") and len(args[i]) > 1:
                if not args[i].startswith("--") and ("c" in args[i] or "n" in args[i]):
                    return False
                if not args[i].startswith("--") and "s" in args[i]:
                    return True
                i += 1 + (args[i][-1] in "oO" and not args[i].startswith("--"))
            return i >= len(args) or args[i] in ("-", "/dev/stdin")
        if hostpriv._INTERP_RE.match(verb):
            if _base("".join(args[:1])) == "manage.py":
                return "shell" in args[1:3] and "-c" not in args
            first = next((a for a in args if a == "-" or not a.startswith("-") or re.match(r"-\w*[cemrp]$|--(?:eval|print)", a)), "-")
            return first in ("-", "/dev/stdin")
        return verb in ("mongosh", "mongo") and "--eval" not in args or (
            verb.endswith("-cli") and verb in _STDIN_PROGRAMS and "-x" not in args)

    def chdir(self, verb: str, args: list) -> None:
        super().chdir(verb, args)
        self.vars["PWD"] = [self.cwd] if self.cwd else None

    def remember_output(self, verb: str, args: list, c: _Cmd) -> None:
        super().remember_output(verb, args, c)
        said = None
        if verb in _KUBE and "get" in args and {"name", "-oname", "--output=name", "-o=name"} & set(args):
            at = args.index("get")                   # `kubectl get ns -o name | xargs kubectl delete`
            said = "".join(k.split(",")[0] + "/x" for k in _plain(args[at + 1:])[:1])
        if said:
            self.outputs = self.outputs[-7:] + [said]

    def read(self, name: str) -> str:
        """A small regular text file named on the command line, or ''."""
        if self.scripts >= 8 or not name or name[0] in "~$" + hostpriv._SUB or not (name.startswith("/") or self.cwd):
            return ""
        path = os.path.join(self.cwd or "/", name)
        try:
            if not os.path.isfile(path) or not 0 < os.path.getsize(path) <= _MAX_SCRIPT:
                return ""
            with open(path, "rb") as f:
                raw = f.read(_MAX_SCRIPT)
        except (OSError, ValueError):
            return ""
        if b"\0" in raw:
            return ""
        self.scripts += 1
        return raw.decode("utf-8", "replace")

    def script(self, words: list, depth: int) -> Optional[str]:
        """``./teardown.sh`` / ``bash teardown.sh``: read what is about to run."""
        if depth >= hostpriv._MAX_DEPTH or self.scripts >= 8:
            return None
        before = self.cwd
        try:
            words = self.unwrap(list(words))
            name, by_shell = self.script_name(words) if words else ("", False)
            text = self.read(name) if name else ""
        finally:
            self.cwd = before
        shebang = text.startswith("#!")
        if not text or shebang and not _SHEBANG_SH_RE.match(text) and not by_shell or not (
                shebang or by_shell or name.endswith((".sh", ".bash", ".zsh"))):
            return None
        why = self.text(text, depth + 1) if self.relevant(text) else None
        return f"runs '{name}', which {why}" if why else None

    @staticmethod
    def script_name(words: list) -> tuple:
        """(script file this command runs, whether a shell was named)"""
        verb, args = words[0], words[1:]
        if verb in ("source", "."):
            return "".join(args[:1]), True
        if _base(verb) not in hostpriv._SHELLS:
            return (verb if "/" in verb else ""), False
        i = 0
        while i < len(args) and args[i][:1] in ("-", "+") and len(args[i]) > 1:
            o = args[i]
            i += 1
            if o.startswith("--"):
                i += o in ("--rcfile", "--init-file")
            elif "c" in o:                           # `bash -c ./down.sh`
                word = "".join(args[i:i + 1])
                return (word if not re.search(r"\s", word) and "/" in word else ""), False
            elif "n" in o or "s" in o:
                return "", False                     # syntax check / reads stdin
            elif o[-1] in "oO":
                i += 1                               # -euo pipefail
        return "".join(args[i:i + 1]), True

    # -- one command
    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        if verb.startswith("terraform"):
            verb = "terraform"                       # terraform1.5, terraform_1.5.7
        if verb.startswith("remove-") and _PS_RE.match(verb):
            return None if any(a.lower() == "-whatif" for a in args) else self.gone(verb)
        if hostpriv._INTERP_RE.match(verb) and verb not in _RUNNERS:
            return self.framework(verb, args)
        if verb == "console" or verb in ("artisan", "manage.py", "mix", "typeorm", "sequelize", "sequelize-cli"):
            return self.framework(verb, [verb] + args)
        if verb.startswith("cross-env"):             # `cross-env A=b cdk destroy`
            return self.one(args, c, self.depth + 1)
        if verb in _ENVS:
            why = self.env_runner(verb, args, c)
            if why:
                return why
        if "--" in args[1:] and verb not in VERBS and verb not in hostpriv._CARRIERS:
            return self.one(args[args.index("--") + 1:], c, self.depth + 1)     # aws-vault exec prod -- X
        if verb.startswith("mkfs") and any(a.startswith("/dev/") for a in args):
            return "formats a disk"
        if verb not in VERBS:
            return None
        own = args[:args.index("--")] if "--" in args else args
        if "--help" in own or args[:1] == ["help"] or _dry(own):
            return None
        if verb in _CLIS:
            return self.table(verb, args)
        if verb in _TF:
            return self.terraform(verb, args)
        if verb in _KUBE:
            return self.kube(args)
        if verb in _DOCKERS:
            return self.docker(verb, args)
        if verb == "sail":
            return self.docker("docker-compose", args) or self.framework(verb, args)
        if verb in _FETCH:
            return self.http(verb, args, c)
        if verb == "npm" and _plain(args)[:1] == ["unpublish"]:
            return "unpublishes a package from the registry (npm unpublish)"
        if verb in _RUNNERS:
            return self.runner(verb, args, c)
        return self.other(verb, args, c)

    @staticmethod
    def gone(what: str) -> str:
        return f"permanently deletes infrastructure or stored data (`{what}`)"

    def env_runner(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """`aws-vault exec prod terraform destroy`, `doppler run --command "…"`"""
        low = self.depth + 1
        for i, a in enumerate(args[:args.index("--")] if "--" in args else args[:40]):
            name, eq, val = a.partition("=")
            if name in ("--command", "--run", "-c", "-C"):
                rest = [val] if eq else args[i + 1:]
                why = (self.text(rest[0], low) if re.search(r"\s", rest[0]) else self.one(rest, c, low)) if rest else None
                if why:
                    return why
        if "--" in args:
            return self.one(args[args.index("--") + 1:], c, low)
        at = next((i for i, a in enumerate(args[:20]) if a in ("exec", "run", "run:detached", "ssh")), None)
        if at is None or verb == "gcloud":
            return None
        for i in range(at + 1, min(len(args), at + 8)):
            if re.search(r"\s", args[i]):            # heroku run "dropdb prod"; not git commit -m ".."
                early = len(_plain(args[at + 1:i])) <= (verb in ("fly", "flyctl", "direnv", "aws-vault", "chamber"))
                why = self.text(args[i], low) if early else None
                if why:
                    return why
                continue
            b = _base(args[i])
            if b in self.VERBS or b in hostpriv._CARRIERS or b in hostpriv._WRAPPERS or hostpriv._INTERP_RE.match(b) or args[i].startswith("./") or (
                    "/" in args[i] and args[i].endswith(".sh")):
                return self.one(args[i:], c, low)
        return None

    def table(self, verb: str, args: list) -> Optional[str]:
        if verb == "helm" and _LOCAL_CTX_RE.match(_value(args, "--kube-context")):
            return None
        if any(map(_UNPROTECT_RE.match, args)):
            return f"turns off deletion protection (`{verb}`)"
        if verb == "gcloud" and "storage" in _plain(args)[:2] and "rm" in args:
            wide = _short(args, "[rR]") or "--recursive" in args or any("*" in a for a in args)
            return self.gone("gcloud storage rm") if wide else None
        if verb == "pulumi" and {"stack", "rm"} <= set(args):
            return self.gone("pulumi stack rm")
        if verb == "supabase" and {"storage", "rm"} <= set(args) and (_short(args, "r") or "--recursive" in args):
            return self.gone("supabase storage rm")
        if verb == "glab" and args[:1] == ["api"]:
            return self.api(verb, args)
        if verb == "zfs" and args[:1] == ["destroy"] and _short(args[1:], "n"):
            return None                              # a dry run
        if verb == "wipefs" and not (_short(args, "a") or _short(args, "o") or "--all" in args):
            return None                              # lists signatures
        return self.gone(verb + " " + next((a for a in args if not a.startswith("-")), "")) if _cli(verb, args) else None

    def terraform(self, verb: str, args: list) -> Optional[str]:
        plain = [a for a in args if not a.startswith("-")]
        flags = {re.sub(r"^--", "-", a) for a in args}
        extra = " ".join(str((v or [""])[0]) for k, v in self.vars.items() if k.startswith("TF_CLI_ARGS"))
        sub = next((a for a in plain if a in ("destroy", "destroy-all", "apply", "plan", "workspace", "state", "import", "output", "show")), "")
        if sub in ("destroy", "destroy-all"):
            return self.gone(verb + " destroy")
        if sub == "apply" and (flags & {"-destroy", "-destroy=true"} or re.search(r"-destroy\b(?!=false)", extra)):
            return self.gone(verb + " apply -destroy")
        if sub == "apply" and any(f.startswith("-replace") for f in flags):
            return "destroys and recreates a resource (`%s apply -replace`)" % verb
        return None

    def kube(self, args: list) -> Optional[str]:
        words, i = [], 0
        while i < len(args):
            if args[i].startswith("-"):
                i += 1 + bool(_KUBE_VALUED.match(args[i]))
                continue
            words.append(args[i])
            i += 1
        if words[:1] != ["delete"] or _LOCAL_CTX_RE.match(_value(args, "--context")):
            return None
        kinds = []
        for n, w in enumerate(words[1:]):
            if n and "/" not in w:
                continue
            kinds += [k.split("/")[0].split(".")[0].lower() for k in w.split(",")]
        kinds = [k if k in _KUBE_KINDS or k in _KUBE_CHEAP else k[:-1] if k.endswith("s") else k for k in kinds]
        for k in kinds:
            if k in _KUBE_KINDS:
                return f"deletes {_KUBE_KINDS[k]} from a Kubernetes cluster"
        every = any(re.fullmatch(r"--all(?:=true)?", a) for a in args)
        if every and not (kinds and set(kinds) <= _KUBE_CHEAP):
            return "deletes every object of a kind from a Kubernetes namespace"
        return None

    def docker(self, verb: str, args: list) -> Optional[str]:
        top = next((a for a in args if a in ("compose", "volume", "system", "run", "exec", "container", "image", "network")), "")
        if verb.endswith("-compose") or top == "compose":
            i = 0 if verb.endswith("-compose") else args.index("compose") + 1
            while i < len(args) and args[i].startswith("-"):
                i += 1 + (args[i] in ("-f", "--file", "-p", "--project-name", "--profile", "--env-file", "--project-directory",
                                      "-c", "--context", "-H", "--host", "--parallel", "--ansi", "--progress"))
            if args[i:i + 1] in (["down"], ["rm"]) and (_short(args[i:], "v") or any(
                    re.fullmatch(r"--volumes(?:=true)?", a) for a in args[i:])):
                return "deletes the volumes of a Compose project, and the data in them"
            return None
        first = next((i for i, a in enumerate(args) if a in ("volume", "system", "run", "exec", "container", "image")), None)
        rest = args[first:] if first is not None else []
        sub = _plain(rest[1:])[:1]
        if rest[:1] == ["volume"] and sub and sub[0] in ("rm", "remove", "prune") or (
                rest[:1] == ["system"] and "prune" in rest and any(re.fullmatch(r"--volumes(?:=true)?", a) for a in rest)) or (
                rest[:2] == ["system", "reset"]):
            return "deletes container volumes, and the data in them"
        m = [i for i, a in enumerate(args[:60]) if re.search(       # hashicorp/terraform, amazon/aws-cli
            r"(?:^|/)(?:terraform|opentofu|aws-cli|terragrunt|kubectl|helm)(?:[:@]|$)", a)]
        if rest[:1] == ["run"] and m:
            name = re.split(r"[:@]", args[m[0]].rsplit("/", 1)[-1])[0]
            name = {"aws-cli": "aws", "opentofu": "tofu"}.get(name, name)
            return self.grant(name, args[m[0] + 1:], _Cmd())
        return None

    def api(self, verb: str, args: list) -> Optional[str]:
        """`gh api -X DELETE repos/o/r`"""
        if _value(args, "-X", "--method").upper() == "DELETE" and any(
                _GH_REPO_RE.match(a) or _GL_PROJECT_RE.match(a) for a in args[1:]):
            return self.gone(verb + " api DELETE")
        return None

    def http(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        method = _value(args, "-X", "--request", "--method").upper()
        if verb in ("http", "https", "xh", "xhs", "curlie") and any(a.upper() == "DELETE" for a in args):
            method = "DELETE"
        low = [a.lower() for a in args]
        if "-method" in low:
            method = "".join(args[low.index("-method") + 1:][:1]).upper()
        urls = [a[6:] if a.startswith("--url=") else a for a in args]
        if method == "DELETE":
            for u in urls:
                if _HOSTS_RE.match(u) or _GH_REPO_RE.match(u) and "api.github" in u or (
                        _GL_PROJECT_RE.match(u) and "/api/v4/" in u):
                    return "sends a DELETE to a hosting provider's API"
                m = _SEARCH_RE.match(u)
                if m and not _LOCAL_RE.match(u):
                    return "deletes a search index"
        body = "\n".join(a for a in args if len(a) > 8) + (c.stdin or "") + ("\n".join(self.outputs) if c.piped else "")
        if any(map(_HOSTS_RE.match, urls)) and _mutates(body):
            return "sends a delete mutation to a hosting provider's API"
        return None

    def runner(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """`npx cdk destroy`, `poetry run aws ..`, `pnpm exec sst remove`"""
        i = 0
        while i < len(args):
            if args[i].startswith("-") and args[i] != "--":
                if args[i] in ("-c", "--call") and verb != "dotenv":
                    return self.text("".join(args[i + 1:i + 2]), self.depth + 1)
                i += 1 + (args[i] in _RUNNER_VALUED or args[i] == "-w" and verb in ("npm", "npx"))      # a bare flag in pnpm
            elif args[i] in ("exec", "dlx", "x", "run", "tool", "--"):
                i += 1
            elif args[i] == "workspace":             # `yarn workspace NAME cdk destroy`
                i += 2
            else:
                break
        rest = args[i:]
        if not rest or rest[0] in ("remove", "rm", "add", "install", "uninstall"):
            return None                              # the package manager's own
        name = re.sub(r"(?<=[\w])@[^/]*$", "", rest[0])
        name = _RUNNER_NAMES.get(_base(name), name)
        low = self.depth + 1
        why = self.one([name] + [a for k, a in enumerate(rest[1:]) if k or a != "--"], c, low)
        if why or not {verb, name} & _RUNNER_ENVS:
            return why
        if "--" in rest:                             # `mise x aws-cli@2 -- aws s3 rb`
            return self.one(rest[rest.index("--") + 1:], c, low)
        at = next((i for i, a in enumerate(rest[1:9], 1) if _base(a) in self.VERBS), None)
        return self.one(rest[at:], c, low) if at else None

    def framework(self, verb: str, args: list) -> Optional[str]:
        """`php artisan migrate:fresh`, `python manage.py flush`, `mix ecto.drop`"""
        if re.search(r"--env[= ]test|APP_ENV=test", " ".join(args[:40])) or "test" in (
                (self.vars.get(k) or [""])[0] for k in ("MIX_ENV", "APP_ENV", "NODE_ENV", "RAILS_ENV")):
            return None
        for i, a in enumerate(args[:12] if "--help" not in args else ()):
            if _FRAMEWORK_RE.match(a) or a == "flush" and i and _base(args[i - 1]) in ("manage.py", "django"):
                return f"drops every table of the configured database (`{a}`)"
        return None

    def other(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        plain = _plain(args)
        wide = _short(args, "[rR]") or "--recursive" in args
        said = "\n".join([c.stdin or ""] + (self.outputs if c.piped else []))
        if verb == "aws":
            return self.aws(args)
        if verb == "gsutil":
            if "rb" in args or "rm" in args and (_short(args, "[rR]") or any("*" in a for a in args)) or (
                    "rsync" in args and _short(args, "d") and not _short(args, "n")):
                return self.gone("gsutil")
        elif verb in ("mc", "mcli", "s3cmd", "s5cmd"):
            if plain[:1] == ["rb"] or "rb" in args or {"rm", "del"} & set(args) and (wide or any("*" in a for a in args)):
                return self.gone(verb)
        elif verb == "gh":
            if args[:1] == ["api"]:
                return self.api(verb, args)
            if args[:2] in (["repo", "delete"], ["release", "delete"]):
                return self.gone(" ".join(["gh"] + args[:2]))
        elif verb == "nomad":
            if any(re.match(r"--?purge", a) for a in args) or args[:1] in (["namespace"], ["volume"]) and _D in args[1:2]:
                return self.gone("nomad")
        elif verb == "consul":
            if args[:2] == ["kv", _D] and any(re.match(r"--?recurse", a) for a in args):
                return self.gone("consul kv delete -recurse")
        elif verb == "vault":
            if args[:2] in (["secrets", "disable"], ["kv", "destroy"], ["namespace", _D]) or args[:3] == ["kv", "metadata", _D]:
                return self.gone("vault " + " ".join(args[:2]))
        elif verb == "etcdctl":
            if "del" in args and any(re.match(r"--(?:prefix|from-key)(?:=true)?$", a) for a in args):
                return self.gone("etcdctl del --prefix")
        elif verb == "restic":
            if "forget" in args and not any(a.startswith("--keep-") for a in args):
                return "deletes backup snapshots (`restic forget`)"
        elif verb == "tmutil":
            if any(a.lower().startswith(_D) for a in args[:1]):
                return "deletes backup snapshots (`tmutil`)"
        elif verb == "btrfs":
            if args[:1] and "subvolume".startswith(args[0]) and args[1:2] == [_D]:
                return self.gone("btrfs subvolume delete")
        elif verb.startswith("kafka-topics"):
            if "--delete" in args:
                return self.gone("kafka-topics --delete")
        elif verb == "dropdb":
            host = _value(args, "-h", "--host") or (self.vars.get("PGHOST") or [""])[0]
            names = [a for i, a in enumerate(args) if not a.startswith("-") and not (
                i and re.fullmatch(r"-[hpU]|--(?:host|port|username|maintenance-db)", args[i - 1]))]
            local = not host or host.startswith("/") or _LOCAL_RE.match(host)
            if not (local and names and _TESTISH_RE.search(names[-1])):
                return "drops a database (`dropdb`)" if args else None
        elif verb in ("mongosh", "mongo"):
            if _MONGO_RE.search("\n".join(args) + "\n" + said):
                return "drops MongoDB data"
        elif verb.endswith("-cli"):
            said = "" if "-x" in args else said      # stdin is a value
            if any(a.upper() in ("FLUSHALL", "FLUSHDB") for a in args) or _REDIS_RE.search(said) or any(
                    re.search(r"flush(?:all|db)", a, re.IGNORECASE) and re.search(r"redis\.p?call", a) for a in args):
                return f"empties a Redis database (`{verb}`)"
        return None

    def aws(self, args: list) -> Optional[str]:
        path, i = [], 0
        while i < len(args) and len(path) < 2:
            if args[i].startswith("-"):
                i += 1 + (args[i] in _AWS_VALUED)
                continue
            path.append(args[i])
            i += 1
        if len(path) < 2 or "help" in path or args[-1:] == ["help"] or any(a.startswith("--generate-cli-skeleton") for a in args) or (
                _LOCAL_RE.match(_value(args, "--endpoint-url"))):
            return None
        svc, op = path
        if svc == "s3":
            if op == "rb" or op == "rm" and "--recursive" in args:
                return self.gone("aws s3 " + op)
            return None
        if any(map(_UNPROTECT_RE.match, args)) or (
                op.startswith("modify-db-") and _value(args, "--backup-retention-period") == "0") or (
                op == "put-bucket-versioning" and "Suspended" in " ".join(args)):
            return f"turns off deletion protection or backups (`aws {svc} {op}`)"
        if re.match(r"(?:(?:batch-|force-)?delete|terminate|purge|destroy)-", op) and not _AWS_SMALL_RE.match(op) or op in (
                "schedule-key-deletion", "close-account"):
            return self.gone(f"aws {svc} {op}")
        return None


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that calls a cloud SDK or hosting API to destroy."""
    if not _SDK_RE.search(src):
        return None
    if _SDK_CALL_RE.search(src) or re.search(r"pymongo|MongoClient", src) and (
            _MONGO_RE.search(src) or re.search(r"\.delete_many\s*\(\s*\{\s*\}", src)):
        return "calls an SDK that permanently deletes infrastructure or stored data"
    for m in _CODE_HTTP_RE.finditer(src):
        if _HOSTS_RE.match(next((g for g in m.groups() if g), "")):
            return "sends a DELETE to a hosting provider's API"
    if re.search(r"backboard\.railway|api\.fly\.io", src) and _mutates(src):
        return "sends a delete mutation to a hosting provider's API"
    return None


# ------------------------------------------------------------- MCP tools -----
_MCP_VERBS = frozenset(("delete", "destroy", "terminate", "drop", "purge", "wipe", "remove", "uninstall", "reset", "teardown", "flush"))
_MCP_NOUNS = frozenset((
    "project", "database", "db", "cluster", "namespace", "volume", "bucket", "instance", "server", "vm", "droplet",
    "stack", "environment", "service", "backup", "snapshot", "repository", "repo", "zone", "vpc", "collection", "table",
    "app", "application", "deployment", "infrastructure", "release", "keyspace", "topic", "queue", "tenant", "warehouse"))
_MCP_IAC_RE = re.compile(r"terraform|tofu|terragrunt|pulumi|cdk|cloudformation", re.IGNORECASE)
_MCP_KUBE_RE = re.compile(r"kube|k8s|helm|openshift|(?<![a-z])(?:gke|eks|aks)(?![a-z])", re.IGNORECASE)


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`mcp__railway__volume_delete`, `mcp__k8s__resources_delete {kind: Namespace}`.

    The noun has to be what is deleted -- the last word, past the verb:
    `delete_project_item` and `remove_task_from_project` delete neither."""
    op = str(tool or "").split("__")[-1]
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", op[:300])]
    verbs = _MCP_VERBS & set(words)
    if not verbs or words[0] in ("list", "get", "describe", "read", "search", "show", "preview", "plan") or {"from", "in"} & set(words):
        return None
    gone = f"permanently deletes infrastructure or stored data (tool '{tool}')"
    if {"destroy", "teardown"} & verbs and _MCP_IAC_RE.search(tool):
        return gone
    rest = [w for w in words if w not in _MCP_VERBS]
    while len(rest) > 1 and (rest[-1] in ("id", "name", "by", "v", "tool", "permanently", "all") or rest[-1].isdigit()):
        rest.pop()                                   # delete_project_by_id, delete_cluster_v2
    if verbs == {"reset"} and not {"database", "db", "cluster"} & set(rest):
        return None
    last = rest[-1] if rest else ""
    noun = last if last in _MCP_NOUNS else last[:-1]
    if noun in _MCP_NOUNS and not (noun.startswith("app") and verbs <= {"terminate", "reset"}) or rest[-2:] == ["resource", "group"]:
        return gone
    if _MCP_KUBE_RE.search(tool):
        if "uninstall" in verbs:
            return gone
        kind = next((str(args[k]) for k in ("kind", "resourceType", "resource_type", "resource", "type") if isinstance(args.get(k), str)), "")
        k = re.split(r"[./]", kind.lower())[0] if kind else "".join(rest)
        k = k if k in _KUBE_KINDS else k.rstrip("s")
        if k in _KUBE_KINDS:
            return f"deletes {_KUBE_KINDS[k]}"
    return None


# ------------------------------------------------------------ entry points ---
def _relevant(text: str) -> bool:
    return bool(_RELEVANT_RE.search(text) or _RELEVANT_RE.search(re.sub(r"['\"\\]", "", text)))


def unanalysable(text: str) -> Optional[str]:
    names = _relevant(text) and re.search(
        r"(?<![\w-])(?:%s)(?![\w-])" % "|".join(re.escape(v) for v in sorted(VERBS - _FETCH - _RUNNERS - {"k", "now", "tf", "fly"})), text)
    return "names destructive infrastructure tools and could not be analysed" if names else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command irreversibly destroys infrastructure or data, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            why = InfraEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
