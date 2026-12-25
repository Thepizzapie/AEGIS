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
    "gcloud": ("delete destroy purge", "configurations tags message acks"),
    "az": ("delete purge delete-batch", "message tag"),
    "heroku": ("destroy delete reset", "keys domains access members drains buildpacks labs"),
    "fly": ("destroy delete remove", "ips certs"), "flyctl": ("destroy delete remove", "ips certs"),
    "railway": ("delete remove rm", "variables variable domain"), "supabase": ("delete", "secrets"),
    "neonctl": (_D, ""), "neon": (_D, ""), "pscale": (_D, "password"), "turso": ("destroy", ""),
    "wrangler": (_D, "object key secret consumer"), "netlify": (_D, ""), "render": (_D, ""),
    "vercel": ("rm remove", "env alias domains dns certs git"), "now": ("rm remove", "env alias domains dns certs git"),
    "firebase": ("delete remove", "target"),
    "doctl": ("delete rm d", "tag record ssh-key"), "hcloud": (_D, "ssh-key context"),
    "linode-cli": ("delete rm", "sshkeys"), "vultr-cli": ("delete destroy", "ssh-key"),
    "scw": ("delete terminate", "ssh-key"), "oci": ("delete terminate bulk-delete", ""), "ibmcloud": (_D, ""),
    "openstack": ("delete purge", "keypair"), "cf": ("delete", ""), "eb": ("terminate", ""),
    "copilot": (_D, "secret"), "eksctl": (_D, "iamidentitymapping"), "kops": (_D, ""), "civo": ("delete remove rm", "sshkey"),
    "exo": ("delete rm", ""), "upctl": ("delete terminate", ""), "atlas": ("delete terminate", "accesslists"),
    "confluent": (_D, "context"), "databricks": ("delete permanent-delete delete-scope", ""), "snow": ("drop", "connection"),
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
_READS = frozenset((
    "list", "ls", "get", "show", "describe", "logs", "log", "help", "status", "read", "search", "create", "new", "add",
    "history", "info", "version", "diff", "preview", "template", "lint", "completion", "docs", "explain", "find"))
_DESTROY_WORD_RE = re.compile(r"^(?:(?:delete|destroy|terminate|purge)-[a-z]|[\w-]+-(?:delete|destroy|rm)$|(?:Delete|Terminate|Release)[A-Z])")
_TEXT_OPT_RE = re.compile(r"^--?(?:filter|query|name|message|description|desc|tags?|labels?|format|output|title|comment|m)$")
_TF = frozenset(("terraform", "tofu", "terragrunt", "opentofu", "tf"))
_KUBE = frozenset(("kubectl", "oc", "k", "kubecolor"))
_RUNNERS = frozenset(("npx", "bunx", "pnpx", "uvx", "pipx", "npm", "pnpm", "yarn", "bun", "poetry", "uv", "pdm",
                      "hatch", "bundle", "mise", "devbox", "rye", "pipenv", "dotenv", "microk8s", "k3s", "minikube"))
_FETCH = frozenset(("curl", "wget", "http", "https", "xh", "xhs", "curlie", "invoke-restmethod", "invoke-webrequest", "irm", "iwr"))
_DOCKERS = frozenset(("docker", "podman", "nerdctl", "docker-compose", "podman-compose"))

VERBS = frozenset(_CLIS) | _TF | _KUBE | _RUNNERS | _FETCH | frozenset((
    "aws", "gsutil", "mc", "mcli", "s3cmd", "s5cmd", "gh", "npm", "nomad", "consul", "vault", "etcdctl", "restic",
    "dropdb", "mongosh", "mongo", "redis-cli", "valkey-cli", "keydb-cli", "tmutil", "btrfs", "kafka-topics", "kafka-topics.sh",
    "mix", "artisan", "manage.py", "typeorm", "sequelize", "sequelize-cli"))

_HOSTS_RE = re.compile(
    r"^(?:https?://)?(?:[^/@]*@)?(?:api\.cloudflare\.com|api\.digitalocean\.com|backboard\.railway\.(?:app|com)|api\.heroku\.com"
    r"|api\.vercel\.com|api\.netlify\.com|api\.fly\.io|api\.machines\.dev|api\.hetzner\.cloud|api\.linode\.com|api\.vultr\.com"
    r"|api\.render\.com|console\.neon\.tech|api\.supabase\.com|api\.planetscale\.com|api\.turso\.tech|cloud\.mongodb\.com"
    r"|api\.scaleway\.com|management\.azure\.com|[\w.-]+\.(?:googleapis|amazonaws|core\.windows)\.(?:com|net))(?=[:/?]|$)", re.IGNORECASE)
_GH_REPO_RE = re.compile(r"^(?:https?://api\.github\.com)?/?repos/[^/?]+/[^/?]+/?$", re.IGNORECASE)
_GL_PROJECT_RE = re.compile(r"^(?:https?://[^/]+/api/v4)?/?projects/[^/?]+/?$", re.IGNORECASE)
_SEARCH_RE = re.compile(r"^(?:https?://)?(?:[^/@]*@)?([^/:]+):9200/[^/?]+/?(?:\?.*)?$")
_LOCAL_RE = re.compile(r"^(?:\w+://)?(?:[^/@]*@)?(?:localhost|127(?:\.\d+){3}|\[?::1\]?|0\.0\.0\.0|localstack|host\.docker\.internal)(?=[:/]|$)", re.IGNORECASE)
_MUTATION_RE = re.compile(r"\bmutation\b", re.IGNORECASE)
_MUTATES_RE = re.compile(r"delete|destroy|remove|wipe", re.IGNORECASE)
_MONGO_RE = re.compile(
    r"\bdropDatabase\s*\(|\.drop\s*\(\s*(?:\{[^)]*)?\)|\.deleteMany\s*\(\s*(?:\{\s*\}\s*)?[,)]|\.remove\s*\(\s*\{\s*\}\s*[,)]")
_REDIS_RE = re.compile(r"^[ \t]*(?:FLUSHALL|FLUSHDB)\b", re.IGNORECASE | re.MULTILINE)
_UNPROTECT_RE = re.compile(
    r"^--no-(?:enable-)?(?:deletion|termination)-protection(?:-enabled)?$|^--no-disable-api-termination$")
_AWS_SMALL_RE = re.compile(
    r"^delete-(?:message(?:-batch)?|item|object|tags?|tagging|alarms|log-stream|access-key|bucket-\w[\w-]*|object-tagging"
    r"|public-access-block|session|login-profile|dashboards?|parameter|route|rule|key-pair|scheduled-action|network-interface"
    r"|\w+-policy|\w+-tags|tags-\w+)$")
_AWS_VALUED = frozenset(("--region", "--profile", "--output", "--query", "--endpoint-url", "--color", "--ca-bundle",
                         "--cli-read-timeout", "--cli-connect-timeout", "--cli-binary-format"))
_KUBE_VALUED = re.compile(r"^(?:-n|--namespace|--context|--kubeconfig|--cluster|--user|-l|--selector|-f|--filename|-k|--kustomize"
                          r"|-s|--server|--token|--as|--field-selector|--grace-period|--timeout|-o|--output|--cascade)$")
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
    r"^(?:migrate:(?:fresh|reset)|db:(?:wipe|drop|drop:all)|ecto\.(?:drop|reset)|schema:drop|doctrine:(?:database|schema):drop)$")
_TESTISH_RE = re.compile(r"(?:^|[_-])(?:tests?|testing|tmp|scratch|ci)(?:$|[_\d-])", re.IGNORECASE)

# SDK calls in interpreter code
_SDK_RE = re.compile(r"\bboto3?\b|botocore|aws-sdk|google\.cloud|@google-cloud|azure\.|@azure/|kubernetes|pymongo|mongodb|mongoose|redis"
                     r"|digitalocean|cloudflare|requests|httpx|urllib|fetch\(|axios", re.IGNORECASE)
_SDK_CALL_RE = re.compile(
    r"\.(?:delete|terminate|purge|force_delete)_(?:bucket|table|db_\w+|cluster|cache_\w+|stack|instances?|volume|snapshot|"
    r"backup|recovery_point|file_system|domain|hosted_zone|repository|namespace\w*|persistent_volume\w*|node|database|"
    r"replication_group|log_group|queue|stream|function|secret|user_pool|vault|project|service|server|droplet)\s*\("
    r"|\.objects\.(?:all\(\)\.)?delete\s*\(|\.object_versions\.(?:all\(\)\.)?delete\s*\(|\.schedule_key_deletion\s*\("
    r"|\b(?:Delete(?:Bucket|Table|DB\w+|Cluster|Stack|Volume|Snapshot|FileSystem|HostedZone|Repository)|TerminateInstances)Command\s*\("
    r"|\.drop_database\s*\(|\bdropDatabase\s*\(|\.flush(?:all|db|All|Db)\s*\(")
_CODE_HTTP_RE = re.compile(
    r"\.delete\s*\(\s*[fr]?['\"`]([^'\"`\s]+)|\brequest\s*\(\s*['\"]DELETE['\"]\s*,\s*(?:url\s*=\s*)?[fr]?['\"`]([^'\"`\s]+)"
    r"|\bfetch\s*\(\s*['\"`]([^'\"`\s]+)['\"`][^)]{0,300}?['\"]DELETE['\"]", re.IGNORECASE)

_RELEVANT_RE = re.compile(
    r"delet|destroy|terminat|purg|remov|uninstall|\brm\b|\brb\b|\bdel\b|\bun\b|\bd\b|\bdown\b|reset|drop|flush|wipe|prune|unpublish"
    r"|protection|disable|forget|--volumes|replace|fresh|\bstop\b|suspend|close-account", re.IGNORECASE)
_PS_RE = re.compile(r"^remove-(?:az|s3|ec2|rds|ddb|eks|ecs|efs|cfn|kms|lm|gc|r53|ecr|elc|es|azure)\w+$")
_MAX_SCRIPT = 64_000
_SHEBANG_SH_RE = re.compile(rb"^#!.*?\b(?:ba|z|da|k|a)?sh\b")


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
            elif len(n) == 2 and a.startswith(n) and not a.startswith("--") and len(a) > 2:
                got = a[2:].lstrip("=")
    return got


def _dry(args: list) -> bool:
    flags = [a for a in args if re.match(r"--(?:no-)?dry-?run(?:=|$)", a)]
    return bool(flags) and not re.search(r"--no-|=(?:none|false)$", flags[-1])


def _short(args: list, ch: str) -> bool:
    return any(re.fullmatch(r"-[a-zA-Z]*%s[a-zA-Z]*" % ch, a) for a in args)


def _cli(verb: str, args: list) -> bool:
    """A table CLI whose subcommand destroys something that matters."""
    spec = _CLIS[verb]
    if spec is None:
        return bool(args)
    words, cheap = spec
    plain = set(_plain(args))
    for i, a in enumerate(args[:60]):
        if a.startswith("-") or i and _TEXT_OPT_RE.match(args[i - 1]):
            continue
        parts = set(a.lower().split(":"))
        if parts & words or _DESTROY_WORD_RE.match(a):
            return not any(set(b.lower().split(":")) & cheap or b.lower().rstrip("s") in cheap for b in args[:i] + [a])
        if a in plain and parts & _READS:
            return False
    return False


class InfraEval(hostpriv._Eval):
    VERBS = VERBS
    FLOOD = "runs too many nested commands to analyse and names destructive infrastructure tools"

    def __init__(self, cwd: Optional[str]):
        super().__init__(cwd)
        self.scripts = 0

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

    def one(self, words: list, c: _Cmd, depth: int) -> Optional[str]:
        return super().one(words, c, depth) or self.script(words, depth)

    def script(self, words: list, depth: int) -> Optional[str]:
        """``./teardown.sh`` / ``bash teardown.sh``: read what is about to run."""
        if depth >= hostpriv._MAX_DEPTH or self.scripts >= 8:
            return None
        cwd = self.cwd
        words = self.unwrap(list(words))
        here, self.cwd = self.cwd, cwd
        if not words:
            return None
        name = words[0]
        if _base(name) in hostpriv._SHELLS or name in ("source", "."):
            if "-c" in words[1:4]:
                return None
            name = next((w for w in words[1:] if not w.startswith("-")), "")
        elif "/" not in name:
            return None
        if not name or name[0] in "~$" or not (name.startswith("/") or here):
            return None
        path = os.path.join(here or "/", name)
        try:
            if not os.path.isfile(path) or os.path.getsize(path) > _MAX_SCRIPT:
                return None
            with open(path, "rb") as f:
                raw = f.read(_MAX_SCRIPT)
        except (OSError, ValueError):
            return None
        if b"\0" in raw or not (_SHEBANG_SH_RE.match(raw) or not raw.startswith(b"#!") and (
                name.endswith((".sh", ".bash", ".zsh")) or name != words[0])):
            return None
        self.scripts += 1
        text = raw.decode("utf-8", "replace")
        why = self.text(text, depth + 1) if self.relevant(text) else None
        return f"runs '{name}', which {why}" if why else None

    # -- one command
    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        if verb.startswith("terraform"):
            verb = "terraform"                       # terraform1.5, terraform_1.5.7
        if verb.startswith("remove-") and _PS_RE.match(verb):
            return None if any(a.lower() == "-whatif" for a in args) else self.gone(verb)
        if verb == "php" or hostpriv._INTERP_RE.match(verb):
            return self.framework(verb, args)
        if verb == "console" or verb in ("artisan", "manage.py", "mix", "typeorm", "sequelize", "sequelize-cli"):
            return self.framework(verb, [verb] + args)
        if "--" in args[1:] and verb not in VERBS - _RUNNERS and verb not in hostpriv._CARRIERS:
            return self.one(args[args.index("--") + 1:], c, hostpriv._MAX_DEPTH - 1)     # aws-vault exec prod -- X
        if verb.startswith("mkfs") and any(a.startswith("/dev/") for a in args):
            return "formats a disk"
        if verb not in VERBS and verb not in _DOCKERS:
            return None
        if "--help" in args or args[:1] == ["help"] or args[-1:] == ["help"] or _dry(args):
            return None
        if verb in _CLIS:
            return self.table(verb, args)
        if verb in _TF:
            return self.terraform(verb, args)
        if verb in _KUBE:
            return self.kube(args)
        if verb in _DOCKERS:
            return self.docker(verb, args)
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

    def table(self, verb: str, args: list) -> Optional[str]:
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
        sub = next((a for a in plain if a in ("destroy", "apply", "plan", "workspace", "state", "import", "output", "show")), "")
        if sub == "destroy":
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
        if words[:1] != ["delete"] or re.match(
                r"(?:kind-|k3d-|minikube$|docker-desktop$|rancher-desktop$|orbstack$|colima)", _value(args, "--context")):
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
        plain = [a for a in args if not a.startswith("-")]
        if verb.endswith("-compose") or "compose" in plain[:3]:
            at = args.index("down") if "down" in args else args.index("rm") if "rm" in args else -1
            if at >= 0 and (_short(args[at:], "v") or "--volumes" in args[at:]):
                return "deletes the volumes of a Compose project, and the data in them"
            return None
        first = next((i for i, a in enumerate(args) if a in ("volume", "system", "run", "exec", "container", "image")), None)
        rest = args[first:] if first is not None else []
        sub = _plain(rest[1:])[:1]
        if rest[:1] == ["volume"] and sub and sub[0] in ("rm", "remove", "prune") or (
                rest[:1] == ["system"] and "prune" in rest and any(re.fullmatch(r"--volumes(?:=true)?", a) for a in rest)):
            return "deletes container volumes, and the data in them"
        m = [i for i, a in enumerate(args[:60]) if re.search(       # hashicorp/terraform, amazon/aws-cli
            r"(?:^|/)(?:terraform|opentofu|aws-cli|terragrunt)(?:[:@]|$)", a)]
        if rest[:1] == ["run"] and m:
            name = "aws" if "aws-cli" in args[m[0]] else "terraform"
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
        rest = args[args.index("--") + 1:] if "--" in args else args
        for i, a in enumerate(rest[:20]):
            name = _base(re.sub(r"(?<=.)@[^/]*$", "", a))
            name = {"aws-cdk": "cdk", "firebase-tools": "firebase", "netlify-cli": "netlify"}.get(name, name)
            if name in VERBS - _RUNNERS and name not in _FETCH and not (i and rest[i - 1] in ("-p", "--package", "--with", "--from")):
                return self.one([name] + rest[i + 1:], c, hostpriv._MAX_DEPTH - 1)
        return None

    def framework(self, verb: str, args: list) -> Optional[str]:
        """`php artisan migrate:fresh`, `python manage.py flush`, `mix ecto.drop`"""
        if re.search(r"--env[= ]test|APP_ENV=test", " ".join(args[:40])) or "test" in (
                (self.vars.get(k) or [""])[0] for k in ("MIX_ENV", "APP_ENV", "NODE_ENV", "RAILS_ENV")):
            return None
        for i, a in enumerate(args[:12]):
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
            if "del" in args and {"--prefix", "--from-key"} & set(args):
                return self.gone("etcdctl del --prefix")
        elif verb == "restic":
            if "forget" in args and not any(a.startswith("--keep-") for a in args) and len(plain) > 1:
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
            local = not host or host.startswith("/") or _LOCAL_RE.match(host)
            if not (local and plain and _TESTISH_RE.search(plain[-1])):
                return "drops a database (`dropdb`)" if args else None
        elif verb in ("mongosh", "mongo"):
            if _MONGO_RE.search("\n".join(args) + "\n" + said):
                return "drops MongoDB data"
        elif verb.endswith("-cli"):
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
        if len(path) < 2 or "help" in path or any(a.startswith("--generate-cli-skeleton") for a in args) or (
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
    if _SDK_CALL_RE.search(src):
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


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`mcp__railway__volume_delete`, `mcp__k8s__resources_delete {kind: Namespace}`"""
    op = str(tool or "").split("__")[-1]
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", op)]
    if not _MCP_VERBS & set(words):
        return None
    if words[:1] and words[0] in ("list", "get", "describe", "read", "search", "show", "preview", "plan"):
        return None
    if _MCP_NOUNS & {w if w in _MCP_NOUNS else w[:-1] for w in words}:
        return f"permanently deletes infrastructure or stored data (tool '{tool}')"
    kind = next((str(args[k]) for k in ("kind", "resourceType", "resource_type", "resource", "type") if isinstance(args.get(k), str)), "")
    k = kind.lower().split(".")[0]
    if k in _KUBE_KINDS or k.rstrip("s") in _KUBE_KINDS:
        return f"deletes {_KUBE_KINDS.get(k) or _KUBE_KINDS[k.rstrip('s')]}"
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
