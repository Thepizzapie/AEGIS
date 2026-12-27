"""Detection for ``rules.rule_secret_read_protect``: does this show a secret?

Plan (threat model in the rule's docstring). One question: does this command
print, or save in the clear, a secret that a credential store was keeping?

* secret managers: AWS, Google, Azure, Vault, Doppler, Infisical, ...;
* Kubernetes secrets and kubeconfig credentials;
* password managers and OS keychains;
* the live token of a signed-in CLI (``gh auth token``, ``git credential fill``);
* decryption (``sops -d``, ``ansible-vault view``, ``gpg --export-secret-keys``);
* another process' environment or memory, and credential dumpers.

Where the output goes matters: a pipeline or ``$(..)`` that hands the token
straight to its own provider shows it to nobody (``_Sink``). The shell walk is
``accessgrant.AccessEval``; only the judgement is here. Listing names, writing
and rotating secrets are never judged.
"""
from __future__ import annotations

import posixpath
import re
from typing import Optional

from . import accessgrant, hostpriv, infradestroy
from .accessgrant import _flag, _helps, _is
from .hostpriv import _POP, _PUSH, _SUB, _Cmd, _base
from .infradestroy import _DOCKERS, _ENVS, _FETCH, _KUBE, _LOCAL_CTX_RE, _LOCAL_RE, _RUNNERS, _TF, _short, _value

_SECRET = "prints a stored secret"
_TOKEN = "prints a live access token"
_PLAIN = "decrypts a secret"

# CLI -> (subcommand words, why). Options may stand anywhere between the words.
_TABLE = {
    "gcloud": (("secrets versions access", _SECRET), ("auth print-access-token", _TOKEN), ("auth print-identity-token", _TOKEN),
               ("auth application-default print-access-token", _TOKEN), ("config config-helper", _TOKEN),
               ("sql generate-login-token", _TOKEN), ("services api-keys get-key-string", _SECRET), ("compute reset-windows-password", _SECRET), ("kms decrypt", _PLAIN)),
    "az": (("account get-access-token", _TOKEN), ("keyvault secret show", _SECRET), ("keyvault secret download", _SECRET),
           ("keyvault key decrypt", _PLAIN), ("storage account keys list", _SECRET), ("storage account show-connection-string", _SECRET),
           ("acr credential show", _SECRET), ("cosmosdb keys list", _SECRET), ("cosmosdb list-keys", _SECRET), ("redis list-keys", _SECRET),
           ("functionapp keys list", _SECRET), ("webapp deployment list-publishing-credentials", _SECRET),
           ("webapp deployment list-publishing-profiles", _SECRET), ("cognitiveservices account keys list", _SECRET),
           ("servicebus namespace authorization-rule keys list", _SECRET), ("eventhubs namespace authorization-rule keys list", _SECRET),
           ("search admin-key show", _SECRET), ("containerapp secret show", _SECRET),
           ("webapp config appsettings list", _SECRET), ("webapp config connection-string list", _SECRET),
           ("functionapp config appsettings list", _SECRET)),
    "gh": (("auth token", _TOKEN), ("auth git-credential get", _TOKEN), ("config get oauth_token", _TOKEN)),
    "glab": (("config get token", _TOKEN), ("auth git-credential get", _TOKEN), ("variable get", _SECRET), ("variable export", _SECRET)),
    "vault": (("kv get", _SECRET), ("read", _SECRET), ("print token", _TOKEN), ("unwrap", _SECRET)),
    "op": (("read", _SECRET), ("document get", _SECRET), ("inject", _SECRET)),
    "bw": (("get password", _SECRET), ("get item", _SECRET), ("get totp", _SECRET), ("get notes", _SECRET), ("get attachment", _SECRET),
           ("list items", _SECRET), ("export", _SECRET), ("serve", _SECRET), ("unlock --raw", _TOKEN)),
    "bws": (("secret get", _SECRET), ("secret list", _SECRET)),
    "rbw": (("get", _SECRET), ("code", _SECRET)), "lpass": (("show", _SECRET), ("export", _SECRET)),
    "dcli": (("password", _SECRET), ("secret", _SECRET), ("note", _SECRET), ("read", _SECRET), ("otp", _SECRET)),
    "keepassxc-cli": (("show", _SECRET), ("export", _SECRET), ("clip", _SECRET)),
    "secret-tool": (("lookup", _SECRET), ("search", _SECRET)), "keyring": (("get", _SECRET),),
    "security": (("dump-keychain", _SECRET), ("export", _SECRET)),
    "doppler": (("secrets get", _SECRET), ("secrets download", _SECRET), ("configure get token", _TOKEN)),
    "infisical": (("secrets get", _SECRET), ("export", _SECRET), ("user get token", _TOKEN)),
    "chamber": (("read", _SECRET), ("export", _SECRET), ("env", _SECRET)),
    "teller": (("env", _SECRET), ("export", _SECRET), ("sh", _SECRET), ("yaml", _SECRET), ("show", _SECRET)),
    "dotenvx": (("get", _SECRET), ("decrypt", _PLAIN)), "aws-vault": (("export", _TOKEN),), "aws-okta": (("env", _TOKEN),),
    "saml2aws": (("script", _TOKEN),), "credstash": (("get", _SECRET), ("getall", _SECRET)), "conjur": (("variable get", _SECRET),),
    "akeyless": (("get-secret-value", _SECRET),), "berglas": (("access", _SECRET),), "nomad": (("var get", _SECRET),),
    "heroku": (("auth:token", _TOKEN), ("pg:credentials:url", _SECRET), ("redis:credentials", _SECRET)),
    "fly": (("auth token", _TOKEN),), "wrangler": (("auth token", _TOKEN),), "supabase": (("projects api-keys", _SECRET),),
    "doctl": (("databases user get", _SECRET), ("databases connection", _SECRET), ("registry docker-config", _SECRET)),
    "databricks": (("auth token", _TOKEN), ("secrets get-secret", _SECRET)),
    "argocd": (("admin initial-password", _SECRET),),
    "ansible-vault": (("view", _PLAIN), ("decrypt", _PLAIN)), "rails": (("credentials:show", _PLAIN), ("encrypted:show", _PLAIN)),
    "firebase": (("functions:secrets:access", _SECRET),), "esc": (("open", _SECRET), ("env open", _SECRET)),
    "helm": (("secrets decrypt", _PLAIN), ("secrets view", _PLAIN)), "systemd-creds": (("decrypt", _PLAIN),),
    "artisan": (("env:decrypt", _PLAIN),),
    "oc": (("whoami --show-token=true", _TOKEN), ("whoami -t", _TOKEN), ("whoami --show-token", _TOKEN), ("extract", _SECRET)),
}
_TABLE["flyctl"], _TABLE["bao"] = _TABLE["fly"], _TABLE["vault"]
_TABLE = {k: tuple((s.split(), why) for s, why in v) for k, v in _TABLE.items()}
_PASS = frozenset(("pass", "gopass", "passage"))
_PASS_OTHER = frozenset(("ls", "list", "find", "search", "insert", "add", "edit", "generate", "rm", "remove", "delete", "mv", "move", "cp", "copy",
                         "git", "init", "help", "version", "otp-insert", "sync", "setup", "recipients", "mounts", "audit", "config", "fsck", "clone", "import",
                         "update", "create", "completion", "exit", "err", "int", "term", "return", "debug"))
_DUMPERS = frozenset(("mimikatz", "lazagne", "secretsdump", "secretsdump.py", "impacket-secretsdump", "pypykatz", "nanodump"))
_PS = frozenset(("get-secret", "get-azkeyvaultsecret", "get-secsecretvalue", "get-azaccesstoken", "get-storedcredential", "get-ssmparametervalue",
                 "get-ssmparameter", "convertfrom-securestring"))
VERBS = frozenset(_TABLE) | _PASS | _DUMPERS | _PS | _KUBE | _TF | _RUNNERS | _FETCH | _DOCKERS | _ENVS | frozenset((
    "aws", "git", "gpg", "gpg2", "sops", "age", "rage", "pulumi", "vercel", "netlify", "etcdctl", "kwallet-query", "nmcli", "netsh", "reg",
    "rundll32", "procdump", "procdump64", "cross-env", "cross-env-shell"))

# run a command with secrets in its environment
_INJECTS = frozenset(("doppler", "op", "aws-vault", "aws-okta", "infisical", "chamber", "teller", "dotenvx", "heroku", "railway", "sops"))
_AWS_READS = {
    "secretsmanager": ("get-secret-value batch-get-secret-value", _SECRET), "kms": ("decrypt", _PLAIN),
    "sts": ("get-session-token get-federation-token assume-role assume-role-with-web-identity assume-role-with-saml", _TOKEN),
    "ecr": ("get-login-password get-login get-authorization-token", _TOKEN), "ecr-public": ("get-login-password get-authorization-token", _TOKEN),
    "codeartifact": ("get-authorization-token", _TOKEN), "eks": ("get-token", _TOKEN), "rds": ("generate-db-auth-token", _TOKEN),
    "dsql": ("generate-db-connect-auth-token generate-db-connect-admin-auth-token", _TOKEN),
    "redshift": ("get-cluster-credentials get-cluster-credentials-with-iam", _TOKEN), "redshift-serverless": ("get-credentials", _TOKEN),
    "ec2": ("get-password-data", _SECRET), "sso": ("get-role-credentials", _TOKEN), "configure": ("export-credentials", _SECRET),
    "lightsail": ("get-relational-database-master-user-password download-default-key-pair", _SECRET),
}
_AWS_READS = {k: (frozenset(ops.split()), why) for k, (ops, why) in _AWS_READS.items()}
# `--query` that picks something other than the secret
_META_QUERY_RE = re.compile(r"^(?:Parameters?(?:\[\*?\])?\.)?(?:ARN|Name|Version(?:Id|Stages)?|CreatedDate|LastModifiedDate|Type|AssumedRoleUser\.Arn)$")
# the name of a setting whose value is a secret
_SECRETISH_RE = re.compile(
    r"passw|passphrase|secret|token|credential|(?:api|access|private|signing|encryption|service|master|auth)[_-]?key|_key$|conn(?:ection)?[_-]?str|dsn$"
    r"|(?:database|db|redis|mongo|postgres|mysql|amqp|rabbit|smtp|broker|cloudinary)\w{0,40}_ur[il]$", re.IGNORECASE)
_KUBE_VALUED = re.compile(infradestroy._KUBE_VALUED.pattern + r"|^--(?:template|sort-by|chunk-size|raw|subresource)$")
_KUBE_TPL_RE = re.compile(r"[\s=]\.\s*\}|(?<!meta)data|annotations|token|\.\.|\{\s*[.@$]\s*\}|items(?:\[[^\]\[]{0,40}\])?\s*\}|toJson", re.IGNORECASE)
_KUBE_RAW_RE = re.compile(r"/api/v1/(?:namespaces/[^/]+/)?secrets(?:[/?]|$)")
# another process' environment or memory; `self` and `$$` are the agent's own
_PROC_RE = re.compile(r"^/proc/(?!self/|thread-self/|\$\$/)[^/]+/(?:task/[^/]+/)?(?:environ|mem)$")
_PROC_CODE_RE = re.compile(r"/proc/(?!self\b|thread-self\b)[^/\s'\"]+/(?:environ|mem)\b|['\"]/proc/?['\"][^\n]{0,80}['\"]/?(?:environ|mem)['\"]")
_URL_RE = re.compile(
    r"^(?:https?://)?(?:[^/@]*@)?(?:[\w.-]{0,60}secretmanager[\w.-]{0,40}\.googleapis\.com/.*:access\b|[\w$\x02\x04{}-]+\.vault\.azure\.net/secrets/."
    r"|api\.doppler\.com/v3/configs/config/secrets|api\.heroku\.com/apps/[^/]+/config-vars|(?:[^/]*kubernetes[^/]*|[^/]+:6443|\$\{?\w*(?:KUBE|API_?SERVER)\w*\}?)/api/v1/secrets(?:[/?]|$)|[^/]+/api/v1/namespaces/[^/]+/secrets(?:[/?]|$))"
    r"|^['\"]?\$\{?ACTIONS_ID_TOKEN_REQUEST_URL\b", re.IGNORECASE)
_VAULT_URL_RE = re.compile(r"^(?:https?://[^/]+|[\w.-]+:8200|\$\{?(?:VAULT|BAO)_ADDR\}?)/v1/(?!sys/(?:health|seal-status|leader)|auth/)", re.IGNORECASE)

_RELEVANT_RE = re.compile(
    r"secret|token|credential|passw|decrypt|export|vault|keychain|keyring|environ|config|kv\b|\bread\b|\bop\b|\bbw\b|\brbw\b|\bpass(?:age)?\b|\bgopass\b|lpass|keepass"
    r"|\bdcli\b|gpg|sops|\bage\b|kms|with-decryption|assume-role|keys|/proc/|\benv\b|chamber|teller|doppler|infisical|variables|state|output|mimikatz|lazagne|lsass|comsvcs"
    r"|hklm|key=clear|nmcli|extraheader|get-login|connection|berglas|credstash|print-|whoami|extract|kubeconfig|raw", re.IGNORECASE)

# -- SDK calls in interpreter code
_SDK_CALL_RE = re.compile(
    r"\.(?:batch_)?get_secret_value\s*\(\s*[^)\s]|\.access_secret_version\s*\(|\baccessSecretVersion\s*\(|\b(?:Batch)?GetSecretValueCommand\s*\(|\.getSecretValue\s*\("
    r"|\bSecretClient\b[^\0]{0,2000}?\.get_?[sS]ecret\s*\(|\.(?:read|list)_(?:namespaced_)?secret(?:_for_all_namespaces)?\s*\("
    r"|\.(?:read|list)Namespaced?Secret\s*\(|\.read_secret(?:_version)?\s*\(|\bkeyring\b[^\0]{0,2000}?\bget_(?:password|credential)\s*\(|\bget_credentials\(\)\s*\.\s*(?:secret_key|token)\b|\bsecretstorage\b[^\0]{0,2000}?\.get_secret\s*\(|\bpsutil\b[^\0]{0,2000}?\.environ\s*\(|\bhvac\b[^\0]{0,2000}?\.read\s*\(\s*(?:path\s*=\s*)?f?['\"]|\bkeytar\b[^\0]{0,2000}?\.(?:getPassword|findCredentials)\s*\("
    r"|\bwin32cred\.Cred(?:Read|Enumerate)\s*\(|\bbrowser_?cookie3\b|\bget_frozen_credentials\s*\(|\bCryptUnprotectData\s*\(")
_SDK_SSM_RE = re.compile(r"get_?parameters?(?:_by_path|ByPath|Command)?\s*\([^\0]{0,600}?With_?Decryption['\"]?\s*[=:]\s*[Tt]rue", re.IGNORECASE)
_MOCK_RE = re.compile(r"\bMagicMock\b|\bStubber\b|\bjest\.mock\b|(?<!\.)\bpatch\(|\bmock(?:er)?\.patch\b|\bmock_(?:aws|secretsmanager|ssm)\b|\bmoto\b")

# -- where the output goes
# (what prints a token, its provider's registries, its provider's API hosts)
_OWN = (
    (re.compile(r"^gh$"), re.compile(r"^(?:https://)?(?:ghcr\.io|docker\.pkg\.github\.com)(?:/|$)"),
     re.compile(r"^https://(?:api|uploads)\.github\.com(?:[/?]|$)")),
    (re.compile(r"^gcloud$"), re.compile(r"^(?:https://)?(?:[a-z]+\.)?(?:gcr\.io|[\w${}\x02\x04-]+-docker\.pkg\.dev)(?:/|$)"),
     re.compile(r"^https://[a-z0-9.-]+\.googleapis\.com(?:[/?]|$)")),
    (re.compile(r"^aws$"), re.compile(r"^(?:https://)?(?:[\w${}\x02\x03\x04-]+\.dkr\.ecr(?:-fips)?\.[\w${}\x02\x04-]+\.amazonaws\.com(?:\.cn)?|public\.ecr\.aws)(?:/|$)"), None),
    (re.compile(r"^az$"), re.compile(r"^(?:https://)?[\w${}\x02\x04-]+\.azurecr\.io(?:/|$)"),
     re.compile(r"^https://(?:management\.azure\.com|graph\.microsoft\.com|dev\.azure\.com)(?:[/?]|$)")),
)
_LOGINS = frozenset(("docker", "podman", "nerdctl", "helm", "oras", "crane", "skopeo", "buildah"))
_CURL_FLAG_RE = re.compile(r"^(?:-[sSfgLkGiI]+|--(?:url|include|silent|show-error|fail|fail-with-body|location|compressed|get|head|globoff|http1\.1|http2))$")
_CURL_VALUED = frozenset(("-X", "--request", "-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--json",
                          "-o", "--output", "-w", "--write-out", "-m", "--max-time", "--connect-timeout", "--retry"))
_JQ_KEYS_RE = re.compile(               # names and metadata, no values
    r"\s*(?:(?:\.data(?:\.data)?\s*\|\s*)?(?:keys(?:_unsorted)?|length)(?:\s*\[\s*\]|\s*\|\s*length)?"
    r"|(?:\.data(?:\.data)?\s*\|\s*)to_entries\s*\[\s*\]\s*\|\s*\.key|(?:\.items\[\]\s*\|?\s*)?\.metadata\.(?:name|namespace)|\.serial|\.(?:items|resources)\s*\|\s*length)\s*")


_NOT_SECRET_RE = re.compile(
    r"(?:public_?key|_arn|_name|_id|_endpoint|_ttl|_length|_count|_expir\w{0,20}|max_?tokens?|partition_key)$", re.IGNORECASE)


def _secretish(name: str) -> bool:
    name = name[:200]
    return bool(_SECRETISH_RE.search(name)) and not _NOT_SECRET_RE.search(name)


# `pass() { echo ok; }`, `age() { date ..; }`: words scripts use for their own
# helpers. Not when the body runs the program of that name.
_FUNCTION_RE = re.compile(r"(?:^|[\n;&|{(])\s{0,20}(?:(?:function\s{1,4})?(pass|age)\s{0,4}\(\s{0,4}\)|function\s{1,4}(pass|age))\s{0,4}[{(]((?:\$\{[^}]{0,200}\}|\$(?!\{)|[^}$]){0,2000})")
# such a body that runs the real program
_RUNS_IT_RE = re.compile(r"(?:^|[;&|({\n]|\b(?:then|do|else|exec)\s)\s{0,20}(?:(?:command|env)\s+|/[\w./-]{1,80}/)?(?:pass|age)\b(?!\s{0,4}[-=+)])")
# a `pass` / `fail` pair, or a sourced library that may define them
_HELPERS_RE = re.compile(
    r"(?:^|[\n;&|]\s{0,20})(?:(?:source|\.)\s{1,4}(?![^\n;&|]{0,200}(?:(?:rc|profile|env|activate)(?:\.\w{1,5})?(?:[\s;&|\"']|$)|profile\.d/))[^\n;&|]{1,200}\.(?:sh|bash|bats)\b"
    r"|(?:else\s+|then\s+|\{\s*)?fail(?:\s|\())")


_HARMLESS_RE = re.compile(r"(?:PUBLIC_KEY|PUBLISHABLE_KEY|REGION|ACCOUNT_ID|AWS_VAULT|EXPIRATION|NAME|FORMAT|ENV|HOME|PATH|USER|PORT|HOST|VERSION|LEVEL|DEBUG|LANG|SHELL|PWD|TZ)$", re.IGNORECASE)


_BEFORE = infradestroy._KEYWORDS | {"sudo", "exec", "nohup", "timeout", "nice"}
_CODE_ENV_RE = re.compile(                          # bounded gaps: `print` and 100 KB of spaces
    r"\b(?:console\.\w{1,10}|print|pprint|puts|p)\s{0,4}(?:\(\s{0,4})?(?:Object\.entries\(\s{0,4}|\{\s{0,4}\.\.\.)?(?:process\.env|(?:dict\()?os\.environ|ENV)(?:\.to_h)?\s{0,4}(?:[)}\],;]|$)"
    r"|JSON\.stringify\(\s{0,4}process\.env\s{0,4}[,)]|json\.dumps\(\s{0,4}dict\(os\.environ")


def _shows_env(words: list, depth: int = 0) -> bool:
    """Does this command print its own environment, or a secret from it?"""
    while words and (words[0] in _BEFORE or re.fullmatch(r"\w{1,100}=\S*", words[0])):             # `sudo -u bob env`, `timeout 5 env`
        words = words[1:]
        while words and re.match(r"-|\d+[smh]?$", words[0]):
            words = words[1 + (words[0] in ("-u", "-g", "-k", "-s", "-n")):]
    if not words or depth > 5:
        return False
    if re.search(r"\s", words[0]):                   # one string: a command line
        return _text_shows_env(words[0], depth + 1)
    verb, rest = hostpriv._bin(words[0]), words[1:]
    if verb in hostpriv._SHELLS:
        at = next((i for i, a in enumerate(rest[:20]) if re.match(r"-\w*c$", a)), None)
        return at is not None and _text_shows_env("".join(rest[at + 1:at + 2]), depth + 1)
    if verb == "printenv":
        names = [a for a in rest if not a.startswith("-")]
        return not {"--help", "--version"} & set(rest) and not (names and all(map(_HARMLESS_RE.search, names)))
    if verb == "env":
        i = 0
        while i < len(rest) and (rest[i].startswith("-") or "=" in rest[i]):
            i += 1 + (rest[i] in ("-u", "-C"))
        return _shows_env(rest[i:], depth + 1) if i < len(rest) else not {"--help", "--version"} & set(rest)
    if verb == "set":
        return not rest
    if verb in ("export", "declare"):
        return not rest or re.fullmatch(r"-[px]{1,2}", rest[0]) is not None and len(rest) == 1
    if verb in ("echo", "printf"):
        return any(map(_secretish, re.findall(r"[$\x02\x04]\{?(\w{1,100})\b(?!:?\+)", " ".join(rest))))
    if hostpriv._INTERP_RE.match(verb):
        return any(_CODE_ENV_RE.search(a[:20_000]) for a in rest[:20]) or any(a in ("-p", "-pe", "--print") and b == "process.env" for a, b in zip(rest, rest[1:]))
    return verb in hostpriv._READERS and any(re.match(r"/proc/(?:self|\$\$)/environ$", a) for a in rest)


def _text_shows_env(text: str, depth: int) -> bool:
    lx = hostpriv._Lexer(text[:20_000])
    lx.run(False)
    sinks = _sinks(lx.cmds)
    for c in lx.cmds:
        if isinstance(c, _Cmd) and _shows_env(c.words, depth):
            sink = sinks.get(id(c))
            counted = sink and sink.piped and _counts(sink.cmd.words)
            if not counted and not (c.outs and set(c.outs) == {"/dev/null"} and len(c.outs) > len(c.errs)):
                return True
    return False


def _counts(words: list) -> bool:
    """`| wc -l`, `| grep -q x`"""
    name, args = _base("".join(words[:1])), words[1:]
    return name == "wc" or name in ("grep", "egrep", "rg") and (_short(args, "[qc]") or "--quiet" in args)


_FILE_VALUED = {                                     # verb -> options whose value is the next word
    "awk": re.compile(r"-[Fv]$"), "sed": re.compile(r"-[lE]?l$"),
    "grep": re.compile(r"-\w*[ABCmdD]$|--(?:include|exclude|exclude-dir|context|max-count|after-context|before-context)$"),
    "rg": re.compile(r"-\w*[ABCmgtTMjrd]$|--(?:sort|sortr|max-depth|replace|glob|iglob|type|type-not|context|max-count|after-context|before-context)$"),
}


def _operands(verb: str, args: list) -> list:
    """The files a filter reads: not its pattern or program, nor option values."""
    kind = "awk" if verb in hostpriv._AWKS else "sed" if verb in ("sed", "gsed") else "rg" if verb == "rg" else "grep"
    valued, given, out, skip = _FILE_VALUED[kind], False, [], False
    for a in args:
        if skip:
            skip = False
        elif a.startswith("-") and len(a) > 1:
            program = re.match(r"-[a-zA-Z]*[ef]$|--(?:regexp|file|expression)$", a) if kind != "awk" else re.match(r"-f$|--file$", a)
            given = given or bool(program) or re.match(r"-[a-zA-Z]{0,8}?e.|--(?:regexp|file|expression)=", a) is not None
            skip = bool(program) or valued.match(a) is not None
        else:
            out.append(a)
    return out if given else out[1:]


class _Sink:
    """What receives a command's output: the next command of its pipeline
    (``piped``), or the command whose word it fills in (``$(..)``)."""
    __slots__ = ("cmd", "piped")

    def __init__(self, cmd: _Cmd, piped: bool):
        self.cmd, self.piped = cmd, piped


def _sinks(cmds: list) -> dict:
    """``{id(command): _Sink}`` for one lexed text."""
    out: dict = {}
    levels: list = [[None, []]]                 # [last command, last commands of the groups since]
    for c in cmds:
        top = levels[-1]
        if c is _PUSH:
            levels.append([None, []])
        elif c is _POP:
            if len(levels) > 1:
                levels.pop()
                levels[-1][1].append(top[0])
        else:
            last, groups = top
            if c.piped and last is not None:
                out[id(last)] = _Sink(c, True)
            # as many groups as substitutions: none of them is a `( .. )`
            if groups and len(groups) == sum(w.count(_SUB) for w in c.words):
                out.update((id(g), _Sink(c, False)) for g in groups if g is not None)
            levels[-1] = [c, []]
    return out


def _logs_in(verb: str, words: list, piped: bool) -> bool:
    """`docker login --password-stdin REGISTRY`, at the token's own registry."""
    if not words or _base(words[0]) not in _LOGINS or "login" not in words[1:4] or any(
            re.match(r"-H|-c|--host|--context|--url|--connection|--remote|-[^-]", w) for w in words[1:words.index("login")]):              # `docker -H tcp://..`
        return False
    if not (_flag(words, "--password-stdin") if piped else any(
            a in ("-p", "--password") and b == _SUB or a in ("-p" + _SUB, "--password=" + _SUB) for a, b in zip(words, words[1:] + [""]))):
        return False
    at = [w for i, w in enumerate(words[words.index("login") + 1:], words.index("login") + 1) if not w.startswith("-") and not re.fullmatch(
        r"-[up]|--(?:username|password)", words[i - 1])]
    return len(at) == 1 and any(rx.match(verb) and reg.match(at[0]) for rx, reg, _ in _OWN)


def _calls_home(verb: str, words: list) -> bool:
    """`curl -H "Authorization: Bearer $(..)" https://api.github.com/..`: only
    options that neither show the header nor send it elsewhere."""
    if not words or _base(words[0]) != "curl":
        return False
    hosts = next((api for rx, _, api in _OWN if rx.match(verb)), None)
    i, urls = 1, 0
    while i < len(words):
        w = re.sub(r"^-[sSfgLkGiI]+(?=[HXdowm]$)", "-", words[i])         # -sSLo
        if w in _CURL_VALUED:
            value = "".join(words[i + 1:i + 2])
            if _SUB in value and not (w in ("-H", "--header") and value.lower().startswith("authorization:")):
                return False
            i += 2
            continue
        if not _CURL_FLAG_RE.match(w):
            if not hosts or not hosts.match(w) or _SUB in w:
                return False
            urls += 1
        i += 1
    return urls > 0


_SHOWS_NO_CONTENT = frozenset((
    "ls", "stat", "test", "[", "[[", "echo", "printf", "find", "wc", "du", "file", "tree", "cd", "md5sum", "sha1sum", "sha256sum", "sha512sum", "cmp"))


class SecretEval(accessgrant.AccessEval):
    VERBS = VERBS
    FLOOD = "runs too many nested commands to analyse and names credential stores"

    def __init__(self, cwd: Optional[str]):
        super().__init__(cwd)
        self.sinks: dict = {}
        self.functions: set = set()                  # `age() { .. }`
        self.helpers = False
        self.through: Optional[_Cmd] = None          # the `docker exec` being walked
        self.kept: list = []                         # ids stay unique while the commands live

    def prepare(self, cmds: list) -> None:
        self.kept.append(cmds)
        self.sinks.update(_sinks(cmds))

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def code_writes(self, src: str) -> Optional[str]:
        return self.sdk(src)

    def sdk(self, src: str) -> Optional[str]:
        return code_reason(src, self.local([]))

    def unseen(self, verb: str, args: list, c: _Cmd, why: str) -> bool:
        """Nobody sees the output: it is dropped, counted, or handed straight
        to the provider that issued it."""
        if not c.words and self.through is not None:
            c = self.through
        outs = list(c.outs)                          # stdout's
        for e in c.errs:
            if e in outs:
                outs.remove(e)
        shown = bool(outs)
        noisy = {"--debug", "--log-http"} & set(args) or verb in _KUBE and any(re.match(r"--?v(?:=|$)|-v\d", a) for a in args) or verb == "security" and _short(args, "g")
        if noisy and (c.errs != ["/dev/null"] or not outs):
            return False                             # those print it on stderr
        if shown and set(outs) <= {"/dev/null"} and "&" not in c.errs:
            return True
        sink = self.sinks.get(id(c))
        if not sink or shown:
            return False
        login = why.startswith(_TOKEN)               # not any other secret the provider keeps
        words = self._fill(sink.cmd.words, 0)
        words = words[1:] if words[:1] == ["sudo"] else words
        name, args = _base("".join(words[:1])), words[1:]
        if login and _logs_in(verb, words, sink.piped):
            return True
        if not sink.piped:
            return login and _calls_home(verb, words)
        if name == "jq":
            return all(len(a) < 200 for a in args) and any(map(_JQ_KEYS_RE.fullmatch, args)) and all(_JQ_KEYS_RE.fullmatch(a) or re.fullmatch(r"-[rcM]+", a) for a in args)
        return _counts(words)

    def carrier(self, verb: str, args: list, c: _Cmd, depth: int) -> Optional[str]:
        before = self.through
        logged = verb in _KUBE and "run" in args[:8] or any(re.match(r"-[a-z]{0,3}d[a-z]{0,3}$|--detach", a) for a in args[:40])
        self.through = c if verb in hostpriv._CONTAINER and not logged else None      # a detached `run` keeps it in its log
        try:
            return super().carrier(verb, args, c, depth)
        finally:
            self.through = before

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        if verb.startswith("cross-env"):
            return self.one(args, c, self.depth + 1)
        if verb.startswith("terraform"):
            verb = "terraform"
        why = self.shows(verb, args, c)
        if why:
            return None if self.unseen(verb, args, c, why) else why
        if verb in _ENVS:
            why = self.env_runner(verb, args, c)
            if why:
                return why
        if "--" in args[1:] and verb not in VERBS and verb not in hostpriv._CARRIERS:
            return self.one(args[args.index("--") + 1:], c, self.depth + 1)
        if verb in _DOCKERS:
            return self.image(args, c)
        return self.runner(verb, args, c) if verb in _RUNNERS else None

    def image(self, args: list, c: _Cmd) -> Optional[str]:
        """`docker run hashicorp/vault kv get x`, `--entrypoint vault`"""
        entry = _base(_value(args, "--entrypoint"))
        for i, a in enumerate(args[:60] if "run" in args[:60] else ()):
            name = re.split(r"[:@]", a.rsplit("/", 1)[-1])[0]
            name = {"openbao": "bao", "aws-cli": "aws"}.get(name, name)
            if name in ("vault", "bao", "sops", "aws", "kubectl") and i > args.index("run") and args[i - 1] not in ("--name", "--hostname", "--network", "--net", "--link"):
                why = self.one([entry or name] + args[i + 1:], c, self.depth + 1)
                if why:
                    return why
        return super().image(args, c)

    def shows(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        reads = args
        if verb in ("grep", "egrep", "fgrep", "rg"):         # not the pattern
            reads = [] if _short(args, "q") or "--quiet" in args else _operands(verb, args)
        if verb not in ("ls", "stat", "test", "[", "echo", "printf", "git") and any(map(_PROC_RE.match, [a[3:] if a.startswith("if=") else a for a in reads] + (self._fill(c.ins, 0) if c.ins else []))):
            return "reads another process' environment or memory"
        if verb in self.functions and next((w for w in c.words if w not in infradestroy._KEYWORDS - {"command", "time"}), "") == verb:
            return None                              # its body is judged where it is defined
        if self.mounted(verb, reads + (self._fill(c.ins, 0) if c.ins else [])):
            return "reads a secret mounted into this container"
        if verb in _DUMPERS:
            return "dumps stored credentials (`%s`)" % verb
        if verb.startswith(("docker-credential-", "git-credential-")) and args[:1] == ["get"]:
            return f"{_TOKEN} (`{verb} get`)"
        if hostpriv._INTERP_RE.match(verb) and any(_base(a) in _DUMPERS for a in args[:4]):
            return "dumps stored credentials"
        if hostpriv._INTERP_RE.match(verb) and args[:2] == ["-m", "awscli"]:
            return self._aws(args[2:])
        if hostpriv._INTERP_RE.match(verb) and re.search(r"(?:^| )-m keyring .*\bget\b", " ".join(args[:12])):
            return _SECRET + " (`keyring get`)"
        if verb in _INJECTS and self.dumps_env(verb, args):
            return f"prints the secrets that `{verb}` puts into a command's environment"
        if verb not in VERBS:
            return None
        own = args[:args.index("--")] if "--" in args else args
        if {"--help", "-help"} & set(own) or _helps([a for a in own if a != "-h"]) or own[-1:] == ["-h"]:          # `gh auth token -h HOST`
            return None
        if verb in ("vault", "bao"):
            address = next((a.partition("=")[2] for a in own if re.match(r"--?address=", a)), "") or _value(own, "-address", "--address")
            if _LOCAL_RE.match(address or (self.vars.get("VAULT_ADDR") or self.vars.get("BAO_ADDR") or [""])[0]):
                return None                          # `vault server -dev`
            if _is(own, ["write"]) and any(re.search(r"^/?(?!secret/|kv/)[^/]+/creds/|(?:^|/)transit/decrypt/|/sts/|/issue/", a) for a in own):
                return f"{_SECRET} (`{verb} write`)"  # issues one
            if _is(own, ["read"]) and any(re.match(r"/?(?:sys|auth)/|(?:aws|azure|gcp|database|pki[\w-]*|ssh[\w-]*|transit|kubernetes|consul|nomad|rabbitmq)/(?:roles?|cert|config|issuer)/", a) for a in own):
                return None                          # configuration
        for words, why in _TABLE.get(verb, ()):
            if verb == "az" and (_value(own, "--query") in ("id", "name", "[].name", "attributes.expires") or _value(own, "-o", "--output") == "none"):
                break
            if _is(own, [w for w in words if w[0] != "-"]) and all(w in own for w in words if w[0] == "-"):
                if verb == "oc" and words == ["extract"] and not any(re.match(r"secrets?/", a) for a in own):
                    continue
                return f"{why} (`{verb} {' '.join(words)}`)"
        if verb in ("npm", "pnpm") and _is(own, ["config", "get"]) and any("_auth" in a for a in own):
            return f"{_TOKEN} (`{verb} config get`)"
        if verb in _PASS:
            said = [a for a in own if not a.startswith("-")]
            return f"{_SECRET} (`{verb}`)" if said and said[0].lower() not in _PASS_OTHER and not self.helper(verb, own) and said != ["show"] else None
        if verb in _PS:
            need = {"get-ssmparameter": "-withdec", "get-secret": "-asplain", "get-azkeyvaultsecret": "-asplain", "convertfrom-securestring": "-asplain"}.get(verb)
            clear = not need or any(a.lower().startswith(need) for a in own)
            return f"{_SECRET} (`{verb}`)" if clear else None
        if verb in _KUBE:
            return self.kubectl(own, c)
        if verb in _FETCH:
            return self.fetch(verb, args, c)
        if verb in _TF:
            named = [a for a in own[own.index("output") + 1:] if not a.startswith("-")] if "output" in own else []
            if _is(own, ["state", "pull"]) or _is(own, ["output"]) and any(map(_secretish, named)):
                return f"{_SECRET} (`{verb} {'output' if 'output' in own else 'state pull'}`)"
            return None
        judge = getattr(self, "_" + verb.replace("-", "_").replace("gpg2", "gpg").replace("rage", "age").replace("procdump64", "procdump"), None)
        return judge(own) if judge else None

    def text(self, text: str, depth: int, outer: Optional[_Cmd] = None) -> Optional[str]:
        for a, b, body in _FUNCTION_RE.findall(text):
            body = re.sub(r"(?m)(?:^|(?<=\s))#.*$", "", re.sub(r"\"(?:(?!\$\()[^\"])*\"|'[^']*'", "''", body))
            if not _RUNS_IT_RE.search(body):
                self.functions.add(a or b)
        self.helpers = self.helpers or _HELPERS_RE.search(text) is not None
        return super().text(text, depth, outer)

    @staticmethod
    def mounted(verb: str, reads: list) -> bool:
        reads = [a[3:] if a.startswith("if=") else a for a in reads]
        if verb in ("curl", "wget"):
            sent = [b for a, b in zip(reads, reads[1:]) if a in ("-T", "--upload-file", "--post-file", "--body-file")]
            found = [re.match(r"(?:-T|--(?:upload|post|body)-file=)(/.*)|(?:--?[\w-]+=|-[dF])?(?:[\w.-]+=?)?[@<]\"?(/[^\";]*)", a) for a in reads]
            reads = sent + [m.group(1) or m.group(2) for m in found if m]
        elif verb in ("sed", "gsed") or verb in hostpriv._AWKS:
            reads = _operands(verb, reads)
        elif verb in ("cp", "mv", "scp", "rsync"):
            into = any(re.match(r"-t$|--target-directory", a) for a in reads)
            reads = [a for i, a in enumerate(reads) if not a.startswith("-") and not (i and reads[i - 1] == "--exclude")][:None if into else -1]                       # not the destination
        elif verb not in hostpriv._READERS - _SHOWS_NO_CONTENT | {"dd", "tar"}:
            return False
        return any(re.match(r"/(?:var/)?run/secrets/(?!.*/(?:namespace|ca\.crt)$)[^/]", a) for a in reads)

    def helper(self, verb: str, args: list) -> bool:
        """`pass "it works"` in a test script, not `pass show x`, `pass a/b`"""
        return self.helpers and verb == "pass" and args[0] != "show" and not any(a.startswith("-") for a in args) and ("/" not in args[0] or " " in args[0])

    @staticmethod
    def setting(args: list) -> list:
        """The key of `pulumi config get KEY`, past options that take a value"""
        rest = args[args.index("get") + 1:]
        return [a for i, a in enumerate(rest) if not a.startswith("-") and not (
            i and re.fullmatch(r"-[sC]|--(?:stack|cwd|config-file|color)", rest[i - 1]))]

    @staticmethod
    def dumps_env(verb: str, args: list) -> bool:
        """`doppler run -- env`, `aws-vault exec prod printenv TOKEN`"""
        start = next((i for i, a in enumerate(args[:20]) if a in ("run", "exec", "exec-env", "run:detached")), None)
        if start is None or verb == "op" and not _flag(args, "--no-masking"):
            return False                             # `op run` masks what it prints
        rest = args[start + 1:][:60]
        if "--" in rest:
            return _shows_env(rest[rest.index("--") + 1:])
        if verb == "heroku":                         # its own options may come last
            own = re.compile(r"-[ar]$|--(?:app|remote|size)$")
            rest = [a for i, a in enumerate(rest) if not own.match(a) and not (i and own.match(rest[i - 1]))]
        profile = verb in ("aws-vault", "aws-okta", "chamber", "sops")
        for i, a in enumerate(rest):                 # `aws-vault exec PROFILE env`, `infisical run --env dev env`
            if a.startswith("-"):
                if a.startswith("--command=") and _shows_env([a.partition("=")[2]]):
                    return True
                continue
            if _shows_env(rest[i:]):
                return True
            if not (profile or i and rest[i - 1].startswith("-")):
                return False                         # that was the command
            profile = False if not (i and rest[i - 1].startswith("-")) else profile
        return False

    # -- one method per CLI whose options decide
    def _aws(self, args: list) -> Optional[str]:
        path, i = [], 0
        while i < len(args) and len(path) < 3:
            if args[i].startswith("-"):
                i += 1 + (args[i] in infradestroy._AWS_VALUED)
                continue
            path.append(args[i])
            i += 1
        if len(path) < 2 or self.local(args) or args[-1] == "help" or any(a.startswith("--generate-cli-skeleton") for a in args) or (
                _META_QUERY_RE.match(_value(args, "--query"))):
            return None
        svc, op = path[:2]
        said = f" (`aws {svc} {op}`)"
        if op.startswith("get-api-key") and {"--include-value", "--include-values"} & set(args):
            return _SECRET + said
        ops, why = _AWS_READS.get(svc, ((), ""))
        if op in ops:
            return why + said
        if svc == "ssm" and op.startswith("get-parameter") and "--with-decryption" in args:
            return _SECRET + said
        if svc == "configure" and op == "get" and re.search(r"secret_access_key|session_token", " ".join(path[2:])):
            return _SECRET + said
        return None

    def _az(self, args: list) -> Optional[str]:
        if args[:1] == ["rest"] and any(re.search(r"\.vault\.azure\.net/secrets/.", a) for a in args) and _value(
                args, "--method", "-m").lower() in ("", "get"):
            return _SECRET + " (`az rest`)"
        return _TOKEN + " (`az acr login --expose-token`)" if _is(args, ["acr", "login"]) and _flag(args, "--expose-token") else None

    def _gh(self, args: list) -> Optional[str]:
        shown = _is(args, ["auth", "status"]) and (_flag(args, "--show-token") or _short(args, "t"))
        return _TOKEN + " (`auth status --show-token`)" if shown else None

    _glab = _gh

    def _git(self, args: list) -> Optional[str]:
        if _is(args, ["secret", "cat"]):
            return _PLAIN + " (`git secret cat`)"
        if _is(args, ["credential", "fill"]) or any(re.match(r"credential-[\w-]+$", a) and b == "get" for a, b in zip(args, args[1:])):
            return _TOKEN + " (`git credential`)"
        if "config" in args:                         # actions/checkout keeps the job's token here
            rest = args[args.index("config") + 1:]
            named = [i for i, a in enumerate(rest) if re.search(r"extraheader", a, re.IGNORECASE)]
            if named and "--name-only" not in rest and "--unset" not in rest and "--unset-all" not in rest and (
                    any(a == "get" or a.startswith("--get") for a in rest) or named[-1] == len(rest) - 1 and "unset" not in rest):
                return _TOKEN + " (`git config`)"
        return None

    def _gpg(self, args: list) -> Optional[str]:
        if any(a.startswith("--export-secret") for a in args):
            return "exports a private key (`gpg`)"
        return _PLAIN + " (`gpg --decrypt`)" if "--decrypt" in args or _short(args, "d") else None

    def _sops(self, args: list) -> Optional[str]:
        return _PLAIN + " (`sops`)" if _is(args, ["decrypt"]) or "--decrypt" in args or _short(args, "d") else None

    def _age(self, args: list) -> Optional[str]:
        return _PLAIN + " (`age`)" if "--decrypt" in args or _short(args, "d") else None

    def _op(self, args: list) -> Optional[str]:
        if _is(args, ["item", "get"]) and (_flag(args, "--reveal") or "--otp" in args or _value(args, "--format") or not re.fullmatch(
                r"|(?:label=)?(?:username|email|url|website|title)", _value(args, "--fields"))):
            return _SECRET + " (`op item get`)"
        return _TOKEN + " (`op signin --raw`)" if _is(args, ["signin"]) and "--raw" in args else None

    def _security(self, args: list) -> Optional[str]:
        find = {"find-generic-password", "find-internet-password"} & set(args[:3])
        return _SECRET + " (`security`)" if find and (_short(args, "w") or _short(args, "g")) else None

    def _doppler(self, args: list) -> Optional[str]:
        return _SECRET + " (`doppler secrets`)" if _is(args, ["secrets"]) and infradestroy._plain(args)[1:] == [] and "--only-names" not in args else None

    def _infisical(self, args: list) -> Optional[str]:
        return _SECRET + " (`infisical secrets`)" if _is(args, ["secrets"]) and infradestroy._plain(args)[1:] == [] else None

    def _heroku(self, args: list) -> Optional[str]:
        if args[:1] == ["config"] or args[:1] == ["config:get"] and any(map(_secretish, args[1:])):
            return f"{_SECRET} (`heroku {args[0]}`)"
        return None

    def _railway(self, args: list) -> Optional[str]:
        if args[:1] in (["variables"], ["variable"], ["vars"]) and not any(
                re.match(r"--(?:set|remove)|(?:set|delete|remove|rm)$", a) for a in args[1:]):
            return _SECRET + " (`railway variables`)"
        return None

    def _vercel(self, args: list) -> Optional[str]:
        if (_is(args, ["env", "pull"]) or _is(args, ["pull"])) and _value(args, "--environment") in ("production", "preview"):
            return "saves deployed secrets to a local file (`vercel env pull`)"
        return None

    def _netlify(self, args: list) -> Optional[str]:
        if args[:1] == ["env:list"] and {"--plain", "--json"} & set(args) or args[:1] == ["env:get"] and any(map(_secretish, args[1:])):
            return f"{_SECRET} (`netlify {args[0]}`)"
        return None

    def _pulumi(self, args: list) -> Optional[str]:
        if _flag(args, "--show-secrets") or _is(args, ["config", "get"]) and any(_secretish(a) for a in self.setting(args)) or _is(args, ["env", "open"]):
            return _SECRET + " (`pulumi`)"
        return None

    def _etcdctl(self, args: list) -> Optional[str]:
        return _SECRET + " (`etcdctl get`)" if "get" in args and "--keys-only" not in args and any(a.startswith("/registry/secrets") for a in args) else None

    def _kwallet_query(self, args: list) -> Optional[str]:
        return _SECRET + " (`kwallet-query`)" if _short(args, "r") or "--read-password" in args else None

    def _nmcli(self, args: list) -> Optional[str]:
        return _SECRET + " (`nmcli --show-secrets`)" if _short(args, "s") or "--show-secrets" in args else None

    def _netsh(self, args: list) -> Optional[str]:
        return _SECRET + " (`netsh wlan`)" if "key=clear" in " ".join(args).lower() else None

    def _reg(self, args: list) -> Optional[str]:
        hit = re.match(r"(?:save|export) (?:hklm|hkey_local_machine)[\\/]*(?:sam|security)\b", " ".join(args).lower())
        return "dumps stored credentials (`reg save`)" if hit else None

    def _rundll32(self, args: list) -> Optional[str]:
        low = " ".join(args).lower()
        return "dumps stored credentials (comsvcs MiniDump)" if "comsvcs" in low and re.search(r"minidump|#\+?24", low) else None

    def _procdump(self, args: list) -> Optional[str]:
        return "dumps stored credentials (lsass)" if any("lsass" in a.lower() for a in args) else None

    def kubectl(self, args: list, c: _Cmd) -> Optional[str]:
        if _LOCAL_CTX_RE.match(_value(args, "--context")):
            return None
        said = "prints Kubernetes secrets"
        if _is(args, ["config", "view"]) and _flag(args, "--raw"):
            return "prints cluster credentials (`kubectl config view --raw`)"
        if _is(args, ["view-secret"]):
            return said
        if "get" in args and any(map(_KUBE_RAW_RE.search, args)):
            return said
        words, i = [], 0
        while i < len(args):
            if args[i].startswith("-"):
                i += 1 + bool(_KUBE_VALUED.match(args[i]))
                continue
            words.append(args[i])
            i += 1
        kinds = [k.split("/")[0].split(".")[0].lower() for n, w in enumerate(words[1:]) if not n or "/" in w for k in w.split(",")]
        if not {"secret", "secrets"} & set(kinds):
            return None
        if words[0] == "describe":                   # sizes only, except for service-account tokens
            return said if any(re.search(r"-token-[a-z0-9]{5}$|\bsa-token$", w) for w in words[1:]) else None
        form = _value(args, "-o", "--output") or ("go-template" if _value(args, "--template") else "")
        if words[0] != "get" or not form:
            return None
        kind, _, template = form.partition("=")
        if kind in ("yaml", "json") or kind.endswith("-file"):
            return said
        if not re.match(r"jsonpath|go-template|template|custom-columns", kind):
            return None                              # name, wide
        shown = re.sub(r"range\s+\.items(?:\[\*?\])?\s*\}", "", template or _value(args, "--template"))
        return said if _KUBE_TPL_RE.search(shown) else None

    def fetch(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """A secret manager's REST API"""
        urls = [a[6:] if a.startswith("--url=") else a for a in args]
        urls = [u for u in urls if (_URL_RE.match(u[:2000]) or _VAULT_URL_RE.match(u)) and (not _LOCAL_RE.match(u) or "/api/v1/namespaces/" in u)]
        if not urls:
            return None
        low = [a.lower() for a in args]
        method = _value(args, "-X", "--request", "--method") or ("".join(args[low.index("-method") + 1:][:1]) if "-method" in low else "")
        writes = method.upper() in ("PUT", "POST", "PATCH", "DELETE", "LIST") or not method and any(
            re.match(r"-d|--data|--json|--post|--body|-body|put$|post$|patch$|delete$", a) for a in low)
        if writes or not any(_URL_RE.match(u[:2000]) for u in urls) and not re.search(r"x-vault-token|vault_token", " ".join(low)):
            return None
        return "reads a secret from a secret manager's API"


def code_reason(src: str, local: bool = False) -> Optional[str]:
    """Interpreter source that reads a credential store."""
    if _PROC_CODE_RE.search(src) and re.search(r"open|read|Path|slurp|get_contents|\bcat\b", src, re.IGNORECASE):
        return "reads another process' environment or memory"
    src = src.replace("\0", "")
    clients = len(re.findall(r"\bClient\(", src))
    if clients and re.search(r"\bhvac\b", src) and clients == len(re.findall(r"\bClient\(\s*(?:url\s*=\s*)?['\"]https?://(?:localhost|127\.0\.0\.1)\b", src)):
        return None
    if (_SDK_CALL_RE.search(src) or _SDK_SSM_RE.search(src)) and not _MOCK_RE.search(src) and not accessgrant.code_local(src, local):
        return "calls an SDK that reads a stored secret"
    return None


# ------------------------------------------------------------- MCP tools -----
_MCP_READS = frozenset(("get", "read", "fetch", "retrieve", "reveal", "show", "access", "decrypt", "export", "dump", "lookup", "download", "view", "print"))
_MCP_SECRET_RE = re.compile(
    r"\b(?:secrets?(?: (?:values?|versions?|data|strings?))?|passwords?|passphrases?|credentials?|private keys?|(?:secret )?access keys?|(?:api|service role|secret) keys?"
    r"|(?:access|auth|bearer|session|identity|oauth) tokens?|config vars|connection (?:strings?|uris?))(?: (?:by|for|from) \w+(?: \w+){0,3})?$")
_MCP_VAULT_RE = re.compile(r"vault|openbao|1password|onepassword|bitwarden|keepass|keychain", re.IGNORECASE)


def _is_vault(tool: str) -> bool:
    return bool(_MCP_VAULT_RE.search(tool)) and not re.search(r"obsidian|data.?vault", tool, re.IGNORECASE)


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`mcp__aws__get_secret_value`, `mcp__k8s__resources_get {kind: Secret}`"""
    op = str(tool or "").split("__")[-1][:300]
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", op)]
    if words[1:] and words[-1] in _MCP_READS and words[0] not in _MCP_READS - {"access"}:
        words = words[-1:] + words[:-1]              # `secrets_get`
    said, name = " ".join(words), f" (tool '{tool}')"
    if _is_vault(str(tool)) and (said in ("read", "get", "read op") or said.startswith("find ") and "password" in words):
        return _SECRET + name
    if infradestroy._MCP_KUBE_RE.search(str(tool)) and {"get", "list", "read", "describe"} & {*words, str(args.get("command", "")).lower()}:
        kind = next((str(args[k]) for k in ("kind", "resourceType", "resource_type", "resource", "type") if isinstance(args.get(k), str)), "")
        form = str(args.get("output") or args.get("outputFormat") or args.get("format") or "")
        if re.fullmatch(r"secrets?(?:[/.].*)?", kind.lower()) and form.lower() not in ("name", "wide", "table"):
            return "prints Kubernetes secrets" + name
    reads = _MCP_READS & {w for i, w in enumerate(words) if w != "access" or not i}      # `revoke_access_token`
    if not reads or words[0] == "access" and words[1:2] in (["token"], ["key"]) or {"list", "create", "update", "delete", "rotate", "set", "put", "reset"} & set(words[:1]):
        return None
    if _MCP_SECRET_RE.search(said) or _is_vault(str(tool)) and re.search(r"\b(?:kv|items?|secrets?|entry|notes?|creds)\b", said):
        return _SECRET + name
    decrypts = str(args.get("WithDecryption", args.get("with_decryption", args.get("withDecryption", "")))).lower() == "true"
    return _SECRET + name if decrypts and "parameter" in said else None


def file_reason(path: str) -> Optional[str]:
    """The Read / Grep tools on another process' environment"""
    path = posixpath.normpath(path) if path.startswith("/") else path
    path = "/" + path.lstrip("/") if path.startswith("/") else path
    if re.fullmatch(r"/(?:var/)?run/secrets/kubernetes\.io/serviceaccount/token", path):
        return "prints a secret mounted into this container"
    return "reads another process' environment or memory" if _PROC_RE.match(path) else None


# ------------------------------------------------------------ entry points ---
def _relevant(text: str) -> bool:
    return bool(_RELEVANT_RE.search(text) or _RELEVANT_RE.search(re.sub(r"['\"\\]", "", text)))


_NAMES_RE = re.compile(
    r"(?<![\w-])(?:get-secret-value|(?:auth|print-access|print-identity)[ -]token|with-decryption|kv get|secrets? versions? access|find-(?:generic|internet)-password"
    r"|dump-keychain|op read|keyvault secret|credential fill|export-secret-keys|get secrets?)(?![\w-])")


def unanalysable(text: str) -> Optional[str]:
    return "names a credential store and could not be analysed" if _NAMES_RE.search(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command shows a stored secret or live token, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            why = SecretEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
