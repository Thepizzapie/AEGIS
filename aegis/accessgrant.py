"""Detection for ``rules.rule_access_grant_protect``: who can get in now?

Plan (threat model in the rule's docstring). One question: does this command
let someone new into a hosted account, cluster or repository, open it to the
public, or switch off the control or audit log that would stop or show it?

* cloud identity: IAM grants, trust policies, long-lived keys, MFA removal;
* public exposure: buckets, snapshots, firewalls, unauthenticated endpoints;
* Kubernetes role bindings, tokens and certificate approvals;
* code hosting: visibility, collaborators, keys, webhooks, branch protection;
* package registries (owners, tokens) and Vault;
* audit trails switched off.

The shell walk (quoting, variables, wrappers, ``sh -c``, heredocs, scripts,
runners such as ``aws-vault exec --``) is ``infradestroy.InfraEval``; only the
judgement is here. Revoking access is never judged.
"""
from __future__ import annotations

import glob
import os
import re
from typing import Optional

from . import hostpriv, infradestroy
from .hostpriv import _Cmd, _base
from .infradestroy import _DOCKERS, _ENVS, _FETCH, _KUBE, _LOCAL_CTX_RE, _LOCAL_RE, _RUNNERS, _dry, _value

_GIVES = "gives an identity access to a cloud account"
_KEY = "creates a long-lived credential"
_PUBLIC = "opens a hosted resource to the public"
_AUDIT = "switches off an audit log or threat detection"
_CONTROL = "changes a control that protects a repository (branch protection, rulesets, required review)"
_REPO = "gives an account or key access to a hosted repository"
_PKG = "changes who can publish a package"

# CLI -> (subcommand words, why). Options may stand anywhere between the words.
_TABLE = {
    "az": (("role assignment create", _GIVES), ("role assignment update", _GIVES), ("role definition update", _GIVES),
           ("ad sp create-for-rbac", _KEY), ("ad sp credential reset", _KEY), ("ad app credential reset", _KEY),
           ("ad app federated-credential create", _GIVES), ("ad app federated-credential update", _GIVES),
           ("ad app permission admin-consent", _GIVES), ("ad app permission grant", _GIVES), ("ad app owner add", _GIVES),
           ("ad group member add", _GIVES), ("ad group owner add", _GIVES), ("identity federated-credential create", _GIVES),
           ("identity federated-credential update", _GIVES), ("keyvault set-policy", _GIVES), ("vm user update", _GIVES),
           ("vm user reset-ssh", _GIVES), ("devops user add", _GIVES), ("devops security group membership add", _GIVES)),
    "gcloud": (("iam service-accounts keys create", _KEY), ("iam service-accounts keys upload", _KEY),
               ("iam workload-identity-pools create", _GIVES),
               *((f"iam workload-identity-pools providers {op}-{kind}", _GIVES) for op in ("create", "update") for kind in ("aws", "oidc", "saml", "x509")),
               ("iam roles update", _GIVES), ("compute os-login ssh-keys add", _GIVES),
               ("identity groups memberships add", _GIVES)),
    "eksctl": (("create iamidentitymapping", _GIVES), ("create accessentry", _GIVES)),
    "oc": (("adm policy add-role-to-user", _GIVES), ("adm policy add-role-to-group", _GIVES),
           ("adm policy add-cluster-role-to-user", _GIVES), ("adm policy add-cluster-role-to-group", _GIVES),
           ("adm policy add-scc-to-user", _GIVES), ("adm policy add-scc-to-group", _GIVES),
           ("policy add-role-to-user", _GIVES), ("policy add-role-to-group", _GIVES)),
    "gh": (("repo deploy-key add", _REPO), ("ssh-key add", _REPO), ("gpg-key add", _REPO)),
    "glab": (("deploy-key add", _REPO), ("ssh-key add", _REPO), ("gpg-key add", _REPO), ("token create", _KEY),
             ("repo members add", _REPO)),
    "npm": (("owner add", _PKG), ("access grant", _PKG), ("access public", _PKG), ("token create", _KEY),
            ("profile disable-2fa", "removes two-factor protection from an account"), ("author add", _PKG)),
    "heroku": (("access:add", _GIVES), ("access:update", _GIVES), ("members:add", _GIVES), ("members:set", _GIVES),
               ("keys:add", _GIVES), ("authorizations:create", _KEY)),
    "vercel": (("teams invite", _GIVES), ("team invite", _GIVES)),
    "fly": (("tokens create", _KEY), ("orgs invite", _GIVES)),
    "doctl": (("compute ssh-key create", _GIVES), ("compute ssh-key import", _GIVES)),
    "vault": (("policy write", _GIVES), ("token create", _KEY), ("auth enable", _GIVES), ("audit disable", _AUDIT)),
    "consul": (("acl token create", _KEY), ("acl token update", _GIVES), ("acl policy update", _GIVES), ("acl bootstrap", _KEY)),
}
_TABLE["flyctl"] = _TABLE["fly"]
_TABLE["pnpm"] = _TABLE["npm"]
_TABLE = {k: tuple((s.split(), why) for s, why in v) for k, v in _TABLE.items()}

VERBS = frozenset(_TABLE) | _KUBE | _RUNNERS | _FETCH | _DOCKERS | _ENVS | frozenset((
    "aws", "gsutil", "cargo", "gem", "cross-env", "cross-env-shell"))

# -- AWS operations that always count
_AWS_GRANTS = re.compile(
    r"^(?:attach-(?:user|role|group)-policy|put-(?:user|role|group|key|resource|registry|bucket|repository)-policy"
    r"|set-repository-policy|put-bucket-ownership-controls"
    r"|add-user-to-group|add-role-to-instance-profile|update-assume-role-policy|create-policy-version|set-default-policy-version"
    r"|create-(?:open-id-connect|saml)-provider|update-saml-provider|add-client-id-to-open-id-connect-provider"
    r"|delete-(?:user|role)-permissions-boundary|create-account-assignment|attach-(?:customer-)?managed-policy(?:-reference)?-to-permission-set"
    r"|attach-managed-policy-to-permission-set|put-inline-policy-to-permission-set|create-group-membership|create-access-entry|associate-access-policy"
    r"|create-grant|create-resource-share|associate-resource-share|put-resource-permission|put-permission-policy)$")
_AWS_KEYS = re.compile(
    r"^(?:create-access-key|(?:create|update)-login-profile|create-service-specific-credential|reset-service-specific-credential"
    r"|upload-ssh-public-key|upload-signing-certificate)$")
_AWS_AUDIT = re.compile(
    r"^(?:stop-logging|delete-trail|stop-event-data-store-ingestion|delete-detector|disable-security-hub|stop-configuration-recorder"
    r"|delete-configuration-recorder|delete-flow-logs|disable-macie|delete-analyzer)$")
_ANY_NET_RE = re.compile(r"(?<![\d.])0\.0\.0\.0/0|(?<![\w:])::/0")
_EVERYONE_RE = re.compile(r"\ball(?:Authenticated)?Users\b|AuthenticatedUsers", re.IGNORECASE)
_PUBLIC_ACL_RE = re.compile(r"^(?:public-?read(?:-?write)?|authenticated-?read)$", re.IGNORECASE)

# -- code hosting REST paths: (path, methods, why); "" = any write
_API = tuple((re.compile("^" + p + "$"), frozenset(m.split()), why) for p, m, why in (
    (r"repos/[^/]+/[^/]+/collaborators/[^/]+", "PUT", _REPO),
    (r"orgs/[^/]+/(?:memberships/[^/]+|invitations|outside_collaborators/[^/]+)", "PUT POST", _REPO),
    (r"(?:orgs/[^/]+/)?teams/[^/]+/(?:memberships|members|repos|projects)/.+", "PUT", _REPO),
    (r"(?:repos/[^/]+/[^/]+|user)/keys", "POST", _REPO),
    (r"user/(?:gpg_keys|ssh_signing_keys)", "POST", _REPO),
    (r"(?:repos/[^/]+/[^/]+|orgs/[^/]+)/hooks(?:/\d+(?:/config)?)?", "POST PATCH",
     "sends a repository's events to an outside address (webhook)"),
    (r"repos/[^/]+/[^/]+/branches/.+/protection(?:/.*)?", "", _CONTROL),
    (r"(?:repos/[^/]+/[^/]+|orgs/[^/]+)/rulesets(?:/[^/]+)?", "", _CONTROL),
    (r"(?:repos/[^/]+/[^/]+|orgs/[^/]+)/actions/permissions(?:/.*)?", "PUT", _CONTROL),
    (r"repos/[^/]+/[^/]+/environments/[^/]+", "PUT DELETE", _CONTROL),
    # GitLab
    (r"(?:projects|groups)/[^/]+/(?:members|invitations|share|deploy_keys|deploy_tokens|access_tokens)(?:/[^/]+)?(?:/enable)?", "POST PUT", _REPO),
    (r"(?:projects|groups)/[^/]+/hooks(?:/\d+)?", "POST PUT", "sends a repository's events to an outside address (webhook)"),
    (r"(?:projects|groups)/[^/]+/(?:protected_branches|protected_tags|protected_environments|push_rule|approvals|approval_rules)(?:/.*)?", "", _CONTROL),
    (r"user/(?:personal_access_tokens)|users/[^/]+/(?:keys|personal_access_tokens|impersonation_tokens)", "POST", _KEY),
))
_API_REPO_RE = re.compile(r"^(?:repos/[^/]+(?:/[^/]+)?|projects/[^/]+|groups/[^/]+)$")
# `repos/$REPO/keys`: one word that holds owner/name
_API_SLUG_RE = re.compile(r"^repos/([^/]+)/(?=(?:collaborators|keys|hooks|branches|rulesets|actions|environments)(?:/|$))")
_API_HOST_RE = re.compile(r"^(?:https?://)?(?:[^/@]*@)?(?:api\.github\.com/|[^/]+/api/(?:v3|v4)/)", re.IGNORECASE)
# `-f visibility=public`, `private:=false`, `{"private": false}`; not a description that says so
_MADE_PUBLIC_RE = re.compile(
    r"(?:^(?:-[fFd]|--[\w-]+=)?|[&?])(?:visibility=public|private:?=false)(?=&|$)"
    r"|['\"](?:visibility['\"]\s*:\s*['\"]public|private['\"]\s*:\s*false)\b", re.IGNORECASE | re.MULTILINE)
_GRAPHQL_PUBLIC_RE = re.compile(r"\bvisibility\b\W{1,9}PUBLIC\b")
_GRAPHQL_RE = re.compile(
    r"\b(?:(?:create|update|delete)(?:BranchProtectionRule|RepositoryRuleset)|addEnterprise\w*Member|createDeployKey|updateTeamsRepository)\b")
_API_VALUED = frozenset(("-X", "--method", "-H", "--header", "-f", "--raw-field", "-F", "--field", "-q", "--jq", "-t", "--template",
                         "-p", "--preview", "--input", "--hostname", "--cache"))
_BODY_RE = re.compile(r"^(?:-d|--data|--json|--post-data|--post-file|--body-data|--body-file|-body)")
_CURL_BODY_RE = re.compile(r"^(?:-[sSfkLvigNnj]*[dF]|--form)")
_HTTPIE_ITEM_RE = re.compile(r"^[\w.\[\]-]+:?=(?!=)")

_RELEVANT_RE = re.compile(
    r"polic|grant|access|role|iam|key|token|credential|secret|public|visib|private|collab|member|protect|rule|invit|owner|admin"
    r"|acl|authoriz|ingress|firewall|nsg|0\.0\.0\.0|allUsers|unauth|logging|trail|detector|recorder|hook|attach|bind|subject"
    r"|certificate|2fa|mfa|metadata|ssh|snapshot|attribute|\bset\b|\bapply\b|auth|audit|share|flow-logs", re.IGNORECASE)

# -- SDK calls in interpreter code
_SDK_CALL_RE = re.compile(
    r"\.(?:attach_(?:user|role|group)_policy|put_(?:user|role|group|bucket|key|resource)_policy|create_access_key|(?:create|update)_login_profile"
    r"|add_user_to_group|update_assume_role_policy|create_policy_version|set_default_policy_version|deactivate_mfa_device|delete_public_access_block"
    r"|set_iam_policy|create_service_account_key|create_(?:namespaced|cluster)_role_binding|create_cluster_role_binding|stop_logging|delete_trail"
    r"|add_to_collaborators|edit_protection|remove_protection)\s*\("
    r"|\b(?:Attach(?:User|Role|Group)Policy|Put(?:User|Role|Group|Bucket|Key)Policy|CreateAccessKey|(?:Create|Update)LoginProfile|AddUserToGroup"
    r"|UpdateAssumeRolePolicy|CreatePolicyVersion|DeactivateMFADevice|DeletePublicAccessBlock|StopLogging|DeleteTrail)Command\s*\("
    r"|\.(?:addCollaborator|(?:update|delete|remove)BranchProtection|createDeployKey|(?:create|update|delete)RepoRuleset)\s*\(")
_SDK_RE = re.compile(r"\bboto3?\b|botocore|aws-sdk|google|kubernetes|octokit|github|gitlab", re.IGNORECASE)
_CODE_HTTP_RE = re.compile(
    r"\.(put|post|patch|delete)\s*\(\s*(?:url\s*=\s*)?[fr]?['\"`]([^'\"`\s]+)"
    r"|\brequest\s*\(\s*['\"](PUT|POST|PATCH|DELETE)['\"]\s*,\s*(?:url\s*=\s*)?[fr]?['\"`]([^'\"`\s]+)", re.IGNORECASE)
_FETCH_CALL_RE = re.compile(
    r"\bfetch\s*\(\s*['\"`]([^'\"`\s]+)['\"`][^)]{0,300}?method['\"]?\s*:\s*['\"](PUT|POST|PATCH|DELETE)['\"]", re.IGNORECASE)

# -- processes started by interpreter code
_EXEC_RE = re.compile(r"system|subprocess|popen|exec|spawn|qx|`|check_|Command", re.IGNORECASE)
_RUN_BEFORE_RE = re.compile(         # what stands before a string that is run: os.system(", execSync(', $`
    r"(?:\b(?:system|popen\d?|run|call|check_call|check_output|getoutput|getstatusoutput|exec\w*|spawn\w*|create_subprocess_shell|shell_exec"
    r"|passthru|sh)\s*[( ]\s*(?:args\s*=\s*)?|\$|\bqx\s*)[frb]{0,2}$", re.IGNORECASE)
_ASSIGNED_RE = re.compile(r"(?:^|[^=!<>])=\s*[frb]{0,2}$", re.IGNORECASE)
_CMD_START_RE = re.compile(r"\s*(?:sudo|bash|sh|aws|gh|glab|gcloud|az|kubectl|npm|npx|curl)\s")
_ARG_GAP_RE = re.compile(r"\s*(?:,\s*[\w.$]+\s*){0,4},\s*\[?\s*[frb]{0,2}$", re.IGNORECASE)


def _is(args: list, words: list) -> bool:
    """Is this the subcommand ``words``? Options (and a value after one) may
    stand between them; any other word means another subcommand."""
    k = 0
    for i, a in enumerate(args[:80]):
        if a.startswith("-"):
            continue
        if a.lower() == words[k]:
            k += 1
            if k == len(words):
                return True
        elif not (i and args[i - 1].startswith("-") and "=" not in args[i - 1]) and not (not k and a in ("alpha", "beta")):
            return False
    return False


def _flag(args: list, name: str) -> bool:
    """A boolean option that is on: ``--x``, ``--x=true``."""
    return any(a == name or a.lower() == name + "=true" for a in args)


def _web_only(ports: list) -> bool:
    """Only 80 / 443 (`443`, `tcp:80`); a bare protocol or a range is wider."""
    specs = [p for w in ports for p in re.split(r"[,\s]+", w) if p]
    return bool(specs) and all(re.fullmatch(r"(?:(?:tcp|udp|6|17):)?(?:80|443)", p, re.IGNORECASE) for p in specs)


def _values(args: list, *names: str) -> list:
    """Every value of a list option: ``--ports 80 443``, ``--ports=80``."""
    out = []
    for i, a in enumerate(args):
        if a in names:
            for w in args[i + 1:]:
                if w.startswith("-"):
                    break
                out.append(w)
        elif a.split("=")[0] in names:
            out.append(a.partition("=")[2])
    return out


def _helps(args: list) -> bool:
    """`--help` that is not itself the value of an option."""
    return any(a == "--help" and not (i and args[i - 1].startswith("-")) for i, a in enumerate(args)) or args[:1] == ["help"]


def _binds_admin(text: str) -> bool:
    return bool(re.search(r"RoleBinding\b", text, re.IGNORECASE) and re.search(
        r"\bcluster-admin\b|system:(?:anonymous|unauthenticated|masters)\b", text))


def graphql_reason(body: str) -> Optional[str]:
    if _GRAPHQL_RE.search(body):
        return _CONTROL
    return "makes a private repository public" if "updateRepository" in body and _GRAPHQL_PUBLIC_RE.search(body) else None


def api_reason(url: str, method: str, body: str) -> Optional[str]:
    """A GitHub / GitLab REST call that lets someone in or drops a control."""
    path = _API_HOST_RE.sub("", url).split("?")[0].split("#")[0].strip("/")
    path = _API_SLUG_RE.sub(r"repos/\1/_/", path)
    method = method.upper()
    if method not in ("PUT", "POST", "PATCH", "DELETE"):
        return None
    for rx, methods, why in _API:
        if (not methods or method in methods) and rx.match(path):
            return why
    if method in ("PATCH", "PUT") and _API_REPO_RE.match(path) and _MADE_PUBLIC_RE.search(body + "\n" + url):
        return "makes a private repository public"
    return None


class AccessEval(infradestroy.InfraEval):
    VERBS = VERBS
    FLOOD = "runs too many nested commands to analyse and names access-control tools"

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def code_writes(self, src: str) -> Optional[str]:
        return code_reason(src)

    def code(self, src: str, depth: int) -> Optional[str]:
        """Interpreter source. Only what is handed to a process counts: a
        string that is written to a file or printed is text."""
        self.work += len(src)
        if not self.relevant(src):
            return None
        why = code_reason(src)
        if why or depth >= hostpriv._MAX_DEPTH or not _EXEC_RE.search(src):
            return why
        argvs, end = [], -1
        for n, m in enumerate(hostpriv._CODE_STR_RE.finditer(src)):
            if n > 2000:
                return unanalysable(src)
            lit, tick = next((g for g in m.groups() if g), ""), m.group(5) is not None
            before = src[max(0, m.start() - 60):m.start()]
            if _RUN_BEFORE_RE.search(before) or _CMD_START_RE.match(lit) and (
                    _ASSIGNED_RE.search(before) or tick and not re.search(r"[(,+:]\s*$", before)):
                why = self.text(re.sub(r"\\(['\"])", r"\1", lit), depth + 1) if re.search(r"\s", lit) else None
                if why:
                    return why
            if argvs and m.start() - end < 200 and _ARG_GAP_RE.fullmatch(src[end:m.start()]):
                argvs[-1].append(lit)                # ["gh", "pr", ..], ("gh", ["pr", ..])
            else:
                argvs.append([lit])
            end = m.end()
        for argv in argvs:
            why = self.one(argv, _Cmd(), depth + 1) if len(argv) > 1 else None
            if why:
                return why
        return None

    def remember_output(self, verb: str, args: list, c: _Cmd) -> None:
        if verb in _KUBE and _dry(args) and any(_is(args, ["create", k]) for k in ("clusterrolebinding", "rolebinding")):
            c = _Cmd(outs=c.outs, stdin="kind: ClusterRoleBinding cluster-admin")      # `.. --dry-run -o yaml | kubectl apply -f -`
            verb, args = "cat", []
        super().remember_output(verb, args, c)

    def manifests(self, args: list) -> list:
        """Files and folders given to `kubectl apply -f / -k`."""
        names = []
        for i, a in enumerate(args[:100]):
            m = re.match(r"(?:--(?:filename|kustomize)=|-[fk]=?)(.+)", a)
            if m:
                names += m.group(1).split(",")
            elif i and args[i - 1] in ("-f", "-k", "--filename", "--kustomize"):
                names += a.split(",")
        files = []
        for n in names[:20]:
            path = os.path.join(self.cwd or "/", n)
            if not self.cwd and not n.startswith("/") or n in ("-", "/"):
                continue
            if os.path.isdir(path):
                files += [f for pat in ("*", "*/*") for f in glob.iglob(os.path.join(glob.escape(path), pat)) if f.endswith((".yaml", ".yml", ".json"))][:40]
            else:
                files += glob.glob(path)[:40] if re.search(r"[*?\[]", n) else [path]
        before, out = self.scripts, []
        for f in files[:60]:
            self.scripts = 0                         # not a script: its own limit
            out.append(self.read(f))
        self.scripts = before
        return out

    def document(self, args: list, c: _Cmd) -> str:
        """The options, plus the local files (``file://p.json``, ``-f x.yaml``,
        ``--input x``, ``-d @x``) and stdin they refer to."""
        out = list(args)
        for i, a in enumerate(args[:100]):
            for m in re.findall(r"^(?:--?[\w-]+=|-d)?(?:[\w.-]+=)?(?:fileb?://|@)(.+)$", a):
                out.append(self.read(m))
            if i and args[i - 1] == "--input":
                out.append(self.read(a))
            elif a.startswith("--input="):
                out.append(self.read(a.partition("=")[2]))
        for name in [a.rsplit("/", 1)[-1].lstrip("@") for a in args[:100]]:       # written earlier in this command
            if name in self.files:
                out.append(self.files[name])
        out += [self.read(n) for n in self._fill(c.ins, 0)[:4] + (self.piping if c.piped else [])[:4]]     # `cat x | ..`, `.. < x`
        return "\n".join(out + [c.stdin or ""] + (self.outputs if c.piped else []))

    def local(self, args: list) -> bool:
        """LocalStack: nothing hosted is touched."""
        env = (self.vars.get("AWS_ENDPOINT_URL") or [""])[0]
        return bool(_LOCAL_RE.match(_value(args, "--endpoint-url") or env))

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        self.work += 200
        if verb.startswith("cross-env"):
            return self.one(args, c, self.depth + 1)
        if verb in _ENVS:
            why = self.env_runner(verb, args, c)
            if why:
                return why
        if "--" in args[1:] and verb not in VERBS and verb not in hostpriv._CARRIERS:
            return self.one(args[args.index("--") + 1:], c, self.depth + 1)
        if verb not in VERBS:
            return None
        own = args[:args.index("--")] if "--" in args else args
        if _helps(own) or (verb == "aws" or verb in _KUBE) and _dry(own):
            return None
        if verb == "vault" and _LOCAL_RE.match(_value(args, "-address", "--address") or (self.vars.get("VAULT_ADDR") or [""])[0]):
            return None                              # `vault server -dev`
        for words, why in _TABLE.get(verb, ()):
            if _is(own, words):
                return f"{why} (`{verb} {' '.join(words)}`)"
        if verb == "vault" and self.vault_write(own):
            return _GIVES + " (`vault write`)"
        judge = {"aws": self.aws, "gcloud": self.gcloud, "az": self.az, "gsutil": self.gsutil, "gh": self.gh, "glab": self.glab}.get(verb)
        if judge:
            return judge(own, c)
        if verb in _KUBE:
            return self.kubectl(own, c)
        if verb in _FETCH:
            return self.fetch(verb, args, c)
        if verb in _DOCKERS:
            return self.image(args, c)
        if verb in ("npm", "pnpm") and _is(own, ["access", "set"]) and any(re.match(r"(?:status=public|mfa=none)$", a) for a in own):
            return f"{_PKG} (`{verb} access set`)"
        if verb == "cargo" and _is(own, ["owner"]) and any(re.match(r"-a|--add", a) for a in own):
            return f"{_PKG} (`cargo owner --add`)"
        if verb == "gem" and _is(own, ["owner"]) and any(re.match(r"-a|--add", a) for a in own):
            return f"{_PKG} (`gem owner --add`)"
        if verb in _RUNNERS:
            return self.runner(verb, args, c)
        return None

    def vault_write(self, args: list) -> bool:
        return _is(args, ["write"]) and any(re.match(r"/?(?:auth/[^/]+/(?:users?|roles?|groups?|map|config)\b|sys/polic)", a) for a in args)

    def image(self, args: list, c: _Cmd) -> Optional[str]:
        """`docker run --rm amazon/aws-cli iam create-access-key`"""
        at = next((i for i, a in enumerate(args[:60]) if re.search(r"(?:^|/)(?:aws-cli|kubectl|google-cloud-cli|cloud-sdk|azure-cli)(?:[:@]|$)", a)), None)
        if at is None or "run" not in args[:at]:
            return None
        name = re.split(r"[:@]", args[at].rsplit("/", 1)[-1])[0]
        if name in ("aws-cli", "kubectl"):
            return self.grant({"aws-cli": "aws"}.get(name, name), args[at + 1:], c)
        return self.one(args[at + 1:], c, self.depth + 1)

    # -- clouds
    def aws(self, args: list, c: _Cmd) -> Optional[str]:
        path, i = [], 0
        while i < len(args) and len(path) < 2:
            if args[i].startswith("-"):
                i += 1 + (args[i] in infradestroy._AWS_VALUED)
                continue
            path.append(args[i])
            i += 1
        if len(path) < 2 or any(a.startswith("--generate-cli-skeleton") for a in args) or self.local(args) or (
                args[-1] == "help" and not args[-2].startswith("-")):
            return None
        svc, op = path
        said = f" (`aws {svc} {op}`)"
        if _AWS_KEYS.match(op) or op == "update-access-key" and _value(args, "--status").lower() == "active":
            return _KEY + said
        if _AWS_GRANTS.match(op) or svc in ("lambda", "sns", "sqs", "events") and op in ("add-permission", "put-permission") and not (
                _value(args, "--principal").endswith((".amazonaws.com", ".amazonaws.com.cn"))):
            return _GIVES + said
        if op in ("deactivate-mfa-device", "delete-virtual-mfa-device"):
            return "removes two-factor protection from an account" + said
        if _AWS_AUDIT.match(op) or op == "update-detector" and "--no-enable" in args:
            return _AUDIT + said
        if op == "create-role" and re.search(r"['\"]?(?:AWS|Federated)['\"]?\s*:|['\"]?Principal['\"]?\s*:\s*['\"]\*", self.document(args, c)):
            return _GIVES + said                     # assumable by an account, not a service
        if op == "delete-public-access-block" or op == "put-public-access-block" and re.search(
                r"(?:Block|Ignore|Restrict)\w+['\"]?\s*[=:]\s*false", self.document(args, c), re.IGNORECASE):
            return _PUBLIC + said
        if svc in ("s3", "s3api") and (_PUBLIC_ACL_RE.match(_value(args, "--acl")) or (
                op.endswith("-acl") or "--grants" in args) and _EVERYONE_RE.search(self.document(args, c))):
            return _PUBLIC + said
        if op in ("authorize-security-group-ingress", "modify-security-group-rules"):
            text = self.document(args, c)
            low, high = (re.findall(r"%sPort\W+(\d+)" % end, text) for end in ("From", "To"))
            ports = _values(args, "--port") + ["-".join(sorted({a, b})) for a, b in zip(low, high)]
            if _ANY_NET_RE.search(text) and not _web_only(ports):
                return "opens a firewall to the whole internet" + said
        if re.match(r"modify-(?:snapshot|image|db-snapshot|db-cluster-snapshot|fpga-image)-attribute$", op) and re.search(
                r"--values-to-add|--user-ids|--group-names|--launch-permission\W+Add\b|\bAdd\W+\w*\W*(?:UserId|Group)", " ".join(args)) and "remove" not in args:
            return "shares a snapshot or machine image with another account" + said
        if "--publicly-accessible" in args or op.endswith("function-url-config") and _value(args, "--auth-type").upper() == "NONE":
            return _PUBLIC + said
        return None

    def gcloud(self, args: list, c: _Cmd) -> Optional[str]:
        words = [a for a in args if not a.startswith("-")]
        for w in words[:8]:
            if w in ("add-iam-policy-binding", "set-iam-policy", "add-iam-policy", "add-invoker-policy-binding"):
                return f"{_GIVES} (`gcloud {w}`)"
        if _flag(args, "--allow-unauthenticated"):
            return _PUBLIC + " (`--allow-unauthenticated`)"
        if "add-metadata" in words[:4] and re.search(r"ssh-?keys|enable-oslogin=false", " ".join(args), re.IGNORECASE):
            return _GIVES + " (SSH keys in metadata)"
        if _ANY_NET_RE.search(_value(args, "--authorized-networks") + " " + _value(args, "--master-authorized-networks")):
            return "opens a firewall to the whole internet"
        if words[:1] == ["storage"] and "update" in words[:3] and any(a.startswith(("--add-acl-grant", "--add-default", "--predefined", "--acl", "--canned")) for a in args) and _EVERYONE_RE.search(" ".join(args)):
            return _PUBLIC
        create = _is(args, ["compute", "firewall-rules", "create"])
        if create or _is(args, ["compute", "firewall-rules", "update"]):
            named = any(re.match(r"--source-(?:ranges|tags|service-accounts)", a) for a in args)
            if _value(args, "--direction").upper() in ("EGRESS", "OUT") or _value(args, "--action").upper() == "DENY":
                return None
            if (_ANY_NET_RE.search(_value(args, "--source-ranges")) or create and not named) and not _web_only(
                    [_value(args, "--allow"), _value(args, "--rules")]):
                return "opens a firewall to the whole internet (`gcloud compute firewall-rules`)"
        return None

    def az(self, args: list, c: _Cmd) -> Optional[str]:
        if "true" in [v.lower() for v in _values(args, "--allow-blob-public-access")] or args[-1:] == ["--allow-blob-public-access"] or any(
                a == "--allow-blob-public-access" and b.startswith("-") for a, b in zip(args, args[1:])) or _value(args, "--public-access").lower() in ("blob", "container"):
            return _PUBLIC + " (`az storage`)"
        if _is(args, ["vm", "open-port"]) and not _web_only(_values(args, "--port")):
            return "opens a firewall to the whole internet (`az vm open-port`)"
        if _is(args, ["network", "nsg", "rule", "create"]) or _is(args, ["network", "nsg", "rule", "update"]):
            if _value(args, "--access").lower() == "deny" or _value(args, "--direction").lower() == "outbound":
                return None
            source = _values(args, "--source-address-prefixes", "--source-address-prefix")
            wide = any(v.lower() in ("*", "internet", "any", "0.0.0.0/0", "::/0") for v in source) or not source and "create" in args
            if wide and not _web_only(_values(args, "--destination-port-ranges", "--destination-port-range")):
                return "opens a firewall to the whole internet (`az network nsg rule`)"
        if "firewall-rule" in args and _value(args, "--start-ip-address").startswith("0.0.0.0") and _value(
                args, "--end-ip-address").startswith("255."):
            return "opens a firewall to the whole internet (`az … firewall-rule`)"
        return None

    def gsutil(self, args: list, c: _Cmd) -> Optional[str]:
        words = [a for a in args if not a.startswith("-")]
        if words[:2] == ["iam", "set"] or words[:2] == ["iam", "ch"] and "-d" not in args:
            return _GIVES + " (`gsutil iam`)"
        if words[:1] in (["acl"], ["defacl"]) and words[1:2] in (["set"], ["ch"]) and "-d" not in args and any(
                _PUBLIC_ACL_RE.match(a) or _EVERYONE_RE.search(a) for a in args):
            return _PUBLIC + " (`gsutil acl`)"
        return _PUBLIC + " (`gsutil cp -a`)" if _PUBLIC_ACL_RE.match(_value(args, "-a")) else None

    def kubectl(self, args: list, c: _Cmd) -> Optional[str]:
        if _LOCAL_CTX_RE.match(_value(args, "--context")):
            return None
        for kind in ("clusterrolebinding", "rolebinding", "token"):
            if _is(args, ["create", kind]):
                return f"gives an identity access to a Kubernetes cluster (`kubectl create {kind}`)"
        if _is(args, ["certificate", "approve"]) or _is(args, ["set", "subject"]):
            return "gives an identity access to a Kubernetes cluster"
        if any(_is(args, [v]) for v in ("apply", "create", "replace", "patch")) or _is(args, ["auth", "reconcile"]):
            if _binds_admin("\n".join([self.document(args, c)] + self.manifests(args))):
                return "gives an identity administrator access to a Kubernetes cluster"
        return None

    # -- code hosting
    def gh(self, args: list, c: _Cmd) -> Optional[str]:
        if _is(args, ["repo", "edit"]) and _value(args, "--visibility").lower() == "public":
            return "makes a private repository public (`gh repo edit --visibility public`)"
        if _is(args, ["repo", "create"]) and _flag(args, "--public") and any(re.match(r"--push|--source|-s", a) for a in args):
            return "publishes this source tree as a public repository (`gh repo create --public`)"
        if _is(args, ["pr", "merge"]) and _flag(args, "--admin"):
            return "merges past the repository's required checks and reviews (`gh pr merge --admin`)"
        return self.rest(args, c) if _is(args, ["api"]) else None

    def glab(self, args: list, c: _Cmd) -> Optional[str]:
        return self.rest(args, c) if _is(args, ["api"]) else None

    def rest(self, args: list, c: _Cmd) -> Optional[str]:
        """`gh api -X PUT repos/o/r/collaborators/x`"""
        at = args.index("api") + 1 if "api" in args else 0
        url, i, fields = "", at, False
        while i < len(args):
            a = args[i]
            fields = fields or re.match(r"(?:-[fF]|--(?:raw-)?field|--input)", a) is not None
            if a.startswith("-"):
                i += 1 + (a in _API_VALUED)
                continue
            url = url or a
            i += 1
        body = self.document(args, c)
        if url.strip("/") == "graphql":
            return graphql_reason(body)
        return api_reason(url, _value(args, "-X", "--method") or ("POST" if fields else "GET"), body)

    def fetch(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        """curl / wget / httpie / Invoke-RestMethod at a GitHub or GitLab API"""
        urls = [a[6:] if a.startswith("--url=") else a for a in args]
        urls = [u for u in urls if _API_HOST_RE.match(u) and not _LOCAL_RE.match(u)]
        if not urls:
            return None
        low = [a.lower() for a in args]
        method = _value(args, "-X", "--request", "--method")
        if "-method" in low:
            method = "".join(args[low.index("-method") + 1:][:1])
        if verb in ("http", "https", "xh", "xhs", "curlie"):
            method = next((a for a in args if a.upper() in ("GET", "PUT", "POST", "PATCH", "DELETE")), method)
            method = method or ("POST" if any(map(_HTTPIE_ITEM_RE.match, args)) else "")
        if not method and any(_BODY_RE.match(a) or verb == "curl" and _CURL_BODY_RE.match(a) for a in args):
            method = "POST"
        body = self.document(args, c)
        for u in urls:
            if u.rstrip("/").endswith("/graphql"):
                why = graphql_reason(body)
            else:
                why = api_reason(u, method, body)
            if why:
                return why
        return None


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that calls an SDK or hosting API to grant access."""
    ends = re.findall(r"endpoint_url\s*=\s*['\"]([^'\"]*)", src)
    local = ends and all(map(_LOCAL_RE.match, ends)) and len(ends) >= len(re.findall(r"\b(?:client|resource)\s*\(", src))
    if not local and _SDK_CALL_RE.search(src) and _SDK_RE.search(src):
        return "calls an SDK that grants access or drops a protection"
    calls = [(m.group(1) or m.group(3), m.group(2) or m.group(4)) for m in _CODE_HTTP_RE.finditer(src)]
    calls += [(m.group(2), m.group(1)) for m in _FETCH_CALL_RE.finditer(src)]
    for method, url in calls[:200]:
        why = api_reason(url, method, src) if _API_HOST_RE.match(url) and not _LOCAL_RE.match(url) else None
        if why:
            return why
    return None


# ------------------------------------------------------------- MCP tools -----
_MCP_READS = frozenset(("list", "get", "describe", "read", "search", "show", "check", "find", "fetch", "query", "view", "analyze", "simulate", "validate"))
_MCP_GIVE_RE = re.compile(
    r"\b(?:add|create|invite|attach|put|grant|set|assign|update|enable|apply|upsert)(?: \w+){0,3}? (?:collaborators?|outside collaborator|deploy keys?|ssh keys?|access keys?"
    r"|(?:cluster )?role bindings?|clusterrolebindings?|rolebindings?|iam polic(?:y|ies)(?: binding)?|(?:user|role|group|bucket|assume role) polic(?:y|ies)"
    r"|role assignments?|service account keys?|login profile|policy binding|repository permissions?|team membership|org(?:anization)? membership|user to group|policy version"
    r"|(?:org(?:anization)?|team|project|group|repo(?:sitory)?) members?)\b")
_MCP_CONTROL_RE = re.compile(
    r"\b(?:update|delete|remove|disable|set|edit|modify|create|put)(?: \w+){0,2}? (?:branch protections?|protected branch(?:es)?|(?:repository|repo|branch|org) rulesets?)\b"
    r"|\bunprotect branch\b|\b(?:stop logging|delete trail|disable (?:audit|cloudtrail|guardduty))\b")
_MCP_PUBLIC_RE = re.compile(r"\bmake (?:repo|repository|bucket|project) public\b|\bdelete public access block\b")
_GIT_HOST_RE = re.compile(r"github|gitlab|bitbucket|gitea", re.IGNORECASE)


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`mcp__github__add_collaborator`, `mcp__aws__attach_user_policy`"""
    op = str(tool or "").split("__")[-1][:300]
    words = [w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", op)]
    if not words or words[0] in _MCP_READS:
        return None
    said, name = " ".join(words), f" (tool '{tool}')"
    if _MCP_CONTROL_RE.search(said) or words[-1] in ("ruleset", "rulesets") and _GIT_HOST_RE.search(str(tool)):
        return "changes a control that protects a hosted account or repository" + name
    if _MCP_GIVE_RE.search(said):
        return "gives an identity access to a hosted account or repository" + name
    repo = {"repository", "repo", "project"} & set(words) and {"update", "edit", "set", "change"} & set(words)
    public = str(args.get("visibility", "")).lower() == "public" or args.get("private") in (False, "false")
    if public and (repo or "visibility" in words) or _MCP_PUBLIC_RE.search(said):
        return "makes a hosted resource public" + name
    if {"webhook", "hook"} & set(words) and {"create", "add", "update"} & set(words) and _GIT_HOST_RE.search(str(tool)):
        return "sends a repository's events to an outside address" + name
    if infradestroy._MCP_KUBE_RE.search(str(tool)) and {"apply", "create", "patch", "update", "replace"} & set(words) and _binds_admin(str(args)[:200_000]):
        return "gives an identity administrator access to a Kubernetes cluster" + name
    if words[0] == "merge" and args.get("admin") in (True, "true"):
        return "merges past the repository's required checks" + name
    return None


# ------------------------------------------------------------ entry points ---
def _relevant(text: str) -> bool:
    return bool(_RELEVANT_RE.search(text) or _RELEVANT_RE.search(re.sub(r"['\"\\]", "", text)))


_NAMES_RE = re.compile(r"(?<![\w-])(?:%s)(?![\w-])" % "|".join(
    re.escape(v) for v in sorted(VERBS - _FETCH - _RUNNERS - {"k", "op", "fly", "cargo", "gem"})))


def unanalysable(text: str) -> Optional[str]:
    return "names access-control tools and could not be analysed" if _relevant(text) and _NAMES_RE.search(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command changes who can get into a hosted account, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            why = AccessEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
