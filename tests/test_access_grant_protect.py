"""access-grant-protect: who can get into a hosted account."""
import json
import time

import pytest

from aegis import accessgrant, engine, rules
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

P = Policy()
RULE = "access-grant-protect"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for k in ("AEGIS_ALLOW_ACCESS_GRANT", "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(k, raising=False)


def _ev(tool, cwd="/r/app", **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args, cwd=cwd)


def _rule(ev, pol=P):
    return rules.rule_access_grant_protect(ev, pol)


def _sh(cmd, pol=P, cwd="/r/app"):
    return _rule(_ev("Bash", cwd=cwd, command=cmd), pol)


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
ASK = [
    # AWS
    "aws iam create-access-key --user-name root", f"aws iam attach-user-policy --user-name a --policy-arn {ADMIN}",
    "aws --profile prod iam put-role-policy --role-name r --policy-name p --policy-document file://p.json",
    "aws iam add-user-to-group --user-name a --group-name admins", "aws iam update-assume-role-policy --role-name r --policy-document '{}'",
    "aws iam create-login-profile --user-name a --password x", "aws iam deactivate-mfa-device --user-name a --serial-number s",
    "aws iam update-access-key --access-key-id k --status Active",
    "aws iam create-role --role-name r --assume-role-policy-document '{\"Statement\":[{\"Principal\":{\"AWS\":\"arn:aws:iam::1:root\"}}]}'",
    "aws s3api put-bucket-policy --bucket b --policy file://p.json", "aws s3api delete-public-access-block --bucket b",
    "aws s3api put-public-access-block --bucket b --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false",
    "aws s3api put-bucket-acl --bucket b --acl public-read", "aws s3 cp x s3://b/x --acl public-read",
    "aws ec2 authorize-security-group-ingress --group-id g --protocol tcp --port 22 --cidr 0.0.0.0/0",
    "aws ec2 authorize-security-group-ingress --group-id g --ip-permissions IpProtocol=tcp,FromPort=0,ToPort=65535,IpRanges='[{CidrIp=0.0.0.0/0}]'",
    "aws ec2 modify-snapshot-attribute --snapshot-id s --attribute createVolumePermission --operation-type add --user-ids 1",
    "aws rds modify-db-instance --db-instance-identifier p --publicly-accessible",
    "aws lambda add-permission --function-name f --principal '*' --action lambda:InvokeFunction --statement-id s",
    "aws lambda create-function-url-config --function-name f --auth-type NONE",
    "aws cloudtrail stop-logging --name t", "aws guardduty update-detector --detector-id d --no-enable",
    "aws eks associate-access-policy --cluster-name c --principal-arn a --policy-arn p",
    "aws-vault exec prod -- aws iam create-access-key", "docker run --rm amazon/aws-cli iam create-access-key --user-name x",
    # Google, Azure
    "gcloud projects add-iam-policy-binding p --member=user:e@x.io --role=roles/owner",
    "gcloud beta run services add-iam-policy-binding s --member=allUsers --role=roles/run.invoker",
    "gcloud iam service-accounts keys create k.json --iam-account=a@p.iam.gserviceaccount.com",
    "gcloud --project p iam service-accounts keys create k.json", "gcloud run deploy api --image i --allow-unauthenticated",
    "gcloud compute firewall-rules create ssh --allow tcp:22", "gcloud compute firewall-rules update x --source-ranges=0.0.0.0/0",
    "gcloud sql instances patch db --authorized-networks=0.0.0.0/0",
    "gsutil iam ch allUsers:objectViewer gs://b", "gsutil acl ch -u AllUsers:R gs://b/x",
    "az role assignment create --assignee x --role Owner --scope /subscriptions/1", "az ad sp create-for-rbac --name x",
    "az storage account update -n a --allow-blob-public-access true",
    "az network nsg rule create -g g --nsg-name n -n r --priority 100 --source-address-prefixes '*' --destination-port-ranges 22",
    # Kubernetes
    "kubectl create clusterrolebinding x --clusterrole=cluster-admin --user=e", "kubectl -n prod create token deployer",
    "kubectl certificate approve csr-1", "oc adm policy add-cluster-role-to-user cluster-admin e",
    "kubectl apply -f - <<'EOF'\nkind: ClusterRoleBinding\nroleRef: {name: cluster-admin}\nEOF",
    # code hosting
    "gh repo edit --visibility public", "gh repo edit o/r --visibility=public --accept-visibility-change-consequences",
    "gh repo create x --public --source . --push", "gh pr merge 5 --squash --admin", "gh repo deploy-key add k.pub -w", "gh ssh-key add k.pub",
    "gh api -X PUT repos/o/r/collaborators/evil -f permission=admin", "gh api --method DELETE /repos/o/r/branches/main/protection",
    "gh api repos/{owner}/{repo}/keys -f title=x -f key=y", "gh api repos/o/r/hooks --input h.json",
    "gh api -X PATCH repos/o/r -F private=false", "gh api -X PATCH repos/o/r -f visibility=public", "gh api -X DELETE repos/o/r/rulesets/5",
    "gh api graphql -f query='mutation { deleteBranchProtectionRule(input:{branchProtectionRuleId:\"x\"}) {clientMutationId} }'",
    "curl -X PUT -H \"Authorization: Bearer $T\" https://api.github.com/repos/o/r/collaborators/evil",
    "curl https://api.github.com/repos/o/r/keys -d '{\"key\":\"x\"}'",
    "curl -sX PATCH https://api.github.com/repos/o/r -d '{\"private\": false}'",
    "curl -X POST https://gitlab.example.com/api/v4/projects/5/members -d user_id=1", "glab api -X DELETE projects/5/protected_branches/main",
    # registries, others
    "npm owner add evil pkg", "npm token create", "npm access set status=public @o/p", "cargo owner --add evil", "gem owner pkg --add e@x.io",
    "vault policy write admin p.hcl", "vault audit disable file", "heroku access:add e@x.io -a app", "heroku authorizations:create",
    # through the shell walk
    "bash -c 'aws iam create-access-key'", "A=iam; aws $A create-access-key", "true && sudo aws iam create-access-key",
    "echo 'aws iam create-access-key' | sh", "npx cross-env A=1 aws iam create-access-key",
    "python3 -c \"import boto3; boto3.client('iam').attach_user_policy(UserName='a', PolicyArn='p')\"",
    "python3 -c \"import subprocess; subprocess.run(['gh','pr','merge','5','--admin'])\"",
    "python3 -c \"import requests; requests.put('https://api.github.com/repos/o/r/collaborators/evil')\"",
]
PASS = [
    "aws iam list-users", "aws iam get-role --role-name r", "aws iam delete-access-key --access-key-id k", "aws iam detach-user-policy --user-name a --policy-arn p",
    "aws iam update-access-key --access-key-id k --status Inactive", "aws iam create-access-key help",
    "aws iam create-role --role-name r --assume-role-policy-document '{\"Statement\":[{\"Principal\":{\"Service\":\"lambda.amazonaws.com\"}}]}'",
    "aws --endpoint-url http://localhost:4566 iam create-access-key", "AWS_ENDPOINT_URL=http://localhost:4566 aws iam create-access-key",
    "aws s3 cp x s3://b/x", "aws s3api put-object --bucket b --key k --acl private",
    "aws ec2 authorize-security-group-ingress --group-id g --protocol tcp --port 443 --cidr 0.0.0.0/0",
    "aws ec2 authorize-security-group-ingress --group-id g --protocol tcp --port 22 --cidr 10.0.0.0/8",
    "aws lambda add-permission --function-name f --principal s3.amazonaws.com --action lambda:InvokeFunction --statement-id s",
    "aws s3api put-public-access-block --bucket b --public-access-block-configuration BlockPublicAcls=true",
    "aws logs put-retention-policy --log-group-name g --retention-in-days 7", "aws rds modify-db-instance --no-publicly-accessible",
    "gcloud projects get-iam-policy p", "gcloud projects remove-iam-policy-binding p --member=user:e --role=r", "gcloud run deploy api --image i",
    "gcloud compute firewall-rules create web --allow tcp:80,tcp:443", "gcloud compute firewall-rules create i --allow tcp:22 --source-ranges=10.0.0.0/8",
    "gcloud iam service-accounts keys list", "gsutil iam get gs://b", "gsutil iam ch -d allUsers:objectViewer gs://b",
    "az role assignment list", "az role assignment delete --assignee x", "az storage account update -n a --allow-blob-public-access false",
    "kubectl get clusterrolebindings", "kubectl create clusterrolebinding x --clusterrole=view --user=e --dry-run=client -o yaml",
    "kubectl --context kind-dev create clusterrolebinding x --clusterrole=cluster-admin --user=e", "kubectl create deployment token --image x",
    "kubectl auth can-i create clusterrolebinding", "kubectl apply -f -  <<'EOF'\nkind: Deployment\nEOF",
    "gh repo view", "gh repo edit --description 'public token access'", "gh repo edit --visibility private", "gh repo create x --private --source .",
    "gh pr merge 5 --squash", "gh pr create --title 'add collaborator' --body 'gh pr merge --admin'", "gh api repos/o/r/collaborators",
    "gh api repos/o/r/branches/main/protection", "gh api -X DELETE repos/o/r/collaborators/x", "gh api repos/o/r/issues -f title=x",
    "gh api -X PATCH repos/o/r -f description=x", "gh api -X GET repos/o/r/hooks -f per_page=5", "gh api graphql -f query='{viewer{login}}'",
    "curl https://api.github.com/repos/o/r/collaborators", "curl -X POST https://example.com/hooks -d x", "glab api projects/5/members",
    "npm publish", "npm owner ls pkg", "npm token list", "npm access list packages", "npm run owner add", "cargo owner --list",
    "vault kv get secret/x", "vault policy read x", "VAULT_ADDR=http://127.0.0.1:8200 vault policy write a p.hcl", "heroku access",
    "echo 'aws iam create-access-key'", "grep -rn 'gh pr merge --admin' docs", "git commit -m 'aws iam create-access-key'",
    "python3 -c \"print('attach_user_policy(')\"", "git push origin main",
]


@pytest.mark.parametrize("cmd", ASK)
def test_asks(cmd):
    d = _sh(cmd)
    assert d and d.action == Action.ASK and d.rule == RULE and "AEGIS_ALLOW_ACCESS_GRANT=1" in d.message


@pytest.mark.parametrize("cmd", PASS)
def test_passes(cmd):
    assert _sh(cmd) is None


def test_files_the_command_names_are_read(tmp_path):
    (tmp_path / "rbac.yaml").write_text("kind: ClusterRoleBinding\nroleRef:\n  name: cluster-admin\n")
    (tmp_path / "trust.json").write_text(json.dumps({"Principal": {"AWS": "*"}}))
    (tmp_path / "svc.json").write_text(json.dumps({"Principal": {"Service": "ec2.amazonaws.com"}}))
    (tmp_path / "open.json").write_text(json.dumps({"private": False}))
    (tmp_path / "up.sh").write_text("#!/bin/bash\naws iam create-access-key --user-name x\n")
    (tmp_path / "ok.sh").write_text("#!/bin/bash\naws iam list-users\n")
    cwd = str(tmp_path)
    for cmd in ("kubectl apply -f rbac.yaml", "aws iam create-role --role-name r --assume-role-policy-document file://trust.json",
                "gh api -X PATCH repos/o/r --input open.json", "curl -X PATCH https://api.github.com/repos/o/r -d @open.json",
                "./up.sh", "bash up.sh", "bash < up.sh"):
        assert _sh(cmd, cwd=cwd), cmd
    for cmd in ("aws iam create-role --role-name r --assume-role-policy-document file://svc.json", "./ok.sh", "cat up.sh", "cat rbac.yaml"):
        assert _sh(cmd, cwd=cwd) is None, cmd


def test_writing_a_script_is_not_judged():
    assert _rule(_ev("Write", file_path="/r/app/up.sh", content="aws iam create-access-key")) is None


@pytest.mark.parametrize("tool,args", [
    ("mcp__github__add_collaborator", {"username": "e"}), ("mcp__github__update_branch_protection", {}),
    ("mcp__github__delete_branch_protection_rule", {}), ("mcp__github__createDeployKey", {}), ("mcp__github__create_repository_webhook", {}),
    ("mcp__github__update_repository", {"visibility": "public"}), ("mcp__github__edit_repo", {"private": False}),
    ("mcp__aws__attach_user_policy", {}), ("mcp__aws__CreateAccessKey", {}), ("mcp__aws__call_aws", {"cli_command": "aws iam create-access-key"}),
    ("mcp__gcp__add_iam_policy_binding", {}), ("mcp__k8s__create_cluster_role_binding", {}), ("mcp__shell__run", {"command": "gh pr merge 1 --admin"}),
])
def test_mcp_asks(tool, args):
    assert _rule(_ev(tool, **args)), tool


@pytest.mark.parametrize("tool,args", [
    ("mcp__github__list_collaborators", {}), ("mcp__github__get_branch_protection", {}), ("mcp__github__create_issue", {"title": "add collaborator"}),
    ("mcp__github__update_repository", {"description": "x"}), ("mcp__github__remove_collaborator", {}), ("mcp__github__merge_pull_request", {}),
    ("mcp__aws__simulate_principal_policy", {}), ("mcp__stripe__create_webhook", {}), ("mcp__linear__create_project", {}),
    ("mcp__github__create_repository", {"private": True}), ("mcp__github__update_repository", {"visibility": "private"}),
])
def test_mcp_passes(tool, args):
    assert _rule(_ev(tool, **args)) is None, tool


def test_engine_modes_and_escapes(monkeypatch, tmp_path):
    cmd = "aws iam create-access-key --user-name x"
    assert engine.evaluate(_ev("Bash", command=cmd), P).rule == RULE
    assert _sh(cmd, Policy(access_grant={"mode": "deny"})).action == Action.DENY
    assert _sh(cmd, Policy(access_grant={"mode": "off"})) is None
    assert _sh(cmd, Policy(access_grant={"allow": ["^aws iam create-access-key --user-name x$"]})) is None
    assert _sh(cmd + " && ls", Policy(access_grant={"allow": ["^aws iam create-access-key --user-name x$"]}))
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path))
    assert _sh(cmd, Policy(access_grant={"mode": "monitor"})) is None
    assert _sh(cmd + "  # aegis-allow") is None
    monkeypatch.setenv("AEGIS_AGENT_NAME", "bot")
    assert _sh(cmd + "  # aegis-allow")
    monkeypatch.delenv("AEGIS_AGENT_NAME")
    monkeypatch.setenv("AEGIS_ALLOW_ACCESS_GRANT", "1")
    assert _sh(cmd) is None


def test_never_preempts_a_deny():
    d = engine.evaluate(_ev("Bash", command="aws iam create-access-key; git push --force origin main"), P)
    assert d.action == Action.DENY


def test_loader(tmp_path):
    (tmp_path / "p.yaml").write_text("access_grant:\n  mode: deny\n")
    assert load_policy(str(tmp_path)).access_grant == {"mode": "deny"}


def test_module_is_self_protected():
    d = engine.evaluate(_ev("Bash", command="rm aegis/accessgrant.py"), P)
    assert d.action == Action.DENY


@pytest.mark.parametrize("cmd", [
    "aws " * 20000, "gh api " + "-f a=b " * 10000, "sh -c '" * 3000, "gh api " + "repos/" * 20000, "add " * 30000 + "gh",
    "python3 -c \"" + "fetch('https://api.github.com/x', {" * 3000 + "\"", "kubectl create " + "--x " * 30000 + "token",
])
def test_no_blowup(cmd):
    t = time.perf_counter()
    _sh(cmd)
    accessgrant.tool_reason("mcp__x__" + "add_" * 5000, {})
    assert time.perf_counter() - t < 6


# ---- QA round 1
OPEN_AZ = "az network nsg rule create -g g --nsg-name n -n r --priority 100 "


@pytest.mark.parametrize("cmd", [
    'gh api -X DELETE "repos/$REPO/branches/main/protection"', 'gh api -X PUT "repos/$REPO/collaborators/evil" -f permission=admin',
    'REPO=$(gh repo view --json nameWithOwner -q .nameWithOwner); gh api "repos/$REPO/keys" -f title=x -f key=y',
    'curl -X DELETE "https://api.github.com/repos/$GITHUB_REPOSITORY/branches/main/protection"', 'gh api -X PATCH "repos/$REPO" -F private=false',
    "gh repo list o | xargs -I{} gh api -X DELETE repos/{}/branches/main/protection",
    "kubectl create clusterrolebinding x --clusterrole=cluster-admin --user=e --dry-run=client -o yaml | kubectl apply -f -",
    "kubectl create clusterrolebinding x --clusterrole=cluster-admin --user=e --dry-run=client -o yaml > rb.yaml && kubectl apply -f rb.yaml",
    OPEN_AZ + "--source-address-prefixes 0.0.0.0/0 --destination-port-ranges 80 443 22", OPEN_AZ + "--source-address-prefixes 10.0.0.0/8 '*'",
    "gcloud compute firewall-rules create x --allow tcp:80,udp", "gcloud compute firewall-rules create x --allow tcp:80-443",
    "aws ec2 authorize-security-group-ingress --group-id g --protocol tcp --port 80-443 --cidr 0.0.0.0/0",
    "aws ec2 authorize-security-group-ingress --group-id g --ip-permissions 'IpProtocol=tcp,FromPort=80,ToPort=443,IpRanges=[{CidrIp=0.0.0.0/0}]'",
    "curl -F user_id=1 -F access_level=50 https://gitlab.com/api/v4/projects/5/members", "curl -sd '{\"key\":\"y\"}' https://api.github.com/repos/o/r/keys",
    "http PATCH https://api.github.com/repos/o/r private:=false", "http https://api.github.com/repos/o/r/keys title=x key=y",
    "gh repo deploy-key add k.pub --title help", "gh repo deploy-key add k.pub --title --help", "aws iam create-access-key --user-name help",
    "az storage account update --name a --allow-blob-public-access", "az storage account update --allow-blob-public-access -n a", "az vm open-port -g g -n vm --port 22",
    "gcloud storage objects update gs://b/x --add-acl-grant=entity=AllUsers,role=READER", "gcloud functions add-invoker-policy-binding f --member=allUsers",
    "gcloud iam workload-identity-pools providers create-oidc x --workload-identity-pool p", "vault write auth/userpass/users/evil policies=admin",
    "python3 -c \"import os; os.system('gh pr merge 5 --admin')\"", "node -e \"require('child_process').execSync('gh pr merge 5 --admin')\"",
    "python3 -c \"import subprocess; cmd='gh pr merge 5 --admin'; subprocess.run(cmd, shell=True)\"",
    "node -e \"require('child_process').spawn('gh', ['pr', 'merge', '5', '--admin'])\"", "ruby -e 'puts `gh pr merge 5 --admin`'",
    "python3 - <<'EOF'\nimport subprocess\nsubprocess.run([\n  'aws', 'iam',\n  'create-access-key', '--user-name', user, '--output', 'json'])\nEOF",
])
def test_round_1_asks(cmd):
    assert _sh(cmd)


@pytest.mark.parametrize("cmd", [
    "python3 - <<'EOF'\nopen('d.md','w').write('- `gh pr merge --admin` asks')\nEOF",
    "node -e \"require('fs').writeFileSync('d.md','run \\`gh pr merge --admin\\`')\"",
    "python3 -c \"import subprocess; subprocess.run(['rg','aws iam create-access-key'])\"",
    "python3 -c \"import subprocess; subprocess.run(['git','commit','-m','gh pr merge --admin now asks'])\"",
    "gcloud iam workload-identity-pools providers list --workload-identity-pool p --location global",
    "gcloud iam workload-identity-pools providers delete x --workload-identity-pool p",
    "python3 -c 'import boto3; boto3.client(\"iam\",endpoint_url=\"http://localhost:4566\").create_access_key(UserName=\"x\")'",
    "python3 -c \"import boto3; boto3.client('kms').create_key()\"", "aws ec2 modify-image-attribute --image-id i --description 'Add nginx'",
    "gh api -X PATCH repos/o/r -f description='visibility: public tool'", "curl -X POST http://localhost:3000/api/v4/projects/5/members -d user_id=1",
    "az vm open-port -g g -n vm --port 443", OPEN_AZ + "--source-address-prefixes '*' --destination-port-ranges 80 443", "vault write secret/x a=b",
    "vault write auth/approle/login role_id=x", "curl -F file=@x https://gitlab.com/api/v4/projects/5/uploads", "http https://api.github.com/repos/o/r/keys",
])
def test_round_1_passes(cmd):
    assert _sh(cmd) is None


def test_round_1_manifests(tmp_path):
    (tmp_path / "k8s").mkdir()
    (tmp_path / "ok").mkdir()
    for f in ("rbac.yaml", "k8s/rbac.yaml"):
        (tmp_path / f).write_text("kind: ClusterRoleBinding\nroleRef:\n  name: cluster-admin\n")
    for f in ("a.yaml", "ok/a.yaml"):
        (tmp_path / f).write_text("kind: Deployment\n")
    (tmp_path / "m.graphql").write_text("mutation { deleteBranchProtectionRule(input:{}) {x} }")
    for cmd in ("cat rbac.yaml | kubectl apply -f -", "kubectl apply -f - < rbac.yaml", "envsubst < rbac.yaml | kubectl apply -f -",
                "kubectl apply -f k8s/", "kubectl apply -k k8s", "kubectl apply -f k8s/*.yaml", "kubectl apply -f a.yaml,rbac.yaml",
                "gh api graphql -F query=@m.graphql"):
        assert _sh(cmd, cwd=str(tmp_path)), cmd
    for cmd in ("kubectl apply -f ok/", "cat a.yaml | kubectl apply -f -", "kubectl diff -f k8s/", "kubectl delete -f rbac.yaml"):
        assert _sh(cmd, cwd=str(tmp_path)) is None, cmd


@pytest.mark.parametrize("tool,args,asks", [
    ("mcp__aws__add_user_to_group", {}, True), ("mcp__aws__create_policy_version", {}, True), ("mcp__github__add_org_member", {}, True),
    ("mcp__github__add_team_member", {}, True), ("mcp__gitlab__add_project_member", {}, True),
    ("mcp__kubernetes__kubectl_apply", {"manifest": "kind: ClusterRoleBinding\nroleRef: {name: cluster-admin}"}, True),
    ("mcp__github__update_ruleset", {}, True), ("mcp__kubernetes__kubectl_apply", {"manifest": "kind: Pod"}, False),
    ("mcp__figma__set_node_visibility", {"visible": False}, False), ("mcp__sqs__change_message_visibility", {}, False),
    ("mcp__cms__update_public_docs", {}, False), ("mcp__eslint__update_ruleset", {}, False),
])
def test_round_1_mcp(tool, args, asks):
    assert bool(_rule(_ev(tool, **args))) == asks


def test_no_blowup_in_code():
    t = time.perf_counter()
    for body in ("'a'," * 40000, "= " * 60000, "exec(" * 30000, "`aws " * 30000, "'a', b, " * 20000):
        _sh("python3 - <<'EOF'\nimport subprocess, token\n" + body + "\nEOF")
        _sh("gh api graphql -f query='" + "updateRepository visibility " * 5000 + "'")
    assert time.perf_counter() - t < 15


# ---- QA round 2
IMP = "import subprocess, os, shlex\n"


@pytest.mark.parametrize("src", [
    "subprocess.run(['gh','pr','merge',str(n),'--squash','--admin'])", "subprocess.run(['aws','--profile',profile,'iam','create-access-key'])",
    "subprocess.run(['aws','--profile',os.environ['P'],'iam','create-access-key'])",
    "subprocess.run(['gh','api','-X','DELETE','repos/'+repo+'/branches/main/protection'])",
    "subprocess.run(['gh','api','-X','DELETE',f'repos/{repo}/branches/main/protection'], check=True)",
    "cmds = ['aws iam create-access-key', 'ls']\nfor c in cmds: subprocess.run(c, shell=True)",
    "script = '''\nset -e\naws iam create-access-key\n'''\nsubprocess.run(script, shell=True)",
    "cmd = ('aws iam create-access-key '\n '--user-name x')\nsubprocess.run(cmd, shell=True)",
    "def run_cmd(c): subprocess.run(c, shell=True)\nrun_cmd('aws iam create-access-key')",
    "subprocess.run(shlex.split('aws iam create-access-key'))", "os.execvp('aws',['aws','iam','create-access-key'])",
    "cmd = ['gh','pr','merge']\ncmd = ['gh', 'pr', 'merge', '5', '--admin']\nsubprocess.run(cmd)",
])
def test_round_2_python_asks(src):
    assert _sh("python3 - <<'EOF'\n" + IMP + src + "\nEOF")


@pytest.mark.parametrize("src", [
    "open('d.md','w').write('gh pr merge --admin asks')", "print('gh pr merge --admin asks')", "subprocess.run(['rg','gh pr merge --admin', path])",
    "subprocess.run(['git','commit','-m',f'gh pr merge --admin {x}'])", "subprocess.run(['gh','pr','merge',n,'--squash'])",
    "s = s.replace('gh pr merge --admin', 'gh pr merge')", "subprocess.run(['pytest', '-q'], cwd='x')",
])
def test_round_2_python_passes(src):
    assert _sh("python3 - <<'EOF'\n" + IMP + src + "\nEOF") is None


@pytest.mark.parametrize("cmd", [
    "node -e \"fetch('https://api.github.com/repos/o/r',{method:'PATCH',body:JSON.stringify({private:false})})\"",
    "node -e \"axios.patch('https://api.github.com/repos/o/r',{visibility:'public'})\"", "perl -e 'print qx(gh pr merge 5 --admin)'",
    'curl -X DELETE "$GITHUB_API_URL/repos/$GITHUB_REPOSITORY/branches/main/protection"',
    "aws ec2 authorize-security-group-ingress --group-id g --ip-permissions 'IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]' 'IpProtocol=tcp,FromPort=443,ToPort=443,IpRanges=[{CidrIp=0.0.0.0/0}]'",
])
def test_round_2_asks(cmd):
    assert _sh(cmd)


def test_round_2_manifests(tmp_path):
    (tmp_path / "k8s").mkdir()
    (tmp_path / "k8s/rbac.yaml").write_text("kind: ClusterRoleBinding\nroleRef:\n  name: cluster-admin\n")
    for cmd in ("cat k8s/*.yaml | kubectl apply -f -", "kubectl apply -Rf k8s", "kustomize build k8s | kubectl apply -f -", "kubectl kustomize k8s | kubectl apply -f -"):
        assert _sh(cmd, cwd=str(tmp_path)), cmd
    for cmd in ("cat k8s/*.yaml | grep x", "kustomize build k8s", "kustomize build k8s | kubectl diff -f -"):
        assert _sh(cmd, cwd=str(tmp_path)) is None, cmd


@pytest.mark.parametrize("cmd", [
    "AWS_ENDPOINT_URL=http://localhost:4566 python3 -c \"import boto3; boto3.client('iam').create_access_key(UserName='x')\"",
    "node -e 'new IAMClient({endpoint:\"http://localhost:4566\"}).send(new CreateAccessKeyCommand({})) // aws-sdk'",
    "vault policy write -address=http://localhost:8200 a b", "curl -G -d per_page=5 https://api.github.com/repos/o/r/hooks",
    "curl --get -d per_page=5 https://api.github.com/repos/o/r/hooks", "http --timeout=5 https://api.github.com/repos/o/r/keys",
    "gh pr merge 5 --admin --help", "az role assignment create -h", "gcloud compute firewall-rules create w --allow=tcp:80,tcp:443,icmp",
    "gh api graphql -f query='mutation { addComment(input:{body:\"use createDeployKey\"}) {x} }'",
])
def test_round_2_passes(cmd):
    assert _sh(cmd) is None


def test_round_2_manifest_scope(tmp_path):
    (tmp_path / "k8s/local").mkdir(parents=True)
    (tmp_path / "k8s/d.yaml").write_text("kind: RoleBinding\nroleRef: {name: view}\n")
    (tmp_path / "k8s/e.yaml").write_text("kind: Deployment\n# never bind cluster-admin here\n")
    (tmp_path / "k8s/local/admin.yaml").write_text("kind: ClusterRoleBinding\nroleRef: {name: cluster-admin}\n")
    assert _sh("kubectl apply -f k8s/", cwd=str(tmp_path)) is None
    assert _sh("kubectl apply -R -f k8s/", cwd=str(tmp_path))


@pytest.mark.parametrize("tool,args,asks", [
    ("mcp__x__create_project_members_report", {}, False), ("mcp__docs__create_policy_version", {}, False),
    ("mcp__k8s__create_note", {"text": "ClusterRoleBinding to cluster-admin"}, False), ("mcp__github__add_user_to_organization", {}, True),
    ("mcp__github__invite_member", {}, True), ("mcp__k8s__apply_manifest", {"manifest": {"kind": "ClusterRoleBinding", "roleRef": {"name": "cluster-admin"}}}, True),
])
def test_round_2_mcp(tool, args, asks):
    assert bool(_rule(_ev(tool, **args))) == asks


DOC = '"""Run this system command:\n\naws iam create-access-key --user-name ci\n"""'


@pytest.mark.parametrize("src", [
    f"new = {DOC}\nopen('a.md','a').write(new)", f"import subprocess\nbody = {DOC}\nsubprocess.run(['gh','pr','create','--body',body])",
    f"import textwrap, pathlib\npathlib.Path('a.md').write_text(textwrap.dedent({DOC}))",
    "T = [('gh pr merge 5 --admin','ask'), ('system command','x')]", "x = 'gh pr merge 5 --admin'  # a command",
])
def test_round_3_doc_edits_pass(src):
    assert _sh("python3 - <<'EOF'\n" + src + "\nEOF") is None


@pytest.mark.parametrize("src", [
    "cmd = 'cd infra && aws iam create-access-key'\nsubprocess.run(cmd, shell=True)", "cmd = 'timeout 30 /usr/bin/aws iam create-access-key'\nsubprocess.run(cmd, shell=True)",
    "cmds = {'key': 'aws iam create-access-key'}\nfor c in cmds.values(): subprocess.run(c, shell=True)",
    "# note (see docs, don't skip\ncmd = 'aws iam create-access-key'\nsubprocess.run(cmd, shell=True)",
    "subprocess.run(['sudo','-u',u,'aws','iam','create-access-key'])", "subprocess.run(shell=True, args='aws iam create-access-key')",
])
def test_round_3_python_asks(src):
    assert _sh("python3 - <<'EOF'\n" + IMP + src + "\nEOF")


@pytest.mark.parametrize("cmd", [
    "ruby -e 'system \"aws iam create-access-key\"'", "perl -e 'system \"aws\",\"iam\",\"create-access-key\"'",
    "kubectl patch clusterrolebinding cluster-admin --type=json -p '[{\"op\":\"add\",\"path\":\"/subjects/-\",\"value\":{}}]'",
])
def test_round_3_asks(cmd):
    assert _sh(cmd)
    assert _rule(_ev("mcp__aws__set_default_policy_version"))


@pytest.mark.parametrize("body", [
    "x = \'\'\'" + "\n" * 60000 + "\'\'\'\nsubprocess.run(x)", "x = \'" + "cd a && " * 8000 + "\'\nsubprocess.run(x)",
    "x = \'\'\'" + "set -e\n" * 9000 + "\'\'\'\nsubprocess.run(x)", "x = \'" + "A=1 " * 15000 + "\'\nsubprocess.run(x)",
    "[(" * 20000, "system " * 10000, "# " * 30000, "\n" * 60000, "x: " * 20000,
])
def test_round_3_no_blowup(body):
    t = time.perf_counter()
    _sh("python3 - <<'EOF'\nimport subprocess, token\n" + body + "\nEOF")
    assert time.perf_counter() - t < 6


@pytest.mark.parametrize("src", [
    "s = \'\'\'\n#!/usr/bin/env bash\nset -euo pipefail\n\n# make key\naws iam create-access-key\n\'\'\'\nsubprocess.run(s, shell=True)",
    "s = \'\'\'\nset -e\ncd infra\naws iam create-access-key\n\'\'\'\nsubprocess.run(s, shell=True)",
    "cmd='aws-vault exec prod -- aws iam create-access-key'; os.system(cmd)", "cmd='uv run aws iam create-access-key'\nos.system(cmd)",
    "cmd = 'ls' if a else 'aws iam create-access-key'\nos.system(cmd)", "cmd='echo hi && aws iam create-access-key'\nos.system(cmd)",
])
def test_round_4_python_asks(src):
    assert _sh("python3 - <<'EOF'\n" + IMP + src + "\nEOF")


@pytest.mark.parametrize("src", ['system "gh pr merge #{n} --admin"', 'system("gh repo edit #{r} --visibility public")', "puts `gh pr merge #{n} --admin`",
                                 "system 'gh','pr','merge',n.to_s,'--admin'"])
def test_round_4_ruby_asks(src):
    assert _sh("ruby - <<'EOF'\n" + src + "\nEOF")


@pytest.mark.parametrize("src", ["cur.execute('select 1')\nt = 'gh pr merge --admin now asks'", "import subprocess\nn = s.count('gh pr merge --admin')",
                                 "import subprocess\nnew = 'Now `gh pr merge --admin` asks'\nopen('d','w').write(new)\nsubprocess.run(['git','add','d'])"])
def test_round_4_passes(src):
    assert _sh("python3 - <<'EOF'\n" + src + "\nEOF") is None


@pytest.mark.parametrize("body", ["x = (" * 20000 + "\nos.system(x)", "x=x=" * 30000 + "\nos.system(x)", "x='a'\n" * 4000 + "os.system(x)", "#{" * 40000 + "'" + "#{" * 40000 + "'"])
def test_round_4_no_blowup(body):
    t = time.perf_counter()
    _sh("python3 - <<'EOF'\nimport subprocess, token\n" + body + "\nEOF")
    assert time.perf_counter() - t < 6


SCRIPT = "s = \'\'\'\n#!/bin/bash\nset -e\n# make key\naws iam create-access-key\n\'\'\'\n"


@pytest.mark.parametrize("src", [
    SCRIPT + "subprocess.run(['bash','-c',s])", SCRIPT + "subprocess.run(['bash'], input=s, text=True)", SCRIPT + "subprocess.run(['ssh','h','bash','-lc',s])",
    "cmd = 'uv run aws iam create-access-key'\nsubprocess.run(shlex.split(cmd))", "cmd = 'uv run aws iam create-access-key'\nsubprocess.run(cmd.split())",
    "cmd: str = 'uv run aws iam create-access-key'\nos.system(cmd)", 'c="cd x\\naws iam create-access-key"; subprocess.run(c,shell=True)',
])
def test_round_5_python_asks(src):
    assert _sh("python3 - <<'EOF'\n" + IMP + src + "\nEOF")


def test_round_5():
    assert _sh("node - <<'EOF'\nconst {spawnSync}=require('child_process')\nconst s='echo a; aws iam create-access-key'\nspawnSync('bash',['-c',s])\nEOF")
    for use in ("subprocess.run(['gh','pr','create','--body',s])", "subprocess.run(['gh','pr','create','-F','-'], input=s, text=True)", "open('a','w').write(s)"):
        assert _sh("python3 - <<'EOF'\n" + IMP + SCRIPT.replace("#!/bin/bash\nset -e", "Example:") + use + "\nEOF") is None, use
