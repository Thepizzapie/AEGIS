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
