"""infra-destroy-protect: deletes that no local undo brings back."""
import time

import pytest

from aegis import engine, infradestroy, rules
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

P = Policy()
RULE = "infra-destroy-protect"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for k in ("AEGIS_ALLOW_INFRA_DESTROY", "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(k, raising=False)


def _ev(tool, cwd="/r/app", **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args, cwd=cwd)


def _rule(ev, pol=P):
    return rules.rule_infra_destroy_protect(ev, pol)


def _sh(cmd, pol=P, cwd="/r/app"):
    return _rule(_ev("Bash", cwd=cwd, command=cmd), pol)


ASK = [
    # infrastructure as code
    "terraform destroy", "terraform destroy -auto-approve", "terraform -chdir=infra destroy", "tofu destroy",
    "terragrunt run-all destroy", "terragrunt run --all destroy", "terraform apply -destroy -auto-approve",
    "terraform apply --destroy", "TF_CLI_ARGS_apply=-destroy terraform apply", "terraform apply -replace=aws_db_instance.x",
    "/usr/local/bin/terraform destroy", "terraform1.5 destroy", "pulumi destroy --yes", "pulumi down", "pulumi stack rm prod",
    "cdk destroy --all", "npx cdk destroy", "npx aws-cdk@2 destroy", "sst remove --stage prod", "pnpm exec sst remove",
    "serverless remove", "sam delete --no-prompts", "docker run --rm -v $PWD:/w hashicorp/terraform:1.5 destroy",
    # cloud and hosting CLIs
    "aws s3 rb s3://prod --force", "aws s3 rm s3://prod --recursive", "aws s3 rm s3://prod/x/ --recursive --quiet",
    "aws --region us-east-1 --profile prod rds delete-db-instance --db-instance-identifier p --skip-final-snapshot",
    "aws ec2 terminate-instances --instance-ids i-1", "aws cloudformation delete-stack --stack-name x",
    "aws dynamodb delete-table --table-name t", "aws kms schedule-key-deletion --key-id k", "aws s3api delete-bucket --bucket b",
    "aws s3api delete-objects --bucket b --delete file://x", "aws ecr batch-delete-image --repository-name r",
    "aws rds modify-db-instance --db-instance-identifier p --no-deletion-protection",
    "aws rds modify-db-instance --db-instance-identifier p --backup-retention-period 0",
    "aws backup delete-recovery-point --x y", "gcloud projects delete prod", "gcloud sql instances delete prod --quiet",
    "gcloud storage rm -r gs://b", "gcloud storage buckets delete gs://b", "gcloud kms keys versions destroy 1 --key k",
    "gsutil -m rm -r gs://b", "gsutil rb gs://b", "bq rm -r -f ds", "az group delete -n prod --yes", "az keyvault purge -n x",
    "az sql db delete -n x", "gcloud container clusters delete c", "heroku pg:reset DATABASE_URL --confirm app",
    "heroku apps:destroy -a app", "heroku addons:destroy x", "fly apps destroy app", "flyctl volumes destroy vol_1",
    "railway volume delete -y", "supabase projects delete ref", "neonctl projects delete p", "pscale database delete d",
    "turso db destroy d", "wrangler d1 delete db", "vercel remove app --yes", "netlify sites:delete id", "firebase firestore:delete --all-collections",
    "doctl compute droplet delete 1", "doctl databases rm x", "hcloud server delete x", "linode-cli linodes delete 1",
    "eksctl delete cluster --name c", "ibmcloud resource service-instance-delete x", "mc rm --recursive --force m/b",
    "rclone purge remote:b", "s3cmd del --recursive s3://b", "oci os bucket delete --name b",
    # Kubernetes
    "kubectl delete namespace prod", "kubectl delete ns/prod", "kubectl -n x delete pvc data", "kubectl delete deploy,pvc -l app=x",
    "kubectl delete crd foos.example.com", "kubectl delete pv/x", "kubectl delete all --all", "kubectl --context prod delete deploy --all",
    "kubectl get ns -o name | xargs kubectl delete ns", "helm uninstall api -n prod", "helm delete api", "argocd app delete x",
    "velero backup delete b --confirm", "flux uninstall", "kubectl delete ns prod --dry-run=none",
    # data stores, volumes, disks, backups
    "dropdb prod", "dropdb -h db.prod app_test", "redis-cli FLUSHALL", "redis-cli -h r flushdb", "echo FLUSHALL | redis-cli -h r",
    "redis-cli <<< flushall", "redis-cli eval \"redis.call('flushall')\" 0", "mongosh $U --eval 'db.dropDatabase()'",
    "mongosh <<'E'\nuse prod\ndb.users.drop()\nE", "mongo --eval 'db.x.deleteMany({})'", "mysqladmin -f drop prod",
    "php artisan migrate:fresh --seed", "python manage.py flush --noinput", "mix ecto.reset", "docker volume rm pgdata",
    "docker volume prune -f", "docker system prune -a --volumes -f", "docker compose down -v", "docker-compose -f a.yml down --volumes",
    "kubectl exec deploy/redis -- redis-cli FLUSHALL", "docker exec pg dropdb prod", "etcdctl del --prefix /",
    "vault secrets disable kv", "restic forget abc123 --prune", "borg delete repo", "zfs destroy -r tank/db", "lvremove -f vg/lv",
    "vssadmin delete shadows /all", "kafka-topics.sh --bootstrap-server b --delete --topic t", "mkfs.ext4 /dev/sdb1",
    # hosted repos, packages, provider APIs
    "gh repo delete o/r --yes", "gh api -X DELETE repos/o/r", "gh api --method=DELETE /repos/o/r", "npm unpublish pkg --force",
    "curl -X DELETE https://api.digitalocean.com/v2/droplets/1 -H 'Authorization: x'",
    "curl -XDELETE https://api.cloudflare.com/client/v4/zones/z", "http DELETE https://api.vercel.com/v9/projects/p",
    "curl https://backboard.railway.app/graphql/v2 -H 'x: y' -d '{\"query\":\"mutation { volumeDelete(volumeId: \\\"x\\\") }\"}'",
    "curl -X DELETE http://es.prod:9200/logs", "Remove-AzResourceGroup -Name prod -Force",
    # QA round 1: spellings that passed
    "curl -sX DELETE https://api.digitalocean.com/v2/droplets/1", "curl -sSXDELETE https://api.digitalocean.com/v2/droplets/1",
    "gh api -iX DELETE repos/o/r", "uv run python -c \"import boto3;boto3.client('s3').delete_bucket(Bucket='p')\"",
    "uv run python - <<E\nimport boto3\nboto3.client('s3').delete_bucket(Bucket='p')\nE", "poetry run bash -c \"terraform destroy\"",
    "poetry run docker compose down -v", "ssh prod docker compose down -v", "ssh prod docker volume rm pgdata",
    "docker volume ls -q | xargs docker volume rm", "direnv exec . terraform destroy", "aws-vault exec prod terraform destroy",
    "nix develop -c terraform destroy", "nix-shell -p terraform --run 'terraform destroy'", "doppler run --command 'terraform destroy'",
    "railway run -- terraform destroy", "railway run dropdb prod", "heroku run -a prod python manage.py flush --noinput",
    "fly ssh console -C 'redis-cli FLUSHALL'", "gcloud compute ssh db --command 'dropdb prod'", "kubectl delete ns prod help",
    "docker volume rm pgdata help", "kubectl --request-timeout 5s delete ns prod", "kubectl -v 6 delete ns prod",
    "az search service delete -n x", "gcloud logging logs delete L", "gcloud run services delete api", "ibmcloud ks cluster rm --cluster c",
    "terragrunt destroy-all", "php artisan migrate:refresh", "sail artisan migrate:fresh", "sail down -v", "podman system reset -f",
    "etcdctl del / --prefix=true", "restic forget --tag x --prune", "npm run cdk -- destroy", "bun x cdk destroy", "uvx awscli s3 rb s3://b",
    "docker run bitnami/kubectl delete ns prod", "docker run alpine/helm uninstall api", "kubectl get ns -o name | xargs kubectl delete",
    "python3 -c \"import boto3; boto3.resource('s3').Bucket('p').objects.filter(Prefix='x').delete()\"", "dropdb prod_test_results",
    "yarn workspace infra cdk destroy", "cf delete-space x", "az storage blob delete-batch -s c",
    # QA round 3
    "npm exec -w infra -- cdk destroy --all", "npm -w infra exec cdk destroy", "npx -w infra cdk destroy", "cross-env A=1 cdk destroy",
    "railway run --service 'my svc' terraform destroy",
    # QA round 2
    "glab repo delete o/r --yes", "gcloud beta run services delete api --quiet", "gcloud alpha deploy delivery-pipelines delete x",
    "confluent connect cluster delete lcc-1 --force", "mise exec node@20 -- cdk destroy", "mise x aws-cli@2 -- aws s3 rb s3://b",
    "pnpm -w cdk destroy", "dotenv -f .env.prod run terraform destroy", "dotenv -c prod -- terraform destroy",
    "npx cross-env NODE_ENV=production cdk destroy", "heroku run 'python manage.py flush --noinput' -a prod", "heroku run 'dropdb prod'",
    "railway run 'terraform destroy'", "docker volume rm compose", "curl -nX DELETE https://api.vercel.com/v9/projects/p",
    "gcloud compute instance-groups managed delete-instances g --instances=a", "poetry run bash -c 'docker volume rm x'",
    # reaching it through something else
    "bash -c 'terraform destroy'", "sudo terraform destroy", "cd infra && terraform destroy", "yes | terraform destroy",
    "ssh box 'kubectl delete ns prod'", "T=terraform; $T destroy", "terra''form dest\"roy\"", "aws-vault exec prod -- terraform destroy",
    "echo 'terraform destroy' > a.sh; bash a.sh", "for n in a b; do kubectl delete ns $n; done", "poetry run aws s3 rb s3://b",
    "echo dGVycmFmb3JtIGRlc3Ryb3kgLWF1dG8tYXBwcm92ZQ== | base64 -d | bash", "eval 'aws s3 rb s3://b'",
    "python3 -c \"import os; os.system('terraform destroy')\"", "python3 -c \"import subprocess; subprocess.run(['aws','s3','rb','s3://b'])\"",
    "python3 -c \"import boto3; boto3.client('rds').delete_db_instance(DBInstanceIdentifier='p')\"",
    "python3 - <<'E'\nimport requests\nrequests.delete('https://api.heroku.com/apps/x')\nE",
]

PASS = [
    "terraform plan", "terraform plan -destroy", "terraform apply", "terraform apply -auto-approve", "terraform destroy --help",
    "terraform state list", "terraform workspace show", "pulumi preview", "pulumi up --yes", "cdk diff", "sam deploy", "sst dev",
    "aws s3 ls", "aws s3 rm s3://b/one-key", "aws s3 sync dist s3://site --delete", "aws ec2 describe-instances",
    "aws sqs delete-message --queue-url q --receipt-handle h", "aws ec2 terminate-instances --instance-ids i --dry-run",
    "aws rds delete-db-instance help", "aws ssm terminate-session --session-id s", "aws cloudformation delete-change-set --change-set-name c",
    # QA round 3
    "npm -w apps/firebase remove lodash", "direnv exec . git commit -m 'terraform destroy now asks'", "railway run grep 'terraform destroy' x",
    "direnv exec . grep -rn 'terraform destroy' .", "npx cross-env NODE_ENV=test sequelize db:drop",
    # QA round 2
    "poetry run bash -c 'docker rm -f web'", "uv run bash -c 'kubectl delete pod x'", "nix develop --command bash -c 'docker rm -f web'",
    "aws-vault exec dev -- bash -c 'kubectl delete pod x'", "npx dotenv -e .env -- bash -c 'docker compose down'",
    "cf restage delete-svc", "cf env delete-svc", "echo FLUSHALL | redis-cli -x SET notes",
    # QA round 1: a name is not a verb
    "supabase functions deploy delete-user", "gcloud run deploy purge-worker --source .", "gcloud functions call delete-user",
    "gcloud scheduler jobs run delete-old-logs", "sam build DeleteUserFunction", "sam local invoke DeleteUserFunction",
    "serverless invoke -f delete-user", "helm upgrade --install delete-worker ./chart", "fly deploy -a purge-worker",
    "heroku run npm run delete-old-users", "pulumi config set purge-interval 5", "yarn workspace firebase remove lodash",
    "pnpm --filter @acme/serverless remove lodash", "pnpm -C apps/firebase remove lodash", "npm --prefix packages/serverless remove lodash",
    "dropdb --if-exists myapp_test", "dropdb -f myapp_test", "docker compose exec app rm -v tmp/x", "docker compose run --rm migrate down -v",
    "curl -X DELETE https://abc.execute-api.us-east-1.amazonaws.com/dev/items/1", "az storage blob delete -c c -n x",
    "curl -X DELETE https://www.googleapis.com/calendar/v3/calendars/c/events/e", "python manage.py flush --help",
    "pulumi destroy --preview-only", "helm plugin uninstall diff", "helm uninstall api --kube-context kind-dev",
    "curl -X DELETE http://es:9200/_pit", "curl -sX GET https://api.vercel.com/v9/projects/p",
"aws --endpoint-url http://localhost:4566 s3 rb s3://b", "aws iam get-role --role-name delete-me",
    "awslocal s3 rb s3://b", "gcloud projects list", "gcloud projects describe delete", "gcloud config configurations delete x",
    "gcloud logging read delete", "az group list", "az group show -n delete", "heroku logs --tail", "heroku config", "fly deploy",
    "railway up", "vercel env rm X", "vercel --prod", "wrangler deploy", "wrangler tail", "firebase deploy", "doctl compute droplet list",
    "kubectl get ns", "kubectl delete pod x", "kubectl delete deployment web", "kubectl delete -f k8s/", "kubectl delete pods --all",
    "kubectl delete ns x --dry-run=client", "kubectl --context kind-dev delete ns x", "kubectl delete pod ns", "kubectl logs delete",
    "helm list", "helm upgrade --install api .", "helm uninstall api --dry-run", "kind delete cluster",
    "dropdb app_test", "dropdb --if-exists -h localhost test_db", "redis-cli get FLUSH", "redis-cli ping", "mongosh --eval 'db.users.find()'",
    "mongo --eval 'db.x.deleteMany({a: 1})'", "php artisan migrate", "php artisan migrate:fresh --env=testing", "python manage.py migrate",
    "MIX_ENV=test mix ecto.reset", "docker volume ls", "docker compose down", "docker compose up -d", "docker system prune -f", "docker rm -v x",
    "docker run --rm -v a:/b alpine", "restic forget --keep-daily 7 --prune", "zfs list", "zfs destroy -nv tank/x", "vault kv get x",
    "gh repo view o/r", "gh repo clone o/r", "gh pr view 1", "gh api repos/o/r", "gh api -X DELETE repos/o/r/issues/1/labels/x",
    "npm install", "npm run destroy", "npm uninstall lodash", "yarn remove x", "bun remove x", "uv remove x", "poetry remove aws",
    "curl https://api.github.com/repos/o/r", "curl -X DELETE http://localhost:3000/api/x", "curl -X DELETE http://localhost:9200/i",
    "curl -X POST https://api.vercel.com/v9/x -d '{\"a\":1}'",
    "echo terraform destroy", "grep -rn 'terraform destroy' docs", "git commit -m 'terraform destroy the old stack'", "man terraform",
    "cat > teardown.sh <<'E'\nterraform destroy\nE", "rg 'kubectl delete ns' .", "git rm x", "rm build/x", "which terraform",
    "python3 -c \"print('delete')\"", "python3 -c \"import boto3; print(boto3.client('s3').list_buckets())\"",
]


@pytest.mark.parametrize("cmd", ASK)
def test_asks(cmd):
    d = _sh(cmd)
    assert d is not None and d.action == Action.ASK and d.rule == RULE


@pytest.mark.parametrize("cmd", PASS)
def test_passes(cmd):
    assert _sh(cmd) is None


# ---- scripts on disk ----
def test_script_is_read_when_run(tmp_path):
    (tmp_path / "ops").mkdir()
    (tmp_path / "ops/down.sh").write_text("#!/usr/bin/env bash\nset -e\nterraform destroy -auto-approve\n")
    (tmp_path / "up.sh").write_text("#!/bin/sh\nterraform apply\n")
    (tmp_path / "tool").write_text("#!/usr/bin/env python3\n# terraform destroy\n")
    (tmp_path / "loop.sh").write_text("#!/bin/sh\nterraform plan\n./loop.sh delete\n")
    cwd = str(tmp_path)
    for cmd in ("./ops/down.sh", "bash ops/down.sh", "sh -x ops/down.sh", "source ops/down.sh", "cd ops && ./down.sh",
                f"{tmp_path}/ops/down.sh", "sudo ./ops/down.sh", "bash -euo pipefail ops/down.sh", "bash -o errexit ops/down.sh",
                "bash ops/down.sh -c prod.conf", 'bash "$PWD/ops/down.sh"', "bash -c ./ops/down.sh", "poetry run ./ops/down.sh"):
        d = _sh(cmd, cwd=cwd)
        assert d is not None and "down.sh" in d.message, cmd
    for cmd in ("bash < ops/down.sh", "cat ops/down.sh | bash", "ssh prod 'bash -s' < ops/down.sh"):
        assert _sh(cmd, cwd=cwd) is not None, cmd
    for cmd in ("bash -n ops/down.sh", "bash /proc/kmsg", "wc -l < ops/down.sh", "cat ops/down.sh | grep x", "./up.sh", "./tool", "./missing.sh", "cat ops/down.sh", "chmod +x ops/down.sh", "./loop.sh", "bash ops", "shellcheck ops/down.sh"):
        assert _sh(cmd, cwd=cwd) is None, cmd


def test_a_file_that_is_data_is_not_judged(tmp_path):
    (tmp_path / "aws.py").write_text("import boto3\nc.delete_bucket(Bucket='x')\n")
    (tmp_path / "NOTES.md").write_text("terraform destroy\nFLUSHALL\n")
    (tmp_path / "down.sh").write_text("terraform destroy\n")
    (tmp_path / "x.md").write_text("hello\n")
    cwd = str(tmp_path)
    for cmd in ("cat aws.py | python3 -c 'import sys; print(len(sys.stdin.read()))'", "cat aws.py | python3 -m black -",
                "python3 parse.py < aws.py", "cat NOTES.md | bash -c 'wc -l'", "cat NOTES.md; echo hi | bash",
                "cat NOTES.md | redis-cli -x SET notes", "ssh h 'cat > n' < NOTES.md", "bash up.sh < NOTES.md", "ssh h wc -l < NOTES.md",
                "poetry run python x.py < aws.py", 'git commit -m "$(cat NOTES.md)"', "uv run pytest < aws.py"):
        assert _sh(cmd, cwd=cwd) is None, cmd
    for cmd in ("cat aws.py | python3", "python3 - < aws.py", "redis-cli < NOTES.md", "sed s/a/b/ down.sh | bash", "sudo bash < down.sh",
                'bash < "$PWD/down.sh"', "cat x.md; " * 9 + "bash down.sh", "cat down.sh | ssh h bash", "ssh -T prod < down.sh", "cat down.sh | ssh -A -p 22 u@prod",
                "aws-vault exec prod -- bash < down.sh", "cat down.sh | doppler run -- bash", "heroku run bash -a prod < down.sh",
                "poetry run bash < down.sh", "uv run python - < aws.py", "python manage.py shell < aws.py", 'eval "$(cat down.sh)"',
                'bash -c "$(cat down.sh)"', "{ cat down.sh; } | bash", "sudo cat down.sh 2>/dev/null | bash", "aws-vault exec p ./down.sh"):
        assert _sh(cmd, cwd=cwd) is not None, cmd


def test_writing_a_script_is_not_judged():
    assert _rule(_ev("Write", file_path="/r/app/down.sh", content="#!/bin/sh\nterraform destroy\n")) is None


# ---- MCP ----
@pytest.mark.parametrize("tool,args", [
    ("mcp__shell__run", {"command": "terraform destroy"}), ("mcp__shell__exec", {"command": "aws", "args": ["s3", "rb", "s3://b"]}),
    ("mcp__aws__call_aws", {"cli_command": "aws rds delete-db-instance --db-instance-identifier p"}),
    ("mcp__terraform__ExecuteTerraformCommand", {"command": "destroy"}),
    ("mcp__railway__volume_delete", {"id": "x"}), ("mcp__supabase__delete_project", {}), ("mcp__neon__deleteDatabase", {}),
    ("mcp__mongodb__drop-collection", {"collection": "x"}), ("mcp__do__droplet-delete", {}),
    ("mcp__terraform__terraform_destroy", {}), ("mcp__pulumi__destroy", {}), ("mcp__kubernetes__uninstall_helm_chart", {}),
    ("mcp__az__delete_resource_group", {}), ("mcp__gcloud__run_gcloud_command", {"args": ["projects", "delete", "prod"]}),
    ("mcp__awslabs_terraform_mcp_server__ExecuteTerraformCommand", {"command": "destroy"}),
    ("mcp__aws-tools__run_kubectl", {"command": "delete ns prod"}), ("mcp__x__delete_cluster_v2", {}), ("mcp__opentofu__run", {"command": "destroy"}), ("mcp__k8s__delete_pvc", {}),
    ("mcp__k8s__resources_delete", {"kind": "Namespace", "name": "prod"}), ("mcp__k8s__kubectl_delete", {"resourceType": "pvc"}),
])
def test_mcp_asks(tool, args):
    assert _rule(_ev(tool, **args)).action == Action.ASK


@pytest.mark.parametrize("tool,args", [
    ("mcp__railway__list_deleted_projects", {}), ("mcp__supabase__list_projects", {}), ("mcp__gh__delete_file", {"path": "x"}),
    ("mcp__gh__create_issue", {"title": "x", "body": "terraform destroy"}), ("mcp__k8s__resources_delete", {"kind": "Pod"}),
    ("mcp__github__delete_project_item", {}), ("mcp__asana__asana_remove_task_from_project", {}), ("mcp__notion__delete_database_row", {}),
    ("mcp__mobile__mobile_terminate_app", {}), ("mcp__figma__reset_instance_overrides", {}), ("mcp__n8n__remove", {"type": "node"}),
    ("mcp__cal__delete_event", {}), ("mcp__drawshell__run", {"command": "s3 rb"}), ("mcp__lsp__reset_server", {}), ("mcp__fs__read_file", {"path": "delete_project"}),
])
def test_mcp_passes(tool, args):
    assert _rule(_ev(tool, **args)) is None


# ---- wiring ----
def test_engine_modes_and_escapes(monkeypatch, tmp_path):
    cmd = "terraform destroy"
    assert engine.evaluate(_ev("Bash", command=cmd), P).rule == RULE
    assert _sh(cmd, Policy(infra_destroy={"mode": "deny"})).action == Action.DENY
    assert _sh(cmd, Policy(infra_destroy={"mode": "off"})) is None
    assert _sh(cmd, Policy(infra_destroy={"allow": ["^terraform destroy$"]})) is None
    assert _sh(cmd, Policy(infra_destroy=[])).action == Action.ASK
    monkeypatch.setenv("AEGIS_AUDIT", str(tmp_path / "a.jsonl"))
    assert _sh(cmd, Policy(infra_destroy={"mode": "monitor"})) is None
    assert _sh(cmd + " # aegis-allow") is None
    monkeypatch.setenv("AEGIS_AGENT_NAME", "worker")
    assert _sh(cmd + " # aegis-allow").action == Action.ASK
    monkeypatch.setenv("AEGIS_ALLOW_INFRA_DESTROY", "1")
    assert _sh(cmd) is None


def test_never_preempts_a_deny():
    d = engine.evaluate(_ev("Bash", command="terraform destroy; rm -rf ~"), P)
    assert d.action == Action.DENY


def test_loader(tmp_path):
    (tmp_path / "p.yaml").write_text("infra_destroy:\n  mode: deny\n")
    assert load_policy(tmp_path).infra_destroy == {"mode": "deny"}


def test_module_is_self_protected():
    d = engine.evaluate(_ev("Edit", file_path="/x/aegis/infradestroy.py", old_string="a", new_string="b"), P)
    assert d.action == Action.DENY and d.rule == "self-protect"


@pytest.mark.parametrize("cmd", [
    "terraform " * 20_000, "aws " + "a" * 199_000, "bash -c '" * 2000, "$(" * 5000 + "terraform destroy",
    "kubectl delete " + "a," * 90_000, "curl " + "mutation " * 20_000 + "https://api.fly.io",
    "python3 -c 'import boto3;" + ".delete(" * 20_000 + "'", "mongosh --eval '" + "db.x.drop(" * 15_000 + "'",
    "python3 -c 'import requests;" + "fetch(\"x\"" * 15_000 + "'", "redis-cli <<E\n" + "\n" * 150_000 + "E",
    "curl https://api.fly.io -d '" + "mutation " * 20_000 + "'", "mongosh --eval '.drop(" + " " * 150_000 + "'",
    "mongosh --eval '" + ".drop({" * 38_000 + "'", "{ " * 99_500, "npx " * 40_000, "doppler run -c " * 9_000, "cat a | " * 20_000 + "bash", "ssh " * 40_000 + "< a", "x -- " * 30_000, "echo delete;" * 15_000,
], ids=range(20))
def test_no_blowup(cmd):
    t = time.perf_counter()
    _sh(cmd)
    infradestroy.code_reason(cmd)
    assert time.perf_counter() - t < 5


@pytest.mark.parametrize("cmd,hit", [
    ("function down { T=terraform; $T destroy; }; down", True), ("function down { local T=terraform; $T destroy; }; down", True),
    ("time T=terraform; $T destroy", True), ("command export T=terraform; $T destroy", True), ("builtin export T=terraform; $T destroy", True),
    ("if true; then export X=namespace; fi; kubectl delete $X prod", True), ("for i in 1; do export X=namespace; kubectl delete $X prod; done", True),
    ("if true; then T=terraform; fi; $T destroy", True), ("export T=terraform; $T destroy", True), ("T=terraform; T=q true; $T destroy", True),
    ("T=terraform true; $T destroy", False), ("env T=terraform true; $T destroy", False),
])
def test_an_assignment_before_a_command_ends_with_it(cmd, hit):
    from aegis import infradestroy
    assert bool(infradestroy.shell_finding(cmd, "/r/app")) is hit
