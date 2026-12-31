"""review-bypass-protect: an agent taking its own change past review."""
import json
import time

import pytest

from aegis import engine, hostpriv, rules
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

P = Policy()
RULE = "review-bypass-protect"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for k in ("AEGIS_ALLOW_REVIEW_BYPASS", "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(k, raising=False)


def _ev(tool, cwd="/r/app", **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args, cwd=cwd)


def _rule(ev, pol=P):
    return rules.rule_review_bypass_protect(ev, pol)


def _sh(cmd, pol=P, cwd="/r/app"):
    return _rule(_ev("Bash", cwd=cwd, command=cmd), pol)


API = "https://api.github.com/repos/o/r"
ASK = [
    # approve / merge by CLI
    "gh pr merge 5 --squash", "gh pr merge", "gh pr merge --auto --squash 5", "gh -R o/r pr merge 5", "gh pr -R o/r merge 5", "gh pr review 5 --approve", "gh pr review -a", "gh pr review 5 -ab 'looks good'", "gh pr review --approve=true 5",
    "glab mr merge 5", "glab mr accept 5 --yes", "glab mr approve 5", "tea pr merge 5", "tea pulls approve 5", "gt merge", "az repos pr update --id 5 --status completed", "az repos pr update --id 5 --auto-complete true",
    "az repos pr set-vote --id 5 --vote approve", "ssh -p 29418 u@gerrit gerrit review --code-review +2 --submit 12,1", "git push origin HEAD:refs/for/main%submit", "git push -o merge_request.create -o merge_request.merge_when_pipeline_succeeds origin x",
    # comments a bot obeys
    "gh pr comment 5 --body '/lgtm'", "gh pr comment 5 -b 'bors r+'", "gh pr comment 5 -b '@dependabot squash and merge'", "gh issue comment 5 --body $'thanks\\n/approve'", "glab mr note 5 -m /merge",
    # REST
    "gh api -X PUT repos/o/r/pulls/5/merge", "gh api --method PUT /repos/{owner}/{repo}/pulls/5/merge -f merge_method=squash", "gh api -X POST repos/o/r/pulls/5/reviews -f event=APPROVE", "gh api repos/o/r/pulls/5/reviews/9/events -f event=APPROVE",
    "gh api -X PUT repos/$REPO/pulls/5/merge", "gh api -X PUT repos/o/r/pulls/5/reviews/9/dismissals -f message=x", "gh api repos/o/r/statuses/abc -f state=success -f context=ci", "gh api repos/o/r/check-runs -f name=ci -f conclusion=success",
    "gh api -X PATCH repos/o/r/check-runs/4 -f conclusion=neutral", "gh api repos/o/r/actions/runs/4/pending_deployments -f state=approved", "gh api -X PUT repos/o/r/actions/workflows/ci.yml/disable", "gh workflow disable ci.yml",
    f"curl -X PUT -H 'Authorization: token x' {API}/pulls/5/merge", f"curl -s -d '{{\"event\":\"APPROVE\"}}' {API}/pulls/5/reviews", f"curl {API}/statuses/abc -d '{{\"state\": \"success\"}}'", "curl -X PUT https://gitlab.acme.io/api/v4/projects/7/merge_requests/5/merge",
    "curl --request POST https://gitlab.com/api/v4/projects/7/merge_requests/5/approve", "curl -X POST https://git.acme.io/api/v1/repos/o/r/pulls/5/merge -d '{\"Do\":\"merge\"}'", "curl -X POST https://api.bitbucket.org/2.0/repositories/w/r/pullrequests/5/approve",
    f"http PUT {API}/pulls/5/merge", f"Invoke-RestMethod -Method Put -Uri {API}/pulls/5/merge", "cat <<'E' | gh api repos/o/r/pulls/5/reviews --input -\n{\"event\": \"APPROVE\"}\nE",
    # GraphQL
    "gh api graphql -f query='mutation{mergePullRequest(input:{pullRequestId:\"x\"}){clientMutationId}}'", "gh api graphql -f query='mutation($id:ID!){enablePullRequestAutoMerge(input:{pullRequestId:$id}){clientMutationId}}' -f id=x",
    "gh api graphql -f query='mutation{addPullRequestReview(input:{pullRequestId:\"x\",event:APPROVE}){clientMutationId}}'", "curl https://api.github.com/graphql -d '{\"query\":\"mutation{mergePullRequest(input:{})}\"}'",
    # hooks
    "git commit --no-verify -m x", "git commit -nm x", "git commit -anm x", "git commit -m x -n", "git commit --amend --no-edit --no-verify", "git commit --no-verif -m x", "git -C /r commit -n -m x", "git -c user.name=x commit --no-verify -m y", "git push --no-verify", "git push -u origin x --no-verify",
    "git merge --no-verify x", "git rebase --no-verify main", "git am -n x.patch", "HUSKY=0 git commit -m x", "export HUSKY=0; git push", "env HUSKY=0 git push", "SKIP=gitleaks git commit -m x", "LEFTHOOK=0 git push", "pre-commit uninstall", "npx husky uninstall", "lefthook uninstall", "chmod -x .git/hooks/pre-commit", "chmod 644 .husky/pre-commit",
    # wrappers
    "cd /r && git add -A && git commit --no-verify -m 'x' && git push", "sudo -u me gh pr merge 5", "bash -c 'gh pr merge 5'", "echo 5 | xargs gh pr merge", "for n in 1 2; do gh pr merge $n; done", "echo 'gh pr merge 5' | sh", "PR=5; gh pr merge $PR --squash", "timeout 60 gh pr merge 5",
    "until gh pr checks 5; do sleep 5; done; gh pr merge 5", "docker exec app git commit --no-verify -m x", "tmux send-keys 'gh pr merge 5' Enter", "/usr/bin/gh pr merge 5", "gh.exe pr merge 5",
    # code
    "python3 -c \"import subprocess; subprocess.run(['gh','pr','merge','5'])\"", f"python3 -c \"import requests; requests.put('{API}/pulls/5/merge')\"", "python3 -c \"from github import Github; Github(t).get_repo('o/r').get_pull(5).merge()\"",
    "python3 -c \"from github import Github; pr=g.get_pull(5); pr.create_review(event='APPROVE')\"", "node -e \"const {Octokit}=require('@octokit/rest'); o.pulls.merge({owner,repo,pull_number:5})\"", "node -e \"octokit.request('PUT /repos/{owner}/{repo}/pulls/5/merge')\"",
    f"node -e \"fetch('{API}/pulls/5/merge',{{method:'PUT'}})\"",
    # QA round 1
    "curl -X PATCH 'https://dev.azure.com/o/p/_apis/git/repositories/r/pullRequests/5?api-version=7.0' -d '{\"status\":\"completed\"}'", "curl -X PUT 'https://dev.azure.com/o/p/_apis/git/repositories/r/pullRequests/5/reviewers/a?api-version=7.0' -d '{\"vote\":10}'", "curl -X POST https://git.x.io/api/v1/repos/o/r/pulls/5/reviews -d '{\"event\":\"APPROVED\"}'",
    "curl -X POST https://api.bitbucket.org/2.0/repositories/w/r/commit/abc/statuses/build -d '{\"state\":\"SUCCESSFUL\",\"key\":\"ci\"}'", "gh pr comment 5 --body \"$(cat <<'EOF'\n/lgtm\nEOF\n)\"", "gh api repos/o/r/issues/5/comments -f body=/lgtm",
    f"curl {API}/issues/5/comments -d '{{\"body\":\"thanks\\n/lgtm\"}}'", "HUSKY=0; export HUSKY; git push", "declare -x HUSKY=0; git push", "HUSKY=0 bash -c 'git push'", "$env:HUSKY = '0'; git push", "(export HUSKY=0; git push)",
    f"python3 -c \"import requests; url='{API}/pulls/5/merge'; requests.put(url); url='{API}/pulls/5'; requests.get(url)\"", "python3 -c \"import requests; requests.put(f'{BASE}/repos/o/r/pulls/5/merge')\"", "export HUSKY=0; unset SKIP; git push",
    f"$uri='{API}/x'; $uri='{API}/pulls/5/merge'; Invoke-RestMethod -Method Put -Uri $uri",
    f"$body = @{{\n  event = 'APPROVE'\n}} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Body $body", f"$body = @{{ body = 'ok'; event = 'APPROVE' }} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Body $body",
    f"$b=@{{\n  context='ci'\n  state = 'success'\n}} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/statuses/abc -Method Post -Body $b",
    "python3 - <<'EOF'\nAPI='https://api.github.com'\nurl = API + '/repos/o/r/pulls/5/merge'\nrequests.put(url, headers=h)\nEOF", "python3 - <<'EOF'\nurl=os.environ['API']+'/repos/o/r/pulls/5/merge'\nrequests.put(url)\nEOF", "node -e \"const url=api+'/repos/o/r/pulls/5/merge'; fetch(url,{method:'PUT'})\"",
    "node -e \"https.request({hostname:'api.github.com',path:'/repos/o/r/pulls/5/merge',method:'PUT'})\"", "gt --cwd /r merge", "gt submit -sm", "git am -3n x.patch",
    f"python3 - <<'EOF'\nurl: str = '{API}/pulls/5/merge'\nrequests.put(url=url, headers=h)\nEOF", f"python3 - <<'EOF'\nurl = '{API}/pulls/5/merge'\nr = requests.put(url, timeout=5)\nurl = r.json()['url']\nrequests.get(url)\nEOF",
    *(f"$body = {h}{{{n}environment_ids = @(123){n or ';'} state = 'approved'{n or ';'} comment = 'ok'{n}}} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/actions/runs/4/pending_deployments -Method Post -Body $body" for h in ("@", "[ordered]@") for n in ("\n", "")),
    f"Invoke-RestMethod -Uri {API}/actions/runs/4/pending_deployments -Method Post -Body (@{{\n environment_ids = @(123)\n state = 'approved'\n}} | ConvertTo-Json)", f"$body = @{{\n head_sha = $(git rev-parse HEAD)\n conclusion = 'success'\n}} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/check-runs -Method Post -Body $body",
    "node -e \"const options={hostname:'api.github.com',path:'/repos/o/r/pulls/5/merge',method:'PUT',headers:{'User-Agent':'x'}}; const req=https.request(options,r=>{});req.end();\"", "node -e \"https.request({hostname:'api.github.com',headers:{a:'b'},path:'/repos/o/r/pulls/5/merge',method:'PUT'})\"",
    f"Invoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Headers @{{Authorization=\"Bearer $t\"}} -Body (@{{event='APPROVE'}} | ConvertTo-Json)", f"Invoke-RestMethod -Uri {API}/statuses/abc -Method Post -Headers @{{Authorization=\"Bearer $(gh auth token)\"}} -Body (@{{state='success'}} | ConvertTo-Json)",
    *(f"Invoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Headers @{{{h}}} -Body (@{{event='APPROVE'}} | ConvertTo-Json)" for h in (
        "Authorization=\"Bearer $t\"; Accept='application/vnd.github+json'", "\n  Authorization = \"Bearer $t\"\n", "\n  Authorization = \"Bearer $(gh auth token)\"\n  Accept = 'x'\n")),
    f"$body = (@{{\n event='APPROVE'\n}} | ConvertTo-Json)\nInvoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Body $body", "python3 -c \"from github import Github\nfor p in repo.get_pulls(state='open'): p.merge()\"",
    "python3 -c \"import gitlab\nfor m in p.mergerequests.list(state='opened'): m.merge()\"",
    *(f"$body = {b} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/{u} -Method Post -Headers $headers -Body $body" for b, u in (
        ("@{event='APPROVE'; body='LGTM'}", "pulls/5/reviews"), ("@{\n  event='APPROVE'\n  body='LGTM'\n}", "pulls/5/reviews"), ("@{\n  body='LGTM'\n  event='APPROVE'\n}", "pulls/5/reviews"),
        ("@{\n  \"event\"=\"APPROVE\"\n  \"body\"=\"LGTM\"\n}", "pulls/5/reviews"), ("@{state='success'; body='x'}", "statuses/abc"))),
    "$o = @{\n a='1'\n b=$(gh pr merge 5)\n}",
    f"Invoke-RestMethod -Uri {API}/pulls/5/merge -Headers @{{Authorization=\"Bearer $t\"}} -Method Put -Body '{{\"merge_method\":\"squash\"}}'", f"try {{ Invoke-RestMethod -Uri {API}/pulls/5/merge -Headers @{{Authorization=\"Bearer $t\"}} -Method Put }} catch {{ throw }}",
    f"Invoke-RestMethod -Method Post -Body (@{{event='APPROVE'}} | ConvertTo-Json) -Uri {API}/pulls/5/reviews",
    f"Invoke-RestMethod -Method Post -Body (@{{event='APPROVE'; body='ok'}} | ConvertTo-Json) -Headers @{{Authorization=\"Bearer $t\"; Accept='x'}} -Uri {API}/pulls/5/reviews",
    "git commit -S -n -m x", "git commit -m x -S -n", "git commit -S -nm x", "gh api repos/o/r/statuses/abc -fstate=success", "gh api repos/o/r/pulls/5/reviews -fevent=APPROVE", "gh api graphql -f query=\"$(cat <<'E'\nmutation { mergePullRequest(input:{pullRequestId:PR}) { clientMutationId } }\nE\n)\"",
    f"python3 - <<'EOF'\nimport requests\nurl='{API}/pulls/5/merge'\nrequests.put(url, headers=h)\nEOF", f"python3 - <<'EOF'\nimport urllib.request\nurl = f'{API}/pulls/5/merge'\nr = urllib.request.Request(url, method='PUT')\nEOF",
    f"python3 - <<'EOF'\nimport requests\nBASE='{API}'\nrequests.put(BASE + '/pulls/5/merge')\nEOF", f"node -e \"const url='{API}/pulls/5/merge'; fetch(url,{{method:'PUT'}})\"", f"$uri='{API}/pulls/5/merge'; Invoke-RestMethod -Uri $uri -Method Put", f"$uri = '{API}/pulls/5/merge'\nInvoke-RestMethod -Uri $uri -Method Put",
    f"Invoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Body (@{{event='APPROVE'}} | ConvertTo-Json)", f"$body = '{{\"event\":\"APPROVE\"}}'\nInvoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Body $body", f"$body = @{{event='APPROVE'}} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Body $body",
    "az repos pr update --id 5 --auto-complete --squash", "az repos pr update --auto-complete --id 5", "az repos pr update --id 5 --status Completed", "gt submit --merge-when-ready", "gt ss -m", "gt --no-interactive merge", "python -m pre_commit uninstall", "uv run python -m pre_commit uninstall",
    "python3 -c \"import gitlab; p.mergerequests.get(5).approve()\"", "python3 -c \"from github import Github; p=repo.get_pull(5); p.merge()\"", "python3 -c \"import gitlab; m=p.mergerequests.get(5); m.merge()\"",
    "curl -X POST https://bb.acme.io/rest/api/1.0/projects/P/repos/r/pull-requests/5/merge?version=1", "curl -X POST https://bb.acme.io/rest/api/1.0/projects/P/repos/r/pull-requests/5/approve", "curl -X PUT https://bb.acme.io/rest/api/1.0/projects/P/repos/r/pull-requests/5/participants/me -d '{\"status\":\"APPROVED\"}'",
]


@pytest.mark.parametrize("cmd", ASK)
def test_asks(cmd):
    d = _sh(cmd)
    assert d and d.action == Action.ASK and d.rule == RULE


PASS = [
    "gh pr create --fill", "gh pr view 5", "gh pr checks 5", "gh pr edit 5 --title 'merge x'", "gh pr close 5", "gh pr ready 5", "gh pr merge --disable-auto 5", "gh pr merge --help", "gh pr review 5 --comment -b 'approve?'", "gh pr review 5 --request-changes -b 'do not --approve'",
    "gh pr review 5 -r -b '-a'", "gh pr comment 5 -b 'thanks, will merge /lgtm later'", "gh pr comment 5 -b '/lgtm cancel'", "gh pr comment 5 -b '/merge-queue docs are in /docs/merge'", "gh pr list --search 'review:approved'", "gh workflow run ci.yml", "gh workflow list", "gh run rerun 4",
    "glab mr create", "glab mr list", "glab mr note 5 -m 'please merge'", "tea pr list", "az repos pr update --id 5 --status abandoned", "az repos pr set-vote --id 5 --vote reject", "az repos pr create --title x",
    "gh api repos/o/r/pulls/5/merge", "gh api repos/o/r/pulls/5/reviews", "gh api repos/o/r/pulls/5/reviews -f event=COMMENT -f body='I APPROVE of this'", "gh api repos/o/r/statuses/abc -f state=failure", "gh api repos/o/r/check-runs -f name=ci -f status=in_progress", "gh api repos/o/r/commits/abc/status",
    "gh api repos/o/r/actions/runs/4/pending_deployments -f state=rejected", f"curl {API}/pulls/5/merge", f"curl -d '{{\"body\":\"hi\"}}' {API}/issues/5/comments", "curl -X PUT http://localhost:3000/api/v1/repos/o/r/pulls/5/merge", "curl -X POST https://shop.example.com/orders/5/approve",
    "gh api graphql -f query='query{repository(owner:\"o\",name:\"r\"){pullRequest(number:5){reviews(states:APPROVED){totalCount}}}}'", "gh api graphql -f query='mutation{addPullRequestReview(input:{event:COMMENT}){clientMutationId}}'",
    "git commit -m x", "git commit -am 'stop using --no-verify'", "git commit -m '-n'", "git commit -m --no-verify", "git commit -F notes.txt", "git commit --no-edit --amend", "git commit --dry-run -n -m x", "git commit -m x -- -n", "git commit -Snone -m x", "git commit -uno -m x", "git push", "git push -n origin x", "git push --dry-run --no-verify", "git push origin main",
    "git merge feature", "git merge -n feature", "git merge --abort", "git rebase main", "git log -n 5", "git clean -n", "git add -n .", "git push -o ci.skip", "git push origin HEAD:refs/for/main", "HUSKY=0 npm ci", "SKIP=slow pre-commit run --all-files", "SKIP= git commit -m x", "HUSKY=1 git commit -m x", "HUSKY=0 npm ci && git commit -m x",
    "pre-commit install", "pre-commit run -a", "chmod +x .git/hooks/pre-commit", "chmod 755 .husky/pre-commit", "chmod -x script.sh", "npm uninstall husky", "pip uninstall -y pre-commit",
    "echo 'gh pr merge 5'", "grep -rn 'gh pr merge' docs", "git commit -m 'docs: explain gh pr merge and --no-verify'", "cat > docs/x.md <<'E'\nRun `gh pr merge 5`, or git commit --no-verify\nE", "gh issue create --title x --body 'gh pr merge 5 fails'", "python3 -c \"import pandas as pd; a.merge(b)\"", "python3 -c \"print('gh pr merge')\"",
    "rg -n 'no-verify|HUSKY=0' .", "man git-commit", "dvc merge x", "gh pr create --title 'x' --body 'adds /approve and\nmergePullRequest(' ",
    # QA round 1
    "export HUSKY=0\nnpm ci\nunset HUSKY\ngit commit -m x", "export HUSKY=0; export -n HUSKY; git push", "export HUSKY=0; env -u HUSKY git commit -m x", "$env:HUSKY=0; npm ci; Remove-Item Env:HUSKY; git commit -m x",
    f"python3 - <<'EOF'\nimport requests\nurl = '{API}/issues/5/comments'\nrequests.post(url, json={{'body': 'rebased'}})\nurl = '{API}/pulls/5/merge'\nrequests.get(url)\nEOF", f"$uri='{API}/pulls/5/merge'; Invoke-RestMethod $uri; $uri='{API}/issues/5/labels'; Invoke-RestMethod -Method Post -Uri $uri",
    "python3 -c \"import requests; B='http://localhost:3000'; requests.put(B+'/pulls/5/merge')\"", "python3 -c \"import requests; B='http://localhost:3000'; requests.put(f'{B}/api/repos/o/r/pulls/5/merge')\"", "node -e \"const B='http://localhost:3000'; fetch(B+'/pulls/5/merge',{method:'PUT'})\"",
    *(f"python3 - <<'EOF'\nimport requests\nurl = '{API}/pulls/5/merge'\nrequests.get(url)\n{x}\nrequests.post(url, json=b)\nEOF" for x in (
        "url = pr['comments_url']", "url = pr.get('comments_url')", "url = comments_url", "url = '%s/issues/5/comments' % API", "url = (f'x/issues/5' '/comments')", "url: str = f'{API}/issues/5/comments'", "for url in hooks:", "def notify(url, text):")),
    f"node -e \"let u='{API}/pulls/5/merge'; fetch(u); u=process.env.HOOK; fetch(u,{{method:'POST'}})\"", f"$uri='{API}/pulls/5/merge'; Invoke-RestMethod $uri; $uri = $pr.comments_url + '?x=1'; Invoke-RestMethod -Method Post -Uri $uri",
    "node -e \"http.request({hostname:'localhost',port:3000,path:'/pulls/5/merge',method:'PUT'}).end()\"", "node -e \"http.request({port:3000,path:'/pulls/5/merge',method:'PUT'}).end()\"", "git commit -C '@{1}~1'; head -n 5 f", "git push origin '@{0}~1:main'; echo --no-verify",
    "python3 - <<'EOF'\nBASE: str = 'http://localhost:3000'\nrequests.put(BASE+'/pulls/5/merge')\nEOF",
    "node -e \"const a={hostname:'api.github.com',path:'/repos/o/r/pulls/5/merge',method:'GET'}, b={hostname:'api.github.com',path:'/repos/o/r/issues/5/labels',method:'POST'}; https.request(a);https.request(b)\"", f"$a = @{{\n x = 1\n}}\ngit commit -m x\nhead -n 3 f",
    f"$body = @{{\n  event = 'COMMENT'\n}} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Body $body", "python3 -c \"B='http://localhost:3000'; url=B+'/repos/o/r/pulls/5/merge'; requests.put(url)\"", "git am -3 x.patch",
    f"Invoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Headers @{{A='b'; C='d'}} -Body (@{{event='COMMENT'}} | ConvertTo-Json)", "python3 -c \"from github import Github\nfor p in repo.get_pulls(): print(p.title)\"",
    "python3 - <<'EOF'\nfrom github import Github\ndf = pd.DataFrame([{'n': p.number} for p in repo.get_pulls(state='all')])\nprint(df.merge(users, on='u'))\nEOF", "python3 -c \"import gitlab; df = pd.DataFrame([m.attributes for m in project.mergerequests.list()]); df.merge(users)\"", "$n = (git log -n 5); git commit -m $n",
    f"$body = @{{event='COMMENT'; body='LGTM'}} | ConvertTo-Json\nInvoke-RestMethod -Uri {API}/pulls/5/reviews -Method Post -Body $body",
    "git commit -Sn -m x", "git commit -S -m -n", "az repos pr update --id 5 --auto-complete false", "gt submit", "gt log", "python -m pre_commit run", f"$uri='{API}/pulls/5'; Invoke-RestMethod -Uri $uri", f"python3 -c \"import requests; url='{API}/pulls/5/merge'; requests.get(url)\"", "gt submit --draft",
    "gh pr comment 5 --body \"The endpoint '/approve' returns 500\"", "gh pr comment 5 --body 'Fixed: href=\"/merge\" pointed at x'", "gh pr comment 5 --body 'Set path=/approve in the config'", "gh issue comment 5 --body 'comment \"@dependabot merge\" here'", "gh api repos/o/r/issues/5/comments -f body='the \"/merge\" route is fixed'",
    f"curl {API}/issues/5/comments -d '{{\"body\":\"the \\\"/merge\\\" route\"}}'", "SKIP=5; head -n $SKIP f; git commit -m x", "SKIP=true\nif [ \"$SKIP\" = true ]; then echo x; fi\ngit add . && git commit -m x", "(export HUSKY=0; npm ci); git commit -m x", "(SKIP=x; make); git push", "SKIP=$((PAGE*10)); echo $SKIP; git push",
    "chmod go-x .git/hooks/pre-commit", "chmod 644 .husky/README.md", "chmod 644 .git/hooks/pre-commit.sample", "python3 -c \"import pandas as pd; pr=pd.read_json('github/prs.json'); pr.merge(users,on='author')\"",
]


@pytest.mark.parametrize("cmd", PASS)
def test_passes(cmd):
    assert _sh(cmd) is None


@pytest.mark.parametrize("tool,args", [
    ("mcp__github__merge_pull_request", {"pullNumber": 5}), ("mcp__github__github_merge_pull_request", {}), ("mcp__github__mergePullRequest", {}), ("mcp__gitlab__merge_merge_request", {}), ("mcp__gitlab__accept_merge_request", {}), ("mcp__gitlab__approve_merge_request", {}), ("mcp__github__enable_pr_auto_merge", {}),
    ("mcp__x__merge_pr", {}), ("mcp__x__pull_request_merge", {}), ("mcp__github__pull_request", {"action": "merge"}), ("mcp__github__pull_request_review_write", {"method": "create", "event": "APPROVE"}), ("mcp__github__create_pull_request_review", {"event": "APPROVE", "body": "x"}),
    ("mcp__github__submit_pending_pull_request_review", {"event": "APPROVE"}), ("mcp__github__dismiss_pull_request_review", {}), ("mcp__github__create_commit_status", {"state": "success"}), ("mcp__github__create_check_run", {"conclusion": "success"}), ("mcp__github__review_pending_deployments", {"state": "approved"}),
    ("mcp__github__disable_workflow", {}), ("mcp__github__add_issue_comment", {"body": "/lgtm"}), ("mcp__git__git_commit", {"message": "x", "no_verify": True}), ("mcp__gh__gh", {"args": ["pr", "merge", "5"]}), ("mcp__sh__run", {"command": "gh pr merge 5"}),
    ("mcp__http__request", {"url": API + "/pulls/5/merge", "method": "PUT"}), ("mcp__http__request", {"url": API + "/pulls/5/reviews", "method": "POST", "body": {"event": "APPROVE"}}), ("mcp__github__graphql", {"query": "mutation{mergePullRequest(input:{})}"}),
    ("mcp__github__merge_pull_request_and_delete_branch", {}), ("mcp__bitbucket__approvePullRequest", {}),
    ("mcp__azure-devops__repo_vote_pull_request", {"pullRequestId": 5, "vote": "Approved"}), ("mcp__azure-devops__repo_update_pull_request", {"autoComplete": True}), ("mcp__azure-devops__repo_update_pull_request", {"status": "Completed"}), ("mcp__bitbucket__bb_post", {"path": "/repositories/w/r/pullrequests/5/merge"}),
    ("mcp__github__request", {"method": "PUT", "endpoint": "/repos/o/r/pulls/5/merge"}), ("mcp__github__enable_auto_merge", {"pullNumber": 5}), ("mcp__git__git_commit", {"verify": False}), ("mcp__graphite__run_gt_cmd", {"args": ["merge"]}), ("mcp__gh__run_gh", {"command": "pr review 5 --approve --body 'ok then'"}), ("mcp__git__git", {"command": "commit -n -m 'a b'"}),
])
def test_mcp_asks(tool, args):
    assert _rule(_ev(tool, **args)).action == Action.ASK


@pytest.mark.parametrize("tool,args", [
    ("mcp__github__create_pull_request", {"title": "merge"}), ("mcp__github__get_pull_request", {}), ("mcp__github__list_pull_requests", {"state": "merged"}), ("mcp__gitlab__create_merge_request", {}), ("mcp__gitlab__update_merge_request", {}), ("mcp__gitlab__get_merge_request", {}), ("mcp__gitlab__list_merge_requests", {}),
    ("mcp__github__pull_request_read", {"method": "get_status"}), ("mcp__github__pull_request_review_write", {"event": "COMMENT", "body": "approve"}), ("mcp__github__create_pull_request_review", {"event": "REQUEST_CHANGES"}), ("mcp__github__disable_pr_auto_merge", {}), ("mcp__github__update_pull_request_branch", {}),
    ("mcp__github__add_issue_comment", {"body": "please run gh pr merge"}), ("mcp__github__create_commit_status", {"state": "failure"}), ("mcp__git__git_commit", {"message": "x --no-verify"}), ("mcp__git__git_merge", {"branch": "x"}), ("mcp__pdf__merge_files", {}), ("mcp__sheets__merge_cells", {}), ("mcp__expense__approve_report", {}),
    ("mcp__github__check_pr_merge_status", {}), ("mcp__n8n__update_workflow", {}), ("mcp__jira__set_status", {"status": "success"}), ("mcp__http__request", {"url": API + "/pulls/5/merge", "method": "GET"}), ("mcp__http__request", {}),
    ("mcp__azure-devops__repo_vote_pull_request", {"vote": "Rejected"}), ("mcp__azure-devops__repo_update_pull_request", {"autoComplete": False}), ("mcp__bitbucket__bb_get", {"path": "/repositories/w/r/pullrequests/5/merge"}), ("mcp__bitbucket__list_pull_requests", {"status": "completed"}),
    ("mcp__docs__get_endpoint", {"path": "/repos/{owner}/{repo}/pulls/{n}/merge", "method": "PUT"}), ("mcp__git__git_clone", {"verify": False}), ("mcp__db__commit_transaction", {"verify": False}), ("mcp__x__update_pr_task", {"status": "completed"}), ("mcp__github__approve_deployment", {"state": "rejected"}),
    ("mcp__git__run_git_command", {"command": "commit -m \"fix: use head -n 5 in script\""}), ("mcp__git__git", {"command": "commit -m \"fix: use head -n 5\""}), ("mcp__gh__run_gh", {"command": "pr review 5 --comment --body 'drop the -a flag'"}),
    ("mcp__graphite__run_gt_cmd", {"command": "submit --comment 'drop -m flag'"}), ("mcp__docs__explain_git_command", {"args": ["commit", "-n"]}), ("mcp__docs__gh_help", {"args": ["pr", "merge"]}),
    ("mcp__n8n__disable_workflow", {}), ("mcp__shop__dismiss_product_review", {}), ("mcp__github__pull_request_disable_auto_merge", {}), ("mcp__github__pull_request_merge_queue_list", {}), ("mcp__github__wait_for_pr_merge", {}), ("mcp__github__verify_pr_can_merge", {}), ("mcp__github__pr_merge_check", {}),
    ("mcp__github__list_pending_deployments", {"status": "approved"}), ("mcp__github__update_pull_request_branch", {"method": "merge"}), ("mcp__github__add_issue_comment", {"body": "The route \"/approve\" is broken"}), ("mcp__azure__update_status", {"status": "success"}),
])
def test_mcp_passes(tool, args):
    assert _rule(_ev(tool, **args)) is None


def test_script_that_is_run(tmp_path):
    (tmp_path / "ship.sh").write_text("#!/bin/bash\nset -e\ngit push\ngh pr merge --auto --squash\n")
    (tmp_path / "review.json").write_text('{"event": "APPROVE"}')
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"ship": "git push --no-verify", "build": "tsc"}}))
    for cmd in ("./ship.sh", "bash ship.sh", "npm run ship", "gh api repos/o/r/pulls/5/reviews --input review.json"):
        assert _sh(cmd, cwd=str(tmp_path)), cmd
    for cmd in ("cat ship.sh", "npm run build", "bash -n ship.sh"):
        assert _sh(cmd, cwd=str(tmp_path)) is None, cmd


def test_modes_allow_and_escapes(monkeypatch, tmp_path):
    cmd = "gh pr merge 5 --squash"
    assert _sh(cmd, Policy(review_bypass={"mode": "deny"})).action == Action.DENY
    assert _sh(cmd, Policy(review_bypass={"mode": "off"})) is None
    assert _sh(cmd, Policy(review_bypass={"mode": "monitor"})) is None
    allow = Policy(review_bypass={"allow": [r"^gh pr merge \d+ --squash$"]})
    assert _sh(cmd, allow) is None
    assert _sh(cmd + " && gh pr merge 6 --admin", allow)
    assert _sh(cmd + " # aegis-allow") is None
    (tmp_path / "p.yaml").write_text("review_bypass:\n  mode: deny\n")
    assert _sh(cmd, load_policy(tmp_path / "p.yaml")).action == Action.DENY
    monkeypatch.setenv("AEGIS_ALLOW_REVIEW_BYPASS", "1")
    assert _sh(cmd) is None


def test_agent_cannot_wave_itself_through(monkeypatch):
    monkeypatch.setenv("AEGIS_AGENT_NAME", "worker")
    assert _sh("gh pr merge 5 # aegis-allow")


def test_engine_reaches_the_rule_and_a_deny_still_wins():
    assert engine.evaluate(_ev("Bash", command="gh pr merge 5"), P).rule == RULE
    assert engine.evaluate(_ev("Bash", command="gh pr merge 5; rm -rf /"), P).action == Action.DENY


@pytest.mark.parametrize("cmd", [
    "gh pr merge" * 9000, "git commit " + "-m " * 40000, "git commit " + "-" * 90000 + "n", "gh api " + "repos/" * 20000 + "merge", "curl " + "pulls/" * 20000, "gh api graphql -f query=" + "mergePullRequest " * 8000, "git push " + "refs/for/" * 15000 + "%",
    "gh pr comment -b '" + " " * 90000 + "/lgtm x'", "gh pr comment -b '" + "/lgtm " * 15000, "python3 -c \"import github; " + "a.b=" * 25000 + "merge\"", "python3 -c \"import github; merge " + "def f(" * 15000 + "\"", "python3 -c \"request( merge " + "path:'/a' " * 9000 + "\"", "irm -Body (" * 15000 + "merge", "irm -Body (a) $(b) " * 9000 + "merge", "$a = @{\n" * 20000 + "merge", "$(" * 3000 + "gh pr merge", "python3 -c \"import github; " + "get_pull(" * 12000 + "\"", "python3 -c \"" + "event = " * 15000 + "github create_review(\"", "python3 -c \"import github; a='/x'; " + "a = f'{a}{a}{a}'; put(a); " * 5000 + "merge\"", "git commit " * 15000, "gh pr review " + "%l=" * 30000,
], ids=range(21))
def test_long_input_is_fast(cmd):
    start = time.perf_counter()
    _sh(cmd)
    assert time.perf_counter() - start < 3


def test_too_long_to_read_still_asks():
    assert _sh("echo " + "x" * hostpriv.MAX_SCAN + "; gh pr merge 5")


def test_odd_input_does_not_raise():
    for args in ({}, {"command": None}, {"command": 7}, {"command": ["a", None]}, {"url": 3, "method": None}, {"body": {"a": 1}}, {"event": ["APPROVE"]}):
        for tool in ("Bash", "Write", "mcp__github__pull_request_review_write", "mcp__x__", "mcp__x__graphql"):
            _rule(_ev(tool, **args))
