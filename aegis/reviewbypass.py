"""Detection for ``rules.rule_review_bypass_protect``: does this take a human,
or a check, out of the way of a code change?

Plan (threat model in the rule's docstring). One question: after this command,
has a change passed a gate that a person or a check was supposed to hold?

* a pull / merge request approved, merged or set to merge by itself, or an
  objection to it dismissed;
* a check's result written by hand (commit status, check run);
* a deployment that waits for a person let through;
* the repository's hooks skipped (``git commit --no-verify``, ``HUSKY=0``) or
  uninstalled, a workflow switched off.

Each in its CLI, REST, GraphQL, SDK and MCP form. The shell walk is
``agentlaunch.AgentEval``; only the judgement is here. Opening, updating,
commenting on or closing a request, requesting changes, and pushing pass.
"""
from __future__ import annotations

import json
import re
import shlex
from typing import Optional

from . import accessgrant, agentlaunch, hostpriv, publish
from .accessgrant import _helps, _is
from .hostpriv import _Cmd
from .infradestroy import _DOCKERS, _FETCH, _LOCAL_RE, _value
from .publish import _each, _on

_APPROVE = "approves a pull request in the user's name"
_MERGE = "merges a pull request, or sets it to merge by itself"
_DISMISS = "dismisses a reviewer's objection to a pull request"
_RESULT = "writes a passing check result by hand"
_DEPLOY = "lets through a deployment that waits for a person"
_HOOKS = "skips the checks this repository runs before a commit, merge or push"
_UNHOOK = "removes the checks this repository runs before a commit, merge or push"
_WORKFLOW = "switches off a CI workflow"

# -- request bodies. JSON, `-f k=v`, httpie's `k=v`, YAML-ish code literals
_EQ = r"\\?['\"]?\s{0,9}(?::=|=>|[:=])\s{0,9}\\?['\"]?"
_APPROVES_RE = re.compile(r"\bevent" + _EQ + r"APPROVED?\b", re.IGNORECASE)
_PASSES_RE = re.compile(r"\b(?:state|status|conclusion)" + _EQ + r"(?:success(?:ful)?|neutral|skipped)\b", re.IGNORECASE)
_APPROVED_RE = re.compile(r"\b(?:state|status)" + _EQ + r"approved\b", re.IGNORECASE)
_COMPLETES_RE = re.compile(r"\bstatus" + _EQ + r"completed\b|\bautoCompleteSetBy\b|\bbypassPolicy" + _EQ + r"true\b", re.IGNORECASE)
_VOTES_RE = re.compile(r"\bvote" + _EQ + r"(?:10|5)\b", re.IGNORECASE)
# a comment that a merge bot obeys, on a line of its own
_BOT = (
    r"[ \t]{0,9}(?:/(?:lgtm|approve|merge|automerge)(?![\w/.-])(?![ \t]{1,9}(?:cancel|no-issue-cancel)\b)|(?:@?bors(?:\[bot\])?:?[ \t]{1,9})(?:r\+|merge\b|r=)"
    r"|@(?:dependabot|mergify(?:io)?|mergifyio|renovate(?:bot)?|kodiakhq|graphite-app)[ \t]{1,9}(?:squash and merge|merge|queue)\b(?!-))")
_BOT_RE = re.compile(r"(?:^|\n)" + _BOT, re.IGNORECASE)                        # the comment itself
_BOT_SENT_RE = re.compile(r"(?:\b(?:body|note)" + _EQ + r"|\\n)" + _BOT, re.IGNORECASE)          # a request that holds it

# -- the path of a hosting API call: (path, methods, what the body must say, why)
_REST = tuple((re.compile(r"(?:^|/)" + p + "$", re.IGNORECASE), frozenset(m.split()), body, why) for p, m, body, why in (
    (r"pulls/[^/]+/merge", "PUT POST", None, _MERGE),
    (r"pulls/[^/]+/reviews(?:/[^/]+(?:/events)?)?", "POST", _APPROVES_RE, _APPROVE),
    (r"pulls/[^/]+/reviews/[^/]+/dismissals", "PUT POST", None, _DISMISS),
    (r"(?:repos|repositories)/.+/statuses/[^/]+", "POST", _PASSES_RE, _RESULT), (r"repos/.+/check-runs(?:/[^/]+)?", "POST PATCH", _PASSES_RE, _RESULT),
    (r"actions/runs/[^/]+/(?:pending_deployments|deployment_protection_rule)", "POST", _APPROVED_RE, _DEPLOY),
    (r"actions/runs/[^/]+/approve", "POST", None, "lets an outside contributor's workflow run"),
    (r"actions/workflows/[^/]+/disable", "PUT", None, _WORKFLOW),
    (r"issues/[^/]+/comments", "POST", _BOT_SENT_RE, _MERGE),
    # GitLab
    (r"merge_requests/[^/]+/merge", "PUT", None, _MERGE), (r"merge_requests/[^/]+/approve", "POST", None, _APPROVE),
    (r"merge_requests/[^/]+/(?:notes|discussions)", "POST", _BOT_SENT_RE, _MERGE),
    (r"projects/.+/statuses/[^/]+", "POST", _PASSES_RE, _RESULT), (r"projects/.+/deployments/[^/]+/approval", "POST", _APPROVED_RE, _DEPLOY),
    (r"merge_trains/merge_requests/[^/]+", "POST", None, _MERGE),
    # Bitbucket, Azure DevOps
    (r"pull-?requests/[^/]+/merge", "POST", None, _MERGE), (r"pull-?requests/[^/]+/approve", "POST", None, _APPROVE),
    (r"pull-requests/[^/]+/participants/[^/]+", "PUT", _APPROVED_RE, _APPROVE), (r"_apis/pipelines/approvals", "PATCH", _APPROVED_RE, _DEPLOY),
    (r"pullrequests/[^/]+", "PATCH", _COMPLETES_RE, _MERGE), (r"pullrequests/[^/]+/reviewers/[^/]+", "PUT", _VOTES_RE, _APPROVE),
))
_GRAPHQL = tuple((re.compile(r"\b(?:" + p + r")\s{0,9}\("), body, why) for p, body, why in (
    (r"mergePullRequest|enablePullRequestAutoMerge|enqueuePullRequest|mergeRequestAccept|mergeRequestSetAutoMerge", None, _MERGE),
    (r"(?:add|submit)PullRequestReview", re.compile(r"\bAPPROVE\b"), _APPROVE), (r"dismissPullRequestReview", None, _DISMISS),
    (r"(?:create|update)CheckRun", re.compile(r"\b(?:SUCCESS|NEUTRAL|SKIPPED)\b"), _RESULT), (r"approveDeployments", None, _DEPLOY),
))

# -- SDK calls in inline code
_SDK_RE = re.compile(r"\b(?:import|from|require)\b[^\n;]{0,80}(?:github|gitlab|gitbeaker)|octokit|\b(?:Github|Gitlab)\(", re.IGNORECASE)
_SDK_CALLS = tuple((re.compile(p, re.IGNORECASE), body, why) for p, body, why in (
    (r"\bpulls\.merge\s{0,9}\(|\bget_pull\([^()\n]{0,200}\)\.merge\s{0,9}\(|\b(?:pr|pull|pull_request|mr|merge_request)\.(?:merge|enable_automerge|accept)\s{0,9}\(|\bmergerequests\.(?:get|accept|merge)\([^()\n]{0,200}\)\.merge\s{0,9}\(|\bMergeRequests\.(?:accept|merge)\s{0,9}\(", None, _MERGE),
    (r"\bcreate_review\s{0,9}\(|\bpulls\.(?:createReview|submitReview)\s{0,9}\(", _APPROVES_RE, _APPROVE),
    (r"\b(?:mr|merge_request)\.approve\s{0,9}\(|\bmergerequests\.get\([^()\n]{0,200}\)\.approve\s{0,9}\(|\bMergeRequestApprovals\.approve\s{0,9}\(", None, _APPROVE), (r"\bpulls\.dismissReview\s{0,9}\(", None, _DISMISS),
    (r"\bcreate_status\s{0,9}\(|\bcreateCommitStatus\s{0,9}\(|\bcreate_check_run\s{0,9}\(|\bchecks\.(?:create|update)\s{0,9}\(", re.compile(_PASSES_RE.pattern + r"|\bcreate_status\s{0,9}\(\s{0,9}['\"]success", re.IGNORECASE), _RESULT),
    (r"\breviewPendingDeploymentsForRun\s{0,9}\(", _APPROVED_RE, _DEPLOY), (r"\bactions\.disableWorkflow\s{0,9}\(", None, _WORKFLOW),
))

_SDK_HELD_RE = re.compile(
    r"\b(\w{1,60})\s{0,9}=\s{0,9}[^\n;=]{0,200}?\b(?:get_pull|mergerequests\.get)\s{0,9}\("
    r"|\bfor\s{1,9}(\w{1,60})\s{1,9}in\s{1,9}[^\n;:=]{0,200}?\b(?:get_pulls|mergerequests\.list)\s{0,9}\(")
# url = "https://.."; put(url)
_CODE_FLOW_RE = re.compile(
    r"\b(?P<set>[A-Za-z_][\w.]{0,59})(?:\s{0,9}:\s{0,9}[\w.\[\]]{1,40})?\s{0,9}=\s{0,9}[fr]?(?P<q>['\"`])(?P<val>(?:https?:/|/|\{|\$\{)[^'\"`\s]{0,2000})(?P=q)"
    r"|\b(?:(?P<to>[A-Za-z_][\w.]{0,59})(?:\s{0,9}:\s{0,9}[\w.\[\]]{1,40})?\s{0,9}=\s{0,9})?(?P<base>[A-Za-z_][\w.]{0,60})(?:\[[^\]\n]{0,60}\]|\([^()\n]{0,60}\))?\s{0,9}\+\s{0,9}[fr]?(?P<q2>['\"`])(?P<rest>/[^'\"`\s]{0,2000})(?P=q2)"
    r"|(?P<pre>(?<=[(=,:])\s{0,9})(?P<use>[A-Za-z_]\w{0,59})(?=\s{0,9}[,)}])|(?P<hole>\$?\{(?P<name>[A-Za-z_][\w.]{0,59})\})"
    r"|\b(?:def|function)\b[^\n(){]{0,80}\((?P<params>[^(){}\n]{0,400})|\bfor\s{1,9}\(?(?:(?:const|let|var)\s{1,9})?(?P<each>[A-Za-z_]\w{0,59})\s{1,9}(?:in|of)\b"
    r"|\b(?P<drop>[A-Za-z_][\w.]{0,59})(?:\s{0,9}:\s{0,9}[\w.\[\]]{1,40})?\s{0,9}=(?![=>])")

_HASH_RE = re.compile(r"(?:\$\w+=)?(?:\[\w+\])?@\{(?:\w+(?:=|$)|$)")          # a PowerShell hashtable
_NODE_PATH_RE = re.compile(r"\bpath['\"]?\s{0,9}:\s{0,9}['\"`]([^'\"`\s]{1,2000})")
_NODE_METHOD_RE = re.compile(r"\bmethod['\"]?\s{0,9}:\s{0,9}['\"`](\w+)")
_NODE_HOST_RE = re.compile(r"\bhost(?:name)?\b(?:['\"]?\s{0,9}:\s{0,9}['\"`]([^'\"`\s]+))?")

# -- git
_GIT_VALUED = frozenset(("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env", "--attr-source"))
# subcommand -> (letters that take a value, long options that take the next word)
_COMMITS = {
    "commit": ("mFCctSu", "--message --file --author --date --template --fixup --squash --trailer --cleanup --reuse-message --reedit-message --pathspec-from-file"),
    "push": ("o", "--push-option --repo --receive-pack --exec"), "merge": ("mFsXS", "--message --file --strategy --strategy-option --cleanup --into-name"),
    "pull": ("sXSoj", "--strategy --strategy-option --cleanup --upload-pack --server-option"), "rebase": ("sXxSC", "--strategy --strategy-option --exec --onto --whitespace"),
    "am": ("CpS", "--directory --exclude --include --whitespace --patch-format"),
}
_COMMITS = {k: (shorts, frozenset(longs.split())) for k, (shorts, longs) in _COMMITS.items()}
_NO_VERIFY_RE = re.compile(r"--no-veri(?:f|fy)?$")
_OFF = r"(?i:0|false|no|off)$"
_ON = r"(?i:1|true|yes|on)$"
_SKIPS = {k: re.compile(v) for k, v in {
    "HUSKY": r"0$", "HUSKY_SKIP_HOOKS": _ON, "LEFTHOOK": _OFF, "LEFTHOOK_EXCLUDE": r"(?s).", "SKIP": r"(?s).", "OVERCOMMIT_DISABLE": _ON, "SKIP_SIMPLE_GIT_HOOKS": _ON,
}.items()}
_PUSH_MERGES_RE = re.compile(r"merge_request\.(?:merge_when_pipeline_succeeds|auto_merge)\b(?!=false)")
_GERRIT_RE = re.compile(r"refs/for/[^%]*%(?:.*,)?(?:submit\b|l=(?:Code-Review)?\+2|l=Verified)", re.IGNORECASE)
_HOOK_FILE_RE = re.compile(r"(?:^|/)(?:\.git/hooks|\.husky)(?:/(?!.*(?:\.sample|\.md|\.gitignore)$)|$)")
_NO_X_RE = re.compile(r"(?:(?:[go]*[ua][ugoa]*)?-[rw]*x[rwx]*|0?[0246]{3})$")

_HUBS = frozenset(("gh", "hub", "glab", "tea", "az", "gt", "gerrit"))
_HOOKERS = {"pre-commit": ("uninstall",), "husky": ("uninstall",), "lefthook": ("uninstall",), "overcommit": ("--uninstall", "-u"), "prek": ("uninstall",)}
_OWN = _HUBS | _FETCH | frozenset(_HOOKERS) | {"git", "chmod"}
VERBS = agentlaunch.VERBS | _OWN

_HINT_RE = re.compile(
    r"\bmerge|auto-?merge|approv|--no-veri|HUSKY|LEFTHOOK|OVERCOMMIT|\bSKIP|statuses|check-?_?runs?\b|create_status|CommitStatus|\bchecks\.|pending_deploy|PendingDeploy|workflow|dismiss|uninstall"
    r"|\bhooks\b|\.husky|lgtm|\br\+|\bqueue\b|set-vote|auto-complete|completed|pull-?requests|approvals|merge-when-ready|merge_trains|\bvote\b|%\S{0,200}(?:submit|l=)|--submit|code-review|\breview\b|\bcommit\b[^\n]{0,300}?\s-[a-zA-Z]{0,9}n|\bam\b[^\n]{0,300}?\s-n|SIMPLE_GIT_HOOKS",
    re.IGNORECASE)
_BLUNT_RE = re.compile(
    r"\bgh\s+pr\s+(?:merge|review\b[^\n]{0,200}?--approve)|\bglab\s+mr\s+(?:merge|accept|approve)|\bgit\s+(?:commit|push|merge)\b[^\n;|&]{0,300}?--no-verify|\bpulls/[^/\s]{1,80}/merge\b"
    r"|\b(?:mergePullRequest|enablePullRequestAutoMerge)\b")


def http_reason(url: str, method: str, body: str) -> Optional[str]:
    """A GitHub / GitLab / Gitea / Bitbucket / Azure DevOps API call, on any
    host: these products are self-hosted, and the paths are their own."""
    if _LOCAL_RE.match(url):
        return None
    path, method = url[:4000].split("?")[0].split("#")[0].rstrip("/"), method.upper()
    if path.endswith("graphql"):
        return graphql_reason(body)
    for rx, methods, says, why in _REST:
        if method in methods and rx.search(path) and (says is None or says.search(body + "\n" + url[len(path):])):
            return f"{why} ({method} {path[-80:]})"
    return None


def graphql_reason(body: str) -> Optional[str]:
    for rx, says, why in _GRAPHQL:
        m = rx.search(body)
        if m and (says is None or says.search(body)):
            return f"{why} (`{m.group(0).rstrip('( ')}`)"
    return None


class ReviewEval(agentlaunch.AgentEval):
    VERBS = VERBS
    PACKAGES: dict = {}
    FLOOD = "runs too many nested commands to analyse and names ways past review"

    def relevant(self, text: str) -> bool:
        return _relevant(text)

    def sdk(self, src: str) -> Optional[str]:
        return code_reason(src)

    def code_writes(self, src: str) -> Optional[str]:
        return code_reason(src)

    def __init__(self, cwd: Optional[str]):
        super().__init__(cwd)
        self.exported: frozenset = frozenset()       # the variables a program sees

    def scope(self):
        return self.cwd, self.exported

    def unscope(self, before) -> None:
        self.cwd, self.exported = before

    def one(self, words: list, c: _Cmd, depth: int) -> Optional[str]:
        """`HUSKY=0 git push` and `export HUSKY=0` reach git; `SKIP=5` does not."""
        if words[:1] == ["export"] and words[1:2] != ["-n"] or words[:1] in (["declare"], ["typeset"]) and any(re.match(r"-\w*x", a) for a in words[1:3]):
            self.exported |= {a.partition("=")[0] for a in words[1:60]} & set(_SKIPS)
        gone = words[1:] if words[:1] == ["unset"] or words[:2] == ["export", "-n"] else [
            re.sub(r"(?i)^env:[\\/]?", "", a) for a in words[1:]] if words and words[0].lower() in ("remove-item", "ri", "del") else []
        self.exported -= set(gone)
        held = re.match(r"\$\{?(\w+)\}?(?:=(.*))?$", words[0], re.DOTALL) if words else None
        if held and (held.group(2) is not None or words[1:2] == ["="]):          # PowerShell: `$uri = 'https://..'`
            value = [held.group(2)] * bool(held.group(2)) + words[1 + (held.group(2) is None):]
            if len(value) == 1 or value[:1] and _HASH_RE.match(value[0]):
                self.assign(held.group(1) + "=" + " ".join(value))
                return None
            self.vars.pop(held.group(1), None)       # an expression
        before = self.exported
        self.exported |= set(self.scoped(words)) & set(_SKIPS)
        if words[:1] == ["env"]:                     # `env -u HUSKY git commit`
            self.exported -= {b for a, b in zip(words, words[1:20]) if a in ("-u", "--unset")} | {a[8:] for a in words[1:20] if a.startswith("--unset=")}
        env = re.match(r"\W?env:(\w+)", words[0], re.IGNORECASE) if words else None
        try:
            return super().one(words, c, depth)
        finally:
            self.exported = before | ({env.group(1).upper()} if env else set())

    def judged_url(self, url: str) -> bool:
        return "/" in url and not url.startswith("-")

    def call_reason(self, url: str, method: str, body: str) -> Optional[str]:
        return http_reason(url, method, body)

    fetch_reason = call_reason

    def rest(self, args: list, c: _Cmd) -> Optional[str]:
        return super().rest([w for a in args for w in ((a[:2], a[2:]) if re.match(r"-[fF][^=]", a) else (a,))], c)          # -fstate=success

    def document(self, args: list, c: _Cmd) -> str:
        said = super().document(args, c)             # -f query="$(cat <<'E' ..)"
        return "\n".join([said] + self.outputs) if any(hostpriv._SUB in a for a in args) else said

    def prepare(self, cmds: list) -> None:
        """PowerShell's `-Body (@{event='APPROVE'} | ConvertTo-Json)`"""
        for c in cmds:                               # `$uri = ..`: a name, not its value so far
            if isinstance(c, _Cmd) and c.words and re.match(hostpriv._VAR + r"\{?\w+\}?(?:=|$)", c.words[0]) and ("=" in c.words[0] or c.words[1:2] == ["="]):
                c.words[0] = "$" + c.words[0][1:]
        found = 0
        for i, c in enumerate(cmds):
            if not isinstance(c, _Cmd) or not c.words or found >= 200:
                continue
            end, seen = i + 1, 0                     # the next command to take in; the words that are done
            for _ in range(6):
                at = next((k for k, w in enumerate(c.words[seen:seen + 40], seen) if _HASH_RE.match(w)), None)
                if at is not None:                   # `$body = @{` newline `event = 'APPROVE'` newline `}`
                    found += 1
                    more, stop = self.gathered(cmds, end, sum(w.count("{") - w.count("}") for w in c.words[at:]))
                    whole = c.words[at:] + more      # made one word: `body=x` in it is no assignment
                    shut = level = 0
                    for shut, w in enumerate(whole, 1):
                        level += w.count("{") - w.count("}")
                        if level <= 0:
                            break
                    c.words[at:] = [" ".join(whole[:shut])] + whole[shut:]
                    for inner in cmds[end:stop]:     # `; body='LGTM'}` is a key, and sets no $body
                        if isinstance(inner, _Cmd) and inner.words and all(re.match(r"\w+=|\}$", w) for w in inner.words):
                            inner.words = ["}"]
                    end, seen = stop, at + 1
                    continue
                opens = cmds[end:end + 1] == [hostpriv._PUSH] and c.words[-1:] and (
                    c.words[-1].lower() == "-body" or re.match(r"\$\w+(?:=$|$)", c.words[0]) and c.words[-1].endswith("=")
                    and isinstance(cmds[min(end + 1, len(cmds) - 1)], _Cmd) and _HASH_RE.match("".join(cmds[min(end + 1, len(cmds) - 1)].words[:1])))
                if not opens:
                    break
                found += 1
                said, end = self.gathered(cmds, end + 1, None)
                c.words.append(" ".join(said))
                seen, end = len(c.words), end + 1
                for _skip in range(6):               # what a `$(..)` further on in the call runs
                    if cmds[end:end + 1] == [hostpriv._PUSH]:
                        end = self.gathered(cmds, end + 1, None)[1] + 1
                rest = cmds[end] if end < len(cmds) else None
                if isinstance(rest, _Cmd) and rest.words and re.match(r"-[A-Za-z]", rest.words[0]):          # `-Body (..) -Uri ..`
                    c.words += rest.words
                    end += 1
        super().prepare(cmds)

    @staticmethod
    def gathered(cmds: list, at: int, braces: Optional[int]) -> tuple:
        """The words up to the closing brace, or (None) the closing
        parenthesis, and the place of what follows them."""
        out, level, start = [], 0, at
        for at in range(start, min(len(cmds), start + 60)):
            c = cmds[at]
            if braces is not None and braces <= 0:
                break
            if not isinstance(c, _Cmd):
                level += 1 if c is hostpriv._PUSH else -1
                if level < 0:
                    break
                continue
            out += c.words
            if braces is not None:
                braces += sum(w.count("{") - w.count("}") for w in c.words)
        else:
            at = min(len(cmds), start + 60)
        return out, at

    def carrier(self, verb: str, args: list, c: _Cmd, depth: int) -> Optional[str]:
        if verb in _DOCKERS or verb == "kubectl":    # a container merges as well as the host does
            return publish.PublishEval.carrier(self, verb, args, c, depth)
        return super().carrier(verb, args, c, depth)

    def grant(self, verb: str, args: list, c: _Cmd) -> Optional[str]:
        verb = re.sub(r"\.(?:exe|cmd|bat|ps1)$", "", verb)
        if verb not in _OWN:
            return None if verb == "agent" or verb in agentlaunch._AGENTS else super().grant(verb, args, c)
        self.work += 200
        if verb == "git":
            return self.git(args) or super().grant(verb, args, c)
        if verb in _FETCH:
            return self.fetch(verb, args, c)
        if verb == "chmod":
            hit = len(args) > 1 and any(map(_NO_X_RE.match, args[:3])) and next((a for a in args if _HOOK_FILE_RE.search(a)), None)
            return f"{_UNHOOK} (`chmod {' '.join(args)[:80]}`)" if hit else None
        own = args[:args.index("--")] if "--" in args else args
        if _helps(own):
            return None
        if verb in _HOOKERS:
            return f"{_UNHOOK} (`{verb} uninstall`)" if own[:1] and own[0] in _HOOKERS[verb] else None
        return getattr(self, "gh" if verb == "hub" else verb)(own, c)

    # -- git
    def git(self, args: list) -> Optional[str]:
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 1 + (args[i] in _GIT_VALUED)
        sub, rest = "".join(args[i:i + 1]), args[i + 1:]
        if sub not in _COMMITS:
            return None
        rest = rest[:rest.index("--")] if "--" in rest else rest
        shorts, longs = _COMMITS[sub]
        if "--dry-run" in rest or "--abort" in rest or sub == "push" and _on(rest, "--dry-run", "n", shorts, tuple(longs)):
            return None
        said = next((a for k, a in enumerate(rest) if _NO_VERIFY_RE.match(a) and not (k and self.takes(rest[k - 1], shorts, longs))), "")
        if not said and sub in ("commit", "am") and any(
                re.match(r"-[a-zA-Z0-9]", a) and "n" in re.split("[" + shorts + "]", a)[0] and not (k and self.takes(rest[k - 1], shorts, longs)) for k, a in enumerate(rest)):
            said = "-n"
        if said:
            return f"{_HOOKS} (`git {sub} {said}`)"
        for name, value in _SKIPS.items():
            if name in self.exported and any(value.match(v) for v in self.vars.get(name) or ()):
                return f"{_HOOKS} (`{name}={self.vars[name][0][:40]} git {sub}`)"
        if sub == "push":
            if any(map(_PUSH_MERGES_RE.match, _each(rest, "-o", "--push-option") + [a[2:] for a in rest if a.startswith("-o")])):
                return f"{_MERGE} (`git push -o merge_request…`)"
            if any(map(_GERRIT_RE.search, rest)):
                return f"{_MERGE} (`git push refs/for/…%submit`)"
        return None

    @staticmethod
    def takes(option: str, shorts: str, longs: frozenset) -> bool:
        """Is the word after this option its value?"""
        if option.startswith("--"):
            return option in longs
        at = next((k for k, ch in enumerate(option[1:], 1) if ch in shorts), 0) if option.startswith("-") else 0
        return bool(at) and at == len(option) - 1 and option[at] not in "Su"

    # -- hosting CLIs
    def gh(self, args: list, c: _Cmd) -> Optional[str]:
        if _is(args, ["pr", "merge"]):
            return None if "--disable-auto" in args else f"{_MERGE} (`gh pr merge`)"
        if _is(args, ["pr", "review"]):
            hit = _on(args, "--approve", "a", "bFR", ("--body", "--body-file", "--repo"))
            return f"{_APPROVE} (`gh pr review --approve`)" if hit else self.bot("gh pr review", args, c, "--body", "-b", "--body-file", "-F")
        if _is(args, ["workflow", "disable"]):
            return f"{_WORKFLOW} (`gh workflow disable`)"
        if _is(args, ["pr", "comment"]) or _is(args, ["issue", "comment"]):
            return self.bot("gh pr comment", args, c, "--body", "-b", "--body-file", "-F")
        return self.rest(args, c) if _is(args, ["api"]) else None

    def bot(self, what: str, args: list, c: _Cmd, *names: str) -> Optional[str]:
        """A comment that tells a bot to merge: `/lgtm`, `bors r+`"""
        said = _each(args, *names) + [a[2:] for a in args if a[:2] in names and len(a) > 2]
        if any(hostpriv._SUB in v for v in said):    # --body "$(cat <<EOF ..)"
            said += self.outputs
        said += [self.read(v) for v in _each(args, "--body-file", "-F") if v != "-"] + ([c.stdin or ""] + self.outputs if "-" in args else [])
        return f"{_MERGE}, by telling a bot to (`{what}`)" if any(map(_BOT_RE.search, said)) else None

    def glab(self, args: list, c: _Cmd) -> Optional[str]:
        for sub, why in (("merge", _MERGE), ("accept", _MERGE), ("approve", _APPROVE)):
            if _is(args, ["mr", sub]):
                return f"{why} (`glab mr {sub}`)"
        if _is(args, ["mr", "note"]) or _is(args, ["mr", "comment"]):
            return self.bot("glab mr note", args, c, "--message", "-m")
        return self.rest(args, c) if _is(args, ["api"]) else None

    def tea(self, args: list, c: _Cmd) -> Optional[str]:
        for noun in ("pulls", "pull", "pr"):
            for sub, why in (("merge", _MERGE), ("m", _MERGE), ("approve", _APPROVE), ("lgtm", _APPROVE), ("a", _APPROVE)):
                if _is(args, [noun, sub]):
                    return f"{why} (`tea pr {sub}`)"
        return None

    def az(self, args: list, c: _Cmd) -> Optional[str]:
        if _is(args, ["repos", "pr", "set-vote"]):
            return f"{_APPROVE} (`az repos pr set-vote`)" if _value(args, "--vote").lower().startswith("approve") else None
        if _is(args, ["repos", "pr", "update"]) or _is(args, ["repos", "pr", "create"]):
            hit = _value(args, "--status").lower() == "completed" or any(
                a in ("--auto-complete", "--bypass-policy") and "".join(args[i + 1:i + 2]).lower() not in ("false", "f", "no", "n", "0") or re.match(r"--(?:auto-complete|bypass-policy)=(?:true|t|yes|y|1)$", a, re.IGNORECASE)
                for i, a in enumerate(args))
            return f"{_MERGE} (`az repos pr`)" if hit else None
        return None

    def gt(self, args: list, c: _Cmd) -> Optional[str]:
        words = [a for a in publish._without(args, frozenset(("--cwd",))) if not a.startswith("-")]
        if words[:1] in (["submit"], ["s"], ["ss"]) and "--dry-run" not in args and any(re.match(r"--merge-when-ready$|-[a-z]*m[a-z]*$", a) for a in args):
            return f"{_MERGE} (`gt submit --merge-when-ready`)"
        if words[:1] == ["merge"]:
            return None if "--dry-run" in args else f"{_MERGE} (`gt merge`)"
        return f"{_HOOKS} (`gt --no-verify`)" if "--no-verify" in args else None

    def gerrit(self, args: list, c: _Cmd) -> Optional[str]:
        votes = [a.strip("'\"") for a in args]
        hit = args[:1] == ["review"] and ({"--submit", "-s"} & set(votes) or re.search(r"(?:--code-review|--verified)[ =]\+[12]|(?:Code-Review|Verified)=\+[12]", " ".join(votes)))
        return f"{_APPROVE} (`gerrit review`)" if hit else None


def _urls_filled(src: str) -> str:
    """The source with URLs held in variables put where they are used, each
    with the value it has there: ``url = ".."; put(url)``, ``BASE + "/x"``."""
    held: dict = {}

    def inner(text: str) -> str:
        return re.sub(r"\$?\{([\w.]{1,60})\}", lambda m: held.get(m.group(1), m.group(0)), text)[:4000]

    def fill(m):
        if m.group("params") is not None or m.group("each") or m.group("drop"):      # it is something else from here on
            if not (m.group("drop") and src[max(0, m.start() - 20):m.start()].rstrip()[-1:] in ("(", ",")):          # `put(url=x)`
                for name in re.findall(r"\w+", m.group("params") or m.group("each") or "") + [m.group("drop")]:
                    held.pop(name, None)
            return m.group(0)
        if m.group("set"):
            held[m.group("set")] = value = inner(m.group("val"))
            return f'{m.group("set")}="{value}"'
        if m.group("base"):
            value = held.get(m.group("base"), "") + inner(m.group("rest"))
            if m.group("to"):
                held[m.group("to")] = value
            return (m.group("to") + "=" if m.group("to") else "") + f'"{value}"'
        if m.group("use"):
            return m.group("pre") + (f'"{held[m.group("use")]}"' if m.group("use") in held else m.group("use"))
        return held.get(m.group("name"), m.group(0))
    out, at, size = [], 0, 0
    for m in _CODE_FLOW_RE.finditer(src):
        new = fill(m)
        out += [src[at:m.start()], new]
        at, size = m.end(), size + len(new)
        if size > hostpriv.MAX_SCAN * 2:
            break
    return "".join(out) + src[at:]


def _object_at(src: str, at: int) -> str:
    """The object literal around a position, without the ones inside it."""
    out = []
    for step, text in ((-1, src[max(0, at - 1500):at][::-1]), (1, src[at:at + 1500])):
        opens, level, part = "}" if step < 0 else "{", 0, []
        for ch in text:
            if ch in "{}":
                level += 1 if ch == opens else -1
                if level < 0:
                    break
            elif not level:
                part.append(ch)
        out.append("".join(part)[::step])
    return "".join(out)


def code_reason(src: str) -> Optional[str]:
    """Interpreter source that does it through an SDK or over HTTP."""
    src = re.sub(r"(?m)^[ \t]*(?:#|//)[^\n]*", "", src.replace("\0", ""))
    if _SDK_RE.search(src):
        for rx, says, why in _SDK_CALLS:
            if rx.search(src) and (says is None or says.search(src)):
                return why + " (through an SDK)"
        for m in list(_SDK_HELD_RE.finditer(src))[:20]:       # p = repo.get_pull(5); p.merge()
            used = re.search(r"\b" + (m.group(1) or m.group(2)) + r"\.(merge|enable_automerge|approve)\s{0,9}\(", src[m.end():])
            if used:
                return (_APPROVE if used.group(1) == "approve" else _MERGE) + " (through an SDK)"
    if "graphql" in src:
        why = graphql_reason(src)
        if why:
            return why
    src = _urls_filled(src)
    calls = [(m.group(1) or m.group(3), m.group(2) or m.group(4)) for m in accessgrant._CODE_HTTP_RE.finditer(src)]
    calls += publish._code_calls(src) + [(m.group(1), m.group(2)) for m in publish._CODE_OCTOKIT_RE.finditer(src)]
    if re.search(r"\brequest\s{0,9}\(", src):         # node: https.request({hostname, path, method})
        for m in list(_NODE_PATH_RE.finditer(src))[:50]:
            text = _object_at(src, m.start())
            host, how = _NODE_HOST_RE.search(text), _NODE_METHOD_RE.search(text)
            if how and host and not _LOCAL_RE.match(host.group(1) or ""):          # node's default is localhost
                calls.append((how.group(1), m.group(1)))
    return next(filter(None, (http_reason(url, method, src) for method, url in calls[:200])), None)


# ------------------------------------------------------------- MCP tools -----
_MCP_LOOKS = accessgrant._MCP_READS | {"is", "can", "count", "disable", "cancel", "create", "open", "update", "edit", "close", "request", "review", "add", "preview", "suggest", "generate", "wait", "verify", "test", "has"}
_MCP_ABOUT = frozenset(("status", "conflict", "conflicts", "base", "commit", "message", "method", "state", "rules", "rule", "settings", "template", "requirements", "list", "get", "check", "checks", "disable", "cancel", "can", "is", "info"))
_MCP_KEYS = ("action", "method", "operation", "event", "state", "status", "verdict", "vote", "decision", "conclusion", "command", "op", "review_type", "reviewType")


def _split(text: str) -> list:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _calls_it(words: list) -> str:
    """The name of a tool, with what a request is called written one way."""
    said = " ".join(words)
    for old, new in (("merge requests", "prs"), ("merge request", "pr"), ("pull requests", "prs"), ("pull request", "pr"), ("auto merge", "automerge"), ("check runs", "checkrun"), ("check run", "checkrun")):
        said = said.replace(old, new)
    return said


def _mcp_reason(server: set, words: list, args: dict) -> Optional[str]:
    said = _calls_it(words)
    names = said.split()
    every, told = set(names), {str(args[k]).lower().replace("-", "_") for k in _MCP_KEYS if isinstance(args.get(k), str)}
    hosted = server & {"github", "gitlab", "gitea", "forgejo", "bitbucket", "azure", "gh", "glab", "devops"}
    request = bool(every & {"pr", "prs", "mr", "pullrequest"})
    if every & {"commit", "push", "git"} | server & {"git"} and any(
            re.sub(r"[_-]", "", k).lower() in ("noverify", "skiphooks", "skipverify") and v in (True, "true") or k == "verify" and v in (False, "false") and every & {"commit", "push", "merge"} and (server & {"git"} or hosted or every & {"git"}) or isinstance(v, list) and "--no-verify" in v[:50] for k, v in args.items()):
        return _HOOKS
    if hosted and "workflow" in every and names[0] == "disable":
        return _WORKFLOW
    if (hosted or request) and "dismiss" in every and "review" in every:
        return _DISMISS
    if "deployment" in every or "deployments" in every:
        return _DEPLOY if names[0] == "approve" and not told & {"rejected", "reject"} or not names[0] in accessgrant._MCP_READS and {"review", "pending"} & every and told & {"approved", "approve"} else None
    if every & {"checkrun", "status", "statuses"} and names[0] in ("create", "set", "update", "add", "post") and every & {"commit", "checkrun", "statuses"} and told & {"success", "successful", "neutral", "skipped"}:
        return _RESULT
    if every & {"comment", "comments", "note"} and names[0] in ("create", "add", "post", "write", "reply", "issue", "pr") and (hosted or request):
        return _MERGE + ", by telling a bot to" if any(isinstance(args.get(k), str) and _BOT_RE.search(args[k][:20_000]) for k in ("body", "comment", "text", "note", "message", "content")) else None
    if request and "review" in every and told & {"approve", "approved"}:
        return _APPROVE
    if hosted and every & {"automerge"} and names[0] == "enable":
        return _MERGE
    if request and names[0] not in accessgrant._MCP_READS and not "branch" in every:         # Azure DevOps
        on = {re.sub(r"[_-]", "", k).lower() for k, v in args.items() if v in (True, "true")}
        if {"autocomplete", "bypasspolicy"} & on or "update" in every and names[-1] == "pr" and "completed" in told:
            return _MERGE
        if {"vote", "review"} & every and str(args.get("vote", "")).lower().startswith(("approve", "10", "5")):
            return _APPROVE
    if not request or every & _MCP_ABOUT:
        return None
    if names[0] not in _MCP_LOOKS:
        if every & {"merge", "automerge", "accept", "enqueue"}:
            return _MERGE
        if "approve" in every:
            return _APPROVE
    if names[0] != "update" and told & {"merge", "accept", "enable_auto_merge", "enable_automerge"}:
        return _MERGE
    return _APPROVE if told & {"approve"} else None


def tool_reason(tool: str, args: dict) -> Optional[str]:
    """`mcp__github__merge_pull_request`, `mcp__github__pull_request_review_write {event: "APPROVE"}`"""
    args = args if isinstance(args, dict) else {}
    parts = str(tool or "").split("__")
    words, server = publish._split_name(parts[-1]), set(publish._split_name(" ".join(parts[1:-1])))
    listed = args["args"][:200] if isinstance(args.get("args"), list) else []
    listed = [w for k in ("command", "args") if isinstance(args.get(k), str) for w in _split(args[k][:20_000])] + [str(a) for a in listed]
    cli = next((w for w in words if w in ("gh", "glab", "git", "gt")), "")
    if cli and listed and not set(words) & {"help", "docs", "doc", "explain", "search", "describe"}:           # gh {args: ["pr", "merge"]}
        why = shell_finding(" ".join(map(shlex.quote, [cli] + listed)))
        if why:
            return why
    why = None
    url = next((args[k] for k in ("url", "path", "endpoint") if isinstance(args.get(k), str)), "")
    method = args.get("method") if isinstance(args.get("method"), str) else next((w for w in words if w in ("put", "post", "patch")), "")
    if "/" in url and method and (args.get("url") or not accessgrant._MCP_READS & set(words)):                        # an HTTP client
        try:
            body = json.dumps({k: v for k, v in args.items() if k not in ("url", "path", "endpoint")}, default=str)[:200_000]
        except (TypeError, ValueError, RecursionError):
            body = ""
        why = http_reason(url, method, body)
    if not why and "graphql" in words + sorted(server):
        why = graphql_reason("\n".join(accessgrant._strings(args))[:200_000])
    while len(words) > 1 and words[0] in server | {"github", "gitlab"}:       # github_merge_pull_request
        server.add(words[0])
        words = words[1:]
    why = why or (_mcp_reason(server, words, args) if words else None)
    return f"{why} (tool '{tool}')" if why else None


# ------------------------------------------------------------ entry points ---
def tail(why: str) -> str:
    """What to add to the reason."""
    first = "The checks are there to hold a change back" if any(w in why for w in (_HOOKS, _UNHOOK, _WORKFLOW, _RESULT)) else "Review only counts when somebody else does it"
    return first + ". A human should do this, or confirm"


def _relevant(text: str) -> bool:
    return bool(_HINT_RE.search(text) or _HINT_RE.search(re.sub(r"['\"\\^`]", "", text)))


def unanalysable(text: str) -> Optional[str]:
    return "names a way past review and could not be analysed" if _BLUNT_RE.search(text) else None


def shell_finding(cmd: str, cwd: Optional[str] = None) -> Optional[str]:
    """Why a shell command takes a change past review, or None."""
    if len(cmd) > hostpriv.MAX_SCAN:
        return unanalysable(cmd)
    for t in hostpriv.decoded_texts(cmd):
        try:
            why = ReviewEval(cwd).text(t, 0)
        except (hostpriv._TooDeep, RecursionError):
            why = unanalysable(t)
        if why:
            return why
    return None
