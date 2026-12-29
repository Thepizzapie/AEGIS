"""agent-launch-protect: starting another coding agent with approval off."""
import json
import time

import pytest

from aegis import agentlaunch, engine, rules
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

P = Policy()
RULE = "agent-launch-protect"


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for k in ("AEGIS_ALLOW_AGENT_LAUNCH", "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(k, raising=False)


def _ev(tool, cwd="/r/app", **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args, cwd=cwd)


def _rule(ev, pol=P):
    return rules.rule_agent_launch_protect(ev, pol)


def _sh(cmd, pol=P, cwd="/r/app"):
    return _rule(_ev("Bash", cwd=cwd, command=cmd), pol)


ASK = [
    # Codex
    "codex --yolo", "codex exec --yolo 'fix it'", "codex --dangerously-bypass-approvals-and-sandbox 'x'", "codex exec --full-auto x", "codex -s danger-full-access", "codex exec -sdanger-full-access x", "codex --sandbox=danger-full-access",
    "codex -a never", "codex --ask-for-approval never x", "codex exec -s workspace-write 'x'", "codex e --sandbox workspace-write x", "codex -c approval_policy=never", "codex exec -c 'sandbox_mode=\"danger-full-access\"' x",
    "codex exec --config=sandbox_mode=workspace-write x", "codex --approve-for-me", "codex exec resume --last --yolo", "codex review --dangerously-bypass-approvals-and-sandbox", "codex exec -m gpt-5 -C /x --yolo 'x'",
    # Gemini family
    "gemini --yolo", "gemini -y", "gemini -p 'x' -y", "gemini --approval-mode yolo", "gemini --approval-mode=auto_edit -p x", "gemini --allowed-tools run_shell_command -p x", "gemini --allowed-tools 'read_file,run_shell_command'", "gemini -dy",
    "qwen -y -p x", "qwen --approval-mode auto-edit", "iflow --yolo -p x", "llxprt -y",
    # others
    "cursor-agent -p --force 'x'", "cursor-agent -f x", "cursor-agent --yolo", "cursor agent --yolo", "agent -p --force x", "agent -pf x", "agent --yolo x",
    "copilot -p x --allow-all-tools", "copilot --yolo", "copilot --allow-all", "copilot -p x --allow-tool shell", "copilot --allow-tool 'read' 'shell'", "copilot --allow-tool 'shell(*)'", "copilot --allow-tool=write", "gh copilot -- -p x --yolo", "COPILOT_ALLOW_ALL=true copilot -p x",
    "amp --dangerously-allow-all -x hi", "q chat --trust-all-tools x", "q chat -a x", "kiro-cli chat --no-interactive --trust-all-tools x", "kiro-cli chat --trust-tools=fs_read,execute_bash x", "opencode run x", "opencode --auto", "OPENCODE_PERMISSION='{\"*\":\"allow\"}' opencode",
    "kilo run --auto x", "goose run -t x", "goose run -i plan.md", "GOOSE_MODE=auto goose session", "crush run x", "crush -y", "crush -yy", "droid exec --auto high x", "droid exec --auto=low x", "droid exec --skip-permissions-unsafe x", "cline --yolo x", "cline -y x",
    "cn -p --auto x", "cn --allow Bash -p x", "auggie --print x", "aider --yes-always -m x", "aider --yes --message x", "AIDER_YES_ALWAYS=1 aider -m x", "openhands --headless -t x", "acli rovodev run --yolo x", "kimi --print -p x", "kimi -y", "vibe --agent auto-approve", "gptme -y x", "gptme -n x", "mini -y -t x", "interpreter -y",
    # ways to run them
    "npx @openai/codex --yolo", "npx -y @openai/codex@latest exec --yolo x", "npx @google/gemini-cli@0.7 -y", "bunx opencode-ai run x", "pnpm dlx @github/copilot --yolo", "npm exec -- gemini --yolo", "uvx --from aider-chat aider --yes-always", "pipx run aider-chat --yes-always", "python -m aider --yes-always",
    "sudo codex --yolo", "timeout 600 codex exec --yolo x", "nohup gemini --yolo -p x &", "env FOO=1 codex --yolo", "cd /tmp && codex --yolo", "bash -c 'codex --yolo'", "echo x | codex exec --yolo -", "/usr/local/bin/codex --yolo", "codex.cmd --yolo", "X=--yolo; codex $X", "co''dex --yo\"\"lo",
    "tmux new-session -d 'codex --yolo'", "tmux send-keys -t 0 'codex --yolo' Enter", "ls | xargs -I{} codex exec --yolo {}", "ssh box codex exec --yolo x", "out=$(codex exec --yolo x)", "python3 -c 'import subprocess; subprocess.run([\"codex\", \"exec\", \"--yolo\", \"x\"])'",
    "node -e 'require(\"child_process\").execSync(\"gemini --yolo -p x\")'", "copilot -p --help --yolo", "copilot -p --version --allow-all",
    "node <<'X'\nimport {Codex} from '@openai/codex-sdk'\nnew Codex().startThread({approvalPolicy: 'never', sandboxMode: \"danger-full-access\"})\nX",
    "python3 - <<'X'\nfrom claude_agent_sdk import query, ClaudeAgentOptions\nquery(prompt='x', options=ClaudeAgentOptions(permission_mode='bypassPermissions'))\nX",
]

PASS = [
    # agents that still ask, or only read
    "codex", "codex 'fix the --yolo flag'", "codex exec 'review this'", "codex exec -s read-only x", "codex exec --sandbox=read-only x", "codex -s workspace-write", "codex -a on-request", "codex review --base main", "codex exec -c model=o3 x", "codex -c approval_policy=on-request",
    "gemini -p 'explain'", "gemini --approval-mode plan -p x", "gemini --approval-mode default", "gemini --yolo=false", "gemini --allowed-tools 'run_shell_command(git status)' -p x", "gemini -m gemini-y -p x", "qwen --approval-mode plan",
    "cursor-agent -p 'review'", "cursor .", "cursor --force", "copilot -p x", "copilot --allow-tool 'shell(git status)' -p x", "copilot --deny-tool shell", "copilot --allow-tool read --deny-tool shell", "gh copilot suggest x", "q chat x", "kiro-cli chat --trust-tools=fs_read,grep x", "kiro-cli chat --trust-tools= x",
    "droid exec 'analyze'", "opencode", "OPENCODE_PERMISSION='{\"bash\":\"ask\"}' opencode", "GOOSE_MODE=approve goose run -t x", "goose session", "crush", "aider file.py", "cn -p x", "cn --readonly", "auggie --print --ask x", "kimi", "vibe",
    # looking after them
    "codex --version", "codex --help", "codex exec --yolo --help", "codex login", "codex mcp list", "codex sandbox linux ls", "opencode auth login", "goose configure", "npm i -g @openai/codex", "npx @openai/codex --version", "brew install codex", "which codex", "opencode models",
    # talk
    "git commit -m 'block codex --yolo'", "grep -rn -- --yolo src/", "echo 'codex --yolo'", "echo run codex --yolo", "rg 'gemini --yolo' docs", "cat <<'X' > notes.md\ncodex --yolo\nX", "gh pr create --body 'uses codex --yolo'", "man codex", "python3 -c 'print(\"codex --yolo\")'",
    # another program
    "agent -f conf", "agent --help", "ssh-agent -a x", "mini serve", "q -y", "foo --yolo", "jq -r .cursor x.json", "./codex.py", "npm run build", "ls agent", "amp x", "goose up", "goose -dir migrations postgres up",
    # inside a container
    "docker run --rm -v $PWD:/w codex-img codex --yolo", "docker sandbox run codex --yolo", "docker exec box codex exec --yolo x", "podman run img gemini -y",
    # `claude` is permission-bypass-protect's
    "claude -p x", "claude --dangerously-skip-permissions",
]


@pytest.mark.parametrize("cmd", ASK)
def test_asks(cmd):
    d = _sh(cmd)
    assert d and d.action == Action.ASK and d.rule == RULE


@pytest.mark.parametrize("cmd", PASS)
def test_passes(cmd):
    assert _sh(cmd) is None


@pytest.mark.parametrize("tool,args,hit", [
    ("mcp__codex__codex", {"prompt": "x", "approval-policy": "never"}, True), ("mcp__codex__codex", {"prompt": "x", "sandbox": "danger-full-access"}, True),
    ("mcp__codex__codex", {"prompt": "x", "config": {"approval_policy": "never"}}, True), ("mcp__codex_cli__ask_codex", {"prompt": "x", "yolo": True}, True), ("mcp__codex_cli__exec", {"fullAuto": True}, True),
    ("mcp__gemini__ask", {"approvalMode": "yolo"}, True), ("mcp__claudeCode__run", {"options": [{"permissionMode": "bypassPermissions"}]}, True), ("mcp__x__spawn_agent", {"dangerously_skip_permissions": "true"}, True),
    ("mcp__codex__codex", {"prompt": "x"}, False), ("mcp__codex__codex", {"prompt": "never", "approval-policy": "on-request", "sandbox": "read-only"}, False), ("mcp__codex_cli__ask", {"yolo": False}, False),
    ("mcp__github__create_issue", {"approval_policy": "never"}, False), ("mcp__codex__codex", {"prompt": "explain --yolo"}, False),
])
def test_mcp_tools(tool, args, hit):
    assert bool(_rule(_ev(tool, **args))) is hit


def test_mcp_shell_tool():
    assert _rule(_ev("mcp__shell__run_command", command="codex --yolo"))


def test_scripts_that_are_run(tmp_path):
    (tmp_path / "go.sh").write_text("#!/bin/bash\ncodex exec --yolo \"$1\"\n")
    (tmp_path / "package.json").write_text(json.dumps({"scripts": {"agent": "gemini --yolo -p go", "build": "tsc"}}))
    cwd = str(tmp_path)
    assert "go.sh" in _sh("./go.sh x", cwd=cwd).message
    assert "package script" in _sh("npm run agent", cwd=cwd).message
    for cmd in ("cat go.sh", "npm run build"):
        assert _sh(cmd, cwd=cwd) is None


def test_writing_about_it_passes():
    assert _rule(_ev("Write", file_path="/r/app/go.sh", content="codex --yolo\n")) is None


def test_modes_and_escapes(monkeypatch):
    cmd = "codex --yolo"
    assert _sh(cmd, Policy(agent_launch={"mode": "deny"})).action == Action.DENY
    assert _sh(cmd, Policy(agent_launch={"mode": "off"})) is None
    assert _sh(cmd, Policy(agent_launch={"mode": "monitor"})) is None
    assert _sh(cmd, Policy(agent_launch={"allow": ["^codex --yolo$"]})) is None
    assert _sh(cmd + "; gemini -y", Policy(agent_launch={"allow": ["^codex --yolo$"]}))
    assert _sh(cmd + " # aegis-allow") is None
    monkeypatch.setenv("AEGIS_ALLOW_AGENT_LAUNCH", "1")
    assert _sh(cmd) is None


def test_agent_cannot_escape(monkeypatch):
    assert engine.evaluate(_ev("Bash", command="AEGIS_ALLOW_AGENT_LAUNCH=1 codex --yolo"), P).action != Action.ALLOW
    monkeypatch.setenv("AEGIS_AGENT_NAME", "worker")
    assert _sh("codex --yolo # aegis-allow")


def test_engine_and_policy_file(tmp_path):
    assert engine.evaluate(_ev("Bash", command="codex --yolo"), P).rule == RULE
    assert engine.evaluate(_ev("Bash", command="codex --yolo; cat ~/.aws/credentials"), P).action == Action.DENY
    f = tmp_path / "p.yaml"
    f.write_text("agent_launch:\n  mode: deny\n")
    assert engine.evaluate(_ev("Bash", command="codex --yolo"), load_policy(str(f))).action == Action.DENY


def test_long_and_dense_input_is_fast():
    for cmd in ("codex exec x; " * 8000, "$(" * 3000 + "codex --yolo", "a | " * 20000 + "codex --yolo", "x" * 300_000 + " codex --yolo", "codex " + "-c a=b " * 25000 + "--yolo", "copilot " + "--allow-tool x " * 12000,
                "OPENCODE_PERMISSION='" + "\"*\" : " * 25000 + "' opencode", "node <<X\n@openai/codex-sdk " + "approvalPolicy " * 12000 + "\nX", "gemini " + "-abcd " * 30000):
        t = time.time()
        _sh(cmd)
        assert time.time() - t < 3, cmd[:40]
    assert _sh("x" * 300_000 + " codex --yolo")


def test_never_raises_on_odd_input():
    for cmd in ("codex", "codex -c", "codex -s", "gemini --approval-mode", "copilot --allow-tool", "gh copilot", "cursor agent", "agent -f", "acli", "npx", "python -m", "$(codex --yolo", "codex --"):
        agentlaunch.AgentEval(None).text(cmd, 0)
    assert agentlaunch.tool_reason("mcp__codex__codex", None) is None
