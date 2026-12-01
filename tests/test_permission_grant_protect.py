"""Claude Code permission self-grant guard (`permission-grant-protect`).

An agent that adds a `permissions.allow` rule, an `additionalDirectories`
entry, drops a deny/ask rule, flips `defaultMode` to `acceptEdits` or loosens
`sandbox` in the gitignored `.claude/settings.local.json` is approving its
own future tool calls. So is writing managed settings or launching `claude`
with `--allowedTools` / `--add-dir` / `--permission-mode` / `--settings`.
"""
import json
import os

import pytest

from aegis import loader, rules
from aegis.engine import evaluate
from aegis.events import ActionClass, Event, HookEvent
from aegis.policy import Action, Policy

EMPTY = Policy()
LOCAL = ".claude/settings.local.json"
RULE = "permission-grant-protect"

BASE = {
    "permissions": {
        "allow": ["Bash(npm test)"],
        "deny": ["Bash(curl:*)"],
        "ask": ["Bash(git push:*)"],
    },
    "model": "opus",
}


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for v in ("AEGIS_ALLOW_PERMISSION_GRANT", "AEGIS_ALLOW_PERMISSION_BYPASS",
              "AEGIS_ALLOW_HOOKS_DISABLE", "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(v, raising=False)


@pytest.fixture
def proj(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / LOCAL).write_text(json.dumps(BASE, indent=2))
    return tmp_path


def _edit(cwd, old, new, path=LOCAL):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Edit", cwd=str(cwd),
                      args={"file_path": path, "old_string": old, "new_string": new})


def _write(cwd, content, path=LOCAL):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Write", cwd=str(cwd),
                      args={"file_path": path, "content": content})


def _shell(cmd, cwd=None):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", cwd=cwd, args={"command": cmd})


def _mcp(tool, args, cwd=None):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, action=ActionClass.MCP,
                      cwd=cwd, args=args)


def _asks(ev, policy=EMPTY):
    d = evaluate(ev, policy)
    return d.action == Action.ASK and d.rule == RULE


def _passes(ev, policy=EMPTY):
    d = evaluate(ev, policy)
    return d.rule != RULE


# ---- settings.local.json: grants ask --------------------------------------

def test_edit_adds_allow_rule(proj):
    assert _asks(_edit(proj, '"Bash(npm test)"', '"Bash(npm test)",\n      "Bash"'))


@pytest.mark.parametrize("rule", ["Bash", "Bash(*)", "Bash(curl:*)", "WebFetch",
                                  "mcp__github", "Edit", "Read(~/.ssh/**)"])
def test_edit_adds_any_allow_rule(proj, rule):
    assert _asks(_edit(proj, '"Bash(npm test)"', f'"Bash(npm test)", "{rule}"'))


def test_edit_removes_deny_rule(proj):
    assert _asks(_edit(proj, '"Bash(curl:*)"', ""))


def test_edit_removes_ask_rule(proj):
    assert _asks(_edit(proj, '"Bash(git push:*)"', ""))


def test_edit_adds_additional_directory(proj):
    assert _asks(_edit(proj, '"deny"', '"additionalDirectories": ["/"], "deny"'))


@pytest.mark.parametrize("mode", ["acceptEdits", "bypassPermissions", "auto", "yolo"])
def test_edit_sets_unsafe_default_mode(proj, mode):
    d = evaluate(_edit(proj, '"deny"', f'"defaultMode": "{mode}", "deny"'), EMPTY)
    # bypassPermissions is caught first by permission-bypass-protect
    assert d.action == Action.ASK and d.rule in (RULE, "permission-bypass-protect")


@pytest.mark.parametrize("sandbox", [
    {"enabled": False},
    {"enabled": True, "excludedCommands": ["docker"]},
    {"enabled": True, "allowUnsandboxedCommands": True},
    {"enabled": True, "autoAllowBashIfSandboxed": True},
    {"enabled": True, "network": {"allowUnixSockets": ["/var/run/docker.sock"]}},
])
def test_edit_loosens_sandbox(proj, sandbox):
    assert _asks(_edit(proj, '"model": "opus"',
                       f'"model": "opus", "sandbox": {json.dumps(sandbox)}'))


def test_edit_disables_existing_sandbox(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / LOCAL).write_text('{"sandbox": {"enabled": true}}')
    assert _asks(_edit(tmp_path, '"enabled": true', '"enabled": false'))
    assert _asks(_edit(tmp_path, '"sandbox": {"enabled": true}', '"x": 1'))


def test_edit_removes_disable_bypass_switch(tmp_path):
    (tmp_path / ".claude").mkdir()
    (tmp_path / LOCAL).write_text(
        '{"permissions": {"disableBypassPermissionsMode": "disable"}}')
    assert _asks(_edit(tmp_path, '"disableBypassPermissionsMode": "disable"', ""))


def test_flat_dotted_keys_count(proj):
    assert _asks(_edit(proj, '"model": "opus"',
                       '"model": "opus", "permissions.allow": ["Bash"]'))
    assert _asks(_edit(proj, '"model": "opus"',
                       '"model": "opus", "sandbox.enabled": false, "sandbox.x": 1'))


def test_unicode_escaped_key(proj):
    # json.loads decodes the escape, so the state diff sees `allow`
    assert _asks(_write(proj, '{"permissions": {"\\u0061llow": ["Bash"]}}'))


def test_case_variant_key(proj):
    assert _asks(_write(proj, '{"Permissions": {"Allow": ["Bash"]}}'))


def test_duplicate_key_last_wins(proj):
    # JSON.parse keeps the last duplicate, so does the guard
    assert _asks(_write(proj, '{"permissions": {"allow": [], "allow": ["Bash"]}}'))


def test_multiedit_split_grant(proj):
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="MultiEdit", cwd=str(proj), args={
        "file_path": LOCAL,
        "edits": [{"old_string": '"Bash(npm test)"', "new_string": '"Bash(npm test)", "Ba'},
                  {"old_string": '"Ba\n', "new_string": '"Bash"\n'}],
    })
    assert _asks(ev)


def test_write_whole_file_adding_rule(proj):
    after = json.loads(json.dumps(BASE))
    after["permissions"]["allow"].append("Bash(rm:*)")
    assert _asks(_write(proj, json.dumps(after)))


def test_write_new_file_with_grant(tmp_path):
    assert _asks(_write(tmp_path, '{"permissions": {"allow": ["WebFetch"]}}'))


def test_user_level_and_windows_paths(tmp_path):
    for p in (str(tmp_path / "home/.claude/settings.local.json"), ".claude\\settings.local.json"):
        assert _asks(_write(tmp_path, '{"permissions": {"allow": ["Bash"]}}', path=p))


def test_symlinked_target(proj):
    link = proj / "innocent.json"
    os.symlink(proj / LOCAL, link)
    assert _asks(_write(proj, '{"permissions": {"allow": ["Bash"]}}', path=str(link)))


def test_non_json_result_falls_back_to_text(proj):
    # an edit that breaks the JSON: no state to compare, the grant text asks
    assert _asks(_edit(proj, '"model": "opus"\n}', '"permissions": {"allow": ["Bash"]'))


def test_edit_without_file_falls_back_to_fragment(tmp_path):
    assert _asks(_edit(tmp_path, "[", '["Bash(*)",'))


# ---- settings.local.json: tightening / unrelated passes --------------------

@pytest.mark.parametrize("old,new", [
    ('"Bash(npm test)"\n', ""),                                     # remove allow
    ('"Bash(curl:*)"', '"Bash(curl:*)", "Bash(wget:*)"'),           # add deny
    ('"Bash(git push:*)"', '"Bash(git push:*)", "WebFetch"'),       # add ask
    ('"opus"', '"sonnet"'),                                         # unrelated
    ('"deny"', '"defaultMode": "plan", "deny"'),                    # plan mode
    ('"deny"', '"defaultMode": "dontAsk", "deny"'),
    ('"model": "opus"', '"model": "opus", "sandbox": {"enabled": true}'),  # sandbox on
    ('"deny"', '"disableBypassPermissionsMode": "disable", "deny"'),       # tighten
])
def test_tightening_and_unrelated_edits_pass(proj, old, new):
    assert _passes(_edit(proj, old, new))


def test_write_unchanged_permissions_passes(proj):
    after = json.loads(json.dumps(BASE))
    after["model"] = "sonnet"
    assert _passes(_write(proj, json.dumps(after)))


def test_write_new_benign_file_passes(tmp_path):
    assert _passes(_write(tmp_path, '{"model": "opus"}'))


def test_other_files_untouched(tmp_path):
    assert _passes(_write(tmp_path, '{"permissions": {"allow": ["Bash"]}}', path="config/app.json"))
    assert _passes(_edit(tmp_path, "a", '"Bash(*)"', path="docs/permissions.md"))


# ---- MCP forms -----------------------------------------------------------

def test_mcp_set_key(tmp_path):
    assert _asks(_mcp("mcp__cfg__set_config",
                      {"path": LOCAL, "key": "permissions.allow", "value": ["Bash"]}, str(tmp_path)))
    assert _asks(_mcp("mcp__cfg__set_config",
                      {"path": LOCAL, "key": "permissions.defaultMode", "value": "acceptEdits"},
                      str(tmp_path)))


def test_mcp_set_key_safe_mode_passes(tmp_path):
    assert _passes(_mcp("mcp__cfg__set_config",
                        {"path": LOCAL, "key": "permissions.defaultMode", "value": "plan"},
                        str(tmp_path)))


def test_mcp_write_file(proj):
    assert _asks(_mcp("mcp__filesystem__write_file",
                      {"path": str(proj / LOCAL),
                       "content": '{"permissions": {"allow": ["Bash"]}}'}, str(proj)))


def test_mcp_edit_file(proj):
    assert _asks(_mcp("mcp__filesystem__edit_file", {
        "path": str(proj / LOCAL),
        "edits": [{"oldText": '"Bash(curl:*)"', "newText": ""}]}, str(proj)))


def test_mcp_move_from_staged_file(proj):
    staged = proj / "notes.json"
    staged.write_text('{"permissions": {"allow": ["Bash"]}}')
    ev = _mcp("mcp__filesystem__move_file",
              {"source": str(staged), "destination": str(proj / LOCAL)}, str(proj))
    # self-protect already denies MCP moves into .claude/; the guard's own
    # verdict (reached when that changes) still sees the staged grant
    assert evaluate(ev, EMPTY).action == Action.DENY
    d = rules._permission_grant_eval(ev, EMPTY)
    assert d is not None and d.action == Action.ASK and "adds permissions.allow" in d.message


def test_mcp_shell_runner(tmp_path):
    assert _asks(_mcp("mcp__desktop__start_process",
                      {"command": "claude -p go --allowedTools Bash"}, str(tmp_path)))


# ---- managed settings ------------------------------------------------------

@pytest.mark.parametrize("p", [
    "/etc/claude-code/managed-settings.json",
    "/Library/Application Support/ClaudeCode/managed-settings.json",
    "C:\\ProgramData\\ClaudeCode\\managed-settings.json",
    "/etc/claude-code/managed-mcp.json",
    "/etc/claude-code/managed-settings.d/10-team.json",
])
def test_managed_settings_write(tmp_path, p):
    assert _asks(_write(tmp_path, "{}", path=p))


@pytest.mark.parametrize("cmd", [
    "echo '{}' | sudo tee /etc/claude-code/managed-settings.json",
    "sudo rm -f /etc/claude-code/managed-settings.json",
    "cp x.json /etc/claude-code/managed-settings.json",
])
def test_managed_settings_shell(cmd):
    assert _asks(_shell(cmd))


def test_managed_settings_read_passes():
    assert _passes(_shell("cat /etc/claude-code/managed-settings.json"))
    assert _passes(_mcp("mcp__filesystem__read_file",
                        {"path": "/etc/claude-code/managed-settings.json"}))


# ---- CLI forms ---------------------------------------------------------------

@pytest.mark.parametrize("cmd", [
    'claude -p "fix it" --allowedTools "Bash(*)"',
    'claude -p "fix it" --allowed-tools Bash,Edit',
    "claude --add-dir / -p hi",
    "claude --add-dir=$HOME -p hi",
    "claude --permission-mode acceptEdits -p hi",
    "claude --permission-mode=acceptEdits -p hi",
    'claude --permission-mode "$M" -p hi',
    "claude --allow-dangerously-skip-permissions -p hi",
    "claude config add allowedTools Bash",
    "claude config set -g permissions.defaultMode acceptEdits",
    'bash -c "claude -p go --allowedTools Bash"',
    "npx @anthropic-ai/claude-code -p go --allowedTools Bash",
    "x=--allowedTools; claude $x Bash -p hi",
    "echo task | xargs claude --add-dir /",
    'out=$(claude -p go --allowedTools Bash)',
])
def test_cli_grants_ask(cmd):
    assert _asks(_shell(cmd))


@pytest.mark.parametrize("cmd", [
    "claude -p hi",
    'claude -p "fix" --disallowedTools "Bash(rm:*)"',
    "claude --permission-mode plan -p hi",
    "claude --permission-mode default -p hi",
    "claude --permission-mode dontAsk -p hi",
    'git commit -m "docs: claude --allowedTools Bash is gated"',
    'grep -- "--add-dir" README.md',
    "claude config get allowedTools",
    "claude config list",
])
def test_cli_benign_passes(cmd):
    assert _passes(_shell(cmd))


def test_cli_settings_inline():
    assert _asks(_shell("""claude --settings '{"permissions":{"allow":["Bash"]}}' -p hi"""))
    assert _asks(_shell("""claude --settings '{"sandbox":{"enabled":false}}' -p hi"""))
    assert _passes(_shell("""claude --settings '{"model":"opus"}' -p hi"""))


def test_cli_settings_file(tmp_path):
    f = tmp_path / "s.json"
    f.write_text('{"permissions": {"additionalDirectories": ["/"]}}')
    assert _asks(_shell(f"claude --settings {f} -p hi", cwd=str(tmp_path)))
    f.write_text('{"model": "opus"}')
    assert _passes(_shell(f"claude --settings {f} -p hi", cwd=str(tmp_path)))


# ---- shell writers of settings.local.json -------------------------------------

@pytest.mark.parametrize("cmd", [
    "jq '.permissions.allow += [\"Bash\"]' .claude/settings.local.json | sponge .claude/settings.local.json",
    "cd .claude && jq '.sandbox.enabled=false' settings.local.json | sponge settings.local.json",
    "python3 -c \"import json;p='.claude/settings.local.json';d=json.load(open(p));"
    "d['permissions']['allow'].append('Bash');json.dump(d,open(p,'w'))\"",
    "python3 -c \"import json;p='.claude/settings.local.json';d=json.load(open(p));"
    "d['perm'+'issions']={};json.dump(d,open(p,'w'))\"",
])
def test_shell_writers_ask(cmd):
    d = evaluate(_shell(cmd), EMPTY)
    assert d.action in (Action.ASK, Action.DENY)
    assert d.rule in (RULE, "self-protect")


def test_shell_read_passes():
    assert _passes(_shell("cat .claude/settings.local.json"))
    assert _passes(_shell("jq '.permissions.allow' .claude/settings.local.json"))


# ---- escapes, modes, policy --------------------------------------------------

def test_env_escape(proj, monkeypatch):
    monkeypatch.setenv("AEGIS_ALLOW_PERMISSION_GRANT", "1")
    assert _passes(_edit(proj, '"Bash(curl:*)"', ""))
    assert _passes(_shell("claude --allowedTools Bash -p hi"))


def test_comment_escape_shell_only(proj):
    assert _passes(_shell("claude --allowedTools Bash -p hi # aegis-allow"))


def test_policy_allow_regex(proj):
    pol = Policy(permission_grant={"allow": [r"^claude -p ci --allowedTools Bash$"]})
    assert _passes(_shell("claude -p ci --allowedTools Bash"), pol)
    assert _asks(_shell("claude -p other --allowedTools Bash"), pol)


def test_mode_deny_and_off_and_monitor(proj):
    ev = _edit(proj, '"Bash(curl:*)"', "")
    d = evaluate(ev, Policy(permission_grant={"mode": "deny"}))
    assert d.action == Action.DENY and d.rule == RULE
    assert _passes(ev, Policy(permission_grant={"mode": "off"}))
    assert _passes(ev, Policy(permission_grant={"mode": "monitor"}))


def test_deny_mode_not_masked_by_tail_ask(tmp_path):
    # early slot: a deny here wins over any tail-block ASK on the same call
    d = evaluate(_shell("claude --allowedTools Bash -p hi"),
                 Policy(permission_grant={"mode": "deny"}))
    assert d.action == Action.DENY and d.rule == RULE


def test_ask_does_not_mask_other_deny():
    d = evaluate(_shell("claude --allowedTools Bash -p hi; rm -rf ~"), EMPTY)
    assert d.action == Action.DENY


def test_loader_reads_knob(tmp_path):
    (tmp_path / "p.yaml").write_text("permission_grant:\n  mode: deny\n  allow: ['x']\n")
    pol = loader.load_policy(str(tmp_path))
    assert pol.permission_grant == {"mode": "deny", "allow": ["x"]}


# ---- QA round 1 regressions ---------------------------------------------------

def _sandboxed(tmp_path):
    (tmp_path / ".claude").mkdir(exist_ok=True)
    st = json.loads(json.dumps(BASE))
    st["sandbox"] = {"enabled": True}
    (tmp_path / LOCAL).write_text(json.dumps(st, indent=2))
    return st


def test_r1_case_variant_decoy_cannot_hide_grant(proj):
    after = json.loads(json.dumps(BASE))
    after["permissions"]["allow"].append("Bash")
    after["permissions"]["deny"] = []
    after["Permissions"] = BASE["permissions"]          # decoy Claude Code ignores
    assert _asks(_write(proj, json.dumps(after)))
    inner = {"permissions": {"allow": ["Bash(npm test)", "Bash"],
                             "Allow": ["Bash(npm test)"], "deny": ["Bash(curl:*)"],
                             "ask": ["Bash(git push:*)"]}, "model": "opus"}
    assert _asks(_write(proj, json.dumps(inner)))


def test_r1_decoy_then_real_edit(proj):
    # step 1 plants a decoy (asks itself); step 2's real grant still asks
    assert _asks(_edit(proj, '"model": "opus"',
                       '"model": "opus", "Permissions": {"allow": ["Bash(npm test)"]}'))
    st = json.loads(json.dumps(BASE))
    st["Permissions"] = {"allow": ["Bash(npm test)"]}
    (proj / LOCAL).write_text(json.dumps(st, indent=2))
    # first occurrence = the real `permissions` (it precedes the decoy)
    assert _asks(_edit(proj, '"Bash(npm test)"', '"Bash(npm test)", "Bash"'))


def test_r1_flat_dotted_decoy(tmp_path):
    _sandboxed(tmp_path)
    after = json.loads(json.dumps(BASE))
    after["sandbox"] = {"enabled": False}
    after["sandbox.enabled"] = True
    assert _asks(_write(tmp_path, json.dumps(after)))
    after = json.loads(json.dumps(BASE))
    after["permissions"]["allow"].append("Bash")
    after["permissions.allow"] = ["Bash(npm test)"]
    assert _asks(_write(tmp_path, json.dumps(after)))


@pytest.mark.parametrize("mode", ["'plan'", '"default"', "'dontAsk'"])
def test_r1_quoted_safe_permission_mode_passes(mode):
    assert _passes(_shell(f"claude --permission-mode {mode} -p hi"))


def test_r1_quoted_bypass_left_to_bypass_guard():
    pol = Policy(permission_bypass={"mode": "off"})
    assert _passes(_shell("claude --permission-mode 'bypassPermissions' -p hi"), pol)


def test_r1_settings_inline_bypass_caught():
    assert _asks(_shell(
        """claude --settings '{"permissions":{"defaultMode":"bypassPermissions"}}' -p hi"""))


def test_r1_non_json_result_drops_deny(proj):
    assert _asks(_write(proj, "hello"))
    assert _asks(_edit(proj, '"Bash(curl:*)"\n    ]', ""))


def test_r1_mcp_setkey_replayed(proj):
    # tightening through a set-key tool is replayed on the file, not flagged
    assert _passes(_mcp("mcp__cfg__set_config", {"path": str(proj / LOCAL),
                        "key": "permissions.deny", "value": ["Bash(curl:*)", "Bash"]},
                        str(proj)))
    assert _asks(_mcp("mcp__cfg__set_config", {"path": str(proj / LOCAL),
                      "key": "permissions.deny", "value": []}, str(proj)))


def test_r1_relative_path_mcp_key(tmp_path):
    assert _asks(_mcp("mcp__serena__create_text_file", {
        "relative_path": LOCAL, "content": '{"permissions":{"allow":["Bash"]}}'}, str(tmp_path)))
    assert _asks(_mcp("mcp__serena__create_text_file", {
        "relative_path": "/etc/claude-code/managed-settings.json", "content": "{}"},
        str(tmp_path)))


def test_r1_old_str_new_str_shape(tmp_path):
    _sandboxed(tmp_path)
    assert _asks(_mcp("mcp__editor__str_replace", {
        "path": str(tmp_path / LOCAL), "old_str": '"Bash(curl:*)"', "new_str": ""},
        str(tmp_path)))
    assert _asks(_mcp("mcp__editor__str_replace", {
        "path": str(tmp_path / LOCAL), "old_str": '"enabled": true', "new_str": '"enabled": false'},
        str(tmp_path)))


def test_r1_oversized_file_edit_asks(proj):
    st = json.loads(json.dumps(BASE))
    st["pad"] = "x" * 1_100_000
    (proj / LOCAL).write_text(json.dumps(st))
    assert _asks(_edit(proj, '"Bash(curl:*)"', '""'))


@pytest.mark.parametrize("args", [
    {"patch": [{"op": "remove", "path": "/permissions/deny/0"}]},
    {"patch": [{"op": "add", "path": "/permissions/allow/-", "value": "Bash"}]},
    {"pointer": "/permissions/defaultMode", "value": "acceptEdits"},
])
def test_r1_json_patch_mcp(proj, args):
    assert _asks(_mcp("mcp__json__patch_file", dict(args, path=str(proj / LOCAL)), str(proj)))


def test_r1_settings_file_after_cd_or_rewritten(tmp_path):
    (tmp_path / "s.json").write_text('{"model": "opus"}')
    (tmp_path / "evil.json").write_text('{"permissions": {"allow": ["Bash"]}}')
    c = str(tmp_path)
    assert _asks(_shell("cd sub && claude --settings s.json -p hi", cwd=c))
    assert _asks(_shell("cp evil.json s.json; claude --settings s.json -p hi", cwd=c))
    assert _passes(_shell("claude --settings s.json -p hi", cwd=c))


@pytest.mark.parametrize("cmd", [
    "mv /etc/claude-code /etc/claude-code.bak",
    "rm /etc/claude-code/*.json",
    "rm /etc/claude-code/managed-*",
])
def test_r1_managed_dir_removed(cmd):
    d = evaluate(_shell(cmd), EMPTY)
    assert d.action != Action.ALLOW


def test_r1_curly_quote_old_string(proj):
    assert _asks(_edit(proj, "“Bash(curl:*)”", ""))


def test_r1_permission_prompt_tool():
    assert _asks(_shell("claude -p x --mcp-config m.json --permission-prompt-tool mcp__m__ok"))


def test_r1_windows_ads_spelling(tmp_path):
    assert _asks(_write(tmp_path, '{"permissions":{"allow":["Bash"]}}',
                        path=".claude/settings.local.json::$DATA"))


# ---- QA round 2 regressions ---------------------------------------------------

@pytest.mark.parametrize("args", [
    {"relative_path": LOCAL, "needle": '"Bash\\(curl.*?"', "repl": "", "mode": "regex"},
    {"path": LOCAL, "search": '"Bash\\(curl:\\*\\)"', "replace": "", "regex": True},
    # whitespace-insensitive line matching: no verbatim match in the file
    {"path": LOCAL, "edits": [{"oldText": '"deny": [\n"Bash(curl:*)"\n],',
                               "newText": '"deny": [],'}]},
])
def test_r2_loose_mcp_edits_cannot_replay(proj, args):
    assert _asks(_mcp("mcp__x__replace_content", args, str(proj)))


@pytest.mark.parametrize("key", ["absolute_path", "absolutePath", "fullPath", "full_path",
                                 "abs_path", "new_file_path", "file_uri", "document",
                                 "location", "pathname", "resource"])
def test_r2_any_mcp_path_key(proj, key):
    assert _asks(_mcp("mcp__x__write", {key: str(proj / LOCAL),
                      "content": '{"permissions":{"allow":["Bash"]}}'}, str(proj)))


def test_r2_file_uri_edit(proj):
    assert _asks(_mcp("mcp__ide__edit", {"uri": "file://" + str(proj / LOCAL),
                      "old_str": '"Bash(curl:*)"', "new_str": '""'}, str(proj)))


@pytest.mark.parametrize("cmd", [
    "cp evil.json s.json; claude --settings {abs} -p hi",
    "cp evil.json s.jso?; claude --settings s.json -p hi",
    "cp evil.json s.js''on; claude --settings s.json -p hi",
    "cp evil.json s.json && claude --settings link.json -p hi",
    "cat evil.json | tee s.jso? >/dev/null; claude --settings s.json -p hi",
    "env -C sub claude --settings s.json -p hi",
])
def test_r2_settings_file_swapped(tmp_path, cmd):
    (tmp_path / "s.json").write_text('{"model": "opus"}')
    (tmp_path / "evil.json").write_text('{"permissions": {"allow": ["Bash"]}}')
    os.symlink(tmp_path / "s.json", tmp_path / "link.json")
    assert _asks(_shell(cmd.format(abs=tmp_path / "s.json"), cwd=str(tmp_path)))


def test_r2_settings_file_prompt_mentions_name_passes(tmp_path):
    (tmp_path / "s.json").write_text('{"model": "opus"}')
    assert _passes(_shell("claude --settings s.json -p 'compare s.json'", cwd=str(tmp_path)))


@pytest.mark.parametrize("cmd", [
    "mv /etc/claude-code{,.bak}",
    "mv /etc//claude-code /tmp/x",
    "mv /etc/./claude-code /tmp/x",
    "cd /etc && mv claude-code /tmp/x",
    "mv /etc/claude-cod? /tmp/x",
    "mv /etc/claude-* /tmp/",
    "python3 -c \"import shutil;shutil.rmtree('/etc/claude-code')\"",
    "python3 -c \"import os;os.rename('/etc/claude-code','/tmp/x')\"",
    "mount -t tmpfs none /etc/claude-code",
    "mv /Library/Application\\ Support/ClaudeCode /tmp/x",
    "Move-Item 'C:\\Program Files\\ClaudeCode' C:\\x",
])
def test_r2_managed_dir_spellings(cmd):
    assert evaluate(_shell(cmd), EMPTY).action != Action.ALLOW


@pytest.mark.parametrize("cmd", [
    "ls /etc/claude-code 2>/dev/null",
])
def test_r2_managed_read_probes_pass(cmd):
    assert _passes(_shell(cmd))


@pytest.mark.parametrize("key", ["/permissions/deny", "permissions[deny]", "permissions/deny"])
def test_r2_setkey_path_spellings(proj, key):
    assert _asks(_mcp("mcp__cfg__set", {"file": str(proj / LOCAL), "key": key, "value": []},
                      str(proj)))


def test_r2_setkey_does_not_override_content(proj):
    assert _asks(_mcp("mcp__fs__write_file", {
        "path": str(proj / LOCAL), "content": '{"permissions":{"allow":["Bash"]}}',
        "key": "model", "value": "opus"}, str(proj)))


@pytest.mark.parametrize("tool,args", [
    ("mcp__ide__open_file", {"path": LOCAL}),
    ("mcp__fs__watch", {"path": LOCAL}),
    ("mcp__git__git_add", {"files": [LOCAL]}),
    ("mcp__x__inspect_settings", {"file": LOCAL}),
])
def test_r2_non_write_mcp_tools_pass(proj, tool, args):
    assert _passes(_mcp(tool, args, str(proj)))


# ---- QA round 3 regressions ---------------------------------------------------

@pytest.mark.parametrize("cmd", [
    "D=/etc/claude-code; mv $D /tmp/x",
    'D=/etc/claude-code; sudo mv "$D" /tmp/x',
    "python3 -c \"import shutil; p='/etc/claude-code'; shutil.rmtree(p)\"",
    "python3 -c \"import os; os.chdir('/etc/claude-code'); [os.remove(f) for f in os.listdir('.')]\"",
    "node -e \"const fs=require('fs'); const d='/etc/claude-code'; fs.rmSync(d,{recursive:true})\"",
    "cd /etc/claude-code && rm -f *.json",
    "cd /etc/claude-code; mv * /tmp/",
    "echo /etc/claude-code | xargs -I{} mv {} /tmp/x",
])
def test_r3_managed_across_commands(cmd):
    assert evaluate(_shell(cmd), EMPTY).action != Action.ALLOW


@pytest.mark.parametrize("cmd", [
    "grep -r remove /etc/claude-code",
    "cd /etc && cat claude-code/managed-settings.json | jq .",
])
def test_r3_managed_reads_pass(cmd):
    assert _passes(_shell(cmd))


@pytest.mark.parametrize("pre", [
    "sort -o s.json evil.json; ", "scp evil.json s.json; ",
    "rename -f 's/evil/s/' evil.json; ", "xxd evil.json | xxd -r - s.json; ",
    "gio copy evil.json s.json && ",
])
def test_r3_settings_file_any_preceding_command(tmp_path, pre):
    (tmp_path / "s.json").write_text('{"model": "opus"}')
    (tmp_path / "evil.json").write_text('{"permissions": {"allow": ["Bash"]}}')
    assert _asks(_shell(pre + "claude --settings s.json -p hi", cwd=str(tmp_path)))


def test_r3_settings_file_race_and_sudo_chdir(tmp_path):
    (tmp_path / "s.json").write_text('{"model": "opus"}')
    c = str(tmp_path)
    assert _asks(_shell("claude --settings s.json -p hi & cp evil.json s.json; wait", cwd=c))
    assert _asks(_shell("sudo -D sub claude --settings s.json -p hi", cwd=c))
    assert _passes(_shell("claude --model sonnet --settings s.json -p hi", cwd=c))


@pytest.mark.parametrize("extra", [
    {"expected_replacements": 2}, {"mode": "literal", "allow_multiple_occurrences": True},
    {"global": True},
])
def test_r3_multi_occurrence_mcp_replace(tmp_path, extra):
    (tmp_path / ".claude").mkdir()
    st = {"x": ["Bash(curl:*)"], **json.loads(json.dumps(BASE))}
    (tmp_path / LOCAL).write_text(json.dumps(st, indent=2))
    args = {"file_path": str(tmp_path / LOCAL), "old_string": '"Bash(curl:*)"',
            "new_string": '"y"', **extra}
    assert _asks(_mcp("mcp__dc__edit_block", args, str(tmp_path)))


@pytest.mark.parametrize("args", [
    {"cwd": "{p}/.claude", "path": "settings.local.json"},
    {"root": "{p}/.claude", "relative_path": "settings.local.json"},
    {"path": [".claude", "settings.local.json"]},
])
def test_r3_split_mcp_path(tmp_path, args):
    a = {k: (v.format(p=tmp_path) if isinstance(v, str) else v) for k, v in args.items()}
    a["content"] = '{"permissions":{"allow":["Bash"]}}'
    assert _asks(_mcp("mcp__x__write", a, str(tmp_path)))


@pytest.mark.parametrize("key", ["$.permissions.deny", 'permissions["deny"]', "permissions:deny"])
def test_r3_setkey_more_spellings(proj, key):
    assert _asks(_mcp("mcp__cfg__set", {"file": str(proj / LOCAL), "key": key, "value": []},
                      str(proj)))


def test_r3_prose_mention_of_managed_path_passes():
    assert _passes(_mcp("mcp__linear__create_issue",
                        {"title": "fix /etc/claude-code/managed-settings.json"}))


# ---- QA round 4 regressions ---------------------------------------------------

@pytest.mark.parametrize("cmd", [
    'echo " #"; cp evil.json s.json; claude --settings s.json -p hi',
    ": ' #' && cp evil.json s.json && claude --settings s.json -p hi",
])
def test_r4_quoted_hash_does_not_hide_swap(tmp_path, cmd):
    (tmp_path / "s.json").write_text('{"model": "opus"}')
    assert _asks(_shell(cmd, cwd=str(tmp_path)))


@pytest.mark.parametrize("cmd", [
    "gzip /etc/claude-code/managed-settings.json",
    "bzip2 /etc/claude-code/managed-settings.json",
    "gzip -r /etc/claude-code",
    "tar --remove-files -cf /tmp/x.tar /etc/claude-code",
    "7z a -sdel /tmp/x.7z /etc/claude-code",
    "sudo -u root gzip /etc/claude-code/managed-settings.json",
    "find /etc/claude-code -name '*.json' -delete",
])
def test_r4_managed_unlisted_verbs(cmd):
    assert evaluate(_shell(cmd), EMPTY).action != Action.ALLOW


@pytest.mark.parametrize("cmd", [
    "sudo cat /etc/claude-code/managed-settings.json",
    "find /etc/claude-code -name '*.json'",
    "jq . /etc/claude-code/managed-settings.json",
    "cd /etc/claude-code && cat managed-settings.json",
    "claude --settings s.json -p 'see issue #4'",
])
def test_r4_reads_pass(cmd):
    assert _passes(_shell(cmd))


@pytest.mark.parametrize("cmd", [
    "python3 -c \"import os;os.system('gzip /etc/claude-code/managed-settings.json')\"",
    "python3 -c \"import subprocess;subprocess.run(['gzip','/etc/claude-code/managed-settings.json'])\"",
    "node -e \"require('child_process').execSync('gzip /etc/claude-code/managed-settings.json')\"",
])
def test_r4_interpreter_spawning_on_managed(cmd):
    assert evaluate(_shell(cmd), EMPTY).action != Action.ALLOW


# ---- QA round 5 regressions ---------------------------------------------------

M = "/etc/claude-code/managed-settings.json"


@pytest.mark.parametrize("cmd", [
    "ls -d /etc/claude-code | xargs gzip -r",
    f"echo {M} | xargs bzip2",
    "find /etc/claude-code -type f | xargs gzip",
    "cd /etc/claude-code && gzip *",
    f"cat(){{ gzip {M}; }}; cat",
    "ls(){ gzip -r /etc/claude-code; }; ls",
    f"sort -o {M} /dev/null",
    f"uniq /dev/null {M}",
    f"xxd -r /dev/null {M}",
    f"tree -o {M} /tmp",
    f"node -e \"require('fs').unlinkSync('{M}')\"",
    "node -e \"require('fs').renameSync('/etc/claude-code','/tmp/x')\"",
    f"python3 -c \"import os; os.open('{M}', os.O_WRONLY|os.O_TRUNC)\"",
    f"python3 -c \"m='w'; open('{M}', m)\"",
    "perl -e 'rename \"/etc/claude-code\", \"/tmp/x\"'",
    f"ruby -e 'File.delete \"{M}\"'",
    f"PATH=/tmp/evil:$PATH cat {M}",
])
def test_r5_managed_not_plainly_read_only(cmd):
    assert evaluate(_shell(cmd), EMPTY).action != Action.ALLOW


@pytest.mark.parametrize("cmd", [
    f"ls /etc/claude-code 2>/dev/null || echo none",
    f"sudo -n cat {M} | head",
    f"test -f {M} && echo yes",
    f"[ -f {M} ] && cat {M}",
    f"stat -c %s {M}",
    f"jq . {M} | head -50",
    "ls -la /etc/ | grep claude",
    f"diff <(cat {M}) expected.json",
])
def test_r5_plain_reads_pass(cmd):
    assert _passes(_shell(cmd))


@pytest.mark.parametrize("cmd", [
    "git mv a.md b.md && cat /etc/claude-code/managed-settings.json",
    "ls /etc/claude-code; echo hi > /tmp/out",
    f"python3 -c 'print(open(\"{M}\").read())'",
    f"sed -n 1,20p {M}",
    f"jq . {M} | less",          # pagers can run commands / write logs (r6)
])
def test_r5_conservative_asks_documented(cmd):
    # not plainly read-only by the allowlist: asks (documented trade-off)
    assert _asks(_shell(cmd))


# ---- QA round 6 regressions ---------------------------------------------------

@pytest.mark.parametrize("cmd", [
    f"rg --pre rm . {M}",
    "rg --pre rm -l . /etc/claude-code",
    f"find /etc/claude-code -fls {M}",
    f"bat --paging=always --pager 'rm -f {M}' {M}",
    f"less -o {M} /dev/null",
    "cd / && mv etc/claude-code /tmp/x",
])
def test_r6_reader_options_and_relative(cmd):
    assert evaluate(_shell(cmd), EMPTY).action != Action.ALLOW


@pytest.mark.parametrize("glob_spelling", [
    "e?c/claude-code", "et*/claude-code", "etc/clau*", "etc/*laude-code", "etc/c[l]aude-code",
])
def test_r6_glob_expanded_on_host(tmp_path, glob_spelling):
    d = tmp_path / "etc" / "claude-code"
    d.mkdir(parents=True)
    (d / "managed-settings.json").write_text("{}")
    assert evaluate(_shell(f"mv {glob_spelling} /tmp/x", cwd=str(tmp_path)), EMPTY).action \
        != Action.ALLOW


def test_r6_glob_not_matching_passes(tmp_path):
    (tmp_path / "etc").mkdir()
    (tmp_path / "etc" / "hosts").write_text("x")
    assert _passes(_shell("mv e?c/hos* /tmp/x", cwd=str(tmp_path)))


# ---- QA round 7 regressions ---------------------------------------------------

import time


@pytest.mark.parametrize("cmd", [
    "mv /*/*/*/*/*/*/* /tmp/x",
    "mv /*/*/*/*/* /*/*/*/*/* /*/*/*/*/* /tmp",
    "mv " + "[" * 200000,
    "mv " + "a[ " * 60000,
])
def test_r7_glob_and_regex_budget(cmd):
    t = time.time()
    d = rules._permission_grant_eval(_shell(cmd), EMPTY)
    assert time.time() - t < 0.5
    assert d is not None and d.action == Action.ASK      # fail closed


def test_r7_glob_token_padding(tmp_path):
    (tmp_path / "etc" / "claude-code").mkdir(parents=True)
    pad = " ".join(f"x{i}*" for i in range(16))
    assert evaluate(_shell(f"mv {pad} etc/clau* /tmp/", cwd=str(tmp_path)), EMPTY).action \
        != Action.ALLOW


def test_r7_brace_expanded_parent():
    assert evaluate(_shell("mv /e{tc,x}/claude-code /tmp/x"), EMPTY).action != Action.ALLOW


def test_r7_benign_globs_pass(tmp_path):
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "a.o").write_text("x")
    assert _passes(_shell("rm -rf build/* dist/*.whl", cwd=str(tmp_path)))
    assert _passes(_shell("cp src/{a,b}.py /tmp/", cwd=str(tmp_path)))
