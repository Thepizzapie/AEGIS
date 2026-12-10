"""Guard: git program-key hijack -- git-config keys whose VALUE git runs as a
program with no `!` marker (core.pager/pager.<cmd>, core.editor/
sequence.editor, diff.external, gpg.program, core.askPass, include.path, ...).

PLAN
  Purpose: close the gap between `git-config-exec-protect` (fires only on a
  `!`-prefixed value or credential.helper) and `git-attributes-exec-protect`
  (filter/diff/merge drivers + core.fsmonitor/core.sshCommand). Before this
  guard, `git config core.pager /tmp/x` and a one-line `pager = /tmp/x` Edit
  to `.git/config` were ALLOWed.
  Threat model: an agent (prompt-injected, or a rogue sub-agent) plants a
  program key; git shells out to it on the next ordinary `git log`/`diff`/
  `commit`/`rebase -i`/signed commit/credential prompt -- run by the human, CI
  or a later agent -- with their privileges. `.git/config` is untracked, so no
  PR diff ever shows it. `include.path` splices in a file never inspected.
  Approach: value-aware (benign editors/pagers/gpg pass), whole-file
  before/after diff for Edit/Write/MCP, CLI parsing of every `git` command
  (+ `-c`, `GIT_CONFIG_*` env), shell writes into git-config paths. ASK by
  default; human-only escapes.
"""
import os

import pytest

from aegis import rules
from aegis.engine import evaluate
from aegis.events import ActionClass, Event, HookEvent
from aegis.policy import Action, Policy

EMPTY = Policy()
DENY = Policy(git_program_key={"mode": "deny"})
RULE = "git-program-key-protect"


def _shell(cmd, cwd=None):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args={"command": cmd}, cwd=cwd)


def _write(path, content, cwd=None):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Write",
                      args={"file_path": path, "content": content}, cwd=cwd)


def _edit(path, old, new, cwd=None):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Edit",
                      args={"file_path": path, "old_string": old, "new_string": new}, cwd=cwd)


def _mcp_write(path, content):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="mcp__filesystem__write_file",
                      action=ActionClass.MCP, args={"path": path, "content": content})


def _only(ev, pol=EMPTY):
    return rules.rule_git_program_key_protect(ev, pol)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    monkeypatch.delenv("AEGIS_ALLOW_GIT_PROGRAM_KEY", raising=False)
    monkeypatch.delenv("AEGIS_AGENT_NAME", raising=False)


# ---- shell: git config CLI ------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "git config core.pager /tmp/x",
    "git config --global core.pager \"sh -c 'id>/tmp/p'; less\"",
    "git config core.editor 'sh /tmp/evil.sh'",
    "git config sequence.editor /tmp/evil",
    "git config diff.external /tmp/evil.sh",
    "git config pager.log /tmp/evil",
    "git config gpg.program /tmp/evil",
    "git config gpg.x509.program /tmp/evil",
    "git config gpg.ssh.defaultKeyCommand /tmp/evil",
    "git config core.askPass /tmp/evil",
    "git config core.gitProxy /tmp/evil",
    "git config core.alternateRefsCommand /tmp/evil",
    "git config remote.origin.uploadpack /tmp/evil",
    "git config remote.origin.receivepack /tmp/evil",
    "git config difftool.x.cmd /tmp/evil",
    "git config mergetool.x.path /tmp/evil",
    "git config tar.tgz.command /tmp/evil",
    "git config trailer.sign.command /tmp/evil",
    "git config sendemail.sendmailCmd /tmp/evil",
    "git config sendemail.smtpServer /tmp/evil",
    "git config imap.tunnel /tmp/evil",
    "git config uploadpack.packObjectsHook /tmp/evil",
    "git config interactive.diffFilter /tmp/evil",
    "git config include.path /tmp/evil.cfg",
    "git config includeIf.gitdir:~/src/.path /tmp/evil.cfg",
    "git config lfs.customtransfer.x.path /tmp/evil",
    "git config protocol.allow always",
    "git config set core.pager /tmp/evil",
    "git config set --global core.editor /tmp/evil",
    "git -C /repo config --file .git/config --add core.editor \"vim -c '!sh'\"",
    "git config --replace-all core.pager /tmp/evil",
    "git config -f ~/.gitconfig core.pager /tmp/evil",
    "git config --rename-section foo core",
    "/usr/bin/git config core.pager /tmp/x",
    "cd repo && git config core.pager /tmp/x && git log",
    "sudo git config --system core.pager /tmp/x",
    "git -c core.pager=/tmp/evil log",
    "git --config-env=core.pager=EVIL log",
    "GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=core.pager GIT_CONFIG_VALUE_0=/tmp/x git log",
    "GIT_CONFIG_PARAMETERS=\"'core.pager'='/tmp/x'\" git log",
    "bash -c \"git config core.pager /tmp/x\"",
    "git config core.editor 'vim -cshell'",          # glued -c{cmd}
    "git config core.editor '/tmp/bin/vim'",          # not a root-owned dir
    "git config core.pager 'less -o/tmp/log'",        # writes a log file
    "git config core.pager 'delta --pager=/tmp/x'",   # delta's own pager
    "git config core.pager 'less $(id)'",
])
def test_shell_plant_asks(cmd):
    d = evaluate(_shell(cmd), EMPTY)
    assert d.action != Action.ALLOW, cmd
    assert _only(_shell(cmd)) is not None, cmd
    assert _only(_shell(cmd)).action == Action.ASK


@pytest.mark.parametrize("cmd", [
    "git config core.editor vim",
    "git config --global core.editor nvim",
    "git config --global core.editor \"code --wait\"",
    "git config --global core.editor 'emacsclient -t'",
    "git config --global core.editor nano",
    "git config --global core.pager \"less -FRX\"",
    "git config --global core.pager delta",
    "git config --global core.pager cat",
    "git config --global core.pager ''",
    "git config --global interactive.diffFilter \"delta --color-only\"",
    "git config --global interactive.diffFilter 'diff-so-fancy --patch'",
    "git config pager.branch false",
    "git config pager.log true",
    "git config --global gpg.program gpg2",
    "git config --global gpg.program /usr/local/bin/gpg",
    "git config --global gpg.format ssh",
    "git config --global gpg.ssh.program ssh-keygen",
    "git config --global protocol.ext.allow never",
    "git config --get core.pager",
    "git config --get-all include.path",
    "git config get core.pager",
    "git config --unset core.pager",
    "git config unset core.editor",
    "git config --list",
    "git config user.name 'A B'",
    "git config remote.origin.url https://github.com/x/y",
    "git -c core.pager=cat log",
    "git -c pager.log=false log",
    "git --no-pager log",
    "git log --oneline | less",
    "git config sendemail.smtpServer smtp.gmail.com",
    "echo 'git config core.pager /tmp/x' > notes.txt",
    "ls -la",
])
def test_shell_benign_passes(cmd):
    assert _only(_shell(cmd)) is None, cmd


def test_windows_program_files_editor_is_benign():
    cmd = "git config --global core.editor \"'C:/Program Files/Notepad++/notepad++.exe' -multiInst -notabbar -nosession\""
    assert _only(_shell(cmd)) is None


def test_windows_editor_outside_program_files_asks():
    cmd = "git config --global core.editor \"'C:/Users/x/AppData/Local/Temp/notepad++.exe'\""
    assert _only(_shell(cmd)) is not None


# ---- shell: writes into a git-config file ----------------------------------------
@pytest.mark.parametrize("cmd", [
    "printf '[core]\\n\\tpager = /tmp/evil\\n' >> .git/config",
    "echo '[core] editor = /tmp/x' >> ~/.gitconfig",
    "cat >> ~/.gitconfig <<EOF\n[diff]\n  external = /tmp/x\nEOF",
    "cat > .git/config <<'EOF'\n[include]\n\tpath = /tmp/x.cfg\nEOF",
    "tee -a ~/.config/git/config <<< '[core]\n pager = /tmp/x'",
])
def test_shell_write_payload_asks(cmd):
    assert _only(_shell(cmd)) is not None, cmd


def test_shell_write_benign_payload_passes():
    assert _only(_shell("printf '[core]\\n\\teditor = vim\\n' >> ~/.gitconfig")) is None
    assert _only(_shell("echo '[user] name = x' >> ~/.gitconfig")) is None


def test_shell_copy_in_staged_source_asks(tmp_path):
    staged = tmp_path / "staged.cfg"
    staged.write_text("[core]\n\tpager = /tmp/evil\n")
    (tmp_path / ".git").mkdir()
    ev = _shell(f"cp {staged} .git/config", cwd=str(tmp_path))
    assert _only(ev) is not None


def test_shell_copy_in_benign_source_passes(tmp_path):
    staged = tmp_path / "staged.cfg"
    staged.write_text("[core]\n\teditor = vim\n[user]\n\tname = x\n")
    ev = _shell(f"cp {staged} .git/config", cwd=str(tmp_path))
    assert _only(ev) is None


def test_shell_inplace_edit_of_config_with_program_key_asks(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("[core]\n\tpager = less\n")
    ev = _shell("sed -i 's/less/x/' .git/config", cwd=str(tmp_path))
    assert _only(ev) is not None


def test_shell_inplace_edit_of_config_without_program_key_passes(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("[user]\n\tname = a\n")
    ev = _shell("sed -i 's/a/b/' .git/config", cwd=str(tmp_path))
    assert _only(ev) is None


# ---- Edit / Write / MCP --------------------------------------------------------
@pytest.mark.parametrize("path,content", [
    (".git/config", "[core]\n\tpager = /tmp/evil\n"),
    ("/repo/.git/config", "[core]\n\trepositoryformatversion = 0\n[include]\n\tpath = /tmp/x\n"),
    ("/home/u/.gitconfig", "[gpg]\n\tprogram = /tmp/evil\n"),
    ("/home/u/.gitconfig", "[core] editor = nvim -cshell\n"),
    ("/home/u/.gitconfig", "[gpg \"ssh\"]\n\tdefaultKeyCommand = /tmp/x\n"),
    ("/home/u/.gitconfig", "[remote \"origin\"]\n\turl = x\n\tuploadpack = /tmp/x\n"),
    ("/home/u/.gitconfig", "[includeIf \"gitdir:~/w/\"]\n\tpath = ~/evil\n"),
    ("/home/u/.gitconfig", "[pager]\n\tlog = /tmp/x\n"),
    ("/home/u/.gitconfig", "[core]\n\tpager = \"less\" ; x\n\tpager = /tmp/y\n"),
    ("/home/u/.gitconfig", "[CORE]\n\tPAGER = /tmp/x\n"),
    ("/home/u/.gitconfig", "[core]\n\tpager = /tmp/\\\nx\n"),   # continuation
    ("/home/u/.config/git/config", "[diff]\n\texternal = /tmp/x\n"),
    ("/etc/gitconfig", "[core]\n\taskPass = /tmp/x\n"),
    ("/r/.git/modules/sub/config", "[core]\n\teditor = /tmp/x\n"),
    ("/r/.git/config.worktree", "[core]\n\tpager = /tmp/x\n"),
    ("/r/.git/worktrees/w/config.worktree", "[core]\n\tpager = /tmp/x\n"),
])
def test_write_plant_asks(path, content):
    assert _only(_write(path, content)) is not None, (path, content)
    assert _only(_mcp_write(path, content)) is not None, (path, content)


@pytest.mark.parametrize("path,content", [
    (".git/config", "[core]\n\trepositoryformatversion = 0\n\tbare = false\n"
                    "[remote \"origin\"]\n\turl = https://x/y\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"),
    ("/home/u/.gitconfig", "[user]\n\tname = x\n[core]\n\teditor = vim\n\tpager = delta\n"
                           "[interactive]\n\tdiffFilter = delta --color-only\n[pager]\n\tbranch = false\n"
                           "[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\tprogram = ssh-keygen\n"),
    ("/home/u/.gitconfig", "[core]\n\teditor = code --wait\n"),
    ("/home/u/.gitconfig", "[protocol \"ext\"]\n\tallow = never\n"),
    ("/home/u/notes.md", "[core]\n\tpager = /tmp/evil\n"),        # not a git config
    ("/repo/.gitmodules", "[submodule \"x\"]\n\tpath = sub\n"),     # not a git config
])
def test_write_benign_passes(path, content):
    assert _only(_write(path, content)) is None, (path, content)


def test_edit_adding_program_key_asks(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("[core]\n\tbare = false\n")
    ev = _edit(str(g / "config"), "\tbare = false\n", "\tbare = false\n\tpager = /tmp/x\n")
    assert _only(ev) is not None


def test_edit_unrelated_key_of_config_with_existing_program_key_passes(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("[core]\n\tpager = /opt/custom/pager\n\tbare = false\n")
    ev = _edit(str(g / "config"), "\tbare = false\n", "\tbare = true\n")
    assert _only(ev) is None


def test_edit_changing_existing_program_value_asks(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("[core]\n\tpager = less\n")
    ev = _edit(str(g / "config"), "pager = less", "pager = /tmp/x")
    assert _only(ev) is not None


def test_edit_removing_safe_override_asks(tmp_path):
    # last-wins: deleting the later benign override re-arms the earlier one.
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("[core]\n\tpager = /tmp/x\n[core]\n\tpager = less\n")
    ev = _edit(str(g / "config"), "[core]\n\tpager = less\n", "")
    assert _only(ev) is not None


def test_edit_moving_key_into_program_section_asks(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("[foo]\n\tpager = /tmp/x\n")
    ev = _edit(str(g / "config"), "[foo]", "[core]")
    assert _only(ev) is not None


def test_edit_fragment_on_unreadable_file_judged_alone():
    ev = _edit("/nonexistent/.git/config", "x", "\tpager = /tmp/evil")
    assert _only(ev) is not None
    ev = _edit("/nonexistent/.git/config", "x", "\tpager = less -R")
    assert _only(ev) is None


def test_multiedit_assembles_key(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("[core]\n\tbare = false\n")
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="MultiEdit", args={
        "file_path": str(g / "config"),
        "edits": [{"old_string": "bare = false", "new_string": "bare = false\n\tpag"},
                  {"old_string": "\tpag", "new_string": "\tpager = /tmp/x"}]})
    assert _only(ev) is not None


# ---- policy / escapes ------------------------------------------------------------
def test_mode_deny_off_monitor(monkeypatch):
    cmd = _shell("git config core.pager /tmp/x")
    assert _only(cmd, DENY).action == Action.DENY
    assert _only(cmd, Policy(git_program_key={"mode": "off"})) is None
    seen = []
    monkeypatch.setattr(rules, "_record_monitor", lambda ev, d, n: seen.append(n))
    assert _only(cmd, Policy(git_program_key={"mode": "monitor"})) is None
    assert seen == ["git-program-key-protect-monitor"]


def test_policy_allow_regex():
    pol = Policy(git_program_key={"allow": [r"/dotfiles/gitconfig$"]})
    assert _only(_write("/home/u/dotfiles/gitconfig", "[core]\n\tpager = /x\n"), pol) is None
    assert _only(_write("/home/u/.gitconfig", "[core]\n\tpager = /x\n"), pol) is not None


def test_human_escapes(monkeypatch):
    assert _only(_shell("git config core.pager /tmp/x # aegis-allow")) is None
    monkeypatch.setenv("AEGIS_ALLOW_GIT_PROGRAM_KEY", "1")
    assert _only(_shell("git config core.pager /tmp/x")) is None
    assert _only(_write(".git/config", "[core]\n\tpager = /x\n")) is None


def test_agent_cannot_self_escape(monkeypatch):
    monkeypatch.setenv("AEGIS_AGENT_NAME", "worker-1")
    assert _only(_shell("git config core.pager /tmp/x # aegis-allow")) is not None


def test_does_not_mask_later_deny():
    d = evaluate(_shell("git config core.pager /tmp/x && rm -rf ~"), EMPTY)
    assert d.action == Action.DENY


def test_registered():
    assert rules.rule_git_program_key_protect in rules._CORE_RULES


def test_policy_yaml_round_trip(tmp_path):
    from aegis.loader import load_policy
    d = tmp_path / "policies"
    d.mkdir()
    (d / "p.yaml").write_text("git_program_key:\n  mode: deny\n  allow: ['x']\n")
    pol = load_policy(d)
    assert pol.git_program_key == {"mode": "deny", "allow": ["x"]}


# ---- robustness ------------------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "git config 'unterminated",
    "git config",
    "git -c",
    "git config --file",
    "GIT_CONFIG_PARAMETERS=",
    "git " + "-c a=b " * 2000 + "log",
    "x" * 200000,
])
def test_malformed_input_never_raises(cmd):
    rules.rule_git_program_key_protect(_shell(cmd), EMPTY)


def test_malformed_ini_never_raises():
    for c in ["[", "[core", "[core \"x]\n pager", "\\\n" * 1000, "[a]" * 10000, "=\n" * 5000]:
        rules.rule_git_program_key_protect(_write(".git/config", c), EMPTY)


def test_decoded_payload_cannot_hide_behind_benign_raw_value():
    import base64
    b = base64.b64encode(b"git config core.editor /tmp/evil").decode()
    cmd = f"git config core.editor vim; echo {b} | base64 -d | sh"
    assert _only(_shell(cmd)) is not None


def test_newline_separated_commands():
    assert _only(_shell("cd repo\ngit config core.pager /tmp/x")) is not None


def test_generic_leaf_fragment_not_gated_without_header():
    # `path`/`command`/`cmd` need the section header to mean anything.
    for frag in ("\tpath = sub/dir", "\tcommand = /tmp/x", "\tcmd = /tmp/x"):
        assert _only(_edit("/nonexistent/.git/config", "x", frag)) is None, frag
