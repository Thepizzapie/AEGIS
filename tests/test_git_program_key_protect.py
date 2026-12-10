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


def test_windows_program_files_editor_is_benign_on_windows(monkeypatch):
    cmd = "git config --global core.editor \"'C:/Program Files/Notepad++/notepad++.exe' -multiInst -notabbar -nosession\""
    monkeypatch.setattr(rules.os, "name", "nt")
    assert _only(_shell(cmd)) is None


def test_program_files_prefix_is_relative_on_posix(monkeypatch):
    # QA round 1 (H9): on POSIX `C:/Program Files/` is a plantable relative dir.
    monkeypatch.setattr(rules.os, "name", "posix")
    assert _only(_shell("git config core.pager \"'C:/Program Files/less'\"")) is not None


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


# ---- QA round 1 regressions --------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    # H1: section-less key appended to a config ending in [core]
    "echo 'pager = /tmp/x' >> .git/config",
    "echo '[core]' >> .git/config; echo 'pager=/tmp/x' >> .git/config",
    "sed -i '$a\\\\tpager = /tmp/x' .git/config",
    "sed -i 's/bare = false/pager = \\/tmp\\/x/' .git/config",
    "perl -pi -e 's/bare = false/pager = \\/tmp\\/x/' .git/config",
    # H2: trailing read-action flag is the value-pattern; git still sets
    "git config core.pager /tmp/x --unset",
    "git config core.pager /tmp/x -l",
    "git config core.pager /tmp/x --get",
    "git config core.pager /tmp/x --edit",
    "git config core.pager /tmp/x --name-only",
    "git config --show-scope core.pager /tmp/x",
    # H3: quoted / escaped git word
    "'g'it config core.pager /tmp/x",
    "gi''t config core.pager /tmp/x",
    "g\\it config core.pager /tmp/x",
    # H4: line continuation inside the subcommand
    "git co\\\nnfig core.pager /tmp/x",
    # H5: wrapper options with arguments, leading redirects
    "sudo -u bob git config core.pager /tmp/x",
    "timeout -s KILL 5 git config core.pager /tmp/x",
    "env -u FOO git config core.pager /tmp/x",
    "env -C /tmp git config core.pager /tmp/x",
    "flock /tmp/l git config core.pager /tmp/x",
    "2>/dev/null git config core.pager /tmp/x",
    ">/dev/null git config core.pager /tmp/x",
    # H8: oversize command fails closed
    ": '" + "A" * 100001 + "'; git config core.pager /tmp/x",
    "X=" + "A" * 100001 + " git config core.pager /tmp/x",
    # H10: non-bang alias injecting -c
    "git config alias.lg '-c core.editor=/tmp/evil.sh commit --allow-empty'",
    "git -c alias.lg='-c core.pager=/tmp/x log' lg",
    # M1: printf hex / octal escapes
    "printf '\\x5bcore]\\npager=/tmp/x\\n' >> .git/config",
    "printf '\\133core]\\npager=/tmp/x\\n' >> .git/config",
    # M2: relative config after cd .git
    "cd .git && printf '[core]\\npager=/tmp/x\\n' >> config",
    # M3: xargs assembly
    "echo core.pager /tmp/x | xargs git config",
    "echo /tmp/x | xargs git config core.pager",
])
def test_qa1_shell_bypasses_closed(cmd):
    assert _only(_shell(cmd)) is not None, cmd


@pytest.mark.parametrize("content", [
    "[core]\n# hi\x0c[foo]\npager=/tmp/ff\n",          # H6: \f is not a newline to git
    "[core]\n# hi\u2028[foo]\npager=/tmp/ff\n",
    "[core]\n# hi\x85[foo]\npager=/tmp/ff\n",
    "\ufeff[core]\npager=/tmp/x\n",                       # H7: BOM
    "#" * (1 << 20) + "\n[core]\npager=/tmp/x\n",         # H8: oversize
    "[alias]\n\tlg = -c core.pager=/tmp/x log\n",          # H10 INI form
])
def test_qa1_write_bypasses_closed(content):
    assert _only(_write("/home/u/.gitconfig", content)) is not None


def test_qa1_edit_of_oversize_config_fails_closed(tmp_path):
    g = tmp_path / ".git"
    g.mkdir()
    (g / "config").write_text("#" * (9 * 1024 * 1024) + "\n[user]\n\tname = a\n")
    ev = _edit(str(g / "config"), "[user]", "[core]\n\tpager = /tmp/x\n[user]")
    assert _only(ev) is not None


@pytest.mark.parametrize("cmd", [
    "git config core.pager",                    # a read, not a set
    "git config alias.co checkout",
    "git config alias.lg 'log --graph --oneline'",
    "git config alias.st '!git status'",        # bang alias: other guard's
    "echo '[user] name = x' >> ~/.gitconfig",
    "sudo apt-get install git",
    "cd .git && cat config",
])
def test_qa1_no_new_false_positives(cmd):
    assert _only(_shell(cmd)) is None, cmd


@pytest.mark.parametrize("value", [
    "less --tabs=4 -RFX", "less -x4", "nano -w", "delta --dark --paging=never",
    "interactive-rebase-tool", "idea --wait",
])
def test_qa1_common_dotfile_values_pass(value):
    key = "sequence" if value == "interactive-rebase-tool" else "core"
    leaf = "editor" if any(e in value for e in ("nano", "idea", "rebase")) else "pager"
    assert _only(_write("/home/u/.gitconfig", f"[{key}]\n\t{leaf} = {value}\n")) is None


def test_qa1_smimesign_x509_passes():
    assert _only(_write("/home/u/.gitconfig", "[gpg \"x509\"]\n\tprogram = smimesign\n")) is None


# ---- QA round 2 regressions --------------------------------------------------------
@pytest.mark.parametrize("content", [
    # H1: a comment ending in `\` does not continue into the next line for git
    "[core]\n\t# harmless note \\\n\tpager = /tmp/x\n",
    "[core]\n\teditor = vim ; note \\\n\tpager = /tmp/x\n",
    # M1: a header the parser can't read must not inherit the previous section
    "[core]\n\teditor = vim\n[includeIf \"gitdir:" + "/**" * 400 + "\"]\n\tpath = /tmp/evil.cfg\n",
    "[core]\n\teditor = vim\n[weird \"un\nterminated\n\tpager = /tmp/x\n",
    # H3: alias carrying -c / --config-env
    "[alias]\n\tst = -c core.pager=/tmp/x status\n",
    "[alias]\n\tlg = --config-env=core.pager=EVIL log\n",
    "[core]\n\tpager = diff-so-fancy | /tmp/x\n",
])
def test_qa2_write_bypasses_closed(content):
    assert _only(_write("/home/u/.gitconfig", content)) is not None


def test_qa2_value_continuation_still_joined():
    # git DOES join inside a value: `pager = /tmp/\` + `x` is /tmp/x.
    assert _only(_write("/h/.gitconfig", "[core]\n\tpager = /tmp/\\\nx\n")) is not None
    assert _only(_write("/h/.gitconfig", "[core]\n\tpager = le\\\nss -R\n")) is None


@pytest.mark.parametrize("cmd", [
    "# " + "x" * 40000 + "\nprintf \"[core]\\n\\tpager=/tmp/x\\n\" >> .git/config",   # H2
    "echo '" + "y" * 38000 + " [core] pager=/tmp/x' >> .git/config",
    "git config alias.st \"-c core.pager=/tmp/x status\"",
    "git config --global alias.lg \"--config-env=core.pager=EVIL log\"",
    "git config protocol.ext.allow user",                                          # L1
    "git config instaweb.httpd /tmp/x",
])
def test_qa2_shell_bypasses_closed(cmd):
    assert _only(_shell(cmd)) is not None, cmd[:80]


@pytest.mark.parametrize("path", [
    "/home/u/.gitconfig.local", "/home/u/.gitconfig-work", "/home/u/work.gitconfig",
    "/home/u/.config/git/config.local", "/home/u/.config/git/includes/work",
    "/home/u/dotfiles/gitconfig",
])
def test_qa2_include_targets_are_config_paths(path):
    assert _only(_write(path, "[core]\n\tpager = /tmp/x\n")) is not None, path


@pytest.mark.parametrize("path", ["/home/u/.config/git/ignore", "/home/u/.config/git/attributes",
                                  "/repo/src/config.py"])
def test_qa2_non_config_paths_untouched(path):
    assert _only(_write(path, "[core]\n\tpager = /tmp/x\n")) is None, path


@pytest.mark.parametrize("content", [
    "[core]\n\tpager = diff-so-fancy | less --tabs=4 -RFX\n",
    "[diff]\n\texternal = difft\n",
    "[gpg \"ssh\"]\n\tprogram = /Applications/1Password.app/Contents/MacOS/op-ssh-sign\n",
])
def test_qa2_common_values_pass(content):
    assert _only(_write("/home/u/.gitconfig", content)) is None


def test_huge_command_without_config_shape_not_failed_closed():
    tail = " ".join(["ln"] * 4000) + " " + " ".join(["word"] * 20000)
    assert _only(_shell("echo .git/hooks/pre-commit " + tail)) is None


# ---- QA round 3 regressions --------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "2>&1 git config core.pager /tmp/x",
    ">/dev/null 2>&1 git config core.pager /tmp/x",
    ">&2 git config core.pager /tmp/x",
    "<&0 git config core.pager /tmp/x",
    "&>/dev/null git config core.pager /tmp/x",
    "2>&1 git -c core.pager=/tmp/x log",
    "2>&1 git config --global include.path /tmp/evil",
    "git config 2>&1 core.pager /tmp/x",
    "git 2>&1 config core.pager /tmp/x",
    "git config >&2 core.pager /tmp/x",
    "git -c x=y 2>/dev/null config core.pager /tmp/x",
    "git config core.pager /tmp/x 2>&1 | tee log",
    "echo 'core.pager /tmp/x' > a; xargs git config < a",
])
def test_qa3_shell_bypasses_closed(cmd):
    assert _only(_shell(cmd)) is not None, cmd


def test_qa3_backgrounded_git_still_parsed():
    assert _only(_shell("sleep 1 & git config core.pager /tmp/x")) is not None
    assert _only(_shell("git log 2>&1 | less")) is None


def test_qa3_continuation_is_linear():
    import time
    content = "[core]\npager = a" + "a\\\n" * 60000 + "\n"
    t = time.time()
    assert _only(_write("/h/.gitconfig", content)) is not None
    assert time.time() - t < 1.0
    cmd = "echo '[core]\npager = a" + "a\\\n" * 30000 + "' >> .git/config"
    t = time.time()
    assert _only(_shell(cmd)) is not None
    assert time.time() - t < 2.0


@pytest.mark.parametrize("content", [
    "[pager]\n\tlog = diff-highlight | less\n",
    "[core]\n\tpager = delta --features=decorations\n",
    "[core]\n\teditor = '/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code' --wait\n",
])
def test_qa3_common_values_pass(content):
    assert _only(_write("/home/u/.gitconfig", content)) is None


@pytest.mark.parametrize("cmd", [
    "echo core.pager | xargs -I{} git config {} evil",
    "echo core.pager | xargs -I@ git config @ evil",
    "echo core.pager evil | xargs -I{} sh -c \"git config {}\"",
])
def test_qa4_xargs_placeholder_closed(cmd):
    assert _only(_shell(cmd)) is not None, cmd


def test_qa4_xargs_without_program_key_passes():
    assert _only(_shell("git ls-files | xargs grep TODO")) is None
    assert _only(_shell("echo user.name | xargs -I{} git config {} bob")) is None


@pytest.mark.parametrize("cmd", [
    "printf 'core.pager\\0evil\\0' | xargs -0 git config",
    "printf 'core.pager\\0' | xargs -0 -I{} git config {} evil",
    "printf 'core.pager\\nevil\\n' | xargs git config",
    "printf 'core.pager\\tevil' | xargs git config",
    "echo -e 'core.pager\\tevil' | xargs git config",
    "printf 'core.pager\\n' | xargs -I{} git config {} evil",
])
def test_qa5_xargs_escape_glued_key_closed(cmd):
    assert _only(_shell(cmd)) is not None, cmd


@pytest.mark.parametrize("cmd", [
    "echo $'core.pager\\nevil' | xargs git config",
    "echo $'core.pager\\n' | xargs -I{} git config {} evil",
    "printf 'core.pager\\u0000evil' | xargs -0 git config",
    "printf 'core.pager\\u000aevil' | xargs git config",
])
def test_qa6_xargs_newline_and_unicode_escapes_closed(cmd):
    assert _only(_shell(cmd)) is not None, cmd


@pytest.mark.parametrize("cmd", [
    "git ls-files | xargs grep TODO",
    "find . -name '*.py' | xargs git add",
    "echo user.name | xargs -I{} git config {} bob",
    "printf 'user.name\\0bob' | xargs -0 git config",
    "git ls-files -z | xargs -0 git add",
])
def test_qa6_everyday_xargs_still_pass(cmd):
    assert _only(_shell(cmd)) is None, cmd
