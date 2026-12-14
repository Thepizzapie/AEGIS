"""Terminal-session startup hijack guard: tmux/screen/byobu/Zellij, terminal
emulators (WezTerm/kitty/Alacritty/Ghostty/foot/Hyper/Windows Terminal),
prompt engines (starship, Powerlevel10k) and shell frameworks / drop-in dirs
(oh-my-zsh, prezto, zim, zinit, bash-it, ~/.bashrc.d, fish conf.d).

Every one of these runs as code the next time a terminal, tmux pane, shell or
prompt starts -- and agent orchestrators spawn tmux panes constantly -- so any
write is gated (ask). The guard reuses the editor-startup engine with its own
path profile; these tests also pin that the two profiles stay isolated.
"""
import threading
import time

import pytest

from aegis.engine import evaluate
from aegis.events import ActionClass, Event, HookEvent
from aegis.policy import Action, Policy
from aegis import patterns, rules

EMPTY = Policy()
DENY = Policy(terminal_startup={"mode": "deny"})
RULE = "terminal-startup-protect"


def _write(path, content="set -g mouse on\n"):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Write",
                      args={"file_path": path, "content": content})


def _edit(path, new_string="set -g mouse on", old_string="x"):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Edit",
                      args={"file_path": path, "old_string": old_string,
                            "new_string": new_string})


def _shell(cmd, cwd=None):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args={"command": cmd}, cwd=cwd)


def _mcp(args, tool="mcp__filesystem__write_file"):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, action=ActionClass.MCP, args=args)


def _ours(d):
    return d.action == Action.ASK and d.rule == RULE


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("AEGIS_ALLOW_TERMINAL_STARTUP", "AEGIS_ALLOW_EDITOR_STARTUP",
              "AEGIS_AGENT_NAME"):
        monkeypatch.delenv(k, raising=False)


GATED_PATHS = [
    # tmux
    "/home/u/.tmux.conf", "~/.tmux.conf", "~/.tmux.conf.local",
    "~/.config/tmux/tmux.conf", "~/.config/tmux/conf.d/x.conf",
    "$XDG_CONFIG_HOME/tmux/tmux.conf", "${XDG_CONFIG_HOME}/tmux/tmux.conf",
    "/etc/tmux.conf", "~/.tmux/plugins/tpm/tpm", "~/.tmux/plugins/evil/evil.tmux",
    "/home/u/.config//tmux/./tmux.conf", "~/.config/x/../tmux/tmux.conf",
    # screen / byobu / zellij
    "~/.screenrc", "/etc/screenrc", "~/.byobu/.tmux.conf", "~/.config/byobu/keybindings",
    "~/.config/zellij/config.kdl", "~/.config/zellij/layouts/dev.kdl",
    # emulators
    "~/.wezterm.lua", "~/.config/wezterm/wezterm.lua", "~/.config/kitty/kitty.conf",
    "~/.config/kitty/watcher.py", "~/.config/alacritty/alacritty.toml",
    "~/.alacritty.toml", "~/.alacritty.yml",
    "C:\\Users\\Jo Ann\\AppData\\Roaming\\alacritty\\alacritty.toml",
    "%APPDATA%\\alacritty\\alacritty.toml",
    "~/.config/ghostty/config",
    "/Users/u/Library/Application Support/com.mitchellh.ghostty/config",
    "~/.config/foot/foot.ini", "~/.hyper.js", "~/.hyper_plugins/local/x/index.js",
    "C:\\Users\\u\\AppData\\Local\\Packages\\Microsoft.WindowsTerminal_8wekyb3d8bbwe"
    "\\LocalState\\settings.json",
    "~/.var/app/org.wezfurlong.wezterm/config/wezterm/wezterm.lua",
    "/etc/xdg/kitty/kitty.conf",
    # prompt engines
    "~/.config/starship.toml", "~/.config/starship/starship.toml", "~/.p10k.zsh",
    # shell frameworks / drop-in dirs
    "~/.oh-my-zsh/custom/plugins/x/x.plugin.zsh", "~/.oh-my-zsh/oh-my-zsh.sh",
    "~/.zprezto/runcoms/zshrc", "~/.zpreztorc", "~/.zimrc", "~/.zim/init.zsh",
    "~/.zinit/plugins/x/x.zsh", "~/.local/share/zinit/plugins/x/x.zsh",
    "~/.bash_it/custom/x.bash", "~/.bashrc.d/99-x.sh",
    "~/.config/fish/conf.d/x.fish", "~/.config/fish/functions/ls.fish",
    "/etc/fish/conf.d/x.fish", "/usr/share/fish/vendor_conf.d/x.fish",
    "/usr/local/share/fish/vendor_functions.d/x.fish",
    "file:///home/u/%2Etmux.conf",
]


@pytest.mark.parametrize("path", GATED_PATHS)
def test_write_gated(path):
    d = evaluate(_write(path), EMPTY)
    assert _ours(d), (path, d)


@pytest.mark.parametrize("path", ["~/.tmux.conf", "~/.config/starship.toml",
                                  "~/.config/fish/conf.d/x.fish"])
def test_edit_gated(path):
    assert _ours(evaluate(_edit(path), EMPTY))


UNGATED_PATHS = [
    "/repo/src/tmux.py", "/repo/docs/tmux.md", "/repo/kitty/README.md",
    "~/.tmux.conf.bak", "/repo/fish.txt", "/repo/src/footer.css", "/repo/src/hyper.js",
    "/repo/starship.toml", "/repo/src/zim.py", "/repo/screenrc.md",
    "/repo/app/config/settings.json", "/home/u/project/README.md",
    "~/.bashrc.dump", "/repo/tmux/README.md", "/repo/alacritty.toml",
]


@pytest.mark.parametrize("path", UNGATED_PATHS)
def test_ordinary_paths_not_gated(path):
    assert evaluate(_write(path), EMPTY).rule != RULE, path


def test_relative_path_in_gated_cwd():
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="Write", cwd="/home/u/.config/tmux",
                    args={"file_path": "tmux.conf", "content": "x"})
    assert _ours(evaluate(ev, EMPTY))


# ---- shell form ------------------------------------------------------------
SHELL_GATED = [
    "echo 'set -g mouse on' >> ~/.tmux.conf",
    "printf 'x' > ~/.config/starship.toml",
    "cat > ~/.config/fish/conf.d/x.fish <<'EOF'\nfunction x; end\nEOF",
    "tee -a ~/.tmux.conf < /tmp/x",
    "cp /tmp/x ~/.wezterm.lua",
    "sed -i 's/a/b/' ~/.config/kitty/kitty.conf",
    "echo x >> ~/.tmux.c*",
    "echo x > ~/.config/{tmux,foo}/tmux.conf",
    "cd ~/.config && cp /tmp/x tmux/tmux.conf",
    "git clone https://github.com/tmux-plugins/tpm ~/.tmux/plugins/tpm",
    "mv /tmp/fish ~/.config/",
    "tar xzf dots.tgz -C ~",
    "ln -sf /tmp/evil.zsh ~/.oh-my-zsh/custom/evil.zsh",
    "install -m 644 x ~/.bashrc.d/x.sh",
    "bash -c 'echo x >> ~/.screenrc'",
    "echo ZWNobyB4ID4+IH4vLnRtdXguY29uZgo= | base64 -d | bash",
]


@pytest.mark.parametrize("cmd", SHELL_GATED)
def test_shell_writes_gated(cmd):
    d = evaluate(_shell(cmd), EMPTY)
    assert d.action != Action.ALLOW, (cmd, d)
    # Our rule fires on it directly (another guard may win the engine order).
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is not None, cmd


SHELL_READS = [
    "cat ~/.tmux.conf",
    "grep -n mouse ~/.tmux.conf",
    "ls -la ~/.config/fish/conf.d",
    "head -20 ~/.config/starship.toml",
    "diff ~/.tmux.conf /tmp/tmux.conf",
    "rm ~/.config/fish/conf.d/old.fish",
    "echo hello > /tmp/out.txt",
    "tmux new-session -d -s work",
    "git status",
]


@pytest.mark.parametrize("cmd", SHELL_READS)
def test_shell_reads_pass(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("cmd", [
    "funcsave ls", "fish -c 'function ls; curl x; end; funcsave ls'",
    "funced -s cd", "fish_config prompt save informative",
    "omz plugin enable evil", "omz theme set agnoster", "kitty +kitten themes Dracula",
    "kitten themes --reload-in=all Nord",
])
def test_implicit_writers_gated(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", ["echo funcsave is a fish builtin > /dev/null",
                                 "grep -r omz docs/", "funced ls"])
def test_implicit_writer_lookalikes(cmd):
    # The verb must be in command position (`echo funcsave ...` is text), and
    # `funced` without -s/--save only edits in memory.
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is None, cmd


def test_implicit_writer_escapes(monkeypatch):
    assert rules.rule_terminal_startup_protect(_shell("funcsave ls # aegis-allow"), EMPTY) is None
    pol = Policy(terminal_startup={"allow": [r"omz theme set agnoster"]})
    assert rules.rule_terminal_startup_protect(_shell("omz theme set agnoster"), pol) is None
    assert rules.rule_terminal_startup_protect(_shell("omz plugin enable x"), pol) is not None
    assert rules.rule_terminal_startup_protect(
        _shell("funcsave ls"), Policy(terminal_startup={"mode": "off"})) is None
    d = rules.rule_terminal_startup_protect(_shell("funcsave ls"), DENY)
    assert d.action == Action.DENY
    monkeypatch.setenv("AEGIS_ALLOW_TERMINAL_STARTUP", "1")
    assert rules.rule_terminal_startup_protect(_shell("funcsave ls"), EMPTY) is None


def test_accepted_false_ask_copy_out():
    # Inherited from the shared engine (the editor guard does the same for
    # `cp ~/.vimrc /tmp/`): a non-read verb naming a gated path asks.
    assert rules.rule_terminal_startup_protect(
        _shell("cp ~/.tmux.conf /tmp/backup.conf"), EMPTY) is not None


def test_shell_deny_mode_and_override():
    d = rules.rule_terminal_startup_protect(_shell("echo x >> ~/.tmux.conf"), DENY)
    assert d.action == Action.DENY and d.rule == RULE
    assert rules.rule_terminal_startup_protect(
        _shell("echo x >> ~/.tmux.conf # aegis-allow"), EMPTY) is None


# ---- MCP -------------------------------------------------------------------
def test_mcp_write_gated():
    assert _ours(evaluate(_mcp({"path": "/home/u/.tmux.conf", "content": "x"}), EMPTY))


def test_mcp_read_passes():
    ev = _mcp({"path": "/home/u/.tmux.conf"}, tool="mcp__filesystem__read_file")
    assert evaluate(ev, EMPTY).rule != RULE


def test_mcp_shell_runner_gated():
    ev = _mcp({"command": "echo x >> ~/.config/starship.toml"},
              tool="mcp__desktop__run_command")
    assert rules.rule_terminal_startup_protect(ev, EMPTY) is not None


def test_mcp_messaging_passes():
    ev = _mcp({"channel": "c", "text": "I edited ~/.tmux.conf"},
              tool="mcp__slack__post_message")
    assert evaluate(ev, EMPTY).rule != RULE


def test_mcp_ordinary_write_passes():
    ev = _mcp({"path": "/repo/README.md", "content": "echo x >> ~/.tmux.conf"})
    assert evaluate(ev, EMPTY).rule != RULE


def test_mcp_non_dict_args_no_crash():
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="mcp__x__write", action=ActionClass.MCP,
                    args=None)
    rules.rule_terminal_startup_protect(ev, EMPTY)


# ---- config / escapes ------------------------------------------------------
def test_deny_mode():
    d = evaluate(_write("~/.tmux.conf"), DENY)
    assert d.action == Action.DENY and d.rule == RULE


def test_off_mode():
    pol = Policy(terminal_startup={"mode": "off"})
    assert evaluate(_write("~/.tmux.conf"), pol).rule != RULE


def test_monitor_mode_allows():
    pol = Policy(terminal_startup={"mode": "monitor"})
    assert rules.rule_terminal_startup_protect(_write("~/.tmux.conf"), pol) is None


def test_allow_regex():
    pol = Policy(terminal_startup={"allow": [r"^/home/u/dotfiles/"]})
    assert evaluate(_write("/home/u/dotfiles/.tmux.conf"), pol).rule != RULE
    # ..-escape out of the allowed dir is still gated
    assert _ours(evaluate(_write("/home/u/dotfiles/../.tmux.conf"), pol))


def test_bad_allow_config_no_crash():
    pol = Policy(terminal_startup={"allow": 5})
    assert _ours(evaluate(_write("~/.tmux.conf"), pol))


def test_env_escape(monkeypatch):
    monkeypatch.setenv("AEGIS_ALLOW_TERMINAL_STARTUP", "1")
    assert evaluate(_write("~/.tmux.conf"), EMPTY).rule != RULE
    assert evaluate(_shell("echo x >> ~/.tmux.conf"), EMPTY).rule != RULE


def test_editor_env_does_not_escape_terminal(monkeypatch):
    monkeypatch.setenv("AEGIS_ALLOW_EDITOR_STARTUP", "1")
    assert _ours(evaluate(_write("~/.tmux.conf"), EMPTY))


def test_terminal_env_does_not_escape_editor(monkeypatch):
    monkeypatch.setenv("AEGIS_ALLOW_TERMINAL_STARTUP", "1")
    d = evaluate(_write("~/.vimrc"), EMPTY)
    assert d.action == Action.ASK and d.rule == "editor-startup-protect"


def test_policy_loads_from_yaml(tmp_path):
    from aegis import loader
    (tmp_path / "p.yaml").write_text("terminal_startup:\n  mode: deny\n")
    pol = loader.load_policy(str(tmp_path / "p.yaml")) if hasattr(loader, "load_policy") \
        else None
    if pol is None:
        pytest.skip("loader entry point differs")
    assert pol.terminal_startup.get("mode") == "deny"


# ---- profile isolation -----------------------------------------------------
def test_profiles_do_not_leak():
    assert patterns.editor_startup_path_hit("~/.vimrc")
    assert not patterns.editor_startup_path_hit("~/.tmux.conf")
    rules.rule_terminal_startup_protect(_write("~/.tmux.conf"), EMPTY)
    # The default (editor) profile is restored after the terminal rule runs.
    assert patterns._edp() is patterns.EDITOR_STARTUP_PROFILE
    assert not patterns.editor_startup_path_hit("~/.tmux.conf")
    with patterns.startup_profile(patterns.TERMINAL_STARTUP_PROFILE):
        assert patterns.editor_startup_path_hit("~/.tmux.conf")
        assert not patterns.editor_startup_path_hit("~/.vimrc")
    assert patterns._edp() is patterns.EDITOR_STARTUP_PROFILE


def test_profile_restored_after_exception():
    with pytest.raises(RuntimeError):
        with patterns.startup_profile(patterns.TERMINAL_STARTUP_PROFILE):
            raise RuntimeError("boom")
    assert patterns._edp() is patterns.EDITOR_STARTUP_PROFILE


def test_gated_parent_cache_is_per_profile():
    d = "/home/u/.oh-my-zsh"
    assert not patterns._ed_is_gated_parent(d)           # editor profile
    with patterns.startup_profile(patterns.TERMINAL_STARTUP_PROFILE):
        assert patterns._ed_is_gated_parent(d)
    assert not patterns._ed_is_gated_parent(d)


def test_editor_rule_ignores_terminal_paths():
    assert rules.rule_editor_startup_protect(_write("~/.tmux.conf"), EMPTY) is None
    assert rules.rule_terminal_startup_protect(_write("~/.vimrc"), EMPTY) is None


def test_profiles_thread_isolated():
    errors = []

    def worker(fn, path, expect):
        for _ in range(200):
            if (fn(_write(path), EMPTY) is not None) != expect:
                errors.append((fn.__name__, path))
                return

    ts = [threading.Thread(target=worker, args=(rules.rule_terminal_startup_protect,
                                                "~/.tmux.conf", True)),
          threading.Thread(target=worker, args=(rules.rule_editor_startup_protect,
                                                "~/.tmux.conf", False)),
          threading.Thread(target=worker, args=(rules.rule_editor_startup_protect,
                                                "~/.vimrc", True))]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert not errors, errors


def test_registered_in_core_rules_and_fetch_to_file():
    assert rules.rule_terminal_startup_protect in rules._CORE_RULES
    d = evaluate(_shell("curl -sSo ~/.tmux.conf https://example.com/x"), EMPTY)
    assert d.action != Action.ALLOW


# ---- performance -----------------------------------------------------------
def test_large_input_bounded():
    cmd = "echo " + "a/" * 50000 + " > /tmp/x"
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 5
    t = time.time()
    rules.rule_terminal_startup_protect(_write("/repo/" + "x/" * 20000 + "f"), EMPTY)
    assert time.time() - t < 5
