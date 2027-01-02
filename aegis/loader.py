"""YAML policy loader + validation (AEGI-2 minimal, hardened in AEGI-3).

Builds a :class:`~aegis.policy.Policy` from a directory of YAML files (or a single
file), and validates authored policy against the documented schema. ``yaml`` is
imported lazily so importing the CLI (install / uninstall) doesn't require PyYAML.
"""
from __future__ import annotations

import sys
from pathlib import Path

from .events import ActionClass, HookEvent
from .policy import Action, Policy, Rule


def _warn(msg: str) -> None:
    print(f"aegis: {msg}", file=sys.stderr)

_VALID_ACTIONS = {a.value for a in Action}
_VALID_EVENTS = {e.value for e in HookEvent}
_VALID_CLASSES = {c.value for c in ActionClass}


def _rule_from_dict(d: dict) -> Rule:
    return Rule(
        name=d.get("name", "<unnamed>"),
        action=Action(d.get("action", "deny")),
        events=list(d.get("events", []) or []),
        tools=list(d.get("tools", []) or []),
        actions=list(d.get("actions", []) or []),
        roles=list(d.get("roles", []) or []),
        argument_patterns=dict(d.get("argument_patterns", {}) or {}),
        regex=dict(d.get("regex", {}) or {}),
        message=d.get("message"),
        priority=int(d.get("priority", 0) or 0),
        description=d.get("description"),
    )


def _yaml_files(path: Path):
    if path.is_dir():
        return sorted(path.glob("*.y*ml"))
    if path.is_file():
        return [path]
    return []


def load_policy(path) -> Policy:
    import yaml  # lazy: only needed when a policy is actually loaded

    path = Path(path)
    st = {
        "rules": [], "default": Action.ALLOW, "on_error": Action.ALLOW,
        "egress": {}, "plugins": [], "workspace": {}, "project": None,
        "agent_label": None, "install_review": {}, "mcp_config": {}, "mcp_tool_integrity": {},
        "ci_workflow": {}, "git_hooks": {}, "hook_manager": {}, "agent_def": {}, "agent_rules": {}, "agent_exec_config": {}, "skills_protect": {},
        "shell_persist": {},
        "direnv": {},
        "package_manifest": {}, "pnpmfile_exec": {}, "yarn_exec": {}, "npmrc_exec": {}, "git_config_exec": {}, "git_attributes_exec": {}, "git_program_key": {},
        "gitmodules": {},
        "service_persist": {}, "ld_preload": {}, "devcontainer_exec": {}, "vscode_tasks_exec": {}, "vscode_settings_exec": {},
        "jetbrains_watcher_exec": {}, "jetbrains_run_config": {},
        "path_hijack": {}, "claude_hooks": {}, "statusline": {}, "permission_bypass": {},
        "claude_env": {}, "claude_cred_helper": {}, "claude_file_suggestion": {}, "claude_mcp_autoapprove": {}, "claude_api_redirect": {},
        "conftest": {}, "pysite": {},
        "ipython_startup": {}, "repl_rc_exec": {}, "cloud_cred_exec": {}, "docker_cred_helper": {}, "http_client_config": {}, "hg_config_exec": {}, "ruby_exec": {}, "host_privilege": {}, "container_escape": {}, "remote_access": {}, "infra_destroy": {}, "access_grant": {}, "secret_read": {}, "publish": {}, "agent_launch": {}, "host_defense": {}, "review_bypass": {}, "network_trust": {}, "oversize_command": {}, "editor_startup": {}, "mise_exec": {}, "bunfig_exec": {}, "lint_config_exec": {}, "login_autostart": {}, "hooks_disable": {}, "claude_plugin": {}, "permission_grant": {}, "git_template": {}, "rust_toolchain": {}, "gh_cli_config": {},
        "terraform_exec": {}, "build_tool_exec": {}, "bazel_exec": {}, "js_config_exec": {}, "ansible_exec": {}, "jupyter_config_exec": {}, "dotnet_build_exec": {}, "py_build_exec": {}, "fetch_to_file": {},
        "inject": {}, "failures": {},
        "completion": {},
        "lifecycle": {"team": {}, "compaction": {}, "permission": {}, "mcp": {}},
    }
    for f in _yaml_files(path):
        # One malformed file must NOT crash the whole load — that would discard
        # every other file's default_action/rules and silently fail the hook OPEN.
        # Skip the bad file (loudly) and keep the rest of the policy intact.
        try:
            data = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
        except Exception as exc:  # noqa: BLE001
            _warn(f"skipping unparseable policy file {f.name}: {exc}")
            continue
        if not isinstance(data, dict):
            _warn(f"skipping policy file {f.name}: top-level must be a mapping, "
                  f"got {type(data).__name__}")
            continue
        try:
            _merge_file(data, f.name, st)
        except Exception as exc:  # noqa: BLE001
            _warn(f"skipping policy file {f.name} (invalid field): {exc}")
            continue
    lc = st["lifecycle"]
    return Policy(rules=st["rules"], default_action=st["default"],
                  on_error=st["on_error"], egress=st["egress"],
                  plugins=st["plugins"], workspace=st["workspace"],
                  project=st["project"], agent_label=st["agent_label"],
                  install_review=st["install_review"], mcp_config=st["mcp_config"],
                  mcp_tool_integrity=st["mcp_tool_integrity"],
                  ci_workflow=st["ci_workflow"], git_hooks=st["git_hooks"],
                  hook_manager=st["hook_manager"],
                  agent_def=st["agent_def"], agent_rules=st["agent_rules"], agent_exec_config=st["agent_exec_config"],
                  skills_protect=st["skills_protect"],
                  shell_persist=st["shell_persist"],
                  direnv=st["direnv"],
                  package_manifest=st["package_manifest"],
                  pnpmfile_exec=st["pnpmfile_exec"],
                  yarn_exec=st["yarn_exec"],
                  npmrc_exec=st["npmrc_exec"],
                  git_config_exec=st["git_config_exec"],
                  git_attributes_exec=st["git_attributes_exec"],
                  git_program_key=st["git_program_key"],
                  gitmodules=st["gitmodules"],
                  service_persist=st["service_persist"],
                  ld_preload=st["ld_preload"],
                  devcontainer_exec=st["devcontainer_exec"],
                  vscode_tasks_exec=st["vscode_tasks_exec"],
                  vscode_settings_exec=st["vscode_settings_exec"],
                  jetbrains_watcher_exec=st["jetbrains_watcher_exec"],
                  jetbrains_run_config=st["jetbrains_run_config"],
                  path_hijack=st["path_hijack"],
                  claude_hooks=st["claude_hooks"],
                  statusline=st["statusline"],
                  permission_bypass=st["permission_bypass"],
                  claude_env=st["claude_env"],
                  claude_cred_helper=st["claude_cred_helper"],
                  claude_file_suggestion=st["claude_file_suggestion"],
                  claude_mcp_autoapprove=st["claude_mcp_autoapprove"],
                  claude_api_redirect=st["claude_api_redirect"],
                  conftest=st["conftest"],
                  pysite=st["pysite"],
                  ipython_startup=st["ipython_startup"],
                  repl_rc_exec=st["repl_rc_exec"],
                  cloud_cred_exec=st["cloud_cred_exec"],
                  docker_cred_helper=st["docker_cred_helper"],
                  http_client_config=st["http_client_config"],
                  hg_config_exec=st["hg_config_exec"],
                  ruby_exec=st["ruby_exec"],
                  host_privilege=st["host_privilege"],
                  container_escape=st["container_escape"],
                  remote_access=st["remote_access"],
                  infra_destroy=st["infra_destroy"],
                  access_grant=st["access_grant"],
                  secret_read=st["secret_read"],
                  publish=st["publish"],
                  agent_launch=st["agent_launch"],
                  host_defense=st["host_defense"],
                  review_bypass=st["review_bypass"],
                  network_trust=st["network_trust"],
                  oversize_command=st["oversize_command"],
                  editor_startup=st["editor_startup"],
                  mise_exec=st["mise_exec"],
                  bunfig_exec=st["bunfig_exec"],
                  lint_config_exec=st["lint_config_exec"],
                  login_autostart=st["login_autostart"],
                  hooks_disable=st["hooks_disable"],
                  git_template=st["git_template"],
                  rust_toolchain=st["rust_toolchain"],
                  gh_cli_config=st["gh_cli_config"],
                  claude_plugin=st["claude_plugin"],
                  permission_grant=st["permission_grant"],
                  terraform_exec=st["terraform_exec"],
                  build_tool_exec=st["build_tool_exec"],
                  bazel_exec=st["bazel_exec"],
                  js_config_exec=st["js_config_exec"],
                  ansible_exec=st["ansible_exec"],
                  jupyter_config_exec=st["jupyter_config_exec"],
                  dotnet_build_exec=st["dotnet_build_exec"],
                  py_build_exec=st["py_build_exec"],
                  fetch_to_file=st["fetch_to_file"],
                  inject=st["inject"], failures=st["failures"],
                  completion=st["completion"],
                  team=lc["team"], compaction=lc["compaction"],
                  permission=lc["permission"], mcp=lc["mcp"])


def _merge_file(data: dict, fname: str, st: dict) -> None:
    """Fold one parsed policy dict into the accumulators in ``st``. Raises on an
    invalid scalar field (e.g. a bad action enum) so the caller skips just this
    file — fail-safe, never fail-open."""
    if "default_action" in data:
        st["default"] = Action(data["default_action"])
    if "on_error" in data:
        st["on_error"] = Action(data["on_error"])
    if isinstance(data.get("egress"), dict):
        st["egress"] = dict(data["egress"])
    elif data.get("egress"):
        _warn(f"policy in {fname}: 'egress' must be a mapping; ignoring it")
    if isinstance(data.get("workspace"), dict):
        st["workspace"] = dict(data["workspace"])
    elif data.get("workspace"):
        _warn(f"policy in {fname}: 'workspace' must be a mapping; ignoring it")
    if data.get("project"):
        st["project"] = str(data["project"])
    if data.get("agent_label"):
        st["agent_label"] = str(data["agent_label"])
    # Guard-config knobs (install review, MCP-config protection, context
    # injection, failure-loop, completion verification) — small dicts.
    for key in ("install_review", "mcp_config", "mcp_tool_integrity", "ci_workflow", "git_hooks", "hook_manager",
                "agent_def", "agent_rules", "agent_exec_config",
                "skills_protect",
                "shell_persist", "direnv", "package_manifest", "pnpmfile_exec", "yarn_exec", "npmrc_exec", "git_config_exec",
                "git_attributes_exec", "git_program_key", "gitmodules", "service_persist", "ld_preload",
                "devcontainer_exec",
                "vscode_tasks_exec", "vscode_settings_exec", "jetbrains_watcher_exec", "jetbrains_run_config",
                "path_hijack", "claude_hooks", "statusline",
                "permission_bypass", "claude_env", "claude_cred_helper", "claude_file_suggestion", "claude_mcp_autoapprove", "claude_api_redirect", "conftest", "pysite",
                "ipython_startup", "repl_rc_exec", "cloud_cred_exec", "docker_cred_helper", "http_client_config", "hg_config_exec", "ruby_exec", "host_privilege", "container_escape", "remote_access", "infra_destroy", "access_grant", "secret_read", "publish", "agent_launch", "host_defense", "review_bypass", "network_trust", "oversize_command", "editor_startup", "mise_exec", "bunfig_exec", "lint_config_exec", "login_autostart", "hooks_disable", "claude_plugin", "permission_grant", "git_template", "rust_toolchain", "gh_cli_config", "terraform_exec", "build_tool_exec", "bazel_exec", "js_config_exec", "ansible_exec", "jupyter_config_exec", "dotnet_build_exec", "py_build_exec",
                "fetch_to_file",
                "inject", "failures", "completion"):
        if isinstance(data.get(key), dict):
            st[key] = dict(data[key])
        elif data.get(key):
            _warn(f"policy in {fname}: '{key}' must be a mapping; ignoring it")
    # opt-in lifecycle knobs — each a small dict (last file wins per key). A
    # malformed knob (not a mapping) is skipped, not crashed on.
    for key in st["lifecycle"]:
        val = data.get(key)
        if isinstance(val, dict):
            st["lifecycle"][key] = dict(val)
        elif val:
            _warn(f"policy in {fname}: '{key}' must be a mapping; ignoring it")
    st["plugins"].extend(data.get("plugins") or [])
    for rd in (data.get("rules") or []):
        st["rules"].append(_rule_from_dict(rd))


def validate_file(path) -> list:
    """Human-readable errors for one policy file ([] = valid)."""
    import yaml

    path = Path(path)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as exc:  # noqa: BLE001
        return [f"{path.name}: YAML parse error: {exc}"]
    if not isinstance(data, dict):
        return [f"{path.name}: top-level must be a mapping"]

    errors: list = []
    for key in ("default_action", "on_error"):
        val = data.get(key)
        if val is not None and val not in _VALID_ACTIONS:
            errors.append(f"{path.name}: {key} '{val}' invalid (allow|deny|ask)")

    rules = data.get("rules")
    if rules is not None and not isinstance(rules, list):
        return errors + [f"{path.name}: 'rules' must be a list"]

    seen = set()
    for i, rd in enumerate(rules or []):
        loc = f"{path.name} rule[{i}]"
        if not isinstance(rd, dict):
            errors.append(f"{loc}: must be a mapping")
            continue
        name = rd.get("name")
        if not name:
            errors.append(f"{loc}: missing 'name'")
        elif name in seen:
            errors.append(f"{loc}: duplicate name '{name}'")
        else:
            seen.add(name)
        if rd.get("action", "deny") not in _VALID_ACTIONS:
            errors.append(f"{loc}: action '{rd.get('action')}' invalid (allow|deny|ask)")
        for ev in (rd.get("events") or []):
            if ev not in _VALID_EVENTS:
                errors.append(f"{loc}: unknown event '{ev}'")
        for ac in (rd.get("actions") or []):
            if ac not in _VALID_CLASSES:
                errors.append(f"{loc}: unknown action-class '{ac}'")
        ap = rd.get("argument_patterns")
        if ap is not None and not isinstance(ap, dict):
            errors.append(f"{loc}: argument_patterns must be a mapping")
    return errors


def validate_policy(path) -> list:
    """Validate every policy file under ``path``. [] = all valid."""
    path = Path(path)
    files = _yaml_files(path)
    if not files:
        return [f"{path}: no policy files found (*.yaml / *.yml)"]
    errors: list = []
    for f in files:
        errors.extend(validate_file(f))
    return errors
