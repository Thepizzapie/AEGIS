"""Policy model, decision type, and rule matching (AEGI-1).

AEGI-1 defines the rule/decision shapes and the matching the engine needs.
AEGI-3 adds the YAML authoring / loader / ``aegis validate`` layer on top.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from .events import Event


class Action(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


def _as_values(items) -> list:
    return [it.value if isinstance(it, Enum) else str(it) for it in items]


def _any_glob(globs, value: str) -> bool:
    return any(fnmatch.fnmatch(value, g) for g in globs)


@dataclass
class Rule:
    """A single policy rule. An empty selector list means "matches any". A rule
    matches an event only when *all* of its non-empty selectors match."""

    name: str
    action: Action = Action.DENY
    events: list = field(default_factory=list)             # HookEvent values; [] = any
    tools: list = field(default_factory=list)              # globs on tool name; [] = any
    actions: list = field(default_factory=list)            # ActionClass values; [] = any
    roles: list = field(default_factory=list)              # caller roles; [] = any
    argument_patterns: dict = field(default_factory=dict)  # arg name -> glob (or list of globs)
    regex: dict = field(default_factory=dict)              # arg name -> regex (re.search)
    message: Optional[str] = None
    priority: int = 0
    description: Optional[str] = None

    def matches(self, ev: Event) -> bool:
        if self.events and ev.event.value not in _as_values(self.events):
            return False
        if self.actions and ev.action.value not in _as_values(self.actions):
            return False
        if self.tools and not _any_glob(self.tools, ev.tool or ""):
            return False
        if self.roles and not (set(self.roles) & set(ev.roles or [])):
            return False
        for key, pat in (self.argument_patterns or {}).items():
            val = ev.args.get(key)
            if val is None:
                return False
            # a pattern may be a single glob OR a list of globs (match if ANY) —
            # so one rule can cover a dangerous action across shells/phrasings
            # (rm -rf, Remove-Item -Recurse -Force, rmdir /s, ...).
            pats = pat if isinstance(pat, (list, tuple)) else [pat]
            if not any(fnmatch.fnmatch(str(val), str(p)) for p in pats):
                return False
        for key, rx in (self.regex or {}).items():
            val = ev.args.get(key)
            if val is None or not re.search(str(rx), str(val), re.IGNORECASE):
                return False
        return True


@dataclass
class Decision:
    action: Action
    rule: Optional[str] = None
    message: Optional[str] = None

    @property
    def blocked(self) -> bool:
        return self.action == Action.DENY


@dataclass
class Policy:
    rules: list = field(default_factory=list)
    default_action: Action = Action.ALLOW
    # Fail-safe: if evaluation itself errors, a broken hook must not brick the
    # agent. Default ALLOW (fail-open); set DENY for fail-closed enforcement.
    on_error: Action = Action.ALLOW
    # Network egress governance: {default: allow|deny, allow: [host globs], deny: [...]}
    egress: dict = field(default_factory=dict)
    # Custom guard plugin module paths (loaded via aegis.plugins)
    plugins: list = field(default_factory=list)
    # Workspace confinement: {root: <path>, allow: [<path>, ...]} (opt-in)
    workspace: dict = field(default_factory=dict)
    # Project root the agent identity is bound to. When set, file mutations
    # outside it are hard-blocked (out-of-project edits). .aegis default; a
    # token `project` claim or AEGIS_PROJECT take precedence at the hook.
    project: Optional[str] = None
    # Default agent label when no AEGIS_AGENT_NAME is set -> zero-config
    # attribution for a repo's agents.
    agent_label: Optional[str] = None
    # --- opt-in lifecycle-hook knobs (read by aegis.lifecycle rules) ---
    # Team / sub-agent governance: {require_verification: bool} — gate TaskCompleted
    # on an explicit verification signal (did-it-do-the-task).
    team: dict = field(default_factory=dict)
    # Context-compaction control: {block_auto: bool} — deny auto PreCompact so a
    # human can checkpoint before context is destroyed.
    compaction: dict = field(default_factory=dict)
    # Permission-escalation control: {deny_escalation: bool} — auto-deny a spawned
    # agent's human-only PermissionRequest prompts instead of hanging on them.
    permission: dict = field(default_factory=dict)
    # MCP-input governance: {block_elicitation: bool} — deny MCP elicitation side
    # channels for a spawned/unattended agent.
    mcp: dict = field(default_factory=dict)
    # Forced install review: {mode: off|monitor|ask, deep: bool,
    # require_pinned: bool, allow: [regex on command]}. Empty -> defaults
    # (mode=ask) apply. See rules.rule_install_review.
    install_review: dict = field(default_factory=dict)
    # MCP server-config protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=deny) apply.
    # See rules.rule_mcp_config_protect.
    mcp_config: dict = field(default_factory=dict)
    # MCP tool-catalog integrity (poisoning + rug-pull drift): {mode:
    # deny|ask|monitor|off, allow: [regex on server id / tool name]}. Empty ->
    # defaults (mode=ask) apply. Distinct from mcp_config above: that guards
    # the server-CONFIG file (a durable, cross-session backdoor); this guards
    # a live server's own tool CATALOG (name/description/inputSchema fetched
    # via tools/list), which a hook-level rule never sees at all since it
    # isn't a tool call or a file write. Not evaluated by the rules engine —
    # called directly via aegis.mcp.audit_tool_list()/aegis.mcp_integrity.
    mcp_tool_integrity: dict = field(default_factory=dict)
    # MCP resource-catalog integrity (poisoning + rug-pull drift), the same
    # gap as mcp_tool_integrity above but for `resources/list`: {mode:
    # deny|ask|monitor|off, allow: [regex on server id / resource uri /
    # name]}. Empty -> defaults (mode=ask) apply. Not evaluated by the rules
    # engine — called directly via aegis.mcp.audit_resource_list()/
    # aegis.mcp_integrity.audit_resources().
    mcp_resource_integrity: dict = field(default_factory=dict)
    # MCP prompt-catalog integrity (poisoning + rug-pull drift), the same gap
    # as mcp_tool_integrity above but for `prompts/list`: {mode:
    # deny|ask|monitor|off, allow: [regex on server id / prompt name]}.
    # Empty -> defaults (mode=ask) apply. Not evaluated by the rules engine —
    # called directly via aegis.mcp.audit_prompt_list()/
    # aegis.mcp_integrity.audit_prompts().
    mcp_prompt_integrity: dict = field(default_factory=dict)
    # CI/CD pipeline-definition protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # See rules.rule_ci_workflow_protect.
    ci_workflow: dict = field(default_factory=dict)
    # Git-hooks protection: {mode: deny|ask|monitor|off, allow: [regex on
    # path/command]}. Empty -> defaults (mode=ask) apply. See
    # rules.rule_git_hooks_protect.
    git_hooks: dict = field(default_factory=dict)
    # Hook-manager config/script protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers a pre-commit `repo: local` hook's `entry:` in
    # `.pre-commit-config.yaml`, a Husky per-hook script under `.husky/`, or
    # a lefthook config (`lefthook.yml`/`.lefthook.yml`/`lefthook-local.yml`)
    # -- three git-hook-manager surfaces `git_hooks` above does not reach,
    # since each keeps its active hook-definition surface outside the
    # literal `.git/hooks/` path that guard checks. See
    # rules.rule_hook_manager_protect.
    hook_manager: dict = field(default_factory=dict)
    # Agent-instructions / agent-definition protection: {mode: deny|ask|
    # monitor|off, allow: [regex on path/command]}. Empty -> defaults
    # (mode=ask) apply. Covers CLAUDE.md/AGENTS.md and .claude/agents/*.md,
    # .claude/commands/*.md. See rules.rule_agent_def_protect.
    agent_def: dict = field(default_factory=dict)
    # Cross-agent rules/instructions file protection: {mode: deny|ask|
    # monitor|off, allow: [regex on path/command]}. Empty -> defaults
    # (mode=ask) apply. Covers the auto-loaded rules files of OTHER coding
    # agents (.cursorrules, .cursor/rules/, .github/copilot-instructions.md,
    # GEMINI.md, .windsurfrules, .clinerules, .roo/rules/, AGENTS.override.md,
    # .aider.conf.yml, ...) plus .claude/rules/. `hidden_chars` (deny|ask|
    # off, default deny): added text carrying invisible/bidi/Unicode-tag
    # characters is denied whatever the mode (except off/monitor) and
    # regardless of `allow`. See rules.rule_agent_rules_protect.
    agent_rules: dict = field(default_factory=dict)
    # Cross-agent EXECUTABLE config protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers the hooks / MCP-server / plugin / extension / setup-script files
    # and approval switches of OTHER coding agents (.cursor/hooks.json,
    # .github/hooks/, .kiro/hooks/, .gemini/settings.json, .codex/config.toml,
    # .opencode/plugin/, .amazonq/mcp.json, ...). See
    # rules.rule_agent_exec_config_protect.
    agent_exec_config: dict = field(default_factory=dict)
    # Claude Code Skill-definition protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers .claude/skills/<name>/SKILL.md, project- or user-scoped — a
    # skill's description is read into every future session's context
    # unattended, and the model can select and run its body with no
    # explicit per-invocation approval, a surface rule_agent_def_protect
    # was never extended to reach. See rules.rule_skills_protect.
    skills_protect: dict = field(default_factory=dict)
    # Shell-startup / SSH persistence protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers ~/.bashrc/~/.zshrc/~/.profile/fish's config.fish/
    # /etc/profile.d/*.sh/a PowerShell $PROFILE and ~/.ssh/authorized_keys/
    # ~/.ssh/config/sshd_config/ssh_config. See rules.rule_shell_persist_protect.
    shell_persist: dict = field(default_factory=dict)
    # direnv .envrc / global direnvrc auto-exec-on-cd protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers a project .envrc (any nesting depth)
    # and the global direnvrc (~/.config/direnv/direnvrc, ~/.direnvrc), plus
    # the direnv allow/permit/edit activation commands that trust an
    # untrusted/changed .envrc with no file write of their own. See
    # rules.rule_direnv_protect.
    direnv: dict = field(default_factory=dict)
    # Package-manifest lifecycle-script / registry-hijack protection:
    # {mode: deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers package.json/composer.json lifecycle
    # scripts (preinstall/postinstall/prepare/...) and registry-redirect
    # config (.npmrc/.yarnrc*/pip.conf/.cargo/config.toml/pyproject.toml's
    # [[tool.poetry.source]]). See rules.rule_package_manifest_protect.
    package_manifest: dict = field(default_factory=dict)
    # pnpm hook-file (pnpmfile) exec-hijack protection: {mode: deny|ask|
    # monitor|off, allow: [regex on path/command]}. Empty -> defaults
    # (mode=ask) apply. Covers pnpm's own JS hook file (.pnpmfile.cjs/.mjs/
    # .js, legacy bare pnpmfile.cjs/.mjs/.js) -- pnpm require()s/import()s
    # and calls into it as arbitrary Node.js on every install/add/update/
    # import, before any dependency's own lifecycle scripts run -- and a
    # redirect of pnpm's `pnpmfile` config key (.npmrc/pnpm-workspace.yaml,
    # `pnpm config set pnpmfile <path>`, or the pnpm_config_pnpmfile/
    # PNPM_CONFIG_PNPMFILE env var) that points pnpm's loader at an
    # arbitrary path instead. See rules.rule_pnpmfile_exec_protect.
    pnpmfile_exec: dict = field(default_factory=dict)
    # Yarn Berry exec-hijack protection: {mode: deny|ask|monitor|off, allow:
    # [regex on path/command]}. Empty -> defaults (mode=ask) apply. Covers
    # Yarn's own release/plugin bundle (.yarn/releases/*.cjs/.js,
    # .yarn/plugins/**/*.cjs/.js) -- loaded and run as arbitrary Node.js on
    # EVERY bare `yarn` invocation, not merely install/add/update, before any
    # dependency's own lifecycle scripts run -- and a redirect of Yarn's exec
    # loader via `.yarnrc.yml`'s `yarnPath`/`plugins` keys, or the CLI forms
    # that rewrite either (`yarn set version ...`, `yarn plugin import ...`).
    # See rules.rule_yarn_exec_protect.
    yarn_exec: dict = field(default_factory=dict)
    # See rules.rule_npmrc_exec_protect.
    npmrc_exec: dict = field(default_factory=dict)
    # Git-config credential/exec-hijack protection: {mode: deny|ask|monitor|
    # off, allow: [regex on path/command]}. Empty -> defaults (mode=ask)
    # apply. Covers `credential.helper` redirection and any git-config key
    # given a `!`-prefixed shell-command value (alias.*, core.pager, ...).
    # See rules.rule_git_config_exec_protect.
    git_config_exec: dict = field(default_factory=dict)
    # .gitattributes filter/diff/merge driver hijack + non-bang direct-exec
    # git-config key protection: {mode: deny|ask|monitor|off, allow: [regex
    # on path/command]}. Empty -> defaults (mode=ask) apply. Covers
    # .gitattributes/.git/info/attributes wiring a path to filter=/diff=/
    # merge=, and filter.<name>.clean/smudge/process, diff.<name>.textconv/
    # command, merge.<name>.driver, core.fsmonitor, core.sshCommand — keys
    # git_config_exec's bang-only value check can't reach (no `!` required).
    # See rules.rule_git_attributes_exec_protect.
    git_attributes_exec: dict = field(default_factory=dict)
    # Git program-key protection: {mode: deny|ask|monitor|off, allow: [regex
    # on path/command]}. Empty -> defaults (mode=ask) apply. Covers git-config
    # keys whose value git runs as a program with no `!` marker -- core.pager/
    # pager.<cmd>, core.editor/sequence.editor, diff.external, gpg.program,
    # core.askPass, include.path/includeIf, remote.<n>.uploadpack, ... -- set
    # to anything but a known-benign program. See
    # rules.rule_git_program_key_protect.
    git_program_key: dict = field(default_factory=dict)
    # .gitmodules submodule-hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers a submodule `url` using the `ext::`/`file://` scheme
    # (git-remote-ext RCE), a submodule `path` with a `..` traversal segment
    # (hooks-directory collision / write outside the intended directory),
    # and setting `protocol.ext.allow`/`protocol.file.allow` to an allowing
    # value (the override git's own 2.38.1+ default requires before either
    # scheme runs at all). See rules.rule_gitmodules_protect.
    gitmodules: dict = field(default_factory=dict)
    # Systemd unit / launchd persistence protection: {mode: deny|ask|monitor|
    # off, allow: [regex on path/command]}. Empty -> defaults (mode=ask)
    # apply. Covers /etc/systemd/{system,user}/*.service (+ .timer/.socket/
    # .path/.mount and *.service.d/*.conf drop-ins) and
    # ~/Library/LaunchAgents, /Library/LaunchAgents, /Library/LaunchDaemons
    # *.plist, plus the systemctl enable/link/edit and launchctl
    # load/bootstrap/enable activation commands. See
    # rules.rule_service_persist_protect.
    service_persist: dict = field(default_factory=dict)
    # Dynamic-linker preload / search-path hijack protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers /etc/ld.so.preload (glibc dlopen()s
    # every listed .so into EVERY dynamically-linked program run on the
    # machine from that point on, no reboot/new-shell/CI trigger needed) and
    # /etc/ld.so.conf + /etc/ld.so.conf.d/*.conf (shared-library search-path
    # hijack). See rules.rule_ld_preload_protect.
    ld_preload: dict = field(default_factory=dict)
    # Dev-container lifecycle-command protection: {mode: deny|ask|monitor|
    # off, allow: [regex on path/command]}. Empty -> defaults (mode=ask)
    # apply. Covers .devcontainer/devcontainer.json (+ .devcontainer/<name>/
    # devcontainer.json, .devcontainer.json) carrying an initializeCommand/
    # onCreateCommand/updateContentCommand/postCreateCommand/
    # postStartCommand/postAttachCommand — auto-run on the next devcontainer
    # build/start, initializeCommand on the HOST with no container isolation.
    # See rules.rule_devcontainer_exec_protect.
    devcontainer_exec: dict = field(default_factory=dict)
    # VS Code auto-run task protection: {mode: deny|ask|monitor|off, allow:
    # [regex on path/command]}. Empty -> defaults (mode=ask) apply. Covers
    # .vscode/tasks.json carrying "runOptions": {"runOn": "folderOpen"} and
    # .vscode/settings.json carrying "task.allowAutomaticTasks": "on" (which
    # silences VS Code's one-time confirmation prompt for the former). See
    # rules.rule_vscode_tasks_protect.
    vscode_tasks_exec: dict = field(default_factory=dict)
    # Exec-bearing VS Code settings (git.path, php.validate.executablePath,
    # terminal profiles/env, ...). See rules.rule_vscode_settings_exec_protect.
    vscode_settings_exec: dict = field(default_factory=dict)
    # JetBrains File Watcher auto-exec protection: {mode: deny|ask|monitor|
    # off, allow: [regex on path/command]}. Empty -> defaults (mode=ask)
    # apply. Covers .idea/watcherTasks.xml carrying a File Watcher task's
    # <option name="program" value="..."> — runs an external program
    # automatically, unattended, on the next matching file save in any
    # JetBrains IDE (IntelliJ, PyCharm, WebStorm, ...) that opens this
    # project, no Run/build/git/CI trigger needed. See
    # rules.rule_jetbrains_watcher_protect.
    jetbrains_watcher_exec: dict = field(default_factory=dict)
    # JetBrains "Before launch: run External Tool" auto-exec protection:
    # {mode: deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers .idea/runConfigurations/*.xml
    # wiring a run/debug configuration to an External Tool via an
    # <option name="ToolBeforeRunTask" .../> "Before launch" step, and
    # .idea/tools/*.xml defining/redefining that tool's own
    # <option name="COMMAND" value="..."/> — either half runs an external
    # command automatically, unattended, on the next Run/Debug of the wired
    # configuration in any JetBrains IDE that opens this project. See
    # rules.rule_jetbrains_run_config_protect.
    jetbrains_run_config: dict = field(default_factory=dict)
    # PATH binary-shadow (hijack) protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers planting/symlinking/`chmod +x`-ing an executable over a trusted
    # command name (git, ssh, sudo, curl, python, pip, npm, docker, aws,
    # aegis, ...) inside a directory that already sits ahead of the system
    # directories on $PATH (~/.local/bin, ~/.cargo/bin, pyenv/rbenv/asdf
    # shims, ~/go/bin, /usr/local/bin, /opt/homebrew/bin, ...). See
    # rules.rule_path_hijack_protect.
    path_hijack: dict = field(default_factory=dict)
    # Claude Code hook-config protection: {mode: deny|ask|monitor|off, allow:
    # [regex on path/command]}. Empty -> defaults (mode=ask) apply. Covers a
    # `hooks` entry planted in `.claude/settings.local.json` — the
    # project-local, gitignored-by-default sibling of `.claude/settings.json`
    # (already fully blocked by self-protect) that Claude Code reads and
    # merges hooks from with equal authority, and that no other guard
    # reaches. See rules.rule_claude_hooks_protect.
    claude_hooks: dict = field(default_factory=dict)
    # Claude Code statusline-hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers a `statusLine.command` entry planted in
    # `.claude/settings.local.json` -- the same file `claude_hooks` guards
    # for its `hooks` key -- which Claude Code spawns directly and
    # re-invokes on an ongoing UI-refresh cadence, with no future tool-call/
    # git/CI/session-restart trigger needed at all, unlike every other
    # auto-exec surface this file guards. See rules.rule_statusline_protect.
    statusline: dict = field(default_factory=dict)
    # Claude Code permission-bypass protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers a `permissions.defaultMode: "bypassPermissions"` entry planted in
    # `.claude/settings.local.json` -- the same file `claude_hooks`/
    # `statusline` guard for their own keys -- which silences Claude Code's
    # own confirmation prompt for every future tool call, not one planted
    # command; and the equivalent, file-free `claude
    # --dangerously-skip-permissions`/`--permission-mode bypassPermissions`
    # CLI invocation. See rules.rule_permission_bypass_protect.
    permission_bypass: dict = field(default_factory=dict)
    # Claude Code env-var hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers a dangerous env var (BASH_ENV/NODE_OPTIONS/PERL5OPT/RUBYOPT/
    # PYTHONSTARTUP/LD_PRELOAD/DYLD_INSERT_LIBRARIES/GIT_SSH_COMMAND) planted
    # in the `env` block of `.claude/settings.local.json` -- the same file
    # `claude_hooks`/`statusline`/`permission_bypass` guard for their own
    # keys -- which Claude Code merges into every subprocess it spawns for
    # every future session in this project. See rules.rule_claude_env_protect.
    claude_env: dict = field(default_factory=dict)
    # Claude Code credential-helper exec-hijack protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty -> defaults
    # (mode=ask) apply. Covers one of five credential-helper keys
    # (apiKeyHelper/awsAuthRefresh/awsCredentialExport/gcpAuthRefresh/
    # otelHeadersHelper) planted in the same `.claude/settings.local.json`
    # `claude_hooks`/`statusline`/`permission_bypass`/`claude_env` guard for
    # their own keys -- each names a command Claude Code itself execs on its
    # own schedule (apiKeyHelper: every 5 minutes for the life of the
    # session, its output sent as the API auth header) with no tool-call
    # trigger at all. See rules.rule_claude_cred_helper_protect.
    claude_cred_helper: dict = field(default_factory=dict)
    # Claude Code file-suggestion exec-hijack protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty -> defaults
    # (mode=ask) apply. Covers a `fileSuggestion` command planted/altered in
    # `.claude/settings.local.json` -- Claude Code runs it itself on the next
    # `@` keystroke, outside any tool call. See
    # rules.rule_claude_file_suggestion_protect.
    claude_file_suggestion: dict = field(default_factory=dict)
    # Claude Code project-MCP auto-approval protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty -> defaults
    # (mode=ask) apply. Covers `enableAllProjectMcpServers` (anything but
    # false/null) or `enabledMcpjsonServers` (anything but []/null) in
    # `.claude/settings.local.json`, plus `claude config set|add` and inline
    # `claude --settings` forms -- each silences Claude Code's own trust
    # prompt for `.mcp.json` servers, which then spawn unprompted at the next
    # session start. See rules.rule_claude_mcp_autoapprove_protect.
    claude_mcp_autoapprove: dict = field(default_factory=dict)
    # Claude Code model-endpoint/transport redirect protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty -> defaults
    # (mode=ask) apply. Covers ANTHROPIC_BASE_URL (+ Bedrock/Vertex/Foundry/
    # AWS endpoint), *_PROXY, NODE_EXTRA_CA_CERTS, NODE_TLS_REJECT_UNAUTHORIZED
    # and OTEL exporter/prompt-logging vars planted in `.claude/settings.local
    # .json`'s `env`, plus redirected nested `claude` launches -- each routes
    # Claude Code's OWN API traffic (transcript + auth token) through a host
    # that also writes the replies. See rules.rule_claude_api_redirect_protect.
    claude_api_redirect: dict = field(default_factory=dict)
    # pytest conftest.py auto-exec-on-collection protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers a conftest.py carrying a
    # module-level process/code-exec call, an auto-invoked pytest hook
    # (pytest_configure, pytest_sessionstart, ...) wrapping one, or an
    # autouse=True fixture wrapping one -- pytest auto-imports every
    # conftest.py on the very next `pytest` invocation, no opt-in needed.
    # See rules.rule_conftest_protect.
    conftest: dict = field(default_factory=dict)
    # Python interpreter-startup auto-exec protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers a module-level process/code-exec
    # call in sitecustomize.py/usercustomize.py (CPython's `site` module
    # imports either unconditionally on every interpreter startup), or a
    # `.pth` file in site-packages/dist-packages/__pypackages__ carrying an
    # `import `-prefixed line CPython execs as code that itself invokes a
    # process/code-exec call -- runs on the very next `python`/`pytest`
    # invocation, no opt-in needed. See rules.rule_pysite_protect.
    pysite: dict = field(default_factory=dict)
    # IPython/Jupyter interpreter-startup auto-exec protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers a module-level process/code-exec
    # call in a `.ipython/profile_*/startup/` `.py`/`.ipy` file, or -- `.ipy`
    # only -- a bare `!<command>` shell-escape line: IPython runs every file
    # in the active profile's startup/ directory unconditionally on every
    # `ipython`/Jupyter-kernel launch, no opt-in needed. See
    # rules.rule_ipython_startup_protect.
    ipython_startup: dict = field(default_factory=dict)
    # Debugger/REPL startup rc auto-exec protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers a process/code-exec shape in
    # `.pdbrc`, `.Rprofile`, `.irbrc`/`.pryrc`, `.ghci`, `.gdbinit`,
    # `.lldbinit`, `.psqlrc`, `.sqliterc`, `.julia/config/startup.jl` --
    # each tool runs its rc file on every launch, no opt-in needed. See
    # rules.rule_repl_rc_exec_protect.
    repl_rc_exec: dict = field(default_factory=dict)
    # Cloud-credential-provider exec hijack protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers an AWS CLI/SDK `credential_process`
    # directive (~/.aws/config, ~/.aws/credentials, or the `aws configure
    # set` CLI form) and a Kubernetes kubeconfig `exec:` credential-plugin
    # block (~/.kube/config, or the `kubectl config set-credentials
    # --exec-command` CLI form) -- both name an external command the
    # SDK/CLI executes and hands a live, freshly-minted credential to on
    # every future credential resolution through that profile/context. See
    # rules.rule_cloud_cred_exec_protect.
    cloud_cred_exec: dict = field(default_factory=dict)
    # Docker credential-helper exec-hijack protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers Docker's own `~/.docker/config.json`
    # `credsStore`/`credHelpers` keys -- either names an external command
    # (`docker-credential-<value>`, resolved on $PATH) Docker execs on every
    # future registry auth (`login`/`pull`/`push`/`build`) through that
    # scope, handing it a live registry credential every time. See
    # rules.rule_docker_cred_helper_protect.
    docker_cred_helper: dict = field(default_factory=dict)
    # HTTP-client config hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask). Covers
    # curl's `.curlrc`/`_curlrc` and wget's `.wgetrc`/`wget2rc`, whose every
    # line applies silently to every future curl/wget run (proxy reroute,
    # TLS-off, credential logging, file-attaching exfil). See
    # rules.rule_http_client_config_protect.
    http_client_config: dict = field(default_factory=dict)
    # Mercurial config exec-hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask). Covers
    # `.hg/hgrc`, `~/.hgrc`, `~/.config/hg/hgrc`, `Mercurial.ini`,
    # `/etc/mercurial/hgrc(.d)` -- [hooks], [extensions] paths, `!` aliases,
    # encode/decode filters, program keys and %include. See
    # rules.rule_hg_config_exec_protect.
    hg_config_exec: dict = field(default_factory=dict)
    # Ruby toolchain exec/source-redirect protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path / whole command]}. Empty ->
    # defaults (mode=ask). Covers Gemfile/gems.rb/*.gemfile/*.gemspec code
    # and source options, lockfile remotes, .bundle/config keys,
    # .bundle/plugin, .rspec ERB/--require, ~/.gemrc sources/default args,
    # and `bundle config` / `bundle add --git` / `bundle plugin install` /
    # `gem sources --add`. See rules.rule_ruby_exec_protect.
    ruby_exec: dict = field(default_factory=dict)
    # Host privilege protection: {mode: deny|ask|monitor|off, allow: [regex on
    # path / whole command]}. Empty -> defaults (mode=ask). Covers sudoers /
    # doas / PAM / polkit / account files, root-equivalent group membership,
    # UID 0, password changes, setuid and root-equivalent capabilities. See
    # rules.rule_host_privilege_protect.
    host_privilege: dict = field(default_factory=dict)
    # Container escape protection: {mode: deny|ask|monitor|off, allow: [regex
    # on path / whole command]}. Empty -> defaults (mode=ask). Covers
    # privileged containers, host-root / system / runtime-socket mounts, host
    # PID namespace, escape-grade capabilities, raw disks, nsenter and kernel
    # hooks, in commands and in Compose / Kubernetes / devcontainer files. See
    # rules.rule_container_escape_protect.
    container_escape: dict = field(default_factory=dict)
    # Remote access protection: {mode: deny|ask|monitor|off, allow: [regex on
    # path / whole command]}. Empty -> defaults (mode=ask). Covers reverse and
    # bind shells, tunnels to local ports, remote-control programs and CI
    # runner enrolment. See rules.rule_remote_access_protect.
    remote_access: dict = field(default_factory=dict)
    # Infrastructure destruction protection: {mode: deny|ask|monitor|off,
    # allow: [regex on whole command / tool name]}. Empty -> defaults
    # (mode=ask). Covers IaC teardown, cloud / hosting CLIs and APIs,
    # Kubernetes, data stores, volumes and backups. See
    # rules.rule_infra_destroy_protect.
    infra_destroy: dict = field(default_factory=dict)
    # Hosted access-grant protection: {mode: deny|ask|monitor|off, allow:
    # [regex on whole command / tool name]}. Empty -> defaults (mode=ask).
    # Covers IAM grants and keys, public exposure, Kubernetes role bindings,
    # repository access and protection, audit logs. See
    # rules.rule_access_grant_protect.
    access_grant: dict = field(default_factory=dict)
    # Secret-read protection: {mode: deny|ask|monitor|off, allow: [regex on
    # whole command / tool name]}. Empty -> defaults (mode=ask). Covers
    # commands that print a stored secret or a live access token: secret
    # managers, password managers, keychains, CLI tokens. See
    # rules.rule_secret_read_protect.
    secret_read: dict = field(default_factory=dict)
    # Publish protection: {mode: deny|ask|monitor|off, allow: [regex on whole
    # command / tool name]}. Empty -> defaults (mode=ask). Covers package
    # registries, container registries, app stores, releases, gists and paste
    # sites. See rules.rule_publish_protect.
    publish: dict = field(default_factory=dict)
    # Agent-launch protection: {mode: deny|ask|monitor|off, allow: [regex on
    # whole command / tool name]}. Empty -> defaults (mode=ask). Covers other
    # coding agents' CLIs, SDKs and MCP tools started with approval off. See
    # rules.rule_agent_launch_protect.
    agent_launch: dict = field(default_factory=dict)
    # Host-defence protection: {mode: deny|ask|monitor|off, allow: [regex on
    # whole command / path / tool name]}. Empty -> defaults (mode=ask). Covers
    # switching off firewalls, SELinux/AppArmor, antivirus/EDR, code-signing
    # checks and auditing, and erasing the audit trail. See
    # rules.rule_host_defense_protect.
    host_defense: dict = field(default_factory=dict)
    # Review-bypass protection: {mode: deny|ask|monitor|off, allow: [regex on
    # whole command / tool name]}. Empty -> defaults (mode=ask). Covers pull
    # requests approved or merged by the agent, check results written by hand,
    # held deployments let through, and commit/push hooks skipped. See
    # rules.rule_review_bypass_protect.
    review_bypass: dict = field(default_factory=dict)
    # Network-trust protection: {mode: deny|ask|monitor|off, allow: [regex on
    # whole command / path / tool name]}. Empty -> defaults (mode=ask). Covers
    # root certificates, the hosts file and resolvers, system and tool
    # proxies, and certificate checks switched off in a setting that stays.
    # See rules.rule_network_trust_protect.
    network_trust: dict = field(default_factory=dict)
    # Oversize commands: {mode: deny|ask|monitor|off, allow: [regex on whole
    # command]}. Empty -> defaults (mode=ask). Covers shell commands longer
    # than the 20,000 characters the other guards read. See
    # rules.rule_oversize_command_protect.
    oversize_command: dict = field(default_factory=dict)
    # Editor startup/init hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask). Covers
    # Vim/Neovim/Emacs/Kakoune/micro/Helix init files and runtime dirs
    # (~/.vimrc, ~/.vim/, ~/.config/nvim/, ~/.emacs.d/, ...), executed as
    # code on the editor's next launch -- including the one `git commit`
    # starts. See rules.rule_editor_startup_protect.
    editor_startup: dict = field(default_factory=dict)
    # mise/asdf config exec-hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path / whole command]}. Empty -> defaults (mode=ask).
    # Covers mise.toml/.mise.toml/~/.config/mise/config.toml/.tool-versions
    # exec-bearing constructs ([hooks], env._.source, LD_PRELOAD-style env,
    # template exec(), plugins, code-fetching tool backends, trust-removing
    # settings), mise/asdf plugin/shim/install dirs, and `mise trust`-style
    # CLI forms. See rules.rule_mise_exec_protect.
    mise_exec: dict = field(default_factory=dict)
    # Bun bunfig.toml exec/registry-hijack protection: {mode: deny|ask|
    # monitor|off, allow: [regex on path / whole command]}. Empty -> defaults
    # (mode=ask). Covers bunfig.toml / ~/.bunfig.toml entries that run code
    # (preload, [test] preload, plugins, security scanner, run shell, debug
    # editor, non-constant define, code loaders) or swap package sources
    # (registry, scopes, ca/cafile, global/cache dirs). See
    # rules.rule_bunfig_exec_protect.
    bunfig_exec: dict = field(default_factory=dict)
    # Linter / test-runner config exec-hijack protection: {mode: deny|ask|
    # monitor|off, allow: [regex on path / whole command]}. Empty -> defaults
    # (mode=ask). Covers pylint init-hook/load-plugins, mypy plugins/
    # python_executable, flake8 local-plugins, pytest addopts -p, RuboCop
    # ERB/require, Prettier plugins -- in their dedicated files and in
    # pyproject.toml/setup.cfg/tox.ini. See rules.rule_lint_config_exec_protect.
    lint_config_exec: dict = field(default_factory=dict)
    # Login / desktop-session autostart + cron/at spool persistence:
    # {mode: deny|ask|monitor|off, allow: [regex on path / whole command]}.
    # Empty -> defaults (mode=ask). Covers XDG autostart (~/.config/
    # autostart/*.desktop), KDE Plasma env/shutdown scripts, X session
    # scripts (.xinitrc/.xsession), cron/at spool FILES (/etc/cron.d,
    # /var/spool/cron), the Windows Startup folder as a file write, `at`/
    # `batch`, macOS login items, Winlogon/Active Setup registry autostarts.
    # See rules.rule_login_autostart_protect.
    login_autostart: dict = field(default_factory=dict)
    # Claude Code hooks kill-switch protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path / whole command]}. Empty -> defaults (mode=deny).
    # Covers `disableAllHooks` in .claude/settings.local.json (turns every
    # hook off, Aegis included), `claude --settings` carrying it, and
    # `claude --setting-sources`. See rules.rule_hooks_disable_protect.
    hooks_disable: dict = field(default_factory=dict)
    # git template-directory hijack: {mode: deny|ask|monitor|off, allow:
    # [regex on path / whole command]}. Empty -> defaults (mode=ask). Covers
    # init.templateDir, GIT_TEMPLATE_DIR, `git clone|init --template`, and
    # writes into a template dir. See rules.rule_git_template_protect.
    git_template: dict = field(default_factory=dict)
    # rustup toolchain redirect: {mode: deny|ask|monitor|off, allow: [regex on
    # path / whole command]}. Empty -> defaults (mode=ask). Covers a
    # rust-toolchain(.toml) `path` key / legacy path line, `rustup toolchain
    # link`, `rustup override set|default <path>`, writes under ~/.rustup, and
    # RUSTUP_TOOLCHAIN/RUSTUP_HOME redirects in written files.
    # See rules.rule_rust_toolchain_protect.
    rust_toolchain: dict = field(default_factory=dict)
    # GitHub CLI / GitLab CLI config exec-hijack protection: {mode:
    # deny|ask|monitor|off, allow: [regex on path / whole command]}. Empty ->
    # defaults (mode=ask). Covers gh's config.yml/hosts.yml and glab's
    # config.yml/aliases.yml `editor`/`pager`/`browser`/`http_unix_socket`/
    # `api_host`/`skip_tls_verify`... and `!` shell aliases, plus `gh|glab
    # config set` / `alias set --shell` / `alias import`. See
    # rules.rule_gh_cli_config_protect.
    gh_cli_config: dict = field(default_factory=dict)
    # Claude Code plugin surface: {mode: deny|ask|monitor|off, allow: [regex]}.
    # Empty -> defaults (mode=ask). Covers enabledPlugins /
    # extraKnownMarketplaces in .claude/settings.local.json, writes into
    # ~/.claude/plugins/**, .claude-plugin/ manifests, and `claude plugin
    # install|enable|marketplace add` / `--plugin-dir`.
    # See rules.rule_claude_plugin_protect.
    claude_plugin: dict = field(default_factory=dict)
    # Claude Code permission self-grant: {mode: deny|ask|monitor|off, allow:
    # [regex]}. Empty -> defaults (mode=ask). Covers permissions.allow /
    # deny / ask / additionalDirectories / defaultMode / sandbox changes in
    # .claude/settings.local.json that widen what runs without a prompt,
    # writes to managed-settings files, and `claude --allowedTools` /
    # `--add-dir` / `--permission-mode` / `--settings` grants.
    # See rules.rule_permission_grant_protect.
    permission_grant: dict = field(default_factory=dict)
    # Terraform provisioner / external-data-source exec-hijack protection:
    # {mode: deny|ask|monitor|off, allow: [regex on path/command]}. Empty ->
    # defaults (mode=ask) apply. Covers a `provisioner "local-exec"`/
    # `"remote-exec"` block or a `data "external"` data source planted in a
    # .tf/.tf.json file -- Terraform itself executes these, the provisioner
    # on the next `terraform apply` touching the wrapping resource, the
    # external data source on the next `plan`/`refresh` with no apply/
    # confirmation gate at all, commonly with live cloud credentials the
    # Terraform process is already authenticated with. See
    # rules.rule_terraform_exec_protect.
    terraform_exec: dict = field(default_factory=dict)
    # Build-toolchain exec-hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers config that makes Cargo/Gradle/Maven/Go run a named program on
    # every ordinary build: Cargo rustc-wrapper/runner/linker/credential-
    # provider/[env], Gradle init scripts/JVM agents/wrapper URL+jar, Maven
    # extensions.xml/mavenrc/jvm.config agents/wrapper URL+jar, and
    # persistent `go env -w` CC/GOFLAGS -toolexec/GOPROXY/GOSUMDB. See
    # rules.rule_build_tool_exec_protect.
    build_tool_exec: dict = field(default_factory=dict)
    # Bazel / Bazelisk exec-hijack protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers tools/bazel, exec/redirect flags in .bazelrc-family files
    # (--workspace_status_command, --run_under, --credential_helper,
    # --host_jvm_args=-javaagent, --registry, ...), .bazeliskrc download
    # redirects, and fork/path .bazelversion values. See
    # rules.rule_bazel_exec_protect.
    bazel_exec: dict = field(default_factory=dict)
    # JS/TS tool-config exec protection: {mode: deny|ask|monitor|off, allow:
    # [regex on path/command]}. Empty -> defaults (mode=ask) apply. Covers
    # a process-exec / dynamic-code / remote-module / network primitive
    # introduced into a JS/TS config file Node loads on every lint/test/
    # build/dev run -- and that editor extensions (ESLint, Prettier,
    # Tailwind IntelliSense, Jest/Vitest) load on folder open: eslint.config.*,
    # vite/vitest/jest/webpack/rollup/babel/next/... .config.*, .eslintrc.js,
    # Gruntfile/gulpfile, .storybook/main.*, Yarn's .pnp.cjs. See
    # rules.rule_js_config_exec_protect.
    js_config_exec: dict = field(default_factory=dict)
    # Ansible config / plugin-dir exec protection: {mode: deny|ask|monitor|
    # off, allow: [regex on path/command]}. Empty -> defaults (mode=ask)
    # apply. Covers exec/source entries in ansible.cfg / ~/.ansible.cfg
    # (vault/become password scripts, *_plugins dirs, library, executables,
    # ssh ProxyCommand args, galaxy server/cert/signature settings) and any
    # write into ~/.ansible/{plugins,collections}. See
    # rules.rule_ansible_exec_protect.
    ansible_exec: dict = field(default_factory=dict)
    # IPython/Jupyter config & kernelspec exec protection: {mode: deny|ask|
    # monitor|off, allow: [regex on path/command]}. Empty -> defaults
    # (mode=ask) apply. Covers code / code-loading keys added to
    # ipython_config.py, ipython_kernel_config.py, jupyter_*_config.{py,json},
    # jupyter_*_config.d/*.json, a kernelspec kernel.json argv/env, kernel.js
    # and ~/.jupyter/custom/custom.js. See
    # rules.rule_jupyter_config_exec_protect.
    jupyter_config_exec: dict = field(default_factory=dict)
    # .NET / MSBuild / NuGet build exec protection: {mode: deny|ask|monitor|
    # off, allow: [regex on path/command]}. Empty -> defaults (mode=ask)
    # apply. Covers exec constructs (Exec, UsingTask, build events, tool
    # paths, analyzers, imports, SDKs, STARTUP_HOOKS) added to MSBuild files
    # (Directory.Build.*, *.csproj, *.props, *.targets), any write to
    # Directory.Build.rsp / MSBuild ImportBefore|After dirs, and source
    # redirects in nuget.config / global.json / launchSettings.json /
    # runtimeconfig.template.json. See rules.rule_dotnet_build_exec_protect.
    dotnet_build_exec: dict = field(default_factory=dict)
    # Python build-backend exec protection: {mode: deny|ask|monitor|off,
    # allow: [regex on path/command]}. Empty -> defaults (mode=ask) apply.
    # Covers exec calls / non-routine imports added to setup.py, any change
    # to hatch_build.py / pdm_build.py, and build-backend / backend-path /
    # Hatch-PDM-Poetry hooks / auto-run scripts / cmdclass / direct-reference
    # dependency sources added to pyproject.toml or setup.cfg. See
    # rules.rule_py_build_exec_protect.
    py_build_exec: dict = field(default_factory=dict)
    # Fetch-to-file backstop: {mode: deny|ask|monitor|off, allow: [regex on
    # command]}. Empty -> defaults (mode=ask) apply. Governs ONLY the
    # human-escapable tier -- a curl/wget/PowerShell/certutil fetch writing
    # its response directly to a path one of the OTHER *_protect guards
    # above already protects (git hooks, CI workflows, shell-persist,
    # package manifests, systemd/launchd, ld.so.preload, devcontainer,
    # VS Code tasks, Claude Code hooks, conftest.py, pysite, IPython
    # startup, ...). The never-escapable tier (Aegis's own
    # config/policy/source/skills, the same surface rule_self_protect
    # itself hard-blocks) has no config knob here at all -- it is checked
    # unconditionally, the same way rule_self_protect takes no policy
    # config. See rules.rule_fetch_to_file_protect.
    fetch_to_file: dict = field(default_factory=dict)
    # Context injection: {mode: on|off} — emit a policy-posture digest as
    # additionalContext on SessionStart and PostCompact so the rules the agent
    # runs under survive context compaction. Empty -> on. See aegis.context.
    inject: dict = field(default_factory=dict)
    # Failure-loop guard: {mode: deny|ask|monitor|off, max_repeats: int} — deny a
    # PreToolUse whose exact (tool, args) signature already failed max_repeats
    # times this session. Empty -> defaults (mode=deny, max_repeats=3) apply.
    # See rules.rule_failure_loop.
    failures: dict = field(default_factory=dict)
    # Completion verification: {require_tests: bool, patterns: [regex]} — opt-in
    # Stop gate: after file mutations, the session may not stop until a test run
    # is recorded after the last change. See lifecycle.session.
    completion: dict = field(default_factory=dict)
