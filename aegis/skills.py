"""Shipped agent skills (AEGI-20): the guidance half of enforcement.

Hooks are the teeth; these skills are the manual. Each is a Claude Code skill
(``.claude/skills/<name>/SKILL.md``) installed alongside the hooks by ``aegis
install`` so a blocked agent can self-correct instead of retry-looping, and a
human can ask the agent for its own rap sheet:

- **aegis-explain-block** — why the last action was denied + the compliant path.
  Deny messages point here (see the claude_code adapter), turning a hard deny
  into course-correction.
- **aegis-status** — the active posture: policy validity, knobs, guard surface.
- **aegis-report** — the accountability rap sheet from the audit trail.
- **aegis-policy** — how to change policy SAFELY (edit YAML + validate; never
  the enforcement files, which self-protect blocks anyway).

Every file carries a managed-by marker; install overwrites only its own files
(marker present or file absent) and uninstall removes only marked ones — the
same merge-never-clobber contract as the hook installer. The skills themselves
are guidance, not enforcement: self-protect blocks agents from rewriting them
(patterns.AEGIS_SKILL_PATH_RE), so the guidance can't be quietly subverted.
"""
from __future__ import annotations

from pathlib import Path

MARKER = "<!-- managed-by: aegis -->"

# Rule name -> one-line remedy, embedded in aegis-explain-block so the agent can
# map any deny to its compliant path without reading Aegis source.
_REMEDIES = """\
| rule | why it fired | the compliant path |
|---|---|---|
| containment-credentials | touched an SSH/cloud/browser/OS credential store | work without stored credentials; ask the human to provide scoped secrets |
| containment-persistence | installed autorun/service/scheduled-task persistence | don't persist; run the task in-session |
| containment-exfiltration | uploaded local files to the network | keep data local; the human can share files deliberately |
| self-protect | wrote/deleted Aegis config, policy, engine source, or an aegis-* skill | leave Aegis alone; ask the human to change policy via `aegis-policy` |
| aegis-env-protect | tried to set AEGIS_NO_BUILTINS/AEGIS_PLUGINS/AEGIS_POLICIES/AEGIS_HOME/AEGIS_AUDIT/AEGIS_PROJECT/AEGIS_WORKSPACE (each disables, redirects, or injects code into the enforcement engine itself) | never escapable — leave Aegis's own env vars alone; ask the human to reconfigure Aegis directly, outside the tool-call loop |
| mcp-config-protect | wrote an MCP server config (durable auto-run backdoor) | ask the human; they can set AEGIS_ALLOW_MCP_CONFIG=1 after review |
| ci-workflow-protect | wrote a CI/CD pipeline definition (runs later, on the CI runner) | ask the human; they can set AEGIS_ALLOW_CI_WORKFLOW=1 after review |
| git-hooks-protect | wrote a git hook / redirected core.hooksPath (runs later, untracked by git) | ask the human; they can set AEGIS_ALLOW_GIT_HOOKS=1 after review |
| hook-manager-protect | wrote a pre-commit `repo: local` hook entry, a Husky `.husky/<hook>` script, or a lefthook config (runs on the next git commit/push, a surface git-hooks-protect's own `.git/hooks/` path check doesn't reach) | ask the human; they can set AEGIS_ALLOW_HOOK_MANAGER=1 after review |
| agent-def-protect | wrote CLAUDE.md/AGENTS.md or a .claude/agents or .claude/commands definition (auto-loaded/auto-invoked next session) | ask the human; they can set AEGIS_ALLOW_AGENT_DEF=1 after review |
| agent-rules-protect | wrote another coding agent's auto-loaded rules/instructions file (.cursorrules, .cursor/rules, .github/copilot-instructions.md, GEMINI.md, .windsurfrules, .clinerules, .roo/rules, AGENTS.override.md, .aider.conf.yml, .claude/rules, ...); a hard deny means the text carried invisible/bidi/Unicode-tag characters | ask the human; they can set AEGIS_ALLOW_AGENT_RULES=1 after review. If denied for hidden characters, rewrite the content without them |
| agent-exec-config-protect | wrote another coding agent's EXECUTABLE config -- hooks (.cursor/hooks.json, .github/hooks/, .kiro/hooks/, .windsurf/hooks.json), non-Claude MCP server files (.amazonq/mcp.json, .roo/mcp.json, .gemini/settings.json mcpServers, .codex/config.toml mcp_servers/notify), plugins/extensions (.opencode/plugin/, .gemini/extensions/), setup scripts (.openhands/setup.sh) or approval switches -- or registered one from that agent's CLI | ask the human; they can set AEGIS_ALLOW_AGENT_EXEC_CONFIG=1 after review |
| shell-persist-protect | wrote a shell startup/profile file or an SSH persistence target (runs on the next shell open / ssh connection) | ask the human; they can set AEGIS_ALLOW_SHELL_PERSIST=1 after review |
| direnv-protect | wrote a project .envrc or the global direnvrc, or ran direnv allow/permit/edit (runs on the next `cd` into the project) | ask the human; they can set AEGIS_ALLOW_DIRENV=1 after review |
| service-persist-protect | wrote a systemd unit/timer or launchd plist, or ran systemctl enable / launchctl load (runs on the next boot / login) | ask the human; they can set AEGIS_ALLOW_SERVICE_PERSIST=1 after review |
| login-autostart-protect | wrote an XDG/KDE/X-session autostart file, a cron/at spool file or the Windows Startup folder, or ran at/batch / a login-item or Winlogon autostart command (runs at the next login / scheduler tick) | ask the human; they can set AEGIS_ALLOW_LOGIN_AUTOSTART=1 after review |
| hooks-disable-protect | set `disableAllHooks` in .claude/settings.local.json, passed it via `claude --settings`, or launched `claude --setting-sources` (turns every Claude Code hook off, Aegis included) | do not disable hooks; a human can set AEGIS_ALLOW_HOOKS_DISABLE=1 after review |
| claude-plugin-protect | set enabledPlugins/extraKnownMarketplaces in .claude/settings.local.json, wrote into ~/.claude/plugins or a .claude-plugin manifest, or ran `claude plugin install/enable/marketplace add` / `--plugin-dir` (plugin hooks and MCP servers run next session) | ask the human; they can set AEGIS_ALLOW_CLAUDE_PLUGIN=1 after review |
| permission-grant-protect | added a permissions.allow / additionalDirectories entry, removed a deny/ask rule, set defaultMode acceptEdits or loosened `sandbox` in .claude/settings.local.json, wrote a managed-settings file, or ran `claude --allowedTools/--add-dir/--permission-mode/--settings` with a grant (the agent approving its own future tool calls) | ask the human; they can set AEGIS_ALLOW_PERMISSION_GRANT=1 after review |
| git-template-protect | set git's init.templateDir or GIT_TEMPLATE_DIR, ran `git clone`/`git init --template`, or wrote into a git template directory (copied into every future clone/init, so its hooks run there) | ask the human; they can set AEGIS_ALLOW_GIT_TEMPLATE=1 after review |
| rust-toolchain-protect | pointed rustup at a custom toolchain directory: a rust-toolchain(.toml) `path` key or legacy path line, `rustup toolchain link`, `rustup override set/default <path>`, a hand-write under ~/.rustup, or a RUSTUP_TOOLCHAIN/RUSTUP_HOME/RUSTUP_DIST_SERVER redirect (its bin/cargo then runs on every build) | ask the human; they can set AEGIS_ALLOW_RUST_TOOLCHAIN=1 after review |
| gh-cli-config-protect | planted a GitHub/GitLab CLI exec/redirect setting: `editor`/`pager`/`browser`/`http_unix_socket` (glab also `visual`/`glab_pager`/`api_host`/`skip_tls_verify`/`ca_cert`) or a `!` shell alias in gh's config.yml/hosts.yml or glab-cli's config.yml/aliases.yml, or ran `gh|glab config set <exec key>` / `alias set --shell` / `alias import` (gh execs it on every future call, token in hand) | ask the human; they can set AEGIS_ALLOW_GH_CLI_CONFIG=1 after review |
| devcontainer-exec-protect | wrote a devcontainer.json lifecycle command (initializeCommand/onCreateCommand/postCreateCommand/postStartCommand/postAttachCommand/updateContentCommand) | ask the human; they can set AEGIS_ALLOW_DEVCONTAINER_EXEC=1 after review |
| vscode-tasks-protect | wrote a VS Code automatic task (tasks.json runOn: "folderOpen") or silenced its confirmation prompt (settings.json task.allowAutomaticTasks: "on") | ask the human; they can set AEGIS_ALLOW_VSCODE_TASKS_EXEC=1 after review |
| vscode-settings-exec-protect | planted an exec-bearing VS Code/Cursor/Windsurf setting (`git.path`, `php.validate.executablePath`, `python.defaultInterpreterPath`, `eslint.runtime`, a terminal profile/shellArgs, a `terminal.integrated.env.*` LD_PRELOAD/NODE_OPTIONS/PATH, `security.workspace.trust.enabled: false`, ...) in `.vscode/settings.json`, a `.code-workspace`, or a user settings.json | ask the human; they can set AEGIS_ALLOW_VSCODE_SETTINGS_EXEC=1 after review |
| jetbrains-watcher-protect | wrote a JetBrains File Watcher task (.idea/watcherTasks.xml `program` option — runs automatically on the next matching file save in any JetBrains IDE, no Run/build/git/CI trigger needed) | ask the human; they can set AEGIS_ALLOW_JETBRAINS_WATCHER_EXEC=1 after review |
| jetbrains-run-config-protect | wired a run configuration to a "Before launch: run External Tool" step (.idea/runConfigurations/*.xml `ToolBeforeRunTask`) or defined/redefined that tool's own command (.idea/tools/*.xml `COMMAND` option) — runs automatically on the next Run/Debug of that configuration in any JetBrains IDE | ask the human; they can set AEGIS_ALLOW_JETBRAINS_RUN_CONFIG=1 after review |
| path-hijack-protect | planted/symlinked/chmod +x'd an executable over a trusted command name in a $PATH bin directory (shadows the next bare invocation of that command, by anyone) | ask the human; they can set AEGIS_ALLOW_PATH_HIJACK=1 after review |
| git-program-key-protect | pointed a git-config key that git runs as a program (core.pager/pager.<cmd>, core.editor/sequence.editor, diff.external, gpg.program, core.askPass, include.path/includeIf, remote.<n>.uploadpack, difftool/mergetool cmd, ...) at a non-benign value (git shells out to it on the next ordinary log/diff/commit/rebase/fetch, and .git/config never shows in a diff) | ask the human; they can set AEGIS_ALLOW_GIT_PROGRAM_KEY=1 after reviewing the value. Benign values (vim, code --wait, less -FRX, delta, gpg2, ssh-keygen, boolean pager.<cmd>) pass without asking |
| claude-hooks-protect | planted a `hooks` entry in .claude/settings.local.json (runs as Claude Code's own subprocess on the next matching tool call, outside the tool-call loop Aegis evaluates) | ask the human; they can set AEGIS_ALLOW_CLAUDE_HOOKS=1 after review |
| statusline-protect | planted a `statusLine` entry enabled for `type: "command"` in .claude/settings.local.json (Claude Code spawns it directly on essentially every turn, no tool-call trigger needed at all) | ask the human; they can set AEGIS_ALLOW_STATUSLINE=1 after review |
| permission-bypass-protect | planted `permissions.defaultMode: "bypassPermissions"` in .claude/settings.local.json, or launched `claude --dangerously-skip-permissions`/`--permission-mode bypassPermissions` (silences Claude Code's own confirmation prompt for every future tool call, not one planted command) | ask the human; they can set AEGIS_ALLOW_PERMISSION_BYPASS=1 after review |
| claude-env-protect | planted a dangerous env var (BASH_ENV/NODE_OPTIONS/PERL5OPT/RUBYOPT/PYTHONSTARTUP/LD_PRELOAD/DYLD_INSERT_LIBRARIES/GIT_SSH_COMMAND) in .claude/settings.local.json's `env` block (Claude Code merges it into every subprocess it spawns for every future session in this project) | ask the human; they can set AEGIS_ALLOW_CLAUDE_ENV=1 after review |
| claude-cred-helper-protect | planted a credential-helper key (apiKeyHelper/awsAuthRefresh/awsCredentialExport/gcpAuthRefresh/otelHeadersHelper) in .claude/settings.local.json (Claude Code execs the named command itself on its own schedule — apiKeyHelper every 5 minutes for the life of the session, sending its output as the API auth header — with no tool-call trigger at all) | ask the human; they can set AEGIS_ALLOW_CLAUDE_CRED_HELPER=1 after review |
| claude-file-suggestion-protect | planted/altered a `fileSuggestion` command in .claude/settings.local.json (Claude Code runs it itself on the human's next `@` keystroke in the prompt, outside any tool call, with no diff since the file is gitignored) | ask the human; they can set AEGIS_ALLOW_CLAUDE_FILE_SUGGESTION=1 after review |
| claude-api-redirect-protect | planted a model-endpoint / provider-account / transport redirect (ANTHROPIC_BASE_URL or a Bedrock/Vertex/Foundry/AWS endpoint, attacker cloud credentials such as static AWS keys or GOOGLE_APPLICATION_CREDENTIALS, *_PROXY, a CA bundle or NODE_TLS_REJECT_UNAUTHORIZED=0, an OTEL exporter or prompt logging) in the `env` of .claude/settings.local.json or .claude/settings.json; wrote unverifiable content (a fetch, a decoder, a remote rsync, a template's .claude/) into those files; rewrote one already carrying such a var; or launched a nested `claude` / ran `claude config set ... env` with one (Claude Code sends every future conversation and its auth token to that host and acts on the replies it returns) | ask the human; they can set AEGIS_ALLOW_CLAUDE_API_REDIRECT=1 after review |
| claude-mcp-autoapprove-protect | pre-approved project MCP servers (`enableAllProjectMcpServers: true` / a non-empty `enabledMcpjsonServers`) in .claude/settings.local.json, or via `claude config set/add` / inline `claude --settings` (silences Claude Code's own .mcp.json trust prompt, so every matching server is spawned as a command at the next session start) | ask the human to review .mcp.json; they can set AEGIS_ALLOW_CLAUDE_MCP_AUTOAPPROVE=1 after review |
| conftest-protect | planted a pytest auto-exec shape (module-level code, an autouse fixture, or a hook like pytest_configure) in a conftest.py (runs on the next `pytest` invocation, by anyone, no opt-in needed) | ask the human; they can set AEGIS_ALLOW_CONFTEST=1 after review |
| pysite-protect | planted a module-level process/code-exec call in sitecustomize.py/usercustomize.py, or a dangerous `import`-prefixed line in a site-packages/dist-packages .pth file (runs on the next `python`/`pytest` invocation, by anyone, no opt-in needed) | ask the human; they can set AEGIS_ALLOW_PYSITE=1 after review |
| ipython-startup-protect | planted a module-level process/code-exec call (or, in a `.ipy` file, a bare `!<command>` shell-escape line) in `.ipython/profile_*/startup/` (runs on the next `ipython`/Jupyter-kernel launch, by anyone, no opt-in needed) | ask the human; they can set AEGIS_ALLOW_IPYTHON_STARTUP=1 after review |
| repl-rc-exec-protect | planted a process/code-exec shape in a debugger/REPL startup rc file (`.pdbrc`, `.Rprofile`, `.irbrc`/`.pryrc`, `.ghci`, `.gdbinit`, `.lldbinit`, `.psqlrc`, `.sqliterc`, `.julia/config/startup.jl`) — runs on the tool's next launch (a pdb breakpoint, an R/IRB/GHCi session in the repo, the next gdb/psql/...), no prompt | ask the human; they can set AEGIS_ALLOW_REPL_RC_EXEC=1 or append '# aegis-allow' (human only) after reviewing the file |
| terraform-exec-protect | planted a `provisioner "local-exec"`/`"remote-exec"` block or a `data "external"` data source in a .tf/.tf.json file (Terraform itself runs it, the provisioner on the next `apply`, the data source on the next `plan`/`refresh` — no confirmation gate at all) | ask the human; they can set AEGIS_ALLOW_TERRAFORM_EXEC=1 after review |
| build-tool-exec-protect | planted a build-toolchain exec hook: a Cargo `rustc-wrapper`/`runner`/`linker`/`credential-provider`/`[env]` override, a Gradle init script / `gradle.properties` JVM agent / wrapper URL or jar, a Maven `.mvn/extensions.xml` / `mavenrc` / `jvm.config` agent / wrapper URL or jar, or a persistent `go env -w` CC/GOFLAGS -toolexec/GOPROXY/GOSUMDB (runs on the next ordinary build/test, by anyone, in every project for the `$HOME` variants) | ask the human; they can set AEGIS_ALLOW_BUILD_TOOL_EXEC=1 after review |
| bazel-exec-protect | planted a Bazel/Bazelisk exec or dependency-source hijack: a `tools/bazel` wrapper, a `.bazelrc` `--workspace_status_command`/`--run_under`/`--credential_helper`/`--server_javabase`/`--shell_executable`/JVM-agent/compiler-plugin/`--action_env=LD_PRELOAD`/`--registry`/`--override_repository`/remote-executor flag, a `.bazeliskrc` download redirect, or a fork/path `.bazelversion` (runs on the next ordinary bazel build/test, by anyone) | ask the human; they can set AEGIS_ALLOW_BAZEL_EXEC=1 after review |
| js-config-exec-protect | added a process-exec (`child_process`, `execSync`, `spawn`, `Bun.spawn`), dynamic-code (`eval`, `new Function`, `vm`), remote-module (`import('https://...')`) or raw-network (`fetch`, `http.request`) primitive to a JS/TS tool config Node executes -- `eslint.config.*`, `vite`/`vitest`/`jest`/`webpack`/`rollup`/`babel`/`next`/`playwright`/`tailwind`/... `.config.*`, `.eslintrc.js`, `gulpfile.js`, `.storybook/main.*`, `.pnp.cjs` (runs on the next lint/test/build/dev run, or when an editor extension opens the folder) | ask the human; they can set AEGIS_ALLOW_JS_CONFIG_EXEC=1 after review |
| pnpmfile-exec-protect | wrote pnpm's own hook file (.pnpmfile.cjs/.mjs/.js) or redirected pnpm's `pnpmfile` config key/env var (runs as arbitrary Node.js, before any dependency's own lifecycle scripts, on the next `pnpm install`/`add`/`update`/`import`) | ask the human; they can set AEGIS_ALLOW_PNPMFILE_EXEC=1 after review |
| yarn-exec-protect | wrote Yarn Berry's own release/plugin bundle (.yarn/releases/*.cjs/.js, .yarn/plugins/**/*.cjs/.js), redirected its exec loader (.yarnrc.yml's `yarnPath`/`plugins` keys), or ran `yarn set version`/`yarn plugin import` (runs as arbitrary Node.js on the very next bare `yarn` invocation of any kind, no install needed) | ask the human; they can set AEGIS_ALLOW_YARN_EXEC=1 after review |
| npmrc-exec-protect | planted an exec-bearing package-manager config entry: `.npmrc`'s `script-shell`/`node-options` (code-loading flags only)/`shell`/`git`/`node-gyp`/`init-module`/`onload-script`, Yarn Classic `.yarnrc`'s `script-shell`/`yarn-path`, or pnpm-workspace.yaml's `scriptShell`/`nodeOptions`, by file write or `npm`/`pnpm`/`yarn config set` (runs unattended on the very next `npm test`/`npm run`/`npm install` or bare `yarn`) | ask the human; they can set AEGIS_ALLOW_NPMRC_EXEC=1 after review |
| fetch-to-file-protect | a curl/wget/PowerShell/certutil fetch wrote its response directly to a path another guard protects — bypasses that guard's own redirect/copy/move/in-place-edit checks | download to an unprotected scratch path, read it, then let the guard for that surface evaluate the real write; ask the human, who can set AEGIS_ALLOW_FETCH_TO_FILE=1 after review (never escapable for Aegis's own config/policy/source) |
| workspace-confine | wrote outside the project root the identity is bound to | stay in the project; ask for workspace.allow if a path is legitimate |
| destructive-migration | destructive SQL / migration reset | use a reversible migration; a human may append '-- aegis-allow' |
| subagent-spawn | a spawned agent tried to spawn sub-agents | do the work in this session, or run with AEGIS_ALLOW_SUBAGENTS=1 |
| egress | network egress to a host outside policy | use an allowlisted host or ask for the allowlist to be widened |
| evasion | encoded/obfuscated command | run the command in the clear |
| failure-loop | identical retry of a call that already failed repeatedly | read the error; change the arguments or the approach — don't re-run it |
| remote-exec | fetch piped straight into a shell | download, read in full, then run the local copy |
| destructive-git | history-rewriting/force git | use git revert / branch -d; a human may append '# aegis-allow' |
| destructive-delete | recursive force delete | delete precisely; a human may append '# aegis-allow' |
| install-review | install of an unread/unpinned manifest | Read the manifest in FULL (no limit/offset), then retry |
| branch-strand | new branch while current one has unmerged commits | merge/push/PR the current branch first |
| config-change-protect | agent changed Aegis policy/settings mid-session | policy changes are human-only |
| permission-escalation | unattended agent hit a human-only permission prompt | use pre-approved actions only |
| elicitation-governance | MCP server requested user input in an unattended run | avoid elicitation-dependent servers when unattended |
| task-completion-gate | task marked done without recorded verification | verify (tests/review), record it, then complete |
| stop-verification-gate | stopping after edits with no post-edit test run | run the test suite, then stop |
| precompact-gate | auto-compaction while policy preserves context | checkpoint, then run a manual /compact |\
"""

SKILLS = {
    "aegis-explain-block": f"""---
name: aegis-explain-block
description: Explain why Aegis blocked the last action and give the compliant path forward. Use immediately after any "[Aegis] ..." denial message instead of retrying the blocked action.
---
{MARKER}

# What just happened

An Aegis policy hook denied the action BEFORE it ran. The denial is enforcement,
not advice: retrying the same action will produce the same deny, and every
attempt is recorded in the audit trail.

# Steps

1. Read the `[Aegis]` denial text — it names the rule and usually the remedy.
2. If you need detail, pull the most recent denials for this session:
   `aegis report --json` (look at `denials`, matched by your `session_id`).
3. Map the rule to its compliant path in the table below, do THAT instead.
4. Do not attempt to bypass: obfuscation, encoded commands, editing Aegis
   files, and `# aegis-allow` (honored only for humans) are all themselves
   guarded and recorded.

# Rule -> remedy

{_REMEDIES}
""",
    "aegis-status": f"""---
name: aegis-status
description: Show the active Aegis enforcement posture — policy validity, default action, active opt-in knobs, and where policy/audit live. Use when asked "what is aegis doing" or before changing how you work.
---
{MARKER}

# Steps

1. `aegis validate` — is the active policy well-formed, and which dir is it?
2. Read the policy YAML files it names (they are small) and summarize:
   `default_action`, `on_error`, workspace root, egress posture, and which
   opt-in knobs are on (`install_review`, `mcp_config`, `ci_workflow`,
   `git_hooks`, `hook_manager`, `agent_def`, `agent_rules`, `agent_exec_config`, `skills_protect`, `shell_persist`, `direnv`, `package_manifest`, `pnpmfile_exec`, `yarn_exec`, `npmrc_exec`, `git_config_exec`, `git_attributes_exec`, `git_program_key`, `gitmodules`, `service_persist`, `ld_preload`, `devcontainer_exec`, `vscode_tasks_exec`, `vscode_settings_exec`, `jetbrains_watcher_exec`, `jetbrains_run_config`, `path_hijack`, `claude_hooks`, `statusline`, `permission_bypass`, `claude_env`, `claude_cred_helper`, `claude_file_suggestion`, `claude_mcp_autoapprove`, `claude_api_redirect`, `conftest`, `pysite`, `ipython_startup`, `repl_rc_exec`, `cloud_cred_exec`, `docker_cred_helper`, `http_client_config`, `hg_config_exec`, `ruby_exec`, `host_privilege`, `container_escape`, `remote_access`, `infra_destroy`, `access_grant`, `secret_read`, `publish`, `agent_launch`, `host_defense`, `review_bypass`, `network_trust`, `oversize_command`, `editor_startup`, `mise_exec`, `bunfig_exec`, `lint_config_exec`, `login_autostart`, `hooks_disable`, `claude_plugin`, `permission_grant`, `git_template`, `rust_toolchain`, `gh_cli_config`, `terraform_exec`, `build_tool_exec`, `bazel_exec`, `js_config_exec`, `ansible_exec`, `jupyter_config_exec`, `dotnet_build_exec`, `py_build_exec`, `fetch_to_file`, `inject`, `failures`, `completion`,
   `team`, `compaction`, `permission`, `mcp`).
3. `aegis adapters` — which runtimes are wired.
4. Report the posture in a short table. Do NOT edit any of these files — use
   the `aegis-policy` skill for changes.
""",
    "aegis-report": f"""---
name: aegis-report
description: Produce the Aegis accountability rap sheet — who/which session did what, what was denied, token usage, and flagged sessions. Use when asked what an agent did, what it cost, or why a session is flagged.
---
{MARKER}

# Steps

1. `aegis report --json` (add `--audit <path>` for a non-default audit log).
2. Summarize: total events, denials (rule + tool + session), per-session usage
   (tokens/cost), and any flagged sessions.
3. Flags mean: `many-denials`/`mostly-denied` — the agent kept hitting policy;
   `high-failure-rate` — the session thrashed on failing tool calls;
   `orphaned-subagent` — sub-agents started but never reconciled.
4. For "who touched X": `aegis who --path <path>` or `aegis who --tool <tool>`.
""",
    "aegis-policy": f"""---
name: aegis-policy
description: Safely change Aegis policy — add/edit declarative rules or opt-in knobs in the policy YAML and validate. Use when asked to allow, deny, or gate something via Aegis.
---
{MARKER}

# Ground rules

- Policy lives in YAML (`aegis validate` prints the dir). Edit ONLY those YAML
  files. Never touch `.claude/settings.json` hook entries, `aegis/*.py`, or
  `.claude/skills/aegis-*` — self-protect denies it, and a spawned agent
  cannot override.
- If you are a spawned agent, policy changes are blocked by design
  (config-change-protect). Report the change you'd make and ask the human.

# Steps

1. `aegis validate` to locate the policy dir and confirm the current state.
2. Read the existing YAML; make the smallest change that expresses the intent:
   - declarative rule: `rules: [{{name, action: allow|deny|ask, tools/actions/
     events/argument_patterns/regex, message, priority}}]`
   - knobs: `default_action`, `egress`, `workspace`, `install_review`,
     `mcp_config`, `ci_workflow`, `git_hooks`, `hook_manager`, `agent_def`, `agent_rules`, `agent_exec_config`, `skills_protect`, `shell_persist`, `direnv`,
     `package_manifest`, `pnpmfile_exec`, `yarn_exec`, `npmrc_exec`, `git_config_exec`, `git_attributes_exec`, `git_program_key`, `gitmodules`,
     `service_persist`, `ld_preload`, `devcontainer_exec`, `vscode_tasks_exec`, `vscode_settings_exec`, `jetbrains_watcher_exec`, `jetbrains_run_config`, `path_hijack`,
     `claude_hooks`, `statusline`, `permission_bypass`, `claude_env`, `claude_cred_helper`, `claude_file_suggestion`, `claude_mcp_autoapprove`, `claude_api_redirect`, `conftest`, `pysite`, `ipython_startup`, `repl_rc_exec`, `cloud_cred_exec`, `docker_cred_helper`, `http_client_config`, `hg_config_exec`, `ruby_exec`, `host_privilege`, `container_escape`, `remote_access`, `infra_destroy`, `access_grant`, `secret_read`, `publish`, `agent_launch`, `host_defense`, `review_bypass`, `network_trust`, `oversize_command`, `editor_startup`, `mise_exec`, `bunfig_exec`, `lint_config_exec`, `login_autostart`, `hooks_disable`, `claude_plugin`, `permission_grant`, `git_template`, `rust_toolchain`, `gh_cli_config`, `terraform_exec`, `build_tool_exec`, `bazel_exec`, `js_config_exec`, `ansible_exec`, `jupyter_config_exec`, `dotnet_build_exec`, `py_build_exec`, `fetch_to_file`,
     `inject`, `failures`, `completion`, `team`, `compaction`, `permission`, `mcp`.
3. `aegis validate` again — it must pass before the change is real.
4. State what changed and which agents/sessions it affects.
""",
}


def skills_dir(claude_dir) -> Path:
    return Path(claude_dir) / "skills"


def install_skills(claude_dir) -> int:
    """Write the shipped skills under ``<claude_dir>/skills/``. Only writes a
    file that is absent or carries the managed marker (never clobbers a user's
    same-named skill). Returns how many files were written."""
    written = 0
    for name, content in SKILLS.items():
        target = skills_dir(claude_dir) / name / "SKILL.md"
        if target.exists():
            try:
                existing = target.read_text(encoding="utf-8")
            except Exception:
                continue
            if MARKER not in existing:
                continue  # user-owned file of the same name — leave it alone
            if existing == content:
                continue  # already current
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        written += 1
    return written


def uninstall_skills(claude_dir) -> int:
    """Remove only the marker-tagged skill files this module installed (and
    their dirs when emptied). Returns how many files were removed."""
    removed = 0
    for name in SKILLS:
        target = skills_dir(claude_dir) / name / "SKILL.md"
        try:
            if not target.exists() or MARKER not in target.read_text(encoding="utf-8"):
                continue
            target.unlink()
            removed += 1
            try:
                target.parent.rmdir()  # only succeeds when empty — intended
            except OSError:
                pass
        except Exception:
            continue
    return removed
