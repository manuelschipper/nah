# Threat model

nah is a guardrail in a coding agent's tool-call path. Its built-in analysis is
deterministic. It blocks positively identified dangerous actions before the
runtime executes them and protects its own authority and active runtime wiring
from understood agent mutation outside maintenance.

nah is not a sandbox, a least-privilege system, or a recovery mechanism. It
does not contain the agent or reduce the authority of the operating-system
account, tools, and credentials given to it.

## Adversary

The primary adversary is a prompt-injected, confused, or stuck agent in an
already-hooked session. It runs with the developer's ordinary privileges and
may retry a blocked goal through another tool, shell wrapper, or statically
visible interpreter form.

The adversary is not a malicious operator or administrator. An operator who
works outside the intercepted session, starts an unhooked runtime, or grants
the agent stronger access is exercising authority that nah does not control.
An agent running as root or administrator is outside nah's local protection
boundary.

## Security properties

- A completed decision is only `block` or `delegate`; nah never approves a call.
- Any active guard may block. Otherwise the call returns to the runtime's normal
  sandbox, permission, and approval flow.
- Structural self-protection is not a configurable guard. Outside an active
  maintenance nap, it protects nah's authority state, installed executable,
  authority-changing commands, and standard wiring of installed runtimes
  whose paths Nah can establish.
- Recognized in-session attempts to remove protected hooks or launch a child
  runtime without it block outside maintenance and direct the agent to the
  operator.
- Valid unknown, opaque, or bounded semantics delegate unless understood
  evidence positively identifies danger. Uncertainty alone is not a block.
- Some refusals, including nesting-limit refusals, block by default. Other
  failed analysis can block when evidence suggests a protected operation.
  A loaded
  `--fail-closed` hook blocks explicit failures/refusals and uses native denial
  for malformed/no-decision input; ordinary uncertainty still delegates.
- Shipped host-integrity policy recognizes writes and deletes of a finite path
  catalog. `persistence/auth-files-modify` and `persistence/startup-item-add`
  are on by default. `persistence/shell-profile-write` is off by default
  because installers and dotfile tooling routinely change those paths.

These properties apply only to tool calls that reach a loaded nah adapter and
to evidence nah can observe and model. Inline child effects require exact
source and arguments; unproven child cwd, environment, or output capture is not
assumed and supplies no derived fact or flow.

The host-integrity path catalog does not cover path-free administration.
`persistence/startup-service-change`, off by default, recognizes
service-manager and crontab commands; other scheduler APIs, login-item APIs, and registry Run keys
remain uncovered. Reads are not blocked by these rules, though `secrets` rules
may independently block credential reads.

## Trust assumptions and limits

nah relies on the runtime to load the installed adapter, send relevant tool
calls, honor its blocking response, and meet its hook deadline. Runtime bugs,
UI actions, remote tools, already-unhooked processes, trusted plugins, opaque
programs, unobservable filesystems, and configuration changed outside an
intercepted call remain outside the guarantee.

A user install is a prompt-injection guardrail, not a same-user
tamper-proof boundary: the operator-terminal check on naps, rule switches
off and `nah hook <runtime> uninstall` is met by any pseudo-terminal, such
as one `script` opens, so it stops non-interactive calls, not a process of
the same account outside the hook. A managed install (Claude Code and Codex on macOS and
Linux; `nah docs security`) puts Nah's program, rule switches, nap and hook
entry where only root writes, and loads the hook through the runtime's
managed configuration. It assumes the agent runs in an account without sudo
and the operator uses another.

Of eleven escape routes found in Nah's own review, it closes ten:

| Route | Managed install |
|---|---|
| Overwrite the program through a joined path, or a Perl concatenated write | Closed: root-owned |
| Delete it by command substitution, a `make` recipe, or at a nonstandard path | Closed |
| Extract an archive over its folder | Closed |
| Overwrite a symlinked install's target | Closed: the real path must be root-owned |
| `chmod 000` on the home | Closed for program, wiring and rules; calls then block |
| `ssh localhost rm`, or a crontab entry that deletes it later | Closed for the program; cron can still run other work |
| `OPENCODE_CONFIG` drops the OpenCode plugin | Open: OpenCode has no managed install |

The runtime's own off switches no longer reach the managed hook: Claude
Code `disableAllHooks`, `--settings`, `--safe-mode`, `--bare`,
`CLAUDE_CONFIG_DIR` and `HOME`; Codex `features.hooks=false`, `--disable
hooks`, `-c features.hooks=false` and `CODEX_HOME`, given Nah's hooks pin.

It cannot close:

- An agent account with root, sudo or the docker group.
- One account for agent and operator: the agent owns its profiles, `PATH`
  and aliases and can capture the next `sudo`, password or command. An
  absolute path narrows this; only a separate operator account closes it.
- Linux unprivileged user namespaces: inside `unshare -Urm` an agent can
  bind-mount over `/etc/claude-code` or `/etc/codex` and run unhooked,
  unless `user.max_user_namespaces=0` or a similar restriction stops it.
- macOS with System Integrity Protection disabled: the hardened runtime
  is not enforced, so a runtime started with `DYLD_INSERT_LIBRARIES` loads
  that library into Nah, which can then allow any call. A custom
  configuration may relax it too; Nah cannot tell, and does not rely on it.
- A patched, replaced or older runtime, or one started with an
  environment that subverts it: Codex 0.100.0 ran calls with no hook, and
  Claude Code before 2.1.163 ignores the version floor. Codex runs its hook
  command through bash, so a Codex started with `BASH_ENV` naming the
  agent's own file runs with no hook, fail-closed included (observed, Codex
  0.172.0). Nah blocks such a launch it sees, not one by a route it does
  not see. Claude Code starts its hook without a shell.
- Vendor sources above Nah's file (claude.ai, gateway or MDM settings;
  Codex cloud, legacy or MDM requirements). Status's last managed decision
  stops advancing; nothing prevents it.
- Surfaces with no managed hook: Claude Code cloud and remote sessions,
  Codex hosted tools, `write_stdin` and cloud.
- A hook that crashes or times out: Codex runs the call, fail-closed or
  not, and Claude Code does without `--fail-closed`.
- Without `--exclusive`, a sibling hook that rewrites the call: the
  runtime runs the rewrite Nah never judged. With it, Agent SDK in-process
  hooks still run.
- Each account's own records: deleting a session ledger resets session
  memory and the audit log can be edited, unless root turns on tamper
  evidence, which keeps both append-only. A user install's tamper evidence
  only detects edits to the log; its session memory still resets.
- The agent's unhooked programs, such as its own agent loop.

Read `nah docs security` for concrete enforced and unenforced behavior, and
`nah docs runtimes` plus the selected `runtime-*` topic for integration-specific
coverage and bypasses.

## Defense in depth

For a sensitive, valuable, or difficult-to-recover environment, do not rely on
nah or any single policy hook as the sole boundary:

- Sandbox the agent with the runtime's sandbox, a container, a disposable
  virtual machine, or an isolated development host. Restrict filesystem mounts
  and network access.
- Give the agent only the tools, directories, services, and environments
  required for the task. Avoid root or administrator access.
- Use short-lived, narrowly scoped credentials. Prefer read-only access,
  separate development from production, and withhold deployment, billing, or
  organization-administration tokens unless the task requires them.
- Keep runtime permissions and approval prompts enabled. `delegate` means the
  runtime still decides; it is not an approval from nah.
- Maintain version control, backups, snapshots, or disposable environments so
  prevention failure is recoverable.
- Use a managed install, or other administrator-owned runtime
  configuration, when same-user mutation must be resisted.

## Operator control

Direct operator work outside an intercepted call remains available. When an
intercepted tool must intentionally change protected nah state or active
runtime wiring, the operator can run `nah nap` in a separate interactive
terminal, let the tool make the change during the fixed maintenance window,
and run `nah wake` to resume sooner. `nah nap all` pauses all non-permanent
enforcement, and `nah nap <guard|guard/rule>...` pauses only
those;
authenticated nap state remains protected. See `nah docs
configuration`.
