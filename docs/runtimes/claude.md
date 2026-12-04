# Claude Code

## Install

```sh
nah hook claude install
```

To block calls nah could not finish evaluating, install with `--fail-closed`.
The default `--fail-open` delegates them, except the blocks `nah docs
configuration` lists. Ordinary unknown or opaque calls still delegate.
Flagless reinstall preserves a recognized mode. This governs decisions nah
returns. On Claude Code 2.1.295 or later, fail-closed installation also sets
`onFailure: block` for hook crashes and timeouts.

Restart Claude Code and inspect the active PreToolUse hook with `/hooks`.
Remove only nah's entry with:

```sh
nah hook claude uninstall
```

The installer preserves unrelated `~/.claude/settings.json` content and is
idempotent. It uses Claude Code's native executable-and-arguments form, with no
copied script, shell quoting, or Python dependency.

On Windows, install, status, reinstall, uninstall, and typed filesystem tools
are supported natively. Claude Code requires Git Bash on Windows, so its
intercepted `Bash` payloads continue through nah's Bash analysis.

## Managed install

On macOS and Linux (not WSL, where the managed directory is
user-writable) an administrator can install nah as Claude Code managed
settings, which no user, project, local or `--settings` value overrides.
`nah docs security` has the operator workflow and the recommended options:

```sh
sudo /opt/nah/bin/nah hook claude install --managed --user NAME --exclusive --fail-closed
```

nah writes one drop-in, `managed-settings.d/50-nah.json` (root, 0644), under
`/Library/Application Support/ClaudeCode/` or `/etc/claude-code/`. It never
writes `managed-settings.json` or another drop-in, and refuses while a
managed file does not parse or sets `disableAllHooks`. Claude Code reloads
the file when it changes; in `/status`, `Setting sources` should list
`Enterprise managed settings` with `(drop-ins)` or `(file + drop-ins)` and
no skipped source.

- `--exclusive` (recommended) sets `allowManagedHooksOnly`, so only
  managed hooks run: without it, a user hook's `updatedInput` rewrite runs
  while nah judged the original call (observed). It also turns off user,
  project and plugin hooks, `command` plugins and `/goal`. A later drop-in
  that sets it `false` wins.
- `--fail-closed` (recommended) adds `onFailure: block`, so a crash,
  timeout or missing program blocks the call, and sets
  `requiredMinimumVersion` to 2.1.295 unless another managed file sets one;
  older releases then refuse to start (observed with 2.1.294). Releases
  before 2.1.163 ignore that floor.

`nah hook claude status` shows the drop-in, its owner and mode, exclusive
mode, the version floor and which file set it, and the calling account's
last managed decision.

User `disableAllHooks`, `--settings`, `--safe-mode`, `--bare`,
`CLAUDE_CONFIG_DIR` and `HOME` leave the managed hook deciding. These
observations come from Linux, Claude Code 2.1.332; on a Mac, the drop-in
was observed deciding a new session's calls. A claude.ai, gateway or MDM
managed source outranks the file and wins without warning; the last
managed decision then stops advancing, so check `/status` on each
machine. Anthropic-hosted cloud sessions, remote Cowork and Cowork's VM
sandbox do not read the file.

## Behavior

Known Bash, read, write, edit, search, and related tool calls enter the shared
nah pipeline. A definite violation is returned as a block with nah-branded
feedback. Everything else returns no decision and continues through Claude
Code's normal permission flow. nah never returns Claude's explicit `allow`, so
it never skips a permission prompt.

The installer adds synchronous `PostToolUse`, `PostToolBatch`, and
`PostToolUseFailure` hooks to settle session memory. Rerun `nah hook claude
install` after upgrading.

## Boundaries

`PreToolUse` runs before Claude's permission layer. Current Claude Code
documentation does not say that `bypassPermissions`
(`--dangerously-skip-permissions`, often called YOLO mode) disables hooks. It
skips normal permission prompts, so delegated calls can execute immediately.
Explicit `ask` rules, selected connector and MCP interactions, and root/home
removal circuit breakers can still prompt. Treat the hook as a guardrail, not
as a sandbox guarantee.

Unsupported: session memory across `--fork-session`. A fork
(`--fork-session`, `/branch`, `/fork`) gets a new session ID, and Claude
Code's hooks do not name the session it came from, so the fork starts with
empty session memory. `--continue` and `--resume` keep the session and its
memory unless you fork.

`--safe-mode` disables all customizations, including hooks. `--bare` skips
automatic hook discovery. Neither mode loads nah's user hook.

Claude continues a tool call when a command hook exits with anything other
than the blocking exit code 2, including ordinary errors and timeouts, unless
Claude Code 2.1.295 or later enforces `onFailure: block`. Code Mode handles
its hook timeouts separately.
By default, a failed evaluation that yields no block delegates with at
most a fixed `systemMessage`. Malformed
outer input returns no decision. Other matching hooks run in parallel,
including hooks bundled by enabled plugins, and one hook cannot prevent another
from starting. Users can set `disableAllHooks`; administrators can set
`allowManagedHooksOnly`, which excludes this user hook; a managed install
is not excluded.

Hook coverage and loading remain runtime-owned. Inspect `/hooks` after
installation and configuration changes. Remote Claude Code environments need
their own installation. Trusted hooks or tools that perform work directly
without the intercepted call remain outside nah.

While active, this adapter blocks visible lifecycle commands, mutations to its
shared user `settings.json`, and visible child launches using `--safe-mode`,
`--bare` (except under a managed install), inline `--settings` that sets `disableAllHooks`, `--setting-sources`
without `user`, an alternate `CLAUDE_CONFIG_DIR`, or a `HOME` that is empty
or names another directory. Permission modes such as
`--dangerously-skip-permissions` do not disable hooks and are not
self-protection findings. The agent is told not to retry protected changes; an
operator can use `nah nap` from another terminal.

This integration is best effort: runtime APIs and hook behavior can change.
After upgrades, verify the latest official upstream documentation linked below,
inspect the loaded hook, and test it before relying on nah. See Claude Code's
[hooks reference](https://code.claude.com/docs/en/hooks),
[permission modes](https://code.claude.com/docs/en/permissions), and
[settings reference](https://code.claude.com/docs/en/settings).
