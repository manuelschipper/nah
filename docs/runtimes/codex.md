# Codex

## Install

```sh
nah hook codex install
```

Nesting-limit refusals block by default. To deny other explicit evaluation
failures and bounded analysis refusals, install with `--fail-closed`. Ordinary
unknown or opaque calls still delegate.
`--fail-open` restores the default; flagless reinstall preserves a recognized
mode. The guarantee requires the loaded nah process to return a response;
missing hooks/binaries, runtime timeout, process termination, bypass, and
broken output pipes remain outside it.

Open local Codex, run `/hooks`, and trust the new hooks: `PreToolUse`, which
decides, and `PostToolUse`, which settles session memory. Codex skips each new
or changed hook definition until you trust it.
Rerun the install after upgrading. `status` reports `reinstall required` while
the post-call hook is missing or stale. Remove only nah's entries with:

```sh
nah hook codex uninstall
```

The installer preserves unrelated `~/.codex/hooks.json` content and installs
the native `nah hook codex run` command without a copied script or interpreter.

On Windows, install, status, reinstall, uninstall, and typed filesystem tools
are supported natively. Codex's native Windows `Bash` payloads delegate
without shell effects in either failure mode.

## Managed install

On macOS and Linux (not WSL) an administrator can install Nah in Codex's
system requirements, whose hooks Codex trusts by policy with no `/hooks`
review. `nah docs security` has the operator workflow and the recommended
options:

```sh
sudo /opt/nah/bin/nah hook codex install --managed --user NAME --exclusive --fail-closed
```

Nah adds its `PreToolUse` and `PostToolUse` entries to
`/etc/codex/requirements.toml` (root, 0644) and pins `[features] hooks =
true` unless the file already does. It edits the file in place and keeps
every byte of the administrator's; uninstall removes only what Nah added.
With the pin, a user's `features.hooks = false`, `--disable hooks`,
`-c features.hooks=false` and `CODEX_HOME` leave the managed hook deciding;
without it the first three turn it off (observed, Codex 0.172.0).
`BASH_ENV` can still skip it, `--fail-closed` too: Codex runs the hook
command through bash, which runs that file first (observed). Nah blocks a
launch that sets it.

- `--exclusive` (recommended) sets `allow_managed_hooks_only = true`, so
  Codex skips user, project, session and plugin hooks: without it, a user
  hook's `updatedInput` rewrite runs while nah judged the original call
  (observed). Nah will not overwrite an administrator's own `false`.
- `--fail-closed` blocks only failures nah itself reports (see Behavior).

`nah hook codex status` shows Nah's entries, the file's owner and mode, the
pin, exclusive mode, a system `hooks.json` that also runs nah, and the
calling account's last managed decision. Codex's cloud requirements, a
legacy `managed_config.toml` and macOS MDM requirements rank above the file
and can undo the pin; nah reads none of them. Older releases may ignore the
file: Codex 0.100.0 ran calls unhooked, 0.150.0 loaded it. Codex has no
minimum-version setting, so keep agents on current releases. These
observations come from Linux.

## Behavior

Blocks stop definite policy violations. Everything else delegates and
continues through Codex's own sandbox and approval flow. Canonical
`apply_patch` input becomes per-file add, update, delete, and move effects, so
sensitive path guards and nah self-protection use the same policy as other file
tools. Valid opaque forms can delegate. Malformed known input can use the
adapter's unavailable response, which can deny the call in fail-closed mode.

Codex has no fail-closed hook setting. When a pre-call hook crashes or times
out, Codex marks it failed and runs the command (observed with nah's managed
hooks in Codex 0.172.0),
so `--fail-closed` covers only failures nah itself reports. Codex sends no post-call event
for a failed MCP call, a failed `apply_patch` or a denied call, so session
memory keeps what it proposed for those calls.

## Boundaries

The standard configuration is shared by local Codex CLI, IDE, and desktop
clients. Codex also supports inline `[hooks]` configuration, but the standard
user `hooks.json` installed by nah remains a current native source. It does not
run in Codex cloud. Custom `CODEX_HOME` is rejected because installation owns
only the standard hook path. The shared `hooks.json` file is runtime-owned
but is protected as a whole from visible mutation while this adapter is
active. Hook trust, loading, UI actions, opt-out paths that never invoke nah,
and runtime failures remain Codex/user responsibilities.

Codex runs `PreToolUse` before its sandbox and approval flow. `--yolo`
(`--dangerously-bypass-approvals-and-sandbox`) does not document disabling
hooks, but it removes the fallback protections after nah; delegated calls can
execute immediately. MCP tool calls now receive `PreToolUse`; nah treats
unknown MCP names as opaque and delegates. Hosted tools such as web search, `write_stdin` continuations of an
already-checked command, code-mode waits, and specialized paths that opt out
do not receive a new check.

Non-managed hooks are skipped until their exact definition is trusted. Trust is
recorded against the definition hash, so a changed or reinstalled entry needs
review again. `/hooks` can disable individual non-managed hooks; users can
disable all hooks with `features.hooks = false`. Administrators can require
`allow_managed_hooks_only`, which excludes this user hook. Hooks from enabled
plugins load alongside other sources. Multiple matching hooks start
concurrently, so nah cannot stop a sibling hook from acting. Unsupported hook
output, hook errors, and timeouts do not provide a nah block and can fail open
into Codex's normal flow. By default, a failed evaluation that yields
no block delegates with at most a fixed `systemMessage`.

While active, this adapter blocks visible lifecycle commands, mutations to
`hooks.json` or the global `config.toml` hook setting, and child launches using
an alternate `CODEX_HOME`, `--disable hooks`, `-c` turning hooks off
(`codex_hooks` included), or a `BASH_ENV` or `ENV`. `--yolo` does not disable
hooks and is not a self-protection finding. The agent is told not to retry protected changes; an
operator can use `nah nap` from another terminal.

This integration is best effort: runtime APIs and hook behavior can change.
After upgrades, verify the latest official upstream documentation linked below,
inspect the loaded hook, and test it before relying on nah. See the
[Codex hooks documentation](https://learn.chatgpt.com/docs/hooks).
