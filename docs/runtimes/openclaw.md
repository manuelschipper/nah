# OpenClaw

## Install

```sh
nah hook openclaw install
```

`--fail-closed` blocks calls nah could not finish evaluating; the default
`--fail-open` delegates them, except the blocks `nah docs configuration` lists.
Uncertainty delegates; flagless reinstall keeps known modes.
The loaded nah process must respond.

Uninstall:

```sh
nah hook openclaw uninstall
```

Requires OpenClaw 2026.9.2+ on `PATH` or the login shell's. Nah writes and links
`~/.openclaw/nah-plugin` via `openclaw plugins install --link` and enables it
with `plugins enable nah`, setting the Gateway's load path, entry and allowlist.
A successful reinstall removes the owned legacy `~/.openclaw/extensions/nah`.
Uninstall uses `openclaw plugins uninstall nah --keep-files`, restores nah's
allow, deny and entry settings from before the first install, and deletes its files.
`status` says `reinstall required` until OpenClaw's `plugins inspect` reports
it loaded with `origin-path` trust.

## Behavior

The `before_tool_call` hook sends exec, read, write, multi-edit, apply-patch,
grep, find, ls and web_fetch calls through nah, and judges the Codex harness's
`gateway_exec` and `node_exec` as exec. Definite blocks are terminal;
everything else returns to OpenClaw policy and approval. Optional exec controls
beyond `command` are not fully modeled: a definite command finding still blocks;
other such calls stay partial. Valid opaque forms such as process actions
delegate. Missing workspace identity, adapter failure or malformed known input
can use the unavailable response, which can block in fail-closed mode.

nah uses the Gateway workspace as its base and resolves an explicit `exec`
workdir against it. `exec` can run on a different host, and `node_exec`
always does, so its calls stay partial. The `after_tool_call`
hook settles session memory keyed by session ID. Blocks, including session-memory
blocks, send their reason as `blockReason`. A supplementary note on a delegate
goes through `steerActiveRun` or the Gateway log. OpenClaw does not wait
for that hook. An exec settles only once its result's `details.status` is
`completed` or `failed`: a running handle or a pending approval, and another
tool's event with neither a result nor an error, say nothing of what ran.
Until a call settles, if ever, what it proposed counts as run.

Exact Code Mode exec payloads go through nah's JavaScript analysis; the hook
event does not say whether Node or QuickJS runs them. Node-style module calls
in a cell (`require('fs')`, `import('node:fs')`, `require('child_process')`)
are analyzed and blocked when dangerous. Direct references and
provenance-tracked aliases of `tools.call` and `tools.callValue` are recognized
only as bridge invocations; OpenClaw hooks each nested dispatch separately, so
nah does not infer the nested tool's effects from the outer cell. Calls through
`catalog.search` handles also leave the cell partial; OpenClaw 2026.9.6 hooked
exec dispatched that way. Other bridge namespaces, shadowed or dormant calls,
browser/process/device actions, plugins, and future tools remain unowned. A
`title` and a valid `restartSafe` boolean are input metadata; they neither prove
code read-only nor grant more ownership.

## Boundaries

The plugin and nah run on the Gateway. Remote nodes, sandboxes, devices, and
hidden state may remain opaque; each remote Gateway needs an installation.
Gateway and node exec default to `tools.exec.mode = "full"` without approval;
elevated full mode also skips sandbox-escape approval. Hooks still run, but a
delegated call may execute immediately.

Ordinary exec events supply a command string whose final dialect and argv are
unknown, so nah uses common shell analysis and shell-specific findings are
best effort.

nah gets five seconds of a six-second hook budget. Child failure delegates,
or blocks under `--fail-closed`; an outer timeout fails closed without
cancelling the child.
Trusted-tool policy runs first. Ordinary handlers run by descending priority;
nah uses `-1000`. Returned rewrites merge afterward, so a later plugin can
change an allowed call without another nah check.

Custom homes, state/config paths, non-default profiles, and legacy-only
`~/.clawdbot` state are rejected so nah can protect exact wiring. Disabled
plugins, reload failure, human actions, and direct trusted-plugin work remain
outside nah.

While active, this adapter blocks visible lifecycle commands, direct mutations
to its nah extension or standard `openclaw.json`, explicit native removal or
disable commands naming nah, `plugins` tool calls that disable, uninstall or
reload nah, and child launches using `--dev`, a non-default
profile, or alternate home/state/config selectors. The agent is told not to
retry; an operator can use `nah nap` from another terminal.

After upgrades, retest and check that `openclaw plugins inspect nah --runtime
--json` shows `before_tool_call` at priority `-1000`. See OpenClaw's
[plugin documentation](https://docs.openclaw.ai/plugins),
[hook contract](https://docs.openclaw.ai/plugins/hooks), and
[exec/process documentation](https://docs.openclaw.ai/tools/exec).
