# OpenClaw

## Install

```sh
nah hook openclaw install
```

Nesting refusals block; `--fail-closed` denies other failures/refusals;
uncertainty delegates. `--fail-open` restores the default; flagless reinstall
keeps known modes.
The loaded nah process must be able to respond.

Restart the OpenClaw Gateway. Remove nah through the managed lifecycle:

```sh
nah hook openclaw uninstall
```

The installer writes only nah's ESM plugin under
`~/.openclaw/extensions/nah`. It never changes `openclaw.json`, allow/deny
lists, or plugin entries. Users with an explicit allowlist or disabled entry
must enable `nah` themselves. Rerun the install after upgrading; `status`
reports `reinstall required` until the plugin has its `after_tool_call` hook.

## Behavior

The Gateway `before_tool_call` hook sends visible exec, read, write, multi-edit,
apply-patch, grep, find, and ls calls through nah. Definite blocks are terminal;
everything else returns to OpenClaw policy and approval. Optional exec controls
beyond `command` are not fully modeled: a definite command finding still blocks,
while other such calls stay partial. Valid opaque forms such as process actions
delegate. Missing workspace identity or adapter failure can use the unavailable
response, which can block in fail-closed mode. Malformed known input can also
take that path.

nah uses the Gateway workspace as its base and resolves an explicit `exec`
workdir against it. `exec` can run on a different host. The `after_tool_call`
hook settles session memory keyed by session ID. Blocks, including session-memory
blocks, send their reason as `blockReason`. A supplementary note on a delegate
goes through `steerActiveRun` or the Gateway log. OpenClaw does not wait
for that hook. An exec settles only once its result's `details.status` is
`completed` or `failed`: a running handle or a pending approval, and another
tool's event with neither a result nor an error, say nothing of what ran.
Until a call settles, if ever, what it proposed counts as run.

Exact Code Mode exec payloads go through nah's JavaScript analysis whichever
executor runs them; the hook event does not say whether that is Node or
QuickJS. Node-style module calls in a cell, such as `require('fs')`,
`import('node:fs')`, and `require('child_process')`, are analyzed and blocked
when dangerous. Direct references and provenance-tracked aliases of
`tools.call` and `tools.callValue` are recognized only as bridge invocations;
nah does not infer the nested tool's filesystem or shell effects from the outer
cell because OpenClaw hooks each nested dispatch separately. Calls through
`catalog.search` handles also leave the cell partial; OpenClaw 2026.9.6 hooked
exec dispatched that way. Other bridge namespaces, shadowed or dormant calls,
browser/process/device actions, plugins, and future tools remain unowned. A
`title` and a valid `restartSafe` boolean are input metadata; they do not prove
that code is read-only or grant additional ownership.

## Boundaries

The plugin and nah run on the Gateway. Remote nodes, sandboxes, devices, and
hidden state may remain opaque; each remote Gateway needs an installation.
Gateway and node exec default to `tools.exec.mode = "full"` without approval;
elevated full mode also skips sandbox-escape approval. Hooks still run, but a
delegated call may execute immediately.

Ordinary exec events supply a command string. The adapter uses common shell
analysis because the final dialect and argv are unknown. Shell-specific
findings on ordinary exec are best effort.

nah gets five seconds of a six-second hook budget. Child failure delegates,
or blocks under `--fail-closed`; an outer timeout fails closed without
cancelling the child.
Trusted-tool policy runs first. Ordinary handlers run by descending priority;
nah uses `-1000`. Returned rewrites merge afterward, so a later plugin can
change an allowed call without another nah check. A nah block is terminal.

Custom homes, state/config paths, non-default profiles, and legacy-only
`~/.clawdbot` state are rejected so nah can protect exact wiring. Disabled
plugins, reload failure, human actions, and direct trusted-plugin work remain
outside nah.

While active, this adapter blocks visible lifecycle commands, direct mutations
to its nah extension or standard `openclaw.json`, explicit native removal or
disable commands naming nah, and child launches using `--dev`, a non-default
profile, or alternate home/state/config selectors. The agent is told not to
retry; an operator can use `nah nap` from another terminal.

After upgrades, run `openclaw plugins inspect nah --runtime --json` and retest.
The report should show `before_tool_call` at priority `-1000`. See OpenClaw's
[plugin documentation](https://docs.openclaw.ai/plugins),
[hook contract](https://docs.openclaw.ai/plugins/hooks), and
[exec/process documentation](https://docs.openclaw.ai/tools/exec).
