# Pi

## Install

```sh
nah hook pi install
```

To block calls nah could not finish evaluating, install with `--fail-closed`.
The default `--fail-open` delegates them, except the blocks `nah docs
configuration` lists. Ordinary unknown or opaque calls still delegate.
Flagless reinstall preserves a recognized mode. The guarantee requires the
loaded nah process to return a response; missing hooks/binaries, runtime
timeout, process termination, bypass, and broken output pipes remain outside
it.

Run `/reload` in Pi. Remove only nah's extension with:

```sh
nah hook pi uninstall
```

The installer writes one dependency-free extension at
`~/.pi/agent/extensions/nah/index.js` and preserves Pi settings. Rerun the
install after upgrading; `status` reports `reinstall required` until the
extension has its `tool_result` handler.

## Behavior

The extension invokes nah without a shell and receives Pi's Bash, read, write,
multi-edit, grep, find, ls, and custom tool calls, and on Windows its
`powershell` calls, which go through nah's PowerShell analysis. Custom tools stay opaque
unless modeled. Blocks stop the call. Every other call delegates to Pi.

The extension's `tool_result` handler settles session memory, keyed by Pi's
session ID. Live verification of which session ID an in-process subagent
reports is pending. A call another extension blocks after nah
delegates it gets no `tool_result`, so session memory keeps counting what it
proposed as run.

## Boundaries

Pi has no native approval prompt behind this extension, so delegates normally
execute unless another permission-gate extension blocks them. Pi exposes
human `!` and `!!` shell input through a separate `user_bash` event; nah does
not register it. Extensions still run in print, JSON, and RPC modes unless
`--no-extensions` is used; explicit `-e` extension paths can still load in that
mode. `PI_CODING_AGENT_DIR` changes Pi's agent directory, while nah currently
installs only in the standard `~/.pi/agent` directory, so a custom value does
not load the installed extension. Pi also loads sibling global, project, and
package extensions. For parallel tool batches, Pi runs each call's preflight
handlers in sequence before executing nonblocked siblings concurrently. After
nah delegates, later handlers can still mutate the call. A `tool_call` handler
error blocks the tool. When nah fails to answer (cannot start, times out, or
prints invalid output), the extension lets the call run under fail-open, as
1.x did. The extension writes a diagnostic to stderr. `--fail-closed` blocks
the call and requests a UI warning when Pi exposes one. Disabled or unloaded
extensions and trusted extensions that act directly remain outside nah.

While active, this adapter blocks visible lifecycle commands and direct
mutations to its nah-owned extension. Visible child launches using
`--no-extensions`, an alternate
`PI_CODING_AGENT_DIR`, or `HOME` set to another account home while that
directory is unset, also block. Other
runtime configuration remains user-owned. The agent is told not to retry
protected changes; an operator can use `nah nap` from another terminal.

This integration is best effort: runtime APIs and hook behavior can change.
After upgrades, verify the latest official upstream documentation linked below,
inspect the loaded hook, and test it before relying on nah. See Pi's
[extension documentation](https://github.com/earendil-works/pi/blob/main/packages/coding-agent/docs/extensions.md).
