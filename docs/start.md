# Start

nah checks tool calls that reach your coding agent's loaded hook. It blocks
recognized dangers and returns control to your runtime on other calls.

nah must be installed in the same execution environment as the coding agent
or agent gateway whose tool calls it evaluates.

nah runs on Windows, macOS, and Linux. Runtime integration support varies; see
`nah docs runtimes` for the qualified Windows matrix.

## Install

```sh
curl -fsSL https://nahguard.ai/install | sh
nah docs
```

On x86-64 Windows:

```powershell
irm https://nahguard.ai/install.ps1 | iex
```

See `nah docs windows` for Windows support limits, upgrades, and removal.

## Inspect guards without installing a hook

`nah test` runs the real decision pipeline without executing the command:

```sh
nah test "git status"
nah test "git reset --hard"   # blocks if the reset would discard tracked edits
nah guards
```

A `block` names the deciding rule or reason. A `delegate` returns control to
the runtime. Some evaluation refusals and failed analyses with guarded
evidence can also block. See [Concepts](concepts.md).

Not every rule ships on; run `nah guards` to see which protections are off by
default and currently not enforced.

## Connect one coding agent

Choose a supported runtime:

```sh
nah docs runtimes
nah hook codex install
nah hook codex status
nah docs runtime-codex
```

Restart or reload the runtime and complete any runtime-owned trust step. Hook
loading is not something nah can force, so inspect the active integration
using the runtime's own interface after installation.

`nah hook <runtime> install` creates user-scoped wiring. While loaded, nah blocks
recognized in-session attempts to alter or bypass it, but the installation is
not tamper-proof against the same operating-system user or changes outside
intercepted tool calls. For Claude Code and Codex on macOS and Linux, an
administrator can install root-owned managed wiring instead (`nah docs
security`). Read `nah docs threat-model` for the full boundary.

## Understand a decision

Every live decision receives an id. When its redacted audit record is
persisted, inspect it with:

```sh
nah log
nah why <id>
```

## Configure

- `nah docs configuration` explains built-in guards and rule switches.
- `nah docs security` states the enforcement boundaries.
