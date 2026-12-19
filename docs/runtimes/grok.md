# Grok Build

## Install

```sh
nah hook grok install
```

To block calls nah could not finish evaluating, install with `--fail-closed`.
The default `--fail-open` delegates them, except the blocks `nah docs
configuration` lists. Ordinary unknown or opaque calls still delegate.
Flagless reinstall preserves a recognized mode. Fail-closed installation also
sets Grok's `failClosed`, so a crash, timeout or unreadable reply denies the
call.

The installer writes `~/.grok/hooks/nah.json`, which nah owns: a
`PreToolUse` hook that decides, and `PostToolUse`, `PostToolUseFailure` and
`PermissionDenied` hooks that settle session memory. Each runs nah as one
program with arguments, so no shell reads it. Remove it with:

```sh
nah hook grok uninstall
```

Restart Grok, or reload hooks in `/hooks`. Grok holds back your own hooks in
a folder you have not trusted, so grant folder trust when it asks;
`--trust`, `/hooks-trust` and a headless `grok -p` count. nah refuses a
`GROK_HOME` other than `~/.grok`.

On Windows, install, status, reinstall, uninstall, and typed filesystem tools
are supported natively. Grok runs its shell tool under pwsh, Windows
PowerShell or Git Bash there, which the hook cannot tell apart, so native
Windows shell payloads delegate without shell effects in either failure mode.

## Behavior

The hook covers Grok's `run_terminal_command`, `read_file`, `write`,
`search_replace`, `grep` and `list_dir` tools, the Cursor preset's `Delete`,
`Write` and `StrReplace`, and `hashline_read`, judges a `monitor` command
as a shell call, a `view_image` as a read of its `path` and a `web_fetch`
as a request to its URL. A `hashline_edit`, or a `search_replace` carrying hashline
`edits`, is covered only when it rewrites the whole file with one `write` op;
an edit anchored to line hashes stays opaque. Other tools, including MCP,
subagents, workflows, `lsp` and web search, remain opaque and delegate.
A block exits 2 with a deny reply. Every other call answers `{}`: Grok reads
that as no decision, which never approves a call. Grok's own permission flow
still asks wherever it would have.

A shell call runs where its own `cwd` says, else where the event's `cwd`
says. Grok's shell keeps its directory across calls, and Grok does not
document whether that `cwd` follows an earlier `cd`. A tool input Grok cut to
fit its 128 KiB payload is not judged: fail-open delegates it with a record,
fail-closed denies it.

## Claude Code and Cursor hook files

Grok also runs the hooks in `~/.claude/settings.json`, a project's
`.claude/settings.json` and Cursor's `hooks.json`, with Grok's payload. Every
nah hook Grok starts decides as Grok: a `nah hook claude` entry, and a retired
`nah hook cursor` entry (Grok runs Cursor's own entries only when its
`cursor_hook_entries` feature is on, and only for its shell). Of the nah
hooks Grok runs for a call, the first decides it, recorded once as `grok`;
the others hand it back. A Claude Code or Cursor hook alone decides only the
calls Grok sends it, with that hook's failure policy: Grok sends Cursor
entries no file tools, and skips compatibility files its `[compat]`
settings turn off. Install the Grok hook to cover every call: it matches
every tool, settles session memory, and its wiring is what self-protection
guards.

## Boundaries

The hook covers Grok's terminal UI and headless runs. The Agents Window, HTTP
hooks and a managed (root-owned) install are not covered. A
`requirements.toml` that sets `allow_managed_hooks_only` skips nah's hook.
Subagent sessions run their own hooks; whether they keep the parent's session
id is not documented, so each may get a session memory of its own.

While active, this adapter blocks visible lifecycle commands, changes to
nah's hook file, to `~/.grok/config.toml` and to `~/.grok/disabled-hooks`,
which can switch it off, and a `grok` launch that moves `HOME` or
`GROK_HOME`. The agent is told not to retry protected changes; an operator
can use `nah nap` from another terminal.

This integration is best effort: runtime APIs and hook behavior can change.
After upgrades, verify the latest official upstream documentation linked
below, inspect the loaded hook in `/hooks`, and test it before relying on
nah. See Grok's [hooks documentation](https://docs.x.ai/build/features/hooks).
