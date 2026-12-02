# Agent runtimes

Install, inspect, or remove a supported integration:

```sh
nah hook <runtime> install
nah hook <runtime> status
nah hook <runtime> uninstall
```

nah runs on Windows, macOS, and Linux. Runtime integration support varies by
platform. The official Windows release is x86-64 only and currently unsigned;
ARM64 Windows and package-manager distributions are not supported.

Run `nah docs runtime-<name>` for a runtime-specific guide:

- `antigravity` — Google Antigravity
- `claude` — Claude Code
- `codex` — Codex
- `cursor` — Cursor
- `hermes` — Hermes
- `openclaw` — OpenClaw
- `opencode` — OpenCode
- `pi` — Pi

nah 2.0 no longer supports Amp, Cline, GitHub Copilot, Devin, Factory Droid
or Kiro CLI. nah 1.x still supports them. After the upgrade, their old hooks
return control to the runtime and normally report retirement once per
identifiable session. Remove the wiring with
`nah hook <runtime> uninstall`. To ask for nah in another harness, open an
issue at https://github.com/manuelschipper/nah/issues.

## Where it works

Session memory follows calls on the platforms listed below. See each
runtime's page for the events its hook reports.

| Runtime | Session memory |
| --- | --- |
| Claude Code, Google Antigravity, Codex, Cursor | macOS, Linux, Windows |
| Hermes, OpenClaw, OpenCode, Pi | macOS, Linux |

## Analysis on Windows

These integrations have an explicit Windows contract:

| Runtime | Lifecycle | Analysis on Windows |
| --- | --- | --- |
| Claude Code | supported | Bash, PowerShell |
| Codex | supported | partial |
| Cursor | supported | partial |
| Google Antigravity | outside this matrix | outside this matrix |
| Hermes | unsupported | not available |
| OpenCode | unsupported | not available |
| OpenClaw | outside this matrix | outside this matrix |
| Pi | outside this matrix | outside this matrix |

Supported lifecycle includes native install, status, reinstall, uninstall,
typed filesystem tools, self-protection, and failure policy. Codex and Cursor
delegate native Windows shell payloads without shell effects in either failure
mode. Typed filesystem tools still receive their usual checks. Hermes and
OpenCode return `runtime-platform-unsupported` before installation writes and
report `not configured` in status. Antigravity's session-memory support is
listed separately above.

## Shared contract

Runtime hooks are observation points, not sandboxes. nah returns `block` to
tell the runtime to stop the intercepted call, or `delegate` to return it to
the runtime's normal approval, permission, or sandbox flow. nah never approves
a call.

Unknown valid tool semantics delegate absent understood danger. If an adapter
cannot produce a valid nah decision, including from malformed outer input, it
uses its runtime-specific unavailable fallback. Fixed, non-secret feedback is
sent only when the runtime has a non-blocking channel. Built-in evaluation
failures delegate unless the available evidence suggests an enabled guard,
and send that feedback only when what nah evaluated shows an operation an
enabled rule judges. Redacted details are in `nah log` and `nah why`.

Some refusals, including nesting-limit refusals, block by default. `--fail-closed` blocks other
explicit failures/refusals; ordinary uncertainty delegates, and adapter
unavailability uses native denial. `--fail-open` restores the default; flagless
reinstall keeps a known mode. This needs nah to respond.

If the nah process crashes or times out, Claude Code 2.1.295 or later,
Cursor, Hermes, OpenClaw, OpenCode and Pi can block it in fail-closed mode
or return control in fail-open mode. Codex and Antigravity own their
handling of process failure. Runtime-level timeouts have separate behavior
in Claude Code's Code Mode, Hermes and OpenClaw. See the integration guides.

`install` writes nah-owned integration files or configuration. `uninstall`
removes only that wiring. `status` reports `not configured`, `wiring current`,
or `reinstall required` plus the detected failure policy from disk. Status
cannot prove that a running agent loaded the hook, that the runtime permits it,
or that every tool path emits an intercepted event.

Users must configure their runtime so the hook is loaded and stays active. Hook deadlines are runtime-owned and vary by product, surface,
configuration, and version.

Once an adapter is active, nah blocks understood intercepted attempts to alter
its active wiring or launch a child that skips the hook. The response tells the
agent not to retry and to ask the operator for `nah nap`.

User installations are user-scoped, not same-user tamper-proof. A managed
install of Claude Code or Codex is root-owned (`nah docs security`). Users still
own filesystem and runtime hardening.

Project shadow settings, UI actions, unrecognized or opaque launch forms,
already-unhooked processes, and direct operator commands outside an
intercepted call remain available. nah does not guarantee that a runtime will
load or invoke its adapter.

Each integration is best effort. Read its `runtime-*` page for known
limitations and verification steps, and double-check the latest upstream
runtime documentation after upgrades.

After installation, restart or reload the runtime, inspect its active hooks,
and test the integration before relying on it.

Complete any hook review or trust step the runtime requires after `nah hook
<runtime> install`. For example, Codex requires trust in `/hooks`, while Pi
calls for `/reload`. `nah hook <runtime> status` reads the hook files and
cannot see a runtime's trust decision.
