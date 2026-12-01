# Core concepts

## Effects and coverage

nah lowers calls into typed invocation, filesystem, Git, network, and
system-state effects. Observation resolves cwd, roots, paths, and environment.

Coverage reports only what the analyzer established. `full` means every
reported domain was fully modeled with no boundary left open. Unmodeled
programs, unresolved arguments, code, or fields, and unobserved code launched
by the environment, such as Git hooks or package scripts, make it `partial`.

Bash pipelines, control flow, subshells, and redirects become stages and
data-flow edges. Unresolved shell state makes coverage partial.

The engine analyzes visible shell, PowerShell, cmd, and language source without
running it. Exact child commands in source become nested calls. Unmodeled
dialects or language APIs and engine limits leave coverage partial rather than
inventing effects.

## Verdicts and failures

- `block` — a rule, self-protection, or the applicable failure policy stopped the call.
- `delegate` — nothing blocked; the runtime keeps control.

An evaluation failure can accompany either verdict. Some refusals, including
nesting-limit refusals, block by default. For other failures, evidence suggesting
an enabled rule can block a failed analysis. `--fail-closed` also blocks other
explicit failures and refusals. Ordinary uncertainty still delegates. See
`nah docs security`.

A budget that stops the walk before it enters the rest of the typed shell
command is an evaluation failure; split the operation into smaller calls.
The failure screen also checks the unread portion of such a call.
Limits reached only while gathering evidence for already-walked commands
retain their existing treatment.

If guards never ran, any `.env` read can block on the error path, even one used
for counting, copying or Compose configuration. A late deadline preserves
completed guard exemptions; work exhaustion checks only the unfinished guards.
With no plan, a small screen covers plain-word `rm`, `cat`, curl file uploads,
and native `Read`, not quoting, shell syntax, wrappers or source files. Other
failures delegate with a `nah why <ID>` hint; rule switches and naps apply.

nah never approves. Delegation returns control to the runtime's permission or
execution behavior; nah is neither an approval UI nor a sandbox.

## Guards

Nine built-in guards, each named for what it protects (`work`, `machine`,
`secrets`, ...), hold rules. A rule blocks a narrow danger such as remote
content flowing into execution, a hard reset, or a private-key read. Each rule
is on or off, with a default, and `self` has no permanent switch. Rules compose by union: any
may block, matching one never suppresses another, and none may approve.

Definite evidence may block a partial stream; healthy uncertainty delegates.

Run `nah docs guards` for the catalog and tested examples.

## Session memory

Where it works (`nah docs runtimes`), nah remembers what earlier calls in the
session wrote, fetched, and labelled. Each mechanism blocks under the rule
that owns the loss, so rule switches and naps apply.

1. Content a rule flags when written blocks under that rule when it later
   reaches an interpreter by a modeled route. A script nah reads as it runs keeps
   no `work` flag; it runs as typed.
2. A pending launch blocks flagged content written where it runs. A crontab
   entry or launch agent also blocks any content nah cannot read; a launch in
   the session, content no one has read, such as a download or a decode. A
   launch left running in the background waits only while a process that
   names its file runs.
3. A file secret bytes flowed into, and files derived from it, are labelled
   secret: reading it back blocks under `secrets/env-files-read`, uploading,
   staging, or committing it under `exfiltration/secret-upload`.
4. With `untrusted-code/remote-script-run-fetched-earlier` on (it is off by
   default), running code fetched this session, such as a download or a
   clone, blocks.

When the runtime reports the outcome, a denied call or failed file tool stops
counting. A reported failed shell command keeps only what the disk shows it did, such
as a written file or a launch still running.
`nah session [ID]` prints a session's ledger, or the latest ledger without an
ID.

Unsupported: session memory across `--fork-session`. A forked Claude Code
session starts with empty memory, since Claude Code's hooks do not name the
session it came from (`nah docs runtime-claude`).

## Self-protection and naps

Settings are per user, or machine-wide on a managed install; nothing in a
repository changes what nah enforces. nah
blocks understood intercepted attempts to change its own settings or disable
active wiring.

`nah nap` starts a 10-minute maintenance window, user-global on a user
install and per named account on a managed one: plain nap pauses
self-protection; `nah nap all` pauses every non-permanent layer; `nah nap
<guard|guard/rule>...` pauses only those. Nap-state protection remains. See `nah docs configuration` and `nah docs security`.

## Audit records

Live decisions attempt a redacted audit append; failure does not change the
verdict. Records name the runtime (`unknown` for `nah decide`). `nah why <id>`
explains one; `nah log` lists recent decisions, `--blocked` lists blocks, and
`--json` emits JSON Lines.
