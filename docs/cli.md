# CLI guide

## Learn and inspect

| Command | Purpose |
| --- | --- |
| `nah --help` | See the bounded command overview |
| `nah <command> --help` | See exact command syntax |
| `nah --version` | Print the installed CLI version |
| `nah docs [topic]` | List or read built-in documentation |
| `nah test [--platform OS] <command>` | Dry-run; stand-in OS uses factory defaults, no live facts; `--tool`, `--source`; `--json` adds plan |
| `nah guards` | List the guards with their live status |
| `nah docs guards` | Render built-in behavior and examples, plus the live guard catalog |
| `nah docs guards <guard\|guard/rule>` | Print one guard or rule in full |
| `nah log [--blocked] [--json] [-n count]` | List recent decisions or only recent blocks; JSON Lines use `nah/audit/v1` |
| `nah why <id>` | Explain one redacted decision |
| `nah session [id]` | Print one session's memory ledger, or the latest without an id |

`nah why` is redaction-honest: it explains recorded effects and metadata, and
never reconstructs or reveals the raw command.

## Replay a session

`nah test --session FILE` replays a recorded session (`nah/session/v2`):
prompts, tool calls with the state before each, and results with output.
Replay runs each call through the decision pipeline with session memory and
settles each result from the supplied state. It prints deterministic `nah/session-facts/v2`
JSON: each call's decision, rules, plan, annotations, session memory's
facts and ledger, where each name it uses was first seen (and links out
of a folder it archives), the lines its writes change, the deletes `rm`
asks about first (or would via a profile alias, never read live), what
the state left unanswered (never guessed), and which of it each verdict
rested on. See [session input and facts fields](session-facts.md).

## Configure

| Command | Purpose |
| --- | --- |
| `nah tui` | Configure guards and runtime integrations, and browse recent decisions interactively |
| `nah rule on\|off <guard/rule>` | Turn one rule on or off |
| `nah guard on\|off <guard>` | Turn every rule of a guard on or off |
| `nah guards strict`, `nah guards reset` | Turn every rule on, or return every rule to its default |
| `nah hook <runtime> install\|uninstall` | Change one supported runtime integration |
| `nah hook <runtime> status` | Report `not configured`, `wiring current`, or `reinstall required` |
| `nah nap` | Pause self-protection globally for 10 minutes; guards continue |
| `nah nap all` | Pause all non-permanent enforcement globally for 10 minutes |
| `nah nap <guard\|guard/rule>...` | Pause only those globally for 10 minutes; self-protection and the rest continue |
| `nah wake` | End the active nap immediately |
| `nah status [--json]` | Show the nap the hooks enforce and its time left; agents may run it |
| `nah tamper-evidence [on\|off]` | Show or switch tamper evidence (`nah docs configuration`) |

Use `nah hook --help` for runtime names and `nah docs runtimes` before
installation.

`--fail-closed` blocks a call nah could not finish evaluating; `--fail-open`
(the default) delegates it, except the blocks `nah docs configuration` lists.
Flagless reinstall preserves a recognized mode, and `status` reports it.
In the TUI, `f` changes runtime mode and `?` opens contextual help.

Starting or extending a nap requires a separate interactive operator terminal
and confirmation; intercepted agents cannot invoke it. On a managed install,
rule, guard and nap changes need root instead, and a nap pauses only the
accounts it names (`nah docs security`). Otherwise naps are
user-global. Naps expire after 10 minutes and do not roll back changes. Guard names are those
`nah guards` lists. Starting a nap replaces the active one and restarts the
timer. `nah wake` ends one sooner. Permanent nap-state protection remains active. See `nah docs security`
for the boundary.

## Machine entry point

`nah decide` is the standalone machine entry point. It reads JSON to EOF:

```json
{"v":1,"tool":"Bash","input":{"command":"git status"},"cwd":"/repo"}
```

`cwd` must be the absolute call-site directory. Output contains the version,
verdict, reason, policy attributions, decision id, coverage, and duration. Its
schema is `nah/decide/v1`. Exit codes mirror the verdict: 1 block and 2
delegate. Integrations should use the JSON contract and exit code, not parse
human `nah test` output.

An observation or evaluation failure can block when the remaining evidence
suggests an enabled rule. Refusals such as excessive nesting block by default.
See [Concepts](concepts.md). Live audit
recording is best effort; when a record persists, `nah why` shows its redacted
failure metadata. `nah test --json` includes a `failures` array.

Exit code 3 means failure before a valid decision exists, such as invalid
outer tool-call JSON or a dispatcher failure. Shipped adapters return control
through their documented runtime fallback and use fixed, non-secret feedback
where supported.

Exit code 4 means an invalid CLI invocation for every command. Standalone
`nah test` exits 0 after a completed block or delegate verdict and uses
`nah/test/v3` with `--json`. `nah test --session` prints the replay export
described above.
