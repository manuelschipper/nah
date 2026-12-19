# CLI guide

## Learn and inspect

| Command | Purpose |
| --- | --- |
| `nah --help` | See the bounded command overview |
| `nah <command> --help` | See exact command syntax |
| `nah --version` | Print the installed CLI version |
| `nah docs [topic]` | List or read built-in documentation |
| `nah test [--platform OS] <command>` | Dry-run; stand-in OS uses factory defaults, no live facts; `--tool`, `--source`; `--json` adds plan |
| `nah guards [--json]` | List the guards with their live status |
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
| `nah rule advice set <guard/rule> <TEXT>` | Replace the advice a rule's block gives the agent (`nah docs configuration`) |
| `nah rule advice clear <guard/rule>`, `nah rule advice list` | Return a rule to its shipped advice, or list yours |
| `nah guard on\|off <guard>` | Turn every rule of a guard on or off |
| `nah guards preset [name]` | List intent presets or turn one on (additive) |
| `nah guards strict`, `nah guards reset` | Turn every rule on, or return every rule to its default |
| `nah hook <runtime> install\|uninstall` | Change one supported runtime integration |
| `nah hook <runtime> status` | Report `not configured`, `wiring current`, or `reinstall required` |
| `nah nap` | Pause self-protection globally for 10 minutes; guards continue |
| `nah nap all` | Pause all non-permanent enforcement globally for 10 minutes |
| `nah nap <guard\|guard/rule>...` | Pause only those globally for 10 minutes; self-protection and the rest continue |
| `nah wake` | End the active nap immediately |
| `nah status [--json]` | Show whether nah is awake, or its nap and time left; agents may run it |
| `nah tamper-evidence [on\|off]` | Show or switch tamper evidence (`nah docs configuration`) |

Use `nah hook --help` for runtime names and `nah docs runtimes` before
installation.

`--fail-closed` blocks a call nah could not finish evaluating; `--fail-open`
(the default) delegates it, except the blocks `nah docs configuration` lists.
Flagless reinstall preserves a recognized mode, and `status` reports it.
In the TUI, `f` changes runtime mode and `?` opens contextual help.

Starting or extending a nap requires a separate interactive operator terminal
and confirmation; intercepted agents cannot invoke it. On a managed install,
rule, advice, guard and nap changes need root instead, and a nap pauses only the
accounts it names (`nah docs security`). Otherwise naps are
user-global. Naps expire after 10 minutes and do not roll back changes. Guard names are those
`nah guards` lists. Starting a nap replaces the active one and restarts the
timer. `nah wake` ends one sooner. Permanent nap-state protection remains active. See `nah docs security`
for the boundary.

## Machine contracts

A tool that wraps or sits beside nah's hook reads three JSON outputs:
`nah/decide/v1` from `nah decide`, `nah/status/v1` from `nah status --json`
and `nah/guards/v1` from `nah guards --json`. Within a version, fields and
codes may be added, and readers ignore unknown ones; removing or changing one
bumps the version. The nap and other files under nah's state, human text (the
wording of `reason` and `next_step` too) and stderr are not contracts.

### `nah decide`

Judges one call, read as JSON from stdin to EOF. `cwd` is the absolute
call-site directory:

```json
{"v":1,"tool":"Bash","input":{"command":"git status"},"cwd":"/repo"}
```

Exit codes mirror `verdict`: 1 `block`, 2 `delegate`. Exit 3 means no decision
and no JSON, as for invalid input.

| Field | Meaning |
| --- | --- |
| `policy_attributions` | The shipped rules that matched, sorted: `kind` (`shipped`) and `name`, the rule ID. Never a `self` rule or one only suspected, which `rules` holds |
| `cause` | Why it blocked: `rules` (it matched `rules`) or `unfinished-check` (nah could not finish checking it; `rules` then holds at most the one it suspects). Null for a delegate |
| `rules` | Each rule the block names, `self` rules included, the one leading `reason` first: `id`, `kind` and `next_step`, its advice for the agent, yours where you set it. `kind` is `mistake`, where the step is a safer way, or `injection`, where it is to stop; one `injection` rule outweighs every other step |
| `failures` | Why the check stopped short, with either verdict: `source`, `component` and `code`, such as `deadline-exceeded` |
| `nap` | The nap this decision honoured, as `nah status` gives it, or null |
| `coverage` | `full` or `partial` ([Concepts](concepts.md)) |
| `reason`, `id`, `duration_us` | Text, the ID `nah why` takes if the record persisted, and the time taken |

nah 2.0.0 prints no `cause`, `rules`, `failures` or `nap`.

`nah decide` is weaker than a runtime's hook: no session memory, so nothing an
earlier call did counts, and no protection of the runtime's hook wiring and
settings.
It delegates a check it could not finish, as `--fail-open` does, except the
blocks described below. Each call is logged; for a what-if, `nah test --json`
logs nothing.

### `nah status --json`

| Field | Meaning |
| --- | --- |
| `version` | nah's version |
| `mode` | `user`, `managed`, or `broken`: a damaged managed install, where every hook call blocks |
| `state` | `awake`, `napping`, or `unavailable`: the hooks cannot load their context either |
| `nap` | While napping, `expires_at` (Unix seconds) and `scope`: `all`, `self-protection`, or `rules` with the paused IDs in `rules`. Else null |
| `nap_error` | Why there is no nap to report, or null |

Exit 0 comes with `awake` or `napping`, exit 2 with `unavailable`. With
`awake`, `nap_error` says why the hooks ignore the nap file:
`invalid-nap-state` (forged, damaged or not private),
`unsupported-nap-state-version` (another nah version's), `nap-state-io-failed`
(unreadable), `nap-state-symlink-unsupported` (a link) or
`unsafe-nap-state-ownership` (a managed nap others could write). With
`unavailable` it is `home-unavailable` (no account home) or
`managed-install-broken`.

### `nah guards --json`

`rules` lists every rule: `id`, `guard`, `kind`, `default` and `switch` (`on`
or `off`; `switch` is null for `self` rules, which have none), `napping`,
whether a nap covers it (never `self/nah-key-read`), and `custom_advice`, the
text `nah rule advice` set for it, or null. A nap never changes `switch`.
Exit 2 means the switches could not be read, with no JSON.

## Exit codes and failures

An observation or evaluation failure can block when the remaining evidence
suggests an enabled rule. Refusals such as excessive nesting block by default.

Exit code 4 means an invalid CLI invocation for every command. `nah test`
exits 0 after either verdict and uses `nah/test/v3` with `--json`. Runtime
hooks answer in their runtime's protocol (`nah docs runtimes`).
