# Configuration

nah keeps global guard state, nap state, records, and session ledgers under `~/.nah/`.
Commands own that protected state. On a managed install, the guard and nap
state are machine-wide and root-owned instead (`nah docs security`).

Run `nah tui` in an interactive terminal for the same protected configuration
surface. It has these screens:

- **Guards** lists each guard with how many of its rules are on. Right shows
  its rules. Space toggles a rule. On a guard row it turns every rule on if
  any are off, or turns them all off if all are on. `self` has no switch.
  `p` opens additive intent presets, `d` returns the selection to its
  defaults, `D` every rule, and `S` turns every rule on. Enter applies.
- **Runtimes** installs, refreshes, or removes nah-owned integration wiring.
- **Log** keeps separate 200-row views for decisions and blocks. Rows name the
  runtime and deciding rule. Runtime, outcome, and `/` text filters compose.
  `s` summarizes recorded delegations, blocks and their guards, and evaluation
  failures with any recorded verdicts.

The TUI links to each runtime's `runtime-*` topic. `nah tui` is protected from
invocation through agent tool calls.

## Built-in guards

Each rule is on or off, with a default; a guard is the group its rules
belong to. `self` has no permanent switch. The rules off by default block
operations whose danger depends on context nah cannot see. `nah guards`
shows live state and `nah docs guards` adds examples:

```sh
nah guards
nah docs guards
```

A human turns one rule, or every rule of a guard, on or off, applies an
additive intent preset, turns every rule on with the strict preset, or
returns every rule to its default:

```sh
nah rule off work/changes-discard
nah guard on work
nah guards preset <name>
nah guards strict
nah guards reset
```

Intent presets combine and never turn a rule off; `nah guards preset` lists
each preset's rules and reasons. Turning a rule off removes only that rule;
another may still block. Built-in settings are per user, or machine-wide on a
managed install: nothing in a repository changes what nah enforces or suggests
a preset.

On a user install, choices live in `~/.nah/built-ins.json`. A managed
install keeps the same file in its root-owned directory, where only root
repairs or changes it (`nah docs security`). V4 stores each rule switched
away from its default. Unknown saved rules are ignored with a warning, and
commands reject unknown names. If the file cannot be read, is malformed or
conflicting, has an unsupported version, or a 1.x file cannot be converted,
built-ins run at factory defaults and self-protection stays active. Saved
opt-in choices are suspended until the file is repaired. The decision log
records the evaluation failure with the filename and error code.
`--fail-closed` blocks calls that would otherwise delegate. `nah guards` and
guard changes, including reset, reject invalid state. Repair the file to
recover saved choices, or delete it and reapply your choices.

Configuration can only add or remove blocks, never authorize a call.

## Your own block message advice

A block message gives the agent one line of advice. Replace it per rule, for
example for an agent loop nobody watches:

```sh
nah rule advice set work/changes-discard "Commit the changes, then go on."
nah rule advice set self "Stop and end this run."
nah rule advice list
nah rule advice clear work/changes-discard
```

Every rule takes advice, also one whose shipped advice is to stop; the `self`
rules share the one named `self`. It is text only: the same calls block, and
the message keeps nah's name, the rule, the reason and what the operator can
run. Write a whole sentence, on one line of at most 500 characters. It shows
for every match of the rule: advice for `remote-code/force-push` also answers
a push that deletes a default branch.

Setting and clearing need an operator terminal, or root on a managed install,
where the advice is machine-wide. `rule-advice.json` lies beside
`built-ins.json` and is protected like it: an agent can change either only
while a nap pauses self-protection. Where nah cannot use your advice, the
block gives the shipped line and the decision log says why. `nah log` and
`nah why` show past blocks with the advice in force now.

## Upgrade from nah 1.x

A managed install converts nothing and starts at shipped defaults. On a user
install, the first 2.0 process to load nah's settings converts a 1.x
`~/.nah/built-ins.json` and an active nap once, keeping `built-ins.json.1x`.
Each choice becomes the rule states that block what it blocked. `nah guards`
lists every choice that does not carry exactly, with its notice:

- A rule that holds two 1.x guards set differently is on, so it still blocks
  all both blocked; turn it off with `nah rule off`.
- With `fs-outside-workspace-delete` on, a recursive delete inside a working
  directory no Git repository holds no longer blocks: that directory is now
  the project.

Commands given a 1.x guard name reject it and name the rules it became.

nah 2.0 ignores `.nah/project.toml` for enforcement. The first hook reply
with nah's notes or `nah hook <runtime> status` in that project names the
`nah rule on` commands and 1.x guards with no counterpart, once.

Rerun `nah hook <runtime> install` for each runtime. `status` says
`reinstall required` for stale wiring (e.g. missing 2.0 post-call hooks)
and names old program paths. Reinstall replaces versioned and backup Nah
hooks (`nah-1.8.0`, `nah.old`); check unrelated executable names before
reinstalling. Trust new Codex hooks in `/hooks`.

nah 2.0 runs no custom guards, so a guard nah 1.x ran blocks nothing after the
upgrade. While `~/.nah/activations.json` lists one, `nah guards`, the TUI's
Guards tab and every `nah hook <runtime> install` name it and where its files
are. Move what it protected into your runtime's own rules or another tool,
then delete `~/.nah/activations.json` to clear the notice. nah never runs,
changes or deletes those files.

## Temporary operator maintenance

On a managed install, only root naps, for the accounts it names; see
`nah docs security`. Otherwise, run `nah nap` in a separate interactive
terminal when you intentionally want an agent to change protected nah
configuration. It pauses self-protection
globally for 10 minutes while guards remain active. Use
`nah nap <guard|guard/rule>...` to pause only those while
self-protection and everything else stay active, and `nah nap all` only when
every non-permanent intercepted call should delegate to the runtime. Use `nah wake` to resume
immediately.

The window applies to every project and concurrent session using the same
`~/.nah/`. Persistent changes are not rolled back at expiry. Invalid or
tampered nap state fails awake; see `nah docs security` for the protection
boundary.

While a nap is active, `nah tui` shows what is paused and how long is left.
Expanded rule rows show `[z]` when paused. The banner shows pauses of
self-protection. Press `w` to confirm ending the nap.

## Tamper evidence

An agent running as your account can edit `~/.nah`: the decision log, and
the session ledgers whose loss resets session memory. `nah tamper-evidence
on` (off by default; `off` needs an operator terminal) also writes each
decision to journald (Linux) or the unified log (macOS), which only root can
erase: its ID, outcome, runtime and the SHA-256 of its `audit.jsonl` line,
not the command (`journalctl SYSLOG_IDENTIFIER=nah`). An edited line no
longer matches its entry; a deleted one leaves an entry with no line in
`audit.jsonl` or the `old_logs/` archives compaction moves lines to, as do
lines past the archives' 64 MiB and records whose `~/.nah` append failed
after the witness. It cannot protect session memory without root; a
managed install keeps that append-only (`nah docs security`).

Costs: administrators can read the system log, macOS puts it in diagnostic
bundles, and it keeps days, not an archive. A failed write never changes a
decision: the call's record says what failed, and `nah tamper-evidence` and
`nah hook <runtime> status` report it. macOS does not tell a sender that a
unified-log entry was lost.

## Runtime configuration

`nah hook <runtime> install` changes nah-owned wiring, including its consent
entries in Hermes, and preserves unrelated configuration. Each runtime has loading, trust,
and coverage limitations that nah cannot repair. Read `nah docs runtimes` and
the selected `runtime-*` topic before relying on the hook.

These unfinished evaluations block under either failure policy; only `nah
nap all` lifts them:

- syntax nested past nah's parser;
- code the call runs that nah declined to read, such as a too-deep script
  chain;
- a write past an observation limit that may land on startup code, such as a
  shell profile;
- code read from a file the same command writes, in an unknown order;
- a call over the 1 MiB input limit, except a native write or edit that nah
  can judge by its target alone: under the limit without its content, and
  writing no startup code;
- a call whose partial view, or a screen of the raw command when analysis
  failed outright, matches an enabled rule such as a home folder delete, a
  system tree or a credential read; it blocks under that rule.

Others (a time or step budget, the environment name limit, a walk cut short
with nothing suspicious) delegate under the default `--fail-open` and block
under `--fail-closed`. See `nah docs runtimes` for how to inspect delegated
failures.
Flagless reinstall preserves a recognized mode, otherwise delegate is used.
In the TUI runtime screen, `f` switches the selected integration's mode; `i`
installs or refreshes it without changing a recognized mode.

While a hook is active, nah blocks visible install/uninstall commands,
mutations to its active wiring and standard enablement files, native removal
commands naming nah, and recognized child launches that skip the hook or
select alternate configuration. It tells the agent not to retry. Users still
own runtime hardening outside intercepted calls. Operators can run protected
commands directly there, or use `nah nap` when a tool must make the change.

Inspect managed files without changing them:

```sh
nah hook <runtime> status
```

Status reports `wiring current`, `not configured`, or `reinstall required`,
the detected failure policy, then the relevant install or documentation
command. Current wiring does
not prove that the runtime loaded or trusted it.
