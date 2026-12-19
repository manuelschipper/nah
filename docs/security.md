# Security boundaries

See `nah docs threat-model` for adversary/trust assumptions.

nah evaluates calls reaching a loaded adapter and blocks definite findings and
protected-state changes outside maintenance.

## Enforced

- Eight guards of 62 rules, each on or off with a default, plus `self`.
- nah only blocks/delegates; guards never authorize.
- Failures delegate under the default `--fail-open`, except the blocks
  `nah docs configuration` lists; `--fail-closed` blocks them. Live failures
  enter the redacted log when writable.
- Understood nah-state/executable/authority changes and host power block;
  `machine/system-services-stop` (off by default) covers service and stop-all
  container shutdown.
- Active adapters protect reviewed hook/loading paths, lifecycle/removal, and
  bypass launches.
- When space allows, the 8 MiB redacted log prioritizes up to 200 recent blocks
  on compaction, which moves older records to `old_logs/`; that keeps the
  newest 64 MiB, and `nah why` finds a decision in either. `nah test --json`
  may expose unredacted modeled input.
- Credential and network-flow guards block modeled access to dangerous sinks.
  `secrets/vault-secrets-read` is on by default; it feeds
  `exfiltration/secret-upload` even when off.
- `remote-code/repo-delete` blocks whole repo deletion by default;
  `remote-code/remote-ref-delete` blocks pushes that delete refs and
  `remote-code/hosted-resource-delete` deletion of hosted resources, both off
  by default.
- `remote-code/package-unpublish`: npm unpublish, RubyGems yank and owner
  changes, on by default; `remote-code/package-publish`: reviewed publishing,
  on by default; dry runs delegate.
- Filesystem rules cover auth/identity, startup, profiles, outside-project
  recursive deletion, world-write, setuid/setgid, and privileged command
  shadowing. Ordinary profile edits, startup commands, and world-write
  are off by default.
- `infrastructure/container-prune` blocks Podman reset by default,
  `infrastructure/cloud-resources-destroy` blocks whole-stack IaC and
  reviewed cloud deletes by default, and
  `infrastructure/container-volume-prune` (off by default) broad volume prune
  and Compose `down`/`rm` volume removal. Compose
  files are not inspected, and Compose excludes external volumes from `down -v`.
  Narrow/dry-run, named container/volume removal, and
  targeted/saved/ambient/other IaC delegate.
- `infrastructure/cluster-delete` (off by default) blocks static namespace deletion,
  reviewed cluster-resource deletion, and bulk reviewed namespaced-resource
  deletion through `kubectl`. Named application resources and client/server
  dry runs delegate; manifest, kustomize, stdin, dynamic, and unknown-kind
  selections are partial and do not reach the guard.
- `infrastructure/cloud-storage-delete` blocks whole Borg repos or all
  Restic/Velero backups by default, and `infrastructure/cloud-storage-bulk-delete`
  (off by default) bulk remote deletes and syncs that delete.
  `infrastructure/snapshot-delete` (off by default) blocks snapshot deletion
  and retention runs.

## Not enforced

- Runtime hook/trust, UI, approvals/permissions, deadlines, and configuration
  outside interception.
- Unhooked/remote/human calls; runtime bugs/trusted plugins/opaque programs;
  unobservable effects/filesystems.
- Secrets outside recognized paths, visible formats, or modeled flows.
- Secret-store gaps: KMS/access removal, REST, dynamic/unreviewed syntax.
- Unmodeled remote deletion routes, unresolved targets, branches, tags,
  renames, and transfers.
- Registry excludes reversible yanks/deprecations, listing/admin, ambiguous
  targets, web/REST-only changes, and unmodeled ecosystems.
Opaque input delegates. Fail-closed can deny malformed input. Each runtime
handles process failures and timeouts. See [Agent runtimes](runtimes.md).

## Delegate is not approval

`delegate` means no guard blocked. The runtime applies its sandbox or approval;
some execute delegated calls by default. Read `nah docs runtimes`.
`nah log` and the TUI summarize failures retained in the audit log;
`nah why <id>` shows the typed failures attached to one decision.

## Credential and network flow

`secrets/key-files-access` covers key paths, typed-out secrets and commands
that print credentials. `secrets/env-files-read` covers sensitive env reads
and credential-variable output, with an exemption for same-name local copies.
Both rules cover Git staging and selected commits.
`secrets/vault-secrets-read` covers value reads except run/inject and concealed
listings. `infrastructure/vault-secret-delete` covers permanent destruction, and
`infrastructure/vault-secret-delete-recoverable` (off by default) other
reviewed deletes, excluding archive/non-executing forms.

Network guards follow modeled shell flows and provenance from session memory.
Opaque flows stay partial. Recognized danger can still reach guards.
See `nah docs guards`.

PowerShell and cmd lower reviewed operations and exact argv into typed effects;
unproven behavior stays partial. `powershell` and `pwsh` differ; ambiguous
`curl`/`wget` aliases never invent writes.

## Configuration

nah blocks understood agent attempts to change guard state or runtime wiring,
open `nah tui`, start a nap, or edit protected state. Settings are per user,
or machine-wide on a managed install: no file in a repository changes what
nah enforces.

Path guards exclude reads. Gaps include runtime/offline/editor `systemctl`,
`launchctl` bootstrap/bootout, dynamic input, arbitrary executables, and
scripted editors without a proven classified write.

## Operator maintenance

On a user install, `nah nap` pauses self-protection user-wide for 10
minutes; guards keep running.
`nah nap all` pauses all non-permanent enforcement;
`nah nap <guard|rule>...` pauses only those. `nah wake` ends it.

Starting or extending a nap needs an operator terminal, or root on a
managed install (below). Invalid or expired
authenticated state fails awake; direct mutation of its state, key, or lock
always blocks, and so does reading the key (`~/.nah/nap.key`), by name or in a
copy, archive, glob, search or listing that takes it. Proven removal, rename, or recursive mutation of the home `.nah`
container also stays protected during any nap; an agent doing that maintenance
requires operator action. Whole-home/root operations retain their existing tiers.
A user install's nap is user-global; a managed nap pauses only the
accounts it names (below). Its changes persist.

Recognizable executable nah protected commands delivered through supported Herdr
pane input or tmux key input are restricted even without Enter. This also interrupts
sending executable examples into an editor: delivery does not prove receiver execution.
Self-protection and `all` naps lift this restriction for critical maintenance
commands. Nap creation and mutation stay blocked. Ordinary prompts, quoted
printing, help, and `nah wake` add no self-protection block.

This restriction does not reconstruct split input, Enter-only calls, hidden buffers,
or earlier terminal state. Receiver shell, home, environment, cwd, and host are
unknown; sending filesystem command text does not identify local protected files.
Payload commands outside the bounded nah/wrapper decoder retain incomplete coverage.
Unsupported carrier options, key encodings, remote execution, Screen raw input,
generic PTY and GUI automation remain outside this coverage. OpenClaw process input
carries unknown content; it does not yet receive command-content matching.

Tmux launches retain modeled repository deletion, environment disclosure, forkbomb,
registry, secret-store, backup, power, filesystem and execution-flow effects.
Compound statements retain commands; absolute redirects and patterns retain
lexical intent without receiver alias or selection proof. Receiver variables, function
calls, substitutions, descriptor state (including `/dev/tcp` input redirects), generated
code, relative paths and home resources remain unresolved. Root-pattern moves such as
`mv /* /tmp` need receiver destination-directory proof; forced Git clean needs
project-root selection proof. Neither can use sender observations. Unknown recursive
reads do not prove credential disclosure; explicit sensitive paths and recognized
credential-search intent retain protection.

Self-protection blocks understood mutation of nah, active wiring, executable
aliases, and ancestors. Windows drive/UNC paths normalize; device/reparse paths
fail. `%USERPROFILE%\.nah` has an inheritable user/SYSTEM/Administrators
DACL; nap keys allow only their owner. Opaque or unhooked work remains the
user's responsibility.

### Managed install

On macOS and Linux, not WSL or Windows, Claude Code and Codex can load
nah from root-owned, machine-wide configuration. The program, the rule switches, the nap and the
runtime's hook entry then sit where no agent account can write, and root,
not a terminal, guards every change. Each account's records stay in its own
`~/.nah`, found through the account database, not `HOME`.

It needs two kinds of account:

- **Agent accounts** run the runtimes. Give them no sudo and no `admin`,
  `sudo` or `wheel` group: an agent that can become root can undo the
  install, and the installer warns about such an account
  (`managed-agent-account-can-sudo`).
- **The operator account** has sudo and makes every change, from a login,
  terminal or `su` no agent started. The install puts nah on every login
  `PATH` (`/etc/paths.d/nah`, `/etc/profile.d/nah.sh`) for plain commands;
  under sudo, nah and its hints name it by absolute path,
  `sudo /opt/nah/bin/nah ...`, as a bare `sudo nah` may find another
  `nah`. Root commands refuse a program an agent account can write.
  An agent sharing this account can capture the next `sudo` (`nah docs
  threat-model`).

Install:

1. Place a release binary, checked against the release's
   `sha256sums.txt`, at a root-owned path whose every directory is
   root-owned and not group- or world-writable:
   `sudo install -d -o root -m 0755 /opt/nah/bin`, then
   `sudo install -o root -m 0755 nah /opt/nah/bin/nah`. Never copy an
   account's `~/.local/bin/nah`, which an agent may have changed. On macOS
   the install signs a local build with the hardened runtime and refuses a
   universal binary or one an identity signed without it.
2. Before the first managed install, remove each agent account's own nah
   hooks of the runtimes you will manage, from the operator account:
   `sudo /opt/nah/bin/nah hook claude uninstall --user NAME`, likewise for
   `codex`, and take that account's own `nah` off its `PATH`. Reinstall its
   hooks of unmanaged runtimes so they run the root-owned program:
   `sudo /opt/nah/bin/nah hook <runtime> install --user NAME`. With
   `--user`, nah becomes that account before it touches the account's
   files, and uses the runtime's default locations in its home. Once the
   machine is managed, an account's own `uninstall` and `install
   --fail-open` need root; these commands make those changes too.
3. From the operator account, `sudo /opt/nah/bin/nah hook claude install
   --managed --user NAME --exclusive --fail-closed`, one `--user` per agent
   account, then the same for `codex`. Recommended, with their costs
   (reasons in `nah docs threat-model`; details in `nah docs
   runtime-claude` and `runtime-codex`):
   - `--exclusive`: without it another hook can rewrite a call after nah
     judged it. It also turns off the agent accounts' own and plugin hooks.
   - `--fail-closed`: Claude Code then blocks a call whose hook crashed or
     timed out, and releases before 2.1.295 refuse to start. Codex runs such
     a call either way.
   - A minimum runtime version, since older releases ignore managed hooks:
     `--fail-closed` sets Claude Code's `requiredMinimumVersion` unless a
     managed file sets one, and you can set a higher one in
     `managed-settings.json`. Codex has no such floor; keep it current.
   - On Linux, set `user.max_user_namespaces=0` (sysctl) unless something
     needs unprivileged user namespaces: with them, an account can hide the
     managed files from its own runtime. The installer warns while they are
     enabled (`managed-user-namespaces-enabled`).
   - On macOS, keep System Integrity Protection fully on. Off, it leaves
     the hardened runtime unenforced and `DYLD_INSERT_LIBRARIES` can load
     code into nah. The installer warns when it is off
     (`managed-system-integrity-protection-disabled`) or not confirmed on
     (`managed-system-integrity-protection-unconfirmed`).

   A later install of the same runtime, such as one that adds an account
   with `--user`, keeps `--exclusive` and the failure policy unless it names
   `--no-exclusive` or the other policy.
4. Rule switches start at shipped defaults. An agent account's
   `~/.nah/built-ins.json` is not imported; a `not imported` line names each
   rule it turned off, with the `sudo` command to turn it off machine-wide.
   Naps are not imported.
5. Restart open sessions, make one call, and run `nah hook <runtime>
   status` as the agent account. It needs no root and shows the managed
   wiring and the last decision it made in that account. A diagnostic: the
   account can edit its own log.

The runtime behaviour these docs report was observed on Linux. On a Mac,
so were the install under sudo, Claude Code deciding through its
drop-in and tamper evidence's append-only copies, but not yet a Codex
session deciding through `/etc/codex/requirements.toml` or the unified-log
witness read back. On each machine, check in Claude Code's `/status` that
no managed source outranks nah's drop-in, and your sudoers `secure_path`
and `timestamp_type`: a cached credential an agent's process can reuse is
root for the agent.

Managed state lives in `/Library/Application Support/Nah/` or `/etc/nah/`.
If its `managed.json` is not root-owned or does not parse, every call
blocks until root repairs it.

`nah rule`, `nah guard` and `nah guards strict|reset` need root and apply
to every account; the TUI prints the `sudo` command instead.
`sudo /opt/nah/bin/nah nap [--user NAME]...` pauses only the named
accounts, by default every account the install names, after you type
`nap`. An agent account cannot nap. Its own `nah wake` ends a nap for that
account alone; `sudo /opt/nah/bin/nah wake` ends it for all.

Upgrade by atomic rename: copy the new release binary to
`/opt/nah/bin/.nah.new` (root, 0755), then `mv` it over
`/opt/nah/bin/nah`. No hook finds the program missing, the vendor files
still name it, and Codex needs no new trust. On macOS use a release binary,
which carries the hardened runtime; only `install --managed` signs a local
build.

Each account's `~/.nah` records stay writable by it: deleting its session
ledgers resets session memory. `sudo /opt/nah/bin/nah tamper-evidence on`
(off by default) adds the system-log witness (`nah docs configuration`)
and, per named account, an append-only copy of the decision log and the
session memory the rules then read, in `/var/log/nah/<account>/` or
`/Library/Logs/Nah/<account>/`: root's directory, the account's files with
`chattr +a` or `chflags sappnd`. The account can add lines, including one
that resets its own session's memory, but cannot truncate, rewrite, rename
or delete one. A daily root job (`nah-tamper-evidence-rotate`) moves the
account's directory aside as `<account>.<stamp>`, keeps 30, and seals a new
one that carries each session's newest state of the last 30 days; no flag
is cleared while the setting is on. Until then the account can grow its
files without limit, so keep `/var/log` on a volume it cannot fill.
`tamper-evidence off`, or uninstalling the last runtime, removes the job and
clears the flags; the files stay.

`sudo /opt/nah/bin/nah hook <runtime> uninstall --managed` removes only
what nah added; the last also removes the `PATH` file. The managed
directory stays, and the machine stays managed
until the operator deletes it after the last runtime; deleting it while a
vendor file still names nah makes every call through that file block.
