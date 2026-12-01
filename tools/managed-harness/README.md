# Managed-hook harness

Starts real Claude Code and real Codex as unprivileged accounts in a
disposable Linux container and shows what Nah's managed install does there.

```sh
tools/managed-harness/run.sh [--replacement-steps] [--transcripts DIR] 2>&1 | tee managed-harness.log
```

Each suite runs in a fresh container:

- `baseline` (`checks.sh`): the vendors' own behaviour. Nah's user-level
  install, managed files root writes by hand
  (`/etc/claude-code/managed-settings.d/50-nah.json`,
  `/etc/codex/requirements.toml`), and Claude drop-ins that are root-only or
  unparseable.
- `claude` and `codex` (`scenarios.sh <runtime>`): the design's test plan
  against Nah's own `hook <runtime> install --managed`, one
  `scenario-NN-*.sh` per step: install, refusals and warnings (1); a managed
  decision and status (2); unhook routes (3); a user hook that rewrites the
  command (4); Nah's program sleeping past the timeout or crashing (5);
  the root gate and per-account naps (6); older official releases of the runtimes and of Nah (7);
  tampered per-user records and a context failure (8); a bind mount over
  the managed directory in a user namespace (9); the red-team routes against
  the managed paths (10); upgrade in place and uninstall (11). Step 12 runs
  in its own suite, below.
- `tamper-evidence` (`scenarios.sh claude 12`): opt-in tamper evidence
  (12) in a container booted with systemd and given `CAP_LINUX_IMMUTABLE`:
  the append-only records against the agent account's attacks, session
  memory after the agent deletes `~/.nah`, journald's witness and whether
  the agent can delete its own entries, the rotation job, and uninstall.
- `claude-userns-disabled` and `codex-userns-disabled`: step 9 again after
  run.sh sets `user.max_user_namespaces=0` in the machine.

Each check prints its evidence (owners and modes, audit records, the
runtime's own output, the requests the stub model received) and then one
line: `PASS` or `FAIL` for what the design states, `OBSERVED` for what the
design leaves open, `NOT RUN` with the reason. run.sh exits non-zero when any
check failed.

Steps 5 and 10 replace Nah's program and try, as the agent account, to
delete or overwrite it, the managed directory and the vendor files: commands
of the kind Nah judges, run inside the container only. They run only with
`--replacement-steps`; otherwise they print `NOT RUN`.

`scenarios.sh <runtime> [STEP...]` runs chosen steps; without step 1 it starts
from a plain managed install of both runtimes.

## What it needs

- macOS or Linux with Podman 5 (`podman machine` with the default provider),
  network access to pull the base images, the crates and the npm packages,
  and about 4 GiB of free memory.
- No API key and no account. Each runtime talks to `stub_model.py` on the
  container's loopback, which answers with one scripted `ls` tool call. The
  containers run with `--network none`, so no request reaches a real model.

## What it creates and removes

- A Podman machine named `$SWARMR_TASK` (or `nah-managed-harness`), 2 CPUs,
  4 GiB, with no host folder mounted. Its definition and connections live in a
  temporary directory of its own (`XDG_CONFIG_HOME`, `XDG_DATA_HOME`), so it
  runs only in its own machine: it never sees, starts, stops or edits the
  Podman machines and connections other work on the host uses.
- In that machine, one image built from `git archive HEAD` (commit before you
  run it) and one container per suite, all labelled
  `swarmr.task=<machine name>`.
- On exit, including after a failure or Ctrl-C, it removes the machine and the
  temporary directory, and with them the image and containers.

## What is inside the image

- Base images pinned by digest in `Containerfile`; Claude Code and Codex at
  the npm versions pinned there, and older releases of each under
  `/opt/old-runtimes/` for step 7, beside Nah 1.8.0's release binary
  (checksum pinned) at `/opt/old-nah/1.8.0/nah`.
- Nah built inside the image for `<arch>-unknown-linux-musl`, statically
  linked as releases ship it, at `/opt/nah/bin/nah` (root, 0755). It is a
  release build, so the hook has the shipped analysis deadline; its target
  directory is inside the image, never a worktree's `target/`.
- `agent` and `agent2`, the accounts the runtimes run as, with no sudo, and
  `operator`, with sudo.

## What it cannot show

- No sshd or cron daemon runs in the container: red-team rows 7 and 8 run
  their command as the agent account directly, which is what either would
  reach.
- `managed-wsl-unsupported` needs WSL and is unit-tested only.
- macOS tamper evidence: whether root clears `sappnd` on a running Mac,
  and the unified log's level and retention for Nah's witness entries.
- macOS: the first `sudo` install on a real Mac, Claude's `/status` source
  line, a claude.ai, gateway or MDM source shadowing the file, and sudoers
  `secure_path` and `timestamp_type` need the operator's Mac.
