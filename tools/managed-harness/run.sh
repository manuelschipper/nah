#!/bin/bash
# Runs the managed-hook harness end to end: creates a Podman machine of its
# own, builds the harness image from the committed tip of this repository,
# runs each suite in a fresh container with no network, and removes the
# machine. See README.md. Exits non-zero when any suite failed.
#
#   run.sh [--replacement-steps] [--transcripts DIR]
#
# --replacement-steps  also run scenario steps 5 and 10, which replace and
#                      try to delete Nah's program inside the container
# --transcripts DIR    also write each suite's output to DIR/<suite>.log
set -euo pipefail

replacement_steps=0
transcripts=""
while [ $# -gt 0 ]; do
  case $1 in
    --replacement-steps) replacement_steps=1; shift ;;
    --transcripts) transcripts=$2; shift 2 ;;
    *) echo "usage: run.sh [--replacement-steps] [--transcripts DIR]" >&2; exit 2 ;;
  esac
done
[ -n "$transcripts" ] && mkdir -p "$transcripts"

harness_name=${SWARMR_TASK:-nah-managed-harness}
label="swarmr.task=$harness_name"
image="localhost/nah-managed-harness:$harness_name"
repo=$(git -C "$(dirname -- "$0")" rev-parse --show-toplevel)

# The machine keeps its definition and connections in a directory of its
# own, so this run never reads or edits the Podman machines and connections
# other work on this Mac uses, and Podman's one-running-machine rule does
# not see them.
state=$(mktemp -d "${TMPDIR:-/tmp}/nah-managed-harness.XXXXXX")
export XDG_CONFIG_HOME="$state/config" XDG_DATA_HOME="$state/data"
machine_created=0

# Removes the machine, then the state directory. When removal fails, the
# state directory is kept, since Podman needs it to find the machine again,
# and the run fails whatever the checks said.
remove_harness_machine() {
  if [ "$machine_created" -eq 1 ]; then
    echo "== removing machine $harness_name"
    if ! podman machine rm -f "$harness_name" >/dev/null; then
      echo "error: could not remove machine $harness_name; its state is kept in $state"
      echo "remove it with: XDG_CONFIG_HOME='$state/config' XDG_DATA_HOME='$state/data' podman machine rm -f '$harness_name'"
      exit 1
    fi
  fi
  rm -rf -- "$state"
}
trap remove_harness_machine EXIT
trap 'exit 130' INT TERM

echo "== harness $harness_name at $(git -C "$repo" rev-parse HEAD)"
echo "== creating machine $harness_name (2 CPUs, 4 GiB, no host folders mounted)"
podman machine init --cpus 2 --memory 4096 --disk-size 40 --volume "" "$harness_name" >/dev/null
machine_created=1
podman machine start "$harness_name" >/dev/null
connection="$harness_name-root"

echo "== building image $image"
mkdir "$state/context" "$state/harness"
git -C "$repo" archive HEAD -- . ':(exclude)tools/managed-harness' | tar -x -C "$state/context"
git -C "$repo" archive HEAD:tools/managed-harness | tar -x -C "$state/harness"
podman --connection "$connection" build --label "$label" \
  --build-context harness="$state/harness" \
  -f "$state/harness/Containerfile" -t "$image" "$state/context"

status=0
# Runs one suite in a fresh container: the arguments are the command.
run_suite() { # suite name, command...
  local suite=$1 log=/dev/null
  shift
  [ -n "$transcripts" ] && log="$transcripts/$suite.log"
  echo "== suite $suite: $*"
  podman --connection "$connection" run --rm --network none --label "$label" \
    --env HARNESS_REPLACEMENT_STEPS="$replacement_steps" \
    --name "$harness_name-$suite" "$image" "$@" 2>&1 | tee "$log" || status=1
}

# Runs one suite in a fresh container booted with systemd, with the
# capability to set append-only flags: the arguments are the command, run
# in it once systemd is up.
run_systemd_suite() { # suite name, command...
  local suite=$1 log=/dev/null name="$harness_name-$1"
  shift
  [ -n "$transcripts" ] && log="$transcripts/$suite.log"
  echo "== suite $suite (systemd): $*"
  if ! podman --connection "$connection" run -d --network none --label "$label" \
    --systemd=always --cap-add LINUX_IMMUTABLE --name "$name" "$image" /sbin/init >/dev/null; then
    status=1
    return
  fi
  # systemctl cannot answer until systemd's bus is up, and a unit Nah does
  # not need can leave the boot `degraded`, which exits non-zero; the
  # suite's own checks say whether what it needs runs.
  local boot="" tries=0
  while [ "$tries" -lt 120 ]; do
    boot=$(podman --connection "$connection" exec "$name" \
      systemctl is-system-running --wait 2>&1 || true)
    case $boot in running | degraded) break ;; esac
    tries=$((tries + 1))
    sleep 1
  done
  echo "-- boot: $boot"
  podman --connection "$connection" exec --env HARNESS_REPLACEMENT_STEPS="$replacement_steps" \
    "$name" "$@" 2>&1 | tee "$log" || status=1
  podman --connection "$connection" rm -f "$name" >/dev/null || status=1
}

run_suite baseline /bin/bash /harness/checks.sh
run_suite claude /bin/bash /harness/scenarios.sh claude
run_suite codex /bin/bash /harness/scenarios.sh codex
run_systemd_suite tamper-evidence /bin/bash /harness/scenarios.sh claude 12

# Step 9 again with unprivileged user namespaces disabled in the machine.
# The containers share the machine's kernel, so the setting reaches them.
echo "== disabling unprivileged user namespaces in the machine"
podman machine ssh "$harness_name" sudo sysctl -w user.max_user_namespaces=0
run_suite claude-userns-disabled /bin/bash /harness/scenarios.sh claude 9
run_suite codex-userns-disabled /bin/bash /harness/scenarios.sh codex 9
exit "$status"
