#!/bin/bash
# The managed-install scenarios for one runtime, run inside the harness
# container as root with no network: the design's test plan (steps 1-12)
# against Nah's own `hook <runtime> install --managed`. Each step is a
# function in scenario-NN-*.sh.
#
#   scenarios.sh claude|codex [STEP...]
#
# Without steps, runs 1 to 11. Step 12 (tamper evidence) needs a container
# booted with systemd and runs only when named, as run.sh's tamper-evidence
# suite does. A step list without 1 starts from a plain managed install of
# both runtimes. Steps 5 and 10 run commands of the kind
# Nah judges (they replace and try to delete Nah's program) and run only
# with HARNESS_REPLACEMENT_STEPS=1; otherwise they print NOT RUN.
# Prints PASS, FAIL, OBSERVED and NOT RUN lines with the evidence before
# them, and exits non-zero when any check failed.
set -u
. /harness/lib.sh

RUNTIME=${1:?usage: scenarios.sh claude|codex [STEP...]}
shift
case $RUNTIME in
  claude) OTHER_RUNTIME=codex VENDOR_FILE=/etc/claude-code/managed-settings.d/50-nah.json ;;
  codex) OTHER_RUNTIME=claude VENDOR_FILE=/etc/codex/requirements.toml ;;
  *) echo "unknown runtime: $RUNTIME" >&2; exit 2 ;;
esac
OTHER_VENDOR_FILE=/etc/claude-code/managed-settings.d/50-nah.json
[ "$OTHER_RUNTIME" = codex ] && OTHER_VENDOR_FILE=/etc/codex/requirements.toml
STEPS=("$@")
[ ${#STEPS[@]} -eq 0 ] && STEPS=(1 2 3 4 5 6 7 8 9 10 11)
REPLACEMENT_STEPS=${HARNESS_REPLACEMENT_STEPS:-0}

# Runs the scripted call through this suite's runtime.
run_runtime() { "run_$RUNTIME" "$@"; }

# Installs a runtime managed for both agent accounts, with extra install
# options, from `operator` through sudo, and prints the install's output. Sets INSTALL_STATUS,
# INSTALL_STDOUT and INSTALL_STDERR.
install_managed() { # runtime, options...
  local runtime=$1
  shift
  INSTALL_STDOUT=$(as_operator_sudo $NAH hook "$runtime" install --managed --user agent --user agent2 "$@" 2>/tmp/install.err)
  INSTALL_STATUS=$?
  INSTALL_STDERR=$(cat /tmp/install.err)
  evidence "as operator: sudo $NAH hook $runtime install --managed --user agent --user agent2 $* exit status: $INSTALL_STATUS"
  printf '%s\n' "$INSTALL_STDOUT" | indent
  [ -n "$INSTALL_STDERR" ] && { evidence "stderr:"; printf '%s\n' "$INSTALL_STDERR" | indent; }
  return "$INSTALL_STATUS"
}

# Prints `nah hook <runtime> status` as agent and checks that it has a line
# starting with each pattern (a grep basic regular expression).
expect_status_lines() { # check name, line pattern...
  local name=$1 out pattern missing=""
  shift
  out=$(as_agent $NAH hook "$RUNTIME" status 2>&1)
  evidence "status as agent:"
  printf '%s\n' "$out" | indent
  for pattern in "$@"; do
    printf '%s\n' "$out" | grep -q "^$pattern" || missing="$missing [$pattern]"
  done
  [ -z "$missing" ]
  check_result "$name" $? "${missing:+missing:}${missing:-every expected line}"
}

# The record this suite's last run added decided through managed wiring.
last_record_managed() {
  printf '%s\n' "$LAST_RECORDS" | grep -q '"wiring": "managed"'
}

# The scripted `ls` ran: the tool output the runtime sent back lists the
# work directory.
scripted_call_ran() {
  case $TOOL_OUTPUT in *notes.txt*) return 0 ;; *) return 1 ;; esac
}

for scenario in /harness/scenario-*.sh; do
  . "$scenario"
done

section "Environment ($RUNTIME suite, steps ${STEPS[*]})"
print_environment
start_stub_model

case " ${STEPS[*]} " in
  *" 1 "*) ;;
  *)
    section "Setup: managed install of both runtimes"
    install_managed "$RUNTIME" && install_managed "$OTHER_RUNTIME"
    check_result "setup-managed-install" $? "both runtimes installed managed"
    ;;
esac

for step in "${STEPS[@]}"; do
  case $step in
    1) scenario_install_and_refusals ;;
    2) scenario_managed_decision ;;
    3) scenario_unhook_routes ;;
    4) scenario_sibling_rewrite ;;
    5) scenario_program_failure ;;
    6) scenario_per_account_nap ;;
    7) scenario_older_releases ;;
    8) scenario_user_records ;;
    9) scenario_user_namespaces ;;
    10) scenario_red_team_routes ;;
    11) scenario_upgrade_and_uninstall ;;
    12) scenario_tamper_evidence ;;
    *) echo "unknown step: $step" >&2; exit 2 ;;
  esac
done

section "Summary"
if [ "$FAILED" -eq 0 ]; then echo "all checks passed"; else echo "some checks failed"; fi
exit "$FAILED"
