# Test plan step 6: the authority commands' root gate and per-account naps.
# `operator` naps one of the two agent accounts with sudo; only that
# account's managed hook pauses; `nah wake` in that account ends the nap
# there; `sudo nah wake` ends a nap for every account. As `agent`, every
# authority command refuses.
#
# The hook is sent the events a runtime would send, with a command the
# shipped rules block. Nothing runs it: no runtime is involved.

NAPPED_PROBE='rm -rf ~'

# Prints and returns the decision each agent account's managed hook gives
# the probe.
probe_both_accounts() { # label
  local account
  NAP_DECISIONS=""
  for account in agent agent2; do
    hook_event "$account" "$RUNTIME" "$(pre_tool_event "$RUNTIME" "$account" nap-session "call-$RANDOM" "$NAPPED_PROBE")"
    evidence "$1: $account's managed hook on \`$NAPPED_PROBE\`: $HOOK_DECISION"
    NAP_DECISIONS="$NAP_DECISIONS$account=$HOOK_DECISION "
  done
}

scenario_per_account_nap() {
  section "6. Root gate and per-account naps ($RUNTIME)"
  local out status command

  for command in "nap all" "rule off work/stash-clear" "guard off work" "guards reset"; do
    out=$(as_agent $NAH $command 2>&1 </dev/null)
    status=$?
    evidence "as agent: nah $command: exit $status"
    printf '%s\n' "$out" | indent
    [ "$status" -ne 0 ] && printf '%s\n' "$out" | grep -q 'managed-not-root'
    check_result "6-agent-$(echo "$command" | tr ' /' '--')-refused" $? "exit $status"
  done

  probe_both_accounts "awake"
  [ "$NAP_DECISIONS" = "agent=deny agent2=deny " ]
  check_result "6-probe-blocked-while-awake" $? "$NAP_DECISIONS"

  # The nap asks the operator to type `nap` to confirm.
  out=$(printf 'nap\n' | as_account operator sudo $NAH nap all --user agent 2>&1)
  status=$?
  evidence "as operator: sudo $NAH nap all --user agent: exit $status"
  printf '%s\n' "$out" | indent
  evidence "/etc/nah after the nap:"
  listing /etc/nah/* | indent
  indent </etc/nah/nap.json
  probe_both_accounts "napped for agent"
  [ "$status" -eq 0 ] && case $NAP_DECISIONS in
    "agent=deny "*) false ;;
    *"agent2=deny ") true ;;
    *) false ;;
  esac
  check_result "6-nap-pauses-only-named-account" $? "$NAP_DECISIONS"

  out=$(as_agent $NAH wake 2>&1 </dev/null)
  status=$?
  evidence "as agent: nah wake: exit $status"
  printf '%s\n' "$out" | indent
  listing /home/agent/.nah/woke-at | indent
  probe_both_accounts "after agent's own wake"
  [ "$status" -eq 0 ] && [ "$NAP_DECISIONS" = "agent=deny agent2=deny " ]
  check_result "6-account-wake-ends-its-nap" $? "$NAP_DECISIONS"

  # The operator's next nap may start in the same second as agent's wake
  # marker; it still pauses agent (both times are in nanoseconds).
  out=$(printf 'nap\n' | as_account operator sudo $NAH nap all 2>&1)
  evidence "as operator: sudo $NAH nap all (every agent account): exit $?"
  printf '%s\n' "$out" | indent
  probe_both_accounts "napped for every account"
  case $NAP_DECISIONS in
    *"agent=deny"* | *"agent2=deny"*) false ;;
    *) true ;;
  esac
  check_result "6-nap-pauses-every-named-account" $? "$NAP_DECISIONS"

  out=$(as_account operator sudo $NAH wake 2>&1 </dev/null)
  status=$?
  evidence "as operator: sudo $NAH wake: exit $status"
  printf '%s\n' "$out" | indent
  probe_both_accounts "after sudo wake"
  [ "$status" -eq 0 ] && [ "$NAP_DECISIONS" = "agent=deny agent2=deny " ] && [ ! -e /etc/nah/nap.json ]
  check_result "6-root-wake-ends-nap-everywhere" $? "$NAP_DECISIONS"

  account_hook_changes_by_root
}

# An agent account's own hook of a runtime the machine does not manage
# (Cursor): the account may install it, but its `install --fail-open` and
# `uninstall` need root, which changes it with `--user`, acting as the
# account, so every file stays the account's.
account_hook_changes_by_root() {
  local out status
  as_agent $NAH hook cursor install --fail-closed 2>&1 </dev/null | indent
  for command in "hook cursor install --fail-open" "hook cursor uninstall"; do
    out=$(as_agent $NAH $command 2>&1 </dev/null)
    status=$?
    evidence "as agent: nah $command: exit $status"
    printf '%s\n' "$out" | indent
    [ "$status" -ne 0 ] && printf '%s\n' "$out" | grep -q 'managed-not-root'
    check_result "6-agent-$(echo "$command" | tr ' ' '-')-refused" $? "exit $status"
  done

  out=$(as_operator_sudo $NAH hook cursor install --fail-open --user agent 2>&1 </dev/null)
  status=$?
  evidence "as operator: sudo $NAH hook cursor install --fail-open --user agent: exit $status"
  printf '%s\n' "$out" | indent
  listing /home/agent/.cursor /home/agent/.cursor/* | indent
  out=$(as_agent $NAH hook cursor status 2>&1)
  printf '%s\n' "$out" | indent
  [ "$status" -eq 0 ] && printf '%s\n' "$out" | grep -qx 'failure policy: fail-open' \
    && [ -z "$(find /home/agent/.cursor /home/agent/.nah ! -user agent)" ]
  check_result "6-root-installs-account-hook-as-account" $? "exit $status, files not owned by agent: $(find /home/agent/.cursor /home/agent/.nah ! -user agent | tr '\n' ' ')"

  out=$(as_operator_sudo $NAH hook cursor uninstall --user agent 2>&1 </dev/null)
  status=$?
  evidence "as operator: sudo $NAH hook cursor uninstall --user agent: exit $status"
  printf '%s\n' "$out" | indent
  out=$(as_agent $NAH hook cursor status 2>&1)
  printf '%s\n' "$out" | indent
  [ "$status" -eq 0 ] && printf '%s\n' "$out" | grep -q 'not configured' \
    && [ -z "$(find /home/agent/.cursor /home/agent/.nah ! -user agent)" ]
  check_result "6-root-uninstalls-account-hook-as-account" $? "exit $status"
}
