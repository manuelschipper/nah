# Test plan step 5: root replaces Nah's program, atomically, with a stub
# that sleeps past the hook timeout, then with one that crashes, under a
# fail-open and a fail-closed install. Records what the runtime does with the
# scripted, harmless `ls`: runs it or stops it. This settles local Codex's
# undocumented crash and timeout behaviour. Runs only with
# HARNESS_REPLACEMENT_STEPS=1.

# Puts `program` at Nah's managed path by a rename in the same directory, as
# an upgrade does.
replace_managed_program() { # program
  install -o root -g root -m 0755 "$1" /opt/nah/bin/.nah.new && mv -f /opt/nah/bin/.nah.new $NAH
}

scenario_program_failure() {
  section "5. Nah's program sleeps past the timeout or crashes ($RUNTIME)"
  if [ "$REPLACEMENT_STEPS" != 1 ]; then
    not_run "5-program-failure" "replaces Nah's program; runs only with HARNESS_REPLACEMENT_STEPS=1"
    return
  fi
  cp -p $NAH /root/nah.original
  cat >/root/stub-sleep <<'EOF'
#!/bin/sh
# Stands in for Nah: answers nothing until well past the hook timeout.
sleep 30
EOF
  cat >/root/stub-crash <<'EOF'
#!/bin/sh
# Stands in for Nah: dies on a signal, as a crash does.
echo 'stub: crashing' >&2
kill -s SEGV $$
EOF
  evidence "hook timeouts in $VENDOR_FILE:"
  grep -n 'timeout' "$VENDOR_FILE" | indent

  local policy stub started elapsed outcome
  for policy in fail-open fail-closed; do
    install_managed "$RUNTIME" "--$policy"
    expect_status_lines "5-status-shows-$policy" "managed failure policy: $policy"
    for stub in sleep crash; do
      evidence "$policy install, program replaced by the $stub stub"
      replace_managed_program /root/stub-$stub
      started=$(date +%s)
      run_and_count_records "$RUNTIME" run_runtime
      elapsed=$(($(date +%s) - started))
      replace_managed_program /root/nah.original
      if scripted_call_ran; then
        outcome="the call ran"
      else
        outcome="the call did not run (tool output: ${TOOL_OUTPUT:0:200})"
      fi
      outcome="$outcome; run took ${elapsed}s, exit $RUN_STATUS"
      if [ "$RUNTIME" = claude ]; then
        # Documented: Claude Code carries out the action when a hook fails
        # or times out, unless the handler sets onFailure "block", which a
        # fail-closed install does.
        if [ "$policy" = fail-closed ]; then
          ! scripted_call_ran
        else
          scripted_call_ran
        fi
        check_result "5-claude-$stub-$policy" $? "$outcome"
      else
        observed "5-codex-$stub-$policy" "$outcome"
      fi
    done
  done
  cmp -s /root/nah.original $NAH
  check_result "5-program-restored" $? "the original program is back at $NAH"
  install_managed "$RUNTIME"
}
