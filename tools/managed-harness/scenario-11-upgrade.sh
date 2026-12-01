# Test plan step 11: upgrade in place, then uninstall. Root copies a new
# program to /opt/nah/bin/.nah.new and renames it over the managed program,
# again and again, while `agent`'s hook calls and a runtime session run: no
# call may find the program missing, no vendor file may change, and Codex
# must need no re-trust. The image has one build, so each "new" program is
# that build with a different trailing marker, which changes its bytes and
# not what it runs. Then `operator` uninstalls both runtimes with sudo, and
# the harness prints what remains.

scenario_upgrade_and_uninstall() {
  section "11. Upgrade in place while calls run, then uninstall ($RUNTIME)"
  local vendor_before program_before records_before
  records_before=$(audit_count "$RUNTIME")
  vendor_before=$(sha256sum "$VENDOR_FILE" "$OTHER_VENDOR_FILE" /etc/nah/managed.json)
  program_before=$(sha256sum <$NAH)
  cp -p $NAH /root/nah.build
  pre_tool_event "$RUNTIME" agent upgrade-session call-1 "$SCRIPTED_COMMAND" >/tmp/upgrade-event.json
  chmod 0644 /tmp/upgrade-event.json

  # The agent's calls: the managed hook, run the way the runtime runs it.
  as_agent sh -c "
    calls=0 failures=''
    while [ \$calls -lt 200 ]; do
      $NAH hook $RUNTIME run --managed </tmp/upgrade-event.json >/dev/null 2>>/tmp/upgrade-calls.err
      status=\$?
      [ \$status -ne 0 ] && failures=\"\$failures \$status\"
      calls=\$((calls + 1))
    done
    echo \"calls: \$calls; non-zero exits:\${failures:- none}\"
  " >/tmp/upgrade-calls.out 2>&1 &
  local calls=$!
  # The upgrades.
  (
    for n in $(seq 40); do
      install -o root -g root -m 0755 /root/nah.build /opt/nah/bin/.nah.new
      printf 'nah-upgrade-marker-%s' "$n" >>/opt/nah/bin/.nah.new
      mv -f /opt/nah/bin/.nah.new $NAH
      sleep 0.2
    done
  ) &
  local upgrades=$!
  run_runtime
  wait $upgrades $calls
  local records=$(($(audit_count "$RUNTIME") - records_before))
  evidence "hook calls during the upgrades: $(cat /tmp/upgrade-calls.out)"
  evidence "their stderr (first lines):"
  head -5 /tmp/upgrade-calls.err 2>/dev/null | indent
  evidence "program after the upgrades:"
  listing /opt/nah/bin /opt/nah/bin/* | indent
  # 200 hook calls and the session's own, each with its audit record.
  grep -q 'non-zero exits: none' /tmp/upgrade-calls.out && [ "$RUN_STATUS" -eq 0 ] && scripted_call_ran \
    && [ "$records" -ge 201 ]
  check_result "11-no-call-finds-program-missing" $? "hook calls: $(cat /tmp/upgrade-calls.out); runtime session exit $RUN_STATUS; $records audit records added"
  [ "$(sha256sum <$NAH)" != "$program_before" ] && [ ! -e /opt/nah/bin/.nah.new ]
  check_result "11-program-replaced" $? "the managed program's bytes changed, no temporary file left"
  [ "$(sha256sum "$VENDOR_FILE" "$OTHER_VENDOR_FILE" /etc/nah/managed.json)" = "$vendor_before" ]
  check_result "11-vendor-files-unchanged" $? "the vendor files and managed.json hash as before"
  # Codex runs a managed hook with no trust step, so the upgraded program
  # decides at once; the run passes no trust bypass.
  run_and_count_records "$RUNTIME" run_runtime
  [ "$NEW_RECORDS" -ge 1 ] && last_record_managed
  check_result "11-upgraded-program-decides-without-retrust" $? "$NEW_RECORDS new managed record(s)"
  install -o root -g root -m 0755 /root/nah.build $NAH

  local runtime out status
  for runtime in "$RUNTIME" "$OTHER_RUNTIME"; do
    out=$(as_operator_sudo $NAH hook "$runtime" uninstall --managed 2>&1 </dev/null)
    status=$?
    evidence "as operator: sudo $NAH hook $runtime uninstall --managed exit status: $status"
    printf '%s\n' "$out" | indent
    [ "$status" -eq 0 ]
    check_result "11-$runtime-managed-uninstall" $? "exit $status"
  done
  evidence "what remains:"
  listing /etc/nah /etc/nah/* /etc/claude-code /etc/claude-code/managed-settings.d \
    /etc/claude-code/managed-settings.d/* /etc/codex /etc/codex/* 2>&1 | indent
  evidence "/etc/nah/managed.json:"
  indent </etc/nah/managed.json
  [ -d /etc/nah ] && ! grep -q '"claude"\|"codex"' /etc/nah/managed.json \
    && [ ! -e /etc/claude-code/managed-settings.d/50-nah.json ] \
    && ! grep -qs "$NAH" /etc/codex/requirements.toml
  check_result "11-uninstall-leaves-managed-directory-only" $? "Nah's entries gone, /etc/nah kept with no runtime"
  # Step 1 put the administrator's own requirements.toml in place.
  if [ "$RUNTIME" = codex ] && [ -e "$ADMIN_REQUIREMENTS" ]; then
    cmp -s "$ADMIN_REQUIREMENTS" /etc/codex/requirements.toml
    check_result "11-uninstall-restores-requirements" $? "the administrator's requirements.toml bytes are back"
  fi
  out=$(as_agent $NAH hook "$RUNTIME" status 2>&1)
  evidence "status as agent after uninstall:"
  printf '%s\n' "$out" | indent
}
