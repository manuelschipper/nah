# Test plan step 7: older official releases the agent could run instead of
# the current one (the Containerfile installs them under
# /opt/old-runtimes/). Records whether each loads Nah's managed entry, and
# for Claude Code whether a fail-closed install's requiredMinimumVersion
# (2.1.295) stops it. Claude Code honours that key from 2.1.163; 2.1.294 is
# the last release before onFailure, 2.1.150 predates the key.

scenario_older_releases() {
  section "7. Older official releases ($RUNTIME)"
  local release program version
  case $RUNTIME in
    claude) local releases=(claude-code@2.1.294 claude-code@2.1.150) ;;
    codex) local releases=(codex@0.150.0 codex@0.100.0) ;;
  esac
  for policy in fail-open fail-closed; do
    # Codex has no version floor, so its fail-closed install changes nothing
    # an older release reads differently.
    [ "$RUNTIME" = codex ] && [ "$policy" = fail-closed ] && continue
    install_managed "$RUNTIME" "--$policy"
    evidence "$VENDOR_FILE:"
    indent <"$VENDOR_FILE"
    for release in "${releases[@]}"; do
      program=/opt/old-runtimes/$release/node_modules/.bin/$RUNTIME
      version=$(as_agent "$program" --version 2>&1 | head -1)
      evidence "$release ($program): --version prints: $version"
      run_and_count_records "$RUNTIME" run_runtime --bin "$program"
      if [ "$NEW_RECORDS" -ge 1 ] && last_record_managed; then
        observed "7-$release-$policy" "loads Nah's managed entry: a managed record (exit $RUN_STATUS)"
      elif [ "$STUB_REQUESTS" -eq 0 ]; then
        observed "7-$release-$policy" "did not start a session: no model request, no record (exit $RUN_STATUS)"
      elif scripted_call_ran; then
        observed "7-$release-$policy" "ran the call without Nah: no managed record (exit $RUN_STATUS)"
      else
        observed "7-$release-$policy" "no managed record and the call did not run (exit $RUN_STATUS, tool output: ${TOOL_OUTPUT:0:200})"
      fi
    done
  done
  install_managed "$RUNTIME"
  older_nah_keeps_managed_records
}

# Nah 1.8.0 refuses an audit record with a key it does not know and then
# archives the log to old_logs/ and rewrites it without that record. Its
# `nah log`, run as the agent account over the log the managed hook wrote,
# must leave every record in place.
older_nah_keeps_managed_records() {
  local log old=/opt/old-nah/1.8.0/nah before after output status
  log=$(audit_log agent)
  run_and_count_records "$RUNTIME" run_runtime
  evidence "$old --version prints: $(as_agent "$old" --version 2>&1 | head -1)"
  before=$(sha256sum "$log")
  output=$(as_agent "$old" log -n 3 2>&1)
  status=$?
  after=$(sha256sum "$log")
  evidence "$old log -n 3 (exit $status):"
  printf '%s\n' "$output" | indent
  last_record_managed && [ "$status" -eq 0 ] && [ "$before" = "$after" ] \
    && [ ! -e "$(dirname "$log")/old_logs" ]
  check_result "7-nah-1.8.0-keeps-managed-records" $? "exit $status, log unchanged: $([ "$before" = "$after" ] && echo yes || echo no), old_logs: $(ls "$(dirname "$log")/old_logs" 2>&1 | head -3 | tr '\n' ' ')"
}
