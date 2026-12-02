# Test plan step 2: as `agent`, one benign call through the runtime gives
# one audit record marked managed, and status shows the managed wiring as
# step 1 installed it (fail-open, not exclusive, and for Codex the hooks pin
# Nah set) and the last managed decision.

scenario_managed_decision() {
  section "2. A managed decision and status ($RUNTIME)"
  expect_one_record "2-managed-hook-decides" "$RUNTIME" run_runtime
  last_record_managed
  check_result "2-record-marked-managed" $? "the new record's wiring"

  local pin=()
  [ "$RUNTIME" = codex ] && pin=('managed hooks pin: \[features\] hooks = true, set by nah')
  expect_status_lines "2-status-shows-managed-wiring" \
    '[A-Za-z ]* managed wiring: current' 'managed exclusive: off' 'managed failure policy: fail-open' \
    "${pin[@]}" 'last managed decision: [0-9]'
}
