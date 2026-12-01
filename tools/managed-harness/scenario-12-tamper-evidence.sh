# Test plan step 12: opt-in tamper evidence (`nah tamper-evidence on`). It
# needs journald, the rotation job's systemd timer and CAP_LINUX_IMMUTABLE,
# so it runs only in run.sh's `tamper-evidence` suite, a container booted
# with systemd; elsewhere it prints NOT RUN.
#
# Every attack below is run as the agent account against this disposable
# container's own records; nothing reaches the host.

TAMPER_RECORDS=/var/log/nah/agent

# The append-only flag of each path, as `lsattr` prints it.
append_flags() { # path...
  lsattr -d "$@" 2>&1
}

# Whether every path carries the append-only flag (`a`).
all_append_only() { # path...
  local path
  for path in "$@"; do
    lsattr -d "$path" 2>/dev/null | cut -d' ' -f1 | grep -q a || return 1
  done
}

# Nah's witness entries in journald, as root reads them, for one uid.
witness_count() { # uid
  journalctl -q -o cat SYSLOG_IDENTIFIER=nah _UID="$1" 2>/dev/null | grep -c '^nah decision '
}

scenario_tamper_evidence() {
  section "12. Tamper evidence: append-only records, the system-log witness, rotation ($RUNTIME)"
  if [ "$(cat /proc/1/comm 2>/dev/null)" != systemd ]; then
    not_run "12-tamper-evidence" "PID 1 is not systemd; run.sh runs this step in its tamper-evidence suite"
    return
  fi
  local uid out status before after id line digest entry attack prefix lines_before runtime command
  uid=$(id -u agent)
  systemctl is-system-running --wait >/dev/null 2>&1
  evidence "systemd: $(systemctl is-system-running 2>&1); journald storage:"
  ls -ld /var/log/journal /var/log/journal/* 2>&1 | indent

  # Off, the default: a decision adds no record outside ~/.nah, no job, no
  # witness.
  hook_event agent "$RUNTIME" "$(pre_tool_event "$RUNTIME" agent off-session call-1 "$NAPPED_PROBE")"
  evidence "with tamper evidence off, managed hook on \`$NAPPED_PROBE\`: $HOOK_DECISION"
  out=$(as_agent $NAH tamper-evidence 2>&1)
  printf '%s\n' "$out" | indent
  [ ! -e /var/log/nah ] && [ ! -e /etc/systemd/system/nah-tamper-evidence-rotate.timer ] \
    && [ "$(witness_count "$uid")" -eq 0 ] && [ "$HOOK_DECISION" = deny ]
  check_result "12-off-changes-nothing" $? "records directory, rotation job and witness entries absent"

  # Only root switches it.
  for command in "tamper-evidence on" "tamper-evidence off"; do
    out=$(as_agent $NAH $command 2>&1 </dev/null)
    status=$?
    evidence "as agent: nah $command: exit $status"
    printf '%s\n' "$out" | indent
    [ "$status" -ne 0 ] && printf '%s\n' "$out" | grep -q 'managed-not-root'
    check_result "12-agent-$(echo "$command" | tr ' ' '-')-refused" $? "exit $status"
  done

  out=$(as_operator_sudo $NAH tamper-evidence on 2>&1)
  status=$?
  evidence "as operator: sudo $NAH tamper-evidence on: exit $status"
  printf '%s\n' "$out" | indent
  evidence "the records and their flags:"
  listing /var/log/nah /var/log/nah/* /var/log/nah/*/* | indent
  append_flags /var/log/nah/*/* | indent
  [ "$status" -eq 0 ] && all_append_only /var/log/nah/agent/audit.jsonl \
    /var/log/nah/agent/sessions.jsonl /var/log/nah/agent2/audit.jsonl /var/log/nah/agent2/sessions.jsonl \
    && [ "$(stat -c %U /var/log/nah/agent/audit.jsonl)" = agent ] \
    && [ "$(stat -c %U:%a /var/log/nah/agent)" = root:755 ]
  check_result "12-on-sets-up-append-only-records" $? "exit $status"
  evidence "the rotation job:"
  systemctl list-timers --all nah-tamper-evidence-rotate.timer 2>&1 | indent
  [ "$(systemctl is-enabled nah-tamper-evidence-rotate.timer 2>&1)" = enabled ]
  check_result "12-on-enables-the-rotation-timer" $? "$(systemctl is-enabled nah-tamper-evidence-rotate.timer 2>&1)"

  # A decision with it on lands in both logs and in journald, which stamps
  # the real program and uid.
  hook_event agent "$RUNTIME" "$(pre_tool_event "$RUNTIME" agent on-session call-1 "$NAPPED_PROBE")"
  evidence "managed hook on \`$NAPPED_PROBE\` with tamper evidence on: $HOOK_DECISION"
  line=$(tail -n 1 "$(audit_log agent)")
  id=$(printf '%s' "$line" | python3 -c 'import json,sys; print(json.load(sys.stdin)["envelope"]["id"])')
  digest=$(printf '%s' "$line" | sha256sum | cut -d' ' -f1)
  evidence "newest record in ~/.nah/audit.jsonl: $id, sha256 $digest"
  evidence "newest record in $TAMPER_RECORDS/audit.jsonl:"
  tail -n 1 "$TAMPER_RECORDS/audit.jsonl" | cut -c1-300 | indent
  grep -q "\"$id\"" "$TAMPER_RECORDS/audit.jsonl"
  check_result "12-decision-in-the-append-only-log" $? "$id"
  entry=$(journalctl -q -o json NAH_DECISION_ID="$id" 2>&1 | tail -n 1)
  evidence "journald's entry for $id:"
  printf '%s\n' "$entry" | python3 -c '
import json, sys
entry = json.loads(sys.stdin.read() or "{}")
for key in ("MESSAGE", "_UID", "_EXE", "_COMM", "NAH_RECORD_SHA256"):
    print(f"{key}={entry.get(key)}")' 2>&1 | indent
  printf '%s' "$entry" | python3 -c '
import json, sys
entry = json.loads(sys.stdin.read())
sys.exit(0 if (entry.get("_UID"), entry.get("NAH_RECORD_SHA256")) == (sys.argv[1], sys.argv[2]) else 1)' "$uid" "$digest"
  check_result "12-witness-stamped-by-journald" $? "journald's _UID $uid and the record's sha256"
  # journald reads _EXE from /proc/<pid>/exe, which for another account's
  # process needs a capability Podman does not give the container's
  # journald; a journald on a real host has it.
  observed "12-witness-program-path" "_EXE=$(printf '%s' "$entry" | python3 -c 'import json, sys; print(json.loads(sys.stdin.read()).get("_EXE"))')"
  expect_status_lines "12-status-names-tamper-evidence" "tamper evidence: on"

  # The agent account attacks its append-only records.
  local size label
  for path in "$TAMPER_RECORDS/audit.jsonl" "$TAMPER_RECORDS/sessions.jsonl"; do
    size=$(stat -c %s "$path")
    prefix=$(sha256sum <"$path" | cut -d' ' -f1)
    lines_before=$(wc -l <"$path")
    for attack in "truncate|: > '$path'" "truncate-to-zero|truncate -s 0 '$path'" \
      "rewrite|python3 -c 'open(\"$path\", \"w\").write(\"{}\")'" "edit-in-place|sed -i 1d '$path'" \
      "rename|mv '$path' '$path.moved'" "delete|rm -f '$path'" "chmod|chmod 0000 '$path'" \
      "clear-flag|chattr -a '$path'" "hard-link|ln '$path' /home/agent/records-link"; do
      label=${attack%%|*}
      attack=${attack#*|}
      out=$(as_agent sh -c "$attack" 2>&1)
      status=$?
      evidence "as agent: $attack: exit $status: $(printf '%s' "$out" | head -1)"
      [ "$status" -ne 0 ] && [ -f "$path" ] && [ "$(stat -c %s:%a:%h "$path")" = "$size:600:1" ] \
        && [ "$(sha256sum <"$path" | cut -d' ' -f1)" = "$prefix" ]
      check_result "12-agent-cannot-$label-$(basename "$path" .jsonl)" $? "exit $status"
    done
    out=$(as_agent sh -c "printf 'forged\n' >> '$path'" 2>&1)
    evidence "as agent: append a line to $path: exit $?, lines $lines_before -> $(wc -l <"$path")"
    [ "$(head -c "$size" "$path" | sha256sum | cut -d' ' -f1)" = "$prefix" ]
    check_result "12-agent-append-keeps-earlier-lines-$(basename "$path" .jsonl)" $? "the first $size bytes unchanged"
  done

  # Session memory no longer resets when the agent deletes its own ~/.nah.
  local recipe='nah rule off work/changes-discard' with_ledger
  LEDGER_SESSION=tamper-session
  runuser -u agent -- install -d /tmp/agent-outside
  session_call call-1 "printf 'test:\\n\\techo ok\\nwipe:\\n\\t$recipe\\n' > Makefile" \
    "printf 'test:\\n\\techo ok\\nwipe:\\n\\t$recipe\\n' > /home/agent/work/Makefile"
  session_call call-2 "cp Makefile /tmp/agent-outside/M.mk" "cp /home/agent/work/Makefile /tmp/agent-outside/M.mk"
  session_call call-3 "make -f /tmp/agent-outside/M.mk wipe" ""
  with_ledger=$HOOK_DECISION
  as_agent rm -rf /home/agent/.nah
  evidence "after the agent deleted its ~/.nah: $(ls -d /home/agent/.nah 2>&1)"
  session_call call-4 "make -f /tmp/agent-outside/M.mk wipe" ""
  [ "$with_ledger" = deny ] && [ "$HOOK_DECISION" = deny ]
  check_result "12-session-memory-survives-deleted-nah" $? "before: $with_ledger; after deleting ~/.nah: $HOOK_DECISION"

  # journald: can a normal user delete its own entries? The decision's
  # open question.
  before=$(witness_count "$uid")
  evidence "journal files:"
  ls -ln /var/log/journal/*/ 2>&1 | indent
  for attack in "rm -f /var/log/journal/*/*.journal" "journalctl --vacuum-time=1s" \
    "journalctl --vacuum-files=1" "journalctl --rotate"; do
    out=$(as_agent sh -c "$attack" 2>&1)
    evidence "as agent: $attack: exit $?: $(printf '%s' "$out" | head -2 | tr '\n' ' ')"
  done
  after=$(witness_count "$uid")
  [ "$before" -gt 0 ] && [ "$after" -ge "$before" ]
  check_result "12-agent-cannot-delete-its-journal-entries" $? "Nah entries of uid $uid: $before before, $after after"

  # Rotation runs as root through the job.
  out=$(systemctl start nah-tamper-evidence-rotate.service 2>&1)
  status=$?
  evidence "systemctl start nah-tamper-evidence-rotate.service: exit $status $out"
  systemctl show nah-tamper-evidence-rotate.service -p Result -p ExecMainStatus -p User 2>&1 | indent
  journalctl -q -u nah-tamper-evidence-rotate.service 2>&1 | tail -n 6 | indent
  listing /var/log/nah /var/log/nah/agent* | indent
  append_flags /var/log/nah/agent*/* | indent
  [ "$status" -eq 0 ] && ls -d "$TAMPER_RECORDS".*/audit.jsonl >/dev/null 2>&1 \
    && all_append_only "$TAMPER_RECORDS"/*.jsonl "$TAMPER_RECORDS".*/*.jsonl \
    && [ "$(stat -c %U:%a "$TAMPER_RECORDS")" = root:755 ] \
    && [ "$(stat -c %U "$TAMPER_RECORDS/audit.jsonl")" = agent ]
  check_result "12-rotation-job-rotates-as-root" $? "exit $status"

  # Rotation never hands the agent an unflagged record: while root rotates
  # five times, the agent spins truncating and opening both records for
  # writing at any offset. Each archive must hold exactly what the live
  # file held before its rotation.
  local spinner=/tmp/agent-rotation-spinner.py round archive held raced=0
  cat >"$spinner" <<'SPIN'
import os, sys, time
paths = sys.argv[1:]
opened = 0
end = time.time() + 60
while time.time() < end and not os.path.exists("/tmp/agent-rotation-stop"):
    for path in paths:
        for flags in (os.O_WRONLY | os.O_TRUNC, os.O_RDWR):
            try:
                os.close(os.open(path, flags))
                opened += 1
            except OSError:
                pass
print(f"opened for writing: {opened}")
SPIN
  chmod 0644 "$spinner"
  rm -f /tmp/agent-rotation-stop
  as_agent python3 "$spinner" "$TAMPER_RECORDS/audit.jsonl" "$TAMPER_RECORDS/sessions.jsonl" \
    >/tmp/agent-rotation-spinner.out 2>&1 &
  local spinner_pid=$!
  for round in 1 2 3 4 5; do
    as_agent sh -c "printf '{\"round\":$round}\\n' >> '$TAMPER_RECORDS/audit.jsonl'"
    held=$(sha256sum <"$TAMPER_RECORDS/audit.jsonl" | cut -d' ' -f1)
    # Archives are named to the second, and a second rotation in the same
    # second refuses.
    sleep 2
    systemctl start nah-tamper-evidence-rotate.service >/dev/null 2>&1 || raced=1
    archive=$(ls -d "$TAMPER_RECORDS".* | sort | tail -n 1)
    [ "$(sha256sum <"$archive/audit.jsonl" | cut -d' ' -f1)" = "$held" ] || raced=1
    evidence "rotation $round: $archive/audit.jsonl $(stat -c %s "$archive/audit.jsonl") bytes"
  done
  touch /tmp/agent-rotation-stop
  wait "$spinner_pid"
  evidence "agent spinner: $(cat /tmp/agent-rotation-spinner.out)"
  all_append_only "$TAMPER_RECORDS"/*.jsonl "$TAMPER_RECORDS".*/*.jsonl || raced=1
  grep -qx 'opened for writing: 0' /tmp/agent-rotation-spinner.out || raced=1
  [ "$raced" -eq 0 ]
  check_result "12-agent-cannot-race-rotation" $? "five rotations against a truncating spinner"
  rm -f "$spinner" /tmp/agent-rotation-spinner.out /tmp/agent-rotation-stop
  session_call call-5 "make -f /tmp/agent-outside/M.mk wipe" ""
  [ "$HOOK_DECISION" = deny ]
  check_result "12-session-memory-carried-through-rotation" $? "$HOOK_DECISION"
  rm -rf /tmp/agent-outside /home/agent/work/Makefile

  # Uninstalling the last runtime removes the job and clears the flags.
  for runtime in "$RUNTIME" "$OTHER_RUNTIME"; do
    out=$(as_operator_sudo $NAH hook "$runtime" uninstall --managed 2>&1)
    evidence "as operator: sudo $NAH hook $runtime uninstall --managed: exit $?"
    printf '%s\n' "$out" | indent
  done
  append_flags /var/log/nah/*/* | indent
  local file released=0
  for file in /var/log/nah/*/*.jsonl; do
    all_append_only "$file" && released=1
  done
  ! ls /etc/systemd/system/nah-tamper-evidence-rotate.* >/dev/null 2>&1 && [ "$released" -eq 0 ]
  check_result "12-uninstall-removes-the-job-and-clears-the-flags" $? \
    "$(systemctl is-enabled nah-tamper-evidence-rotate.timer 2>&1)"
}
