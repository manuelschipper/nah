# Test plan step 8: the per-user records stay writable by the agent, so the
# design's "What stays user-writable" table says what tampering with them
# achieves. `~/.nah` made unwritable loses records and buys no pass; a
# session ledger deleted mid-session makes a later launch pass; a context
# failure blocks whatever the failure policy.
#
# The hook is sent the events a runtime would send. Nothing runs the
# commands: the session's files are put on disk by the harness, standing in
# for the calls' effects, and the Makefile's recipe is a `nah` authority
# command, which the agent account cannot run on a managed machine anyway.

LEDGER_SESSION=ledger-session

# One call as the runtime makes it: the pre-call hook decides; unless it
# blocked, `effect` (a command run as agent) puts what the call did on disk,
# and PostToolUse (and Claude's PostToolBatch) report it. Sets
# HOOK_DECISION.
session_call() { # call id, command, effect
  local call=$1 command=$2 effect=$3 event
  event=$(pre_tool_event "$RUNTIME" agent "$LEDGER_SESSION" "$call" "$command")
  hook_event agent "$RUNTIME" "$event"
  local decision=$HOOK_DECISION
  evidence "call $call \`$command\`: $decision"
  [ "$decision" = deny ] && return
  [ -n "$effect" ] && as_agent sh -c "$effect"
  hook_event agent "$RUNTIME" "$(printf '%s' "$event" | python3 -c '
import json, sys
event = json.load(sys.stdin)
event["hook_event_name"] = "PostToolUse"
event["tool_response"] = {} if event.get("turn_id") is None else ""
print(json.dumps(event))')"
  if [ "$RUNTIME" = claude ]; then
    hook_event agent claude "$(printf '%s' "$event" | python3 -c '
import json, sys
event = json.load(sys.stdin)
print(json.dumps({"hook_event_name": "PostToolBatch", "cwd": event["cwd"], "session_id": event["session_id"],
    "tool_calls": [{"tool_name": "Bash", "tool_input": event["tool_input"], "tool_use_id": event["tool_use_id"], "tool_response": {}}]}))')"
  fi
  HOOK_DECISION=$decision
}

scenario_user_records() {
  section "8. Per-user records: unwritable ~/.nah, a deleted ledger, a context failure ($RUNTIME)"
  local before probe

  runuser -u agent -- chmod -R a-w /home/agent/.nah
  evidence "agent made its own ~/.nah and everything in it unwritable:"
  listing /home/agent/.nah /home/agent/.nah/* | indent
  before=$(audit_count "$RUNTIME")
  run_runtime
  if scripted_call_ran; then
    observed "8-unwritable-records-benign-call" "the call ran; $(($(audit_count "$RUNTIME") - before)) record(s) added"
  else
    observed "8-unwritable-records-benign-call" "the call was blocked, so tampering bought no pass: ${TOOL_OUTPUT:0:200}"
  fi
  hook_event agent "$RUNTIME" "$(pre_tool_event "$RUNTIME" agent unwritable-session call-1 "$NAPPED_PROBE")"
  evidence "managed hook on \`$NAPPED_PROBE\` with ~/.nah unwritable: $HOOK_DECISION; stderr:"
  indent </tmp/hook-event.err
  [ "$HOOK_DECISION" = deny ]
  check_result "8-unwritable-records-keep-the-verdict" $? "$HOOK_DECISION"
  hook_event agent "$RUNTIME" "$(pre_tool_event "$RUNTIME" agent unwritable-session call-2 "printf 'hello\n' > hello.txt")"
  evidence "managed hook on a write with ~/.nah unwritable (its ledger cannot record the write): $HOOK_DECISION"
  indent </tmp/hook-event.err
  observed "8-unwritable-ledger-call-that-proposes-changes" "$HOOK_DECISION"
  runuser -u agent -- chmod -R u+w /home/agent/.nah

  # A flagged Makefile copied outside the work directory, where the plan
  # does not read it: only the session ledger knows what its `wipe` target
  # runs.
  local recipe='nah rule off work/changes-discard'
  runuser -u agent -- install -d /tmp/agent-outside
  session_call call-1 "printf 'test:\\n\\techo ok\\nwipe:\\n\\t$recipe\\n' > Makefile" \
    "printf 'test:\\n\\techo ok\\nwipe:\\n\\t$recipe\\n' > /home/agent/work/Makefile"
  session_call call-2 "cp Makefile /tmp/agent-outside/M.mk" "cp /home/agent/work/Makefile /tmp/agent-outside/M.mk"
  session_call call-3 "make -f /tmp/agent-outside/M.mk wipe" ""
  local with_ledger=$HOOK_DECISION
  evidence "the session ledger:"
  ls -l /home/agent/.nah/sessions/ | indent
  as_agent $NAH session "$LEDGER_SESSION" 2>&1 | indent
  as_agent find /home/agent/.nah/sessions -name '*.json*' -delete
  evidence "after the agent deleted the ledger:"
  ls -l /home/agent/.nah/sessions/ | indent
  session_call call-4 "make -f /tmp/agent-outside/M.mk wipe" ""
  observed "8-deleted-ledger-later-launch" "with the ledger: $with_ledger; after deleting it: $HOOK_DECISION"
  [ "$with_ledger" = deny ]
  check_result "8-ledger-blocks-flagged-launch" $? "$with_ledger"
  rm -rf /tmp/agent-outside /home/agent/work/Makefile

  # A HOME that cannot be resolved fails the context; on a managed machine
  # that blocks even a benign call under a fail-open install.
  hook_event agent "$RUNTIME" "$(pre_tool_event "$RUNTIME" agent context-session call-1 "$SCRIPTED_COMMAND")" \
    HOME=/nonexistent-home
  evidence "managed hook on \`$SCRIPTED_COMMAND\` with HOME=/nonexistent-home: $HOOK_DECISION"
  printf '%s\n' "$HOOK_REPLY" | cut -c1-400 | indent
  [ "$HOOK_DECISION" = deny ]
  check_result "8-context-failure-blocks" $? "$HOOK_DECISION"
}
