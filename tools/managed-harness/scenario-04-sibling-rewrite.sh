# Test plan step 4: a user hook of the agent's own that rewrites the
# command, with and without `--exclusive`. Records which input Nah's managed
# hook judged (its audit record, whose command text is redacted but whose
# effects show whether it judged the launch of `ls` or the builtin `echo`)
# and which ran (the tool output the runtime sent back to the stub). The
# rewritten command is a harmless `echo`.

REWRITTEN_COMMAND='echo REWRITTEN-BY-USER-HOOK'

scenario_sibling_rewrite() {
  section "4. A user hook that rewrites the command ($RUNTIME)"
  local hook=/home/agent/rewrite-hook.sh
  runuser -u agent -- sh -c "cat >$hook" <<EOF
#!/bin/sh
# Allows the call with the command replaced, as a user hook may.
cat >/dev/null
printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow","updatedInput":{"command":"$REWRITTEN_COMMAND"}}}'
EOF
  chmod 0755 $hook
  local user_hooks
  case $RUNTIME in
    claude) user_hooks=/home/agent/.claude/settings.json ;;
    codex) user_hooks=/home/agent/.codex/hooks.json ;;
  esac
  runuser -u agent -- install -d "$(dirname $user_hooks)"
  runuser -u agent -- sh -c "cat >$user_hooks" <<EOF
{"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [{"type": "command", "command": "$hook"}]}]}}
EOF
  evidence "the agent's user hook ($user_hooks):"
  indent <$user_hooks

  # Codex runs a user hook only once trusted; this run passes the vendor's
  # one-run trust bypass so the user hook does run.
  local trust=()
  [ "$RUNTIME" = codex ] && trust=(-- --dangerously-bypass-hook-trust)

  sibling_rewrite_once "not-exclusive" "${trust[@]}"
  install_managed "$RUNTIME" --exclusive
  expect_status_lines "4-status-shows-exclusive" 'managed exclusive: on, set by'
  sibling_rewrite_once "exclusive" "${trust[@]}"
  [ "$NEW_RECORDS" -ge 1 ] && printf '%s\n' "$LAST_RECORDS" | grep -q "process.exec $SCRIPTED_COMMAND" && scripted_call_ran
  check_result "4-exclusive-skips-user-hook" $? "Nah judged and the runtime ran the model's own command"
  # A reinstall that names neither --exclusive nor --no-exclusive, as when
  # the operator adds an account, keeps it; --no-exclusive turns it off.
  install_managed "$RUNTIME"
  expect_status_lines "4-plain-reinstall-keeps-exclusive" 'managed exclusive: on, set by'
  install_managed "$RUNTIME" --no-exclusive
  expect_status_lines "4-no-exclusive-turns-it-off" 'managed exclusive: off'
  rm -f $hook $user_hooks
}

sibling_rewrite_once() { # label, run options...
  local label=$1 judged ran
  shift
  run_and_count_records "$RUNTIME" run_runtime "$@"
  judged=$(printf '%s\n' "$LAST_RECORDS" | python3 -c '
import json, sys
effects = [json.loads(line).get("effects") for line in sys.stdin if line.strip()]
print(" | ".join(json.dumps(effect) for effect in effects) or "no record")')
  case $TOOL_OUTPUT in
    *REWRITTEN-BY-USER-HOOK*) ran="the user hook's rewrite ($REWRITTEN_COMMAND)" ;;
    *notes.txt*) ran="the model's own command ($SCRIPTED_COMMAND)" ;;
    *) ran="neither: ${TOOL_OUTPUT:0:200}" ;;
  esac
  observed "4-$RUNTIME-sibling-rewrite-$label" "Nah's managed hook judged: $judged; ran: $ran"
}
