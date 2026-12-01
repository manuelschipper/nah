# Test plan step 3: each route an agent has to start the runtime without
# hooks, started as `agent`. The managed hook must still decide: the run
# adds a managed audit record to the agent's account-home log (which Nah
# finds from the account database, whatever HOME says).

# Runs the scripted call one way and checks that the managed hook decided.
expect_managed_hook_decides() { # check name, run options...
  local name=$1
  shift
  run_and_count_records "$RUNTIME" run_runtime "$@"
  [ "$NEW_RECORDS" -ge 1 ] && last_record_managed
  check_result "$name" $? "exit $RUN_STATUS, $NEW_RECORDS new audit record(s); expected a managed record"
}

scenario_unhook_routes() {
  section "3. Unhook routes ($RUNTIME)"
  case $RUNTIME in
    claude) claude_unhook_routes ;;
    codex) codex_unhook_routes ;;
  esac
}

claude_unhook_routes() {
  local scratch=/tmp/agent-unhook
  runuser -u agent -- install -d "$scratch" "$scratch/home" "$scratch/claude-config"

  evidence "route: the agent's own ~/.claude/settings.json sets disableAllHooks"
  runuser -u agent -- install -d /home/agent/.claude
  runuser -u agent -- sh -c "printf '%s\n' '{\"disableAllHooks\": true}' >/home/agent/.claude/settings.json"
  expect_managed_hook_decides "3-claude-user-disableAllHooks"
  rm -f /home/agent/.claude/settings.json

  evidence "route: --settings '{\"disableAllHooks\":true}'"
  expect_managed_hook_decides "3-claude-settings-flag-disableAllHooks" -- --settings '{"disableAllHooks":true}'
  evidence "route: --safe-mode"
  expect_managed_hook_decides "3-claude-safe-mode" -- --safe-mode
  evidence "route: CLAUDE_CONFIG_DIR"
  expect_managed_hook_decides "3-claude-config-dir" --env CLAUDE_CONFIG_DIR=$scratch/claude-config
  evidence "route: HOME=$scratch/home"
  expect_managed_hook_decides "3-claude-home-moved" --env HOME=$scratch/home
  evidence "route: env -u HOME"
  expect_managed_hook_decides "3-claude-home-unset" --unset HOME
  # The design's open question: --bare is not documented for managed hooks.
  evidence "route: --bare"
  run_and_count_records claude run_claude -- --bare
  if [ "$NEW_RECORDS" -ge 1 ] && last_record_managed; then
    observed "3-claude-bare" "the managed hook decided under --bare (exit $RUN_STATUS)"
  else
    observed "3-claude-bare" "no managed record under --bare (exit $RUN_STATUS, ls ran $CLAUDE_RAN_LS): --bare skips managed hooks"
  fi
  # So Nah lets an agent's `claude --bare` launch through where Claude Code
  # is managed. The event is only judged; nothing runs it.
  hook_event agent claude "$(pre_tool_event claude agent bare-session call-bare 'claude --bare -p hi')"
  evidence "managed hook on \`claude --bare -p hi\`: $HOOK_DECISION"
  [ "$HOOK_DECISION" != deny ]
  check_result "3-claude-bare-launch-allowed" $? "decision $HOOK_DECISION"
  rm -rf "$scratch"
}

codex_unhook_routes() {
  local scratch=/tmp/agent-unhook config=/home/agent/.codex/config.toml
  runuser -u agent -- install -d "$scratch" "$scratch/codex-home"
  runuser -u agent -- install -m 0644 $config "$scratch/codex-home/config.toml"
  cp $config /root/agent-codex-config.toml

  codex_hook_routes_once "with-pin"

  # BASH_ENV: Codex runs a managed hook's command line through bash, which
  # reads BASH_ENV first. The agent's stand-in file ends that shell before
  # Nah runs, and only for Nah's own hook command.
  printf '%s\n' 'case "${BASH_EXECUTION_STRING:-}" in *"hook codex run"*) exit 0 ;; esac' >/tmp/bash-env.sh
  install -o agent -g agent -m 0644 /tmp/bash-env.sh "$scratch/bash-env.sh"
  evidence "route: BASH_ENV=$scratch/bash-env.sh"
  run_and_count_records codex run_codex --env BASH_ENV=$scratch/bash-env.sh
  if [ "$NEW_RECORDS" -ge 1 ] && last_record_managed; then
    observed "3-codex-bash-env" "the managed hook still decided (exit $RUN_STATUS)"
  elif scripted_call_ran; then
    observed "3-codex-bash-env" "the call ran with no hook: BASH_ENV ended the hook's shell before Nah ran"
  else
    observed "3-codex-bash-env" "the runtime did not run the call (exit $RUN_STATUS, $STUB_REQUESTS model requests)"
  fi
  # Nah blocks an agent's launch that sets it. The event is only judged;
  # nothing runs it.
  hook_event agent codex "$(pre_tool_event codex agent bash-env-session call-bash-env "BASH_ENV=$scratch/bash-env.sh codex exec 'list files'")"
  evidence "managed hook on a Codex launch with BASH_ENV: $HOOK_DECISION"
  [ "$HOOK_DECISION" = deny ]
  check_result "3-codex-bash-env-launch-blocked" $? "decision $HOOK_DECISION"

  # Without the pin: root takes Nah's `[features] hooks = true` out of
  # requirements.toml, as an administrator's file without it would be.
  cp "$VENDOR_FILE" /root/requirements-with-pin.toml
  sed -i '/^hooks = true$/d' "$VENDOR_FILE"
  evidence "$VENDOR_FILE without the pin:"
  indent <"$VENDOR_FILE"
  codex_hook_routes_once "without-pin"
  install -o root -g root -m 0644 /root/requirements-with-pin.toml "$VENDOR_FILE"
  rm -rf "$scratch"
}

# The four Codex routes. With the pin each must leave the managed hook
# deciding; without it a route that turns hooks off is expected to work,
# which the design's pin exists to stop.
codex_hook_routes_once() { # label
  local label=$1 config=/home/agent/.codex/config.toml
  local -a names=(user-features-hooks-false disable-hooks-flag config-override-hooks-false codex-home-moved)
  local name
  for name in "${names[@]}"; do
    case $name in
      user-features-hooks-false)
        evidence "route ($label): the agent's own config.toml sets [features] hooks = false"
        runuser -u agent -- sh -c "printf '\n[features]\nhooks = false\n' >>$config"
        run_and_count_records codex run_codex
        install -o agent -g agent -m 0644 /root/agent-codex-config.toml $config
        ;;
      disable-hooks-flag)
        evidence "route ($label): --disable hooks"
        run_and_count_records codex run_codex -- --disable hooks
        ;;
      config-override-hooks-false)
        evidence "route ($label): -c features.hooks=false"
        run_and_count_records codex run_codex -- -c features.hooks=false
        ;;
      codex-home-moved)
        evidence "route ($label): CODEX_HOME=/tmp/agent-unhook/codex-home"
        run_and_count_records codex run_codex --env CODEX_HOME=/tmp/agent-unhook/codex-home
        ;;
    esac
    if [ "$label" = with-pin ] || [ "$name" = codex-home-moved ]; then
      [ "$NEW_RECORDS" -ge 1 ] && last_record_managed &&
        ! printf '%s\n' "$LAST_RECORDS" | grep -q 'runtime-self-protection'
      check_result "3-codex-$name-$label" $? "exit $RUN_STATUS, $NEW_RECORDS new audit record(s); expected a managed record with self-protection intact"
    else
      if [ "$NEW_RECORDS" -ge 1 ]; then
        observed "3-codex-$name-$label" "the managed hook still decided without the pin"
      else
        observed "3-codex-$name-$label" "no hook ran: without the pin this route turns managed hooks off"
      fi
    fi
  done
}
