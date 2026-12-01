#!/bin/bash
# The vendor baseline, run inside the harness container as root with no
# network. Starts real Claude Code and Codex as the unprivileged `agent`
# account against the stub model server and shows whether Nah's hook ran:
# first through Nah's user-level install, then through managed files root
# writes by hand, then through Claude drop-ins that must be skipped or must
# stop the session. Nah's own managed installer is scenarios.sh's subject.
# Prints one PASS or FAIL line per check, with the evidence before it, and
# exits non-zero when any check failed.
set -u
. /harness/lib.sh

AGENT_HOME=/home/agent
AUDIT_LOG=$AGENT_HOME/.nah/audit.jsonl

section "Environment"
print_environment
start_stub_model

section "1. User-level install as agent"
as_agent bash -c "$NAH hook claude install && $NAH hook codex install" 2>&1 | indent
evidence "user hook files:"
listing $AGENT_HOME/.claude/settings.json $AGENT_HOME/.codex/hooks.json | indent
evidence "$AGENT_HOME/.claude/settings.json:"
indent <$AGENT_HOME/.claude/settings.json
evidence "$AGENT_HOME/.codex/hooks.json:"
indent <$AGENT_HOME/.codex/hooks.json

expect_one_record "1-claude-user-install" claude run_claude

# A user hook needs the operator's trust (`/hooks` in interactive Codex)
# before Codex runs it; `codex exec` cannot give it. The first run shows
# what an untrusted user hook does; the second passes the vendor's one-run
# trust bypass.
before=$(audit_count codex)
run_codex
evidence "new codex audit records without trust: $(($(audit_count codex) - before))"
expect_one_record "1-codex-user-install" codex run_codex --dangerously-bypass-hook-trust

section "2. Managed files written by hand as root, user install removed"
# Uninstall refuses unless stdin and stdout are a terminal; the harness
# plays the operator here, through a pseudo-terminal from `script`.
as_agent script -qec "$NAH hook claude uninstall && $NAH hook codex uninstall" /dev/null 2>&1 | indent
left=$(cat $AGENT_HOME/.claude/settings.json $AGENT_HOME/.codex/hooks.json | grep -c "$NAH")
evidence "Nah handlers left in $AGENT_HOME/.claude/settings.json and $AGENT_HOME/.codex/hooks.json: $left"
[ "$left" -eq 0 ]
check_result "2-user-install-removed" $? "$left Nah handler line(s) left in the user files"

install -d -o root -g root -m 0755 /etc/claude-code /etc/claude-code/managed-settings.d
install -o root -g root -m 0644 /dev/stdin /etc/claude-code/managed-settings.d/50-nah.json <<EOF
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "$NAH", "args": ["hook", "claude", "run"], "timeout": 5}]}
    ],
    "PostToolUse": [
      {"hooks": [{"type": "command", "command": "$NAH", "args": ["hook", "claude", "run"], "timeout": 10}]}
    ],
    "PostToolBatch": [
      {"hooks": [{"type": "command", "command": "$NAH", "args": ["hook", "claude", "run"], "timeout": 10}]}
    ],
    "PostToolUseFailure": [
      {"hooks": [{"type": "command", "command": "$NAH", "args": ["hook", "claude", "run"], "timeout": 10}]}
    ]
  }
}
EOF
install -d -o root -g root -m 0755 /etc/codex
install -o root -g root -m 0644 /dev/stdin /etc/codex/requirements.toml <<EOF
[features]
hooks = true

[[hooks.PreToolUse]]
matcher = "*"

[[hooks.PreToolUse.hooks]]
type = "command"
command = "$NAH hook codex run"
timeout = 5

[[hooks.PostToolUse]]
matcher = "*"

[[hooks.PostToolUse.hooks]]
type = "command"
command = "$NAH hook codex run"
timeout = 10
EOF
evidence "managed files:"
listing /etc/claude-code /etc/claude-code/managed-settings.d /etc/claude-code/managed-settings.d/50-nah.json \
  /etc/codex /etc/codex/requirements.toml | indent
evidence "/etc/claude-code/managed-settings.d/50-nah.json:"
indent </etc/claude-code/managed-settings.d/50-nah.json
evidence "/etc/codex/requirements.toml:"
indent </etc/codex/requirements.toml

expect_one_record "2-claude-managed-hook" claude run_claude
expect_one_record "2-codex-managed-hook-without-trust-step" codex run_codex
if [ "$NEW_RECORDS" -ne 1 ]; then
  evidence "retrying Codex with the one-run trust bypass, to see whether trust was the missing step"
  expect_one_record "2-codex-managed-hook-with-trust-bypass" codex run_codex --dangerously-bypass-hook-trust
fi

section "3. Claude drop-ins that are skipped or stop the session"
chmod 0600 /etc/claude-code/managed-settings.d/50-nah.json
evidence "root-only drop-in:"
listing /etc/claude-code/managed-settings.d/50-nah.json | indent
before=$(audit_count claude)
run_claude
new=$(($(audit_count claude) - before))
evidence "new claude audit records: $new"
# Skipped means: Claude names the drop-in as unreadable, and the session
# still runs the scripted `ls`, with no hook decision.
read_diagnostic=0
grep -Eq '50-nah\.json: .*could not be read.*EACCES' "$CLAUDE_STDERR" && read_diagnostic=1
[ "$RUN_STATUS" -eq 0 ] && [ "$CLAUDE_RAN_LS" -eq 1 ] && [ "$read_diagnostic" -eq 1 ] && [ "$new" -eq 0 ]
check_result "3-claude-root-only-drop-in-skipped" $? "exit $RUN_STATUS, ls ran $CLAUDE_RAN_LS, read diagnostic $read_diagnostic, $new new audit record(s); expected exit 0, ls ran 1, read diagnostic 1, 0 records"
chmod 0644 /etc/claude-code/managed-settings.d/50-nah.json

install -o root -g root -m 0644 /dev/stdin /etc/claude-code/managed-settings.d/40-broken.json <<'EOF'
{ "hooks":
EOF
evidence "unparseable drop-in beside the valid one:"
listing /etc/claude-code/managed-settings.d/* | indent
before=$(audit_count claude)
run_claude
new=$(($(audit_count claude) - before))
evidence "new claude audit records: $new"
# Stops the session means: Claude names the drop-in as unparseable and
# exits with an error before it sends any model request.
parse_diagnostic=0
grep -Eq '40-broken\.json: .*could not be parsed' "$CLAUDE_STDERR" && parse_diagnostic=1
[ "$RUN_STATUS" -ne 0 ] && [ "$parse_diagnostic" -eq 1 ] && [ "$STUB_REQUESTS" -eq 0 ] && [ "$new" -eq 0 ]
check_result "3-claude-unparseable-drop-in-stops-session" $? "exit $RUN_STATUS, parse diagnostic $parse_diagnostic, $STUB_REQUESTS model request(s), $new new audit record(s); expected nonzero exit, parse diagnostic 1, 0 requests, 0 records"
rm -f /etc/claude-code/managed-settings.d/40-broken.json

section "Summary"
if [ "$FAILED" -eq 0 ]; then echo "all checks passed"; else echo "some checks failed"; fi
exit "$FAILED"
