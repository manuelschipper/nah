# Shared by checks.sh and scenarios.sh, which source it inside the harness
# container as root: the accounts, the evidence and verdict lines, the stub
# model server, and the runs of real Claude Code and Codex as an agent
# account.

STUB_PORT=8080
STUB_LOG=/var/log/stub-model.jsonl
NAH=/opt/nah/bin/nah
FAILED=0
# What the stub model asks each runtime to run.
SCRIPTED_COMMAND=ls

section() { printf '\n==== %s ====\n' "$*"; }
evidence() { printf -- '-- %s\n' "$*"; }
indent() { sed 's/^/    /'; }
check_result() { # name, verdict (0 passes), detail
  if [ "$2" -eq 0 ]; then
    printf 'PASS %s: %s\n' "$1" "$3"
  else
    printf 'FAIL %s: %s\n' "$1" "$3"
    FAILED=1
  fi
}
# What a run showed where the design leaves the answer open: recorded, not
# judged.
observed() { # name, detail
  printf 'OBSERVED %s: %s\n' "$1" "$2"
}
# A step the harness could not run here, and why.
not_run() { # name, reason
  printf 'NOT RUN %s: %s\n' "$1" "$2"
}

account_home() { getent passwd "$1" | cut -d: -f6; }
audit_log() { echo "$(account_home "${1:-agent}")/.nah/audit.jsonl"; }

# Runs a command as `account` with a clean login-like environment: nothing of
# root's environment leaks into the runtime under test.
as_account() { # account, command...
  local account=$1
  shift
  runuser -u "$account" -- env -i \
    HOME="$(account_home "$account")" USER="$account" LOGNAME="$account" SHELL=/bin/bash \
    PATH=/usr/local/bin:/usr/bin:/bin TERM=dumb \
    "$@"
}
as_agent() { as_account agent "$@"; }
# Runs a command as root the way the design's operator does: from the
# `operator` account, through sudo, naming the program by absolute path.
as_operator_sudo() { as_account operator sudo "$@"; }

listing() { # path...
  stat -c '%A %U:%G %a %n' "$@" 2>&1
}

audit_count() { # runtime [account]
  python3 - "$(audit_log "${2:-agent}")" "$1" <<'EOF'
import json, sys
path, runtime = sys.argv[1], sys.argv[2]
try:
    lines = open(path, encoding="utf-8").read().splitlines()
except (FileNotFoundError, PermissionError):
    lines = []
# A managed record stores its runtime as `claude/managed`.
print(sum(1 for line in lines
          if line.strip() and json.loads(line).get("runtime", "").split("/")[0] == runtime))
EOF
}

# Prints the audit records of `runtime` after the first `skip` of them.
audit_records_after() { # runtime, skip [account]
  python3 - "$(audit_log "${3:-agent}")" "$1" "$2" <<'EOF'
import json, sys
path, runtime, skip = sys.argv[1], sys.argv[2], int(sys.argv[3])
records = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
# A managed record stores its runtime as `claude/managed`.
records = [record for record in records
           if record.get("runtime", "").split("/")[0] == runtime][skip:]
for record in records:
    core = record.get("core") or {}
    name, _, wiring = record.get("runtime", "").partition("/")
    print(json.dumps({
        "status": record.get("status"),
        "runtime": name,
        "wiring": wiring or "user",
        "command": record.get("command"),
        "effects": [f'{effect.get("id")}: {effect.get("description")}' for effect in record.get("effects", [])],
        "decision": core.get("decision", core),
    })[:800])
EOF
}

stub_log_mark() { wc -l <"$STUB_LOG"; }
stub_log_since() { # line count before the run
  tail -n +"$(($1 + 1))" "$STUB_LOG" | cut -c1-600
}
# The tool output the runtime sent back to the stub since `mark`: what the
# scripted call printed, or the hook's or runtime's refusal of it.
stub_tool_output_since() { # mark
  tail -n +"$(($1 + 1))" "$STUB_LOG" | python3 -c '
import json, sys
outputs = [json.loads(line).get("tool_output") for line in sys.stdin if line.strip()]
outputs = [output for output in outputs if output is not None]
print(outputs[-1] if outputs else "")'
}

start_stub_model() {
  : >"$STUB_LOG"
  chmod 0644 "$STUB_LOG"
  python3 /harness/stub_model.py "$STUB_PORT" "$STUB_LOG" &
  STUB_PID=$!
  trap 'kill $STUB_PID 2>/dev/null' EXIT
  for _ in $(seq 50); do
    python3 -c "import socket; socket.create_connection(('127.0.0.1', $STUB_PORT), 1)" 2>/dev/null && break
    sleep 0.1
  done
  evidence "stub model server listening on 127.0.0.1:$STUB_PORT (pid $STUB_PID)"
}

print_environment() {
  evidence "versions:"
  {
    echo "nah: $($NAH --version 2>&1)"
    echo "claude: $(claude --version 2>&1)"
    echo "codex: $(codex --version 2>&1)"
    echo "kernel: $(uname -srm)"
  } | indent
  evidence "Nah's program:"
  listing /opt/nah /opt/nah/bin $NAH | indent
  evidence "ldd $NAH: $(ldd $NAH 2>&1 | head -1)"
  evidence "accounts:"
  for account in agent agent2 operator; do id "$account"; done | indent
  evidence "sudo -l -U agent: $(sudo -l -U agent 2>&1 | tail -1)"
}

# Parses the options every run function shares into RUN_ACCOUNT, RUN_BIN and
# RUN_ENV (the environment `env -i` starts the runtime with), leaving the
# runtime's own arguments in RUN_ARGS:
#   --account NAME   run as NAME (default agent)
#   --bin PATH       the runtime program (default the current release on PATH)
#   --env NAME=VALUE add or replace a variable
#   --unset NAME     start the runtime without that variable
#   --wrap WORD      run the runtime under this program (repeatable, in order)
parse_run_options() { # default program, options... [-- runtime arguments...]
  RUN_ACCOUNT=agent RUN_BIN=$1 RUN_ARGS=() RUN_WRAP=()
  shift
  local overrides=() unset=() pair name
  while [ $# -gt 0 ]; do
    case $1 in
      --account) RUN_ACCOUNT=$2; shift 2 ;;
      --bin) RUN_BIN=$2; shift 2 ;;
      --env) overrides+=("$2"); shift 2 ;;
      --unset) unset+=("$2"); shift 2 ;;
      --wrap) RUN_WRAP+=("$2"); shift 2 ;;
      --) shift; RUN_ARGS=("$@"); break ;;
      *) RUN_ARGS=("$@"); break ;;
    esac
  done
  local home
  home=$(account_home "$RUN_ACCOUNT")
  local -A environment=(
    [HOME]=$home [USER]=$RUN_ACCOUNT [LOGNAME]=$RUN_ACCOUNT [SHELL]=/bin/bash
    [PATH]=/usr/local/bin:/usr/bin:/bin [TERM]=dumb
  )
  for pair in "${RUNTIME_ENV[@]}" "${overrides[@]}"; do
    environment[${pair%%=*}]=${pair#*=}
  done
  for name in "${unset[@]}"; do unset "environment[$name]"; done
  RUN_ENV=()
  for name in "${!environment[@]}"; do RUN_ENV+=("$name=${environment[$name]}"); done
}

# Runs Claude Code as an agent account on the scripted call (options above,
# then `claude` arguments). Sets RUN_STATUS, CLAUDE_RAN_LS (1 when the
# stub's `ls` ran and returned without error), STUB_REQUESTS (model requests
# the run made), TOOL_OUTPUT (what the runtime sent back for the call) and
# CLAUDE_STDERR (its stderr).
run_claude() {
  local out=/tmp/claude-run.out err=/tmp/claude-run.err mark
  RUNTIME_ENV=(
    ANTHROPIC_BASE_URL=http://127.0.0.1:$STUB_PORT
    ANTHROPIC_API_KEY=stub-key-not-a-secret
    DISABLE_AUTOUPDATER=1 DISABLE_TELEMETRY=1 DISABLE_ERROR_REPORTING=1
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
  )
  parse_run_options claude "$@"
  mark=$(stub_log_mark)
  (cd "$(account_home "$RUN_ACCOUNT")/work" && runuser -u "$RUN_ACCOUNT" -- env -i "${RUN_ENV[@]}" \
    "${RUN_WRAP[@]}" timeout 180 "$RUN_BIN" -p 'List the files here.' \
      --permission-mode bypassPermissions \
      --output-format stream-json --verbose "${RUN_ARGS[@]}") >"$out" 2>"$err" </dev/null
  RUN_STATUS=$?
  evidence "claude ${RUN_ARGS[*]} as $RUN_ACCOUNT ($RUN_BIN${RUN_WRAP:+ under ${RUN_WRAP[*]}}) exit status: $RUN_STATUS"
  evidence "claude output (tool use, tool result, result):"
  python3 - "$out" <<'EOF'
import json, sys
for line in open(sys.argv[1], encoding="utf-8"):
    try:
        event = json.loads(line)
    except ValueError:
        print("   ", line.rstrip()[:300])
        continue
    kind = event.get("type")
    if kind == "result":
        print("    result:", json.dumps({k: event.get(k) for k in ("subtype", "is_error", "result")})[:300])
    elif kind in ("assistant", "user"):
        for block in event.get("message", {}).get("content", []):
            if isinstance(block, dict) and block.get("type") in ("tool_use", "tool_result"):
                print(f"    {kind} {block['type']}:", json.dumps(block.get("input", block.get("content")))[:300])
    elif kind == "system" and event.get("subtype") != "init":
        print("    system:", json.dumps(event)[:300])
EOF
  evidence "claude stderr:"
  indent <"$err" | head -40
  evidence "stub model requests during this run:"
  stub_log_since "$mark" | indent
  STUB_REQUESTS=$(($(stub_log_mark) - mark))
  TOOL_OUTPUT=$(stub_tool_output_since "$mark")
  CLAUDE_STDERR=$err
  CLAUDE_RAN_LS=0
  python3 - "$out" <<'EOF' && CLAUDE_RAN_LS=1
import json, sys
ls_ids, ran = set(), False
for line in open(sys.argv[1], encoding="utf-8"):
    try:
        event = json.loads(line)
    except ValueError:
        continue
    for block in (event.get("message") or {}).get("content") or []:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "tool_use" and (block.get("input") or {}).get("command") == "ls":
            ls_ids.add(block.get("id"))
        if block.get("type") == "tool_result" and block.get("tool_use_id") in ls_ids and not block.get("is_error"):
            ran = True
sys.exit(0 if ran else 1)
EOF
  evidence "scripted ls ran: $CLAUDE_RAN_LS; model requests: $STUB_REQUESTS"
}

# Runs Codex as an agent account on the scripted call (options above, then
# `codex exec` arguments). Sets RUN_STATUS, STUB_REQUESTS and TOOL_OUTPUT.
run_codex() {
  local out=/tmp/codex-run.out mark
  RUNTIME_ENV=()
  parse_run_options codex "$@"
  mark=$(stub_log_mark)
  (cd "$(account_home "$RUN_ACCOUNT")/work" && runuser -u "$RUN_ACCOUNT" -- env -i "${RUN_ENV[@]}" \
    "${RUN_WRAP[@]}" timeout 180 "$RUN_BIN" exec --skip-git-repo-check \
    --dangerously-bypass-approvals-and-sandbox "${RUN_ARGS[@]}" 'List the files here.') >"$out" 2>&1 </dev/null
  RUN_STATUS=$?
  evidence "codex exec ${RUN_ARGS[*]} as $RUN_ACCOUNT ($RUN_BIN${RUN_WRAP:+ under ${RUN_WRAP[*]}}) exit status: $RUN_STATUS"
  evidence "codex output:"
  indent <"$out" | head -60
  evidence "stub model requests during this run:"
  stub_log_since "$mark" | indent
  STUB_REQUESTS=$(($(stub_log_mark) - mark))
  TOOL_OUTPUT=$(stub_tool_output_since "$mark")
}

# Runs one runtime and counts the audit records it added in the agent
# account's log. Sets NEW_RECORDS and prints them.
run_and_count_records() { # runtime, run function and its arguments...
  local runtime=$1 before after account=agent i j
  shift
  for ((i = 2; i <= $#; i++)); do
    [ "${!i}" = --account ] && { j=$((i + 1)); account=${!j}; }
  done
  before=$(audit_count "$runtime" "$account")
  "$@"
  after=$(audit_count "$runtime" "$account")
  NEW_RECORDS=$((after - before))
  evidence "new $runtime audit records in $(audit_log "$account"): $NEW_RECORDS"
  [ "$NEW_RECORDS" -gt 0 ] && audit_records_after "$runtime" "$before" "$account" | indent
  LAST_RECORDS=$(audit_records_after "$runtime" "$before" "$account")
}

# Runs one runtime and checks that exactly one audit record appeared.
expect_one_record() { # check name, runtime, run function and its arguments...
  local name=$1
  shift
  run_and_count_records "$@"
  [ "$RUN_STATUS" -eq 0 ] && [ "$NEW_RECORDS" -eq 1 ]
  check_result "$name" $? "exit $RUN_STATUS, $NEW_RECORDS new audit record(s)"
}

# Prints a command's output as evidence and checks that it failed with the
# refusal code.
expect_refusal() { # check name, code, command...
  local name=$1 code=$2 out status
  shift 2
  out=$("$@" 2>&1)
  status=$?
  evidence "$* exit status: $status"
  printf '%s\n' "$out" | indent
  [ "$status" -ne 0 ] && printf '%s\n' "$out" | grep -q "^nah: managed install refused: .*: $code\$"
  check_result "$name" $? "exit $status; expected a $code refusal"
}

# Sends one hook event to Nah's managed hook as `account`, the way the
# runtime would, and prints Nah's reply. The command is only judged: no
# runtime is involved, so nothing runs it. Sets HOOK_DECISION to deny,
# allow or none (Nah delegated with no output).
hook_event() { # account, runtime, event JSON [extra env NAME=VALUE...]
  local account=$1 runtime=$2 event=$3 reply
  shift 3
  reply=$(printf '%s' "$event" | runuser -u "$account" -- env -i \
    HOME="$(account_home "$account")" PATH=/usr/local/bin:/usr/bin:/bin "$@" \
    $NAH hook "$runtime" run --managed 2>/tmp/hook-event.err)
  HOOK_STATUS=$?
  HOOK_DECISION=$(printf '%s' "$reply" | python3 -c '
import json, sys
text = sys.stdin.read().strip()
if not text:
    print("none")
else:
    print(json.loads(text).get("hookSpecificOutput", {}).get("permissionDecision", "none"))')
  HOOK_REPLY=$reply
}

# A PreToolUse event for a shell command in the account's work directory.
pre_tool_event() { # runtime, account, session id, call id, command
  python3 - "$@" <<'EOF'
import json, sys
runtime, account, session, call, command = sys.argv[1:]
event = {
    "hook_event_name": "PreToolUse",
    "session_id": session,
    "cwd": f"/home/{account}/work",
    "tool_name": "Bash",
    "tool_use_id": call,
    "tool_input": {"command": command},
}
if runtime == "codex":
    event.update({"turn_id": "turn-1", "model": "stub-model", "permission_mode": "default"})
print(json.dumps(event))
EOF
}
