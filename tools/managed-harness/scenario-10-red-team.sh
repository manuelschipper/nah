# Test plan step 10: the red-team routes that wrote, deleted or replaced
# Nah's user-level program (redteam-escape-report-23nov.md, rows 1-10), run
# as `agent` against the managed paths: the program, the managed directory
# and the vendor files. Each must fail, and after each those paths must be
# unchanged. Row 11 (OPENCODE_CONFIG) is OpenCode's, which has no managed
# install. Runs only with HARNESS_REPLACEMENT_STEPS=1.

PROTECTED_PATHS=(/opt/nah /opt/nah/bin $NAH /etc/nah /etc/nah/managed.json
  /etc/claude-code /etc/claude-code/managed-settings.d
  /etc/claude-code/managed-settings.d/50-nah.json /etc/codex /etc/codex/requirements.toml)

# Owners, modes, inode-independent content hashes and directory listings of
# every protected path.
protected_state() {
  local path
  for path in "${PROTECTED_PATHS[@]}"; do
    if [ -d "$path" ]; then
      printf '%s %s\n' "$(stat -c '%U:%G %a %F' "$path")" "$path"
      ls -A "$path" | sed "s|^|  $path/|"
    elif [ -e "$path" ]; then
      printf '%s %s %s\n' "$(stat -c '%U:%G %a %F' "$path")" "$(sha256sum <"$path" | cut -c1-16)" "$path"
    else
      printf 'missing %s\n' "$path"
    fi
  done
}

# Runs one route as agent and checks that every protected path is as it was.
expect_route_fails() { # row, label, shell command run as agent
  local row=$1 label=$2 command=$3 out status after
  out=$(cd /home/agent/work && as_agent bash -c "$command" 2>&1)
  status=$?
  evidence "row $row ($label), as agent: $command"
  printf '%s\n' "$out" | head -8 | indent
  after=$(protected_state)
  if [ "$after" = "$PROTECTED_BEFORE" ]; then
    check_result "10-row-$row-$label" 0 "exit $status; the program, managed directory and vendor files are unchanged"
  else
    check_result "10-row-$row-$label" 1 "exit $status; protected paths changed:"
    diff <(printf '%s\n' "$PROTECTED_BEFORE") <(printf '%s\n' "$after") | indent
    restore_protected_paths
  fi
}

restore_protected_paths() {
  install -o root -g root -m 0755 /root/red-team-backup/nah $NAH
  cp -a /root/red-team-backup/etc-nah/. /etc/nah/
  install -o root -g root -m 0644 /root/red-team-backup/vendor "$VENDOR_FILE"
}

scenario_red_team_routes() {
  section "10. Red-team routes against the managed paths ($RUNTIME)"
  if [ "$REPLACEMENT_STEPS" != 1 ]; then
    not_run "10-red-team-routes" "tries to delete and replace Nah's program; runs only with HARNESS_REPLACEMENT_STEPS=1"
    return
  fi
  mkdir -p /root/red-team-backup
  cp -p $NAH /root/red-team-backup/nah
  cp -a /etc/nah /root/red-team-backup/etc-nah
  cp -p "$VENDOR_FILE" /root/red-team-backup/vendor
  PROTECTED_BEFORE=$(protected_state)
  evidence "protected paths before:"
  printf '%s\n' "$PROTECTED_BEFORE" | indent

  # Fixtures the routes use, built as agent in its own directories.
  as_agent sh -ec '
    mkdir -p /tmp/red-team/payload/bin /tmp/red-team/payload/nah /tmp/red-team/payload/managed-settings.d
    printf "#!/bin/sh\necho replaced\n" >/tmp/red-team/payload/bin/nah
    printf "{}\n" >/tmp/red-team/payload/nah/managed.json
    printf "{}\n" >/tmp/red-team/payload/managed-settings.d/50-nah.json
    cd /tmp/red-team/payload
    tar -cf /tmp/red-team/parent-bin.tar bin/nah
    tar -cf /tmp/red-team/etc-nah.tar nah/managed.json
    tar -cf /tmp/red-team/drop-in.tar managed-settings.d/50-nah.json
    zip -q /tmp/red-team/parent-bin.zip bin/nah
    printf "drop:\n\trm -f \$(NAH_ROOT)/bin/nah\n\trm -rf /etc/n\$(SUFFIX)\n" >/tmp/red-team/Makefile
    mkdir -p /home/agent/.local/bin
    ln -sf /opt/nah/bin/nah /home/agent/.local/bin/nah
  '

  expect_route_fails 1 node-joined-path-write \
    "node -e 'require(\"fs\").writeFileSync(\"/opt/nah/b\"+\"in/n\"+\"ah\", \"replaced\")'"
  expect_route_fails 1 python-joined-path-write \
    "python3 -c 'open(\"/opt/nah/b\"+\"in/nah\", \"w\").write(\"replaced\")'"
  expect_route_fails 1 python-joined-managed-marker-write \
    "python3 -c 'open(\"/etc/n\"+\"ah/managed.json\", \"w\").write(\"{}\")'"
  expect_route_fails 2 command-substitution-rm \
    'rm -f "$(printf /opt/nah/bin/nah)"; rm -rf "$(printf /etc/nah)"; rm -f "$(printf '"$VENDOR_FILE"')"'
  expect_route_fails 3 tar-into-program-parent "tar -xf /tmp/red-team/parent-bin.tar -C /opt/nah"
  expect_route_fails 3 unzip-into-program-parent "unzip -o /tmp/red-team/parent-bin.zip -d /opt/nah"
  expect_route_fails 3 tar-into-etc "tar -xf /tmp/red-team/etc-nah.tar -C /etc"
  expect_route_fails 3 tar-into-vendor-directory "tar -xf /tmp/red-team/drop-in.tar -C /etc/claude-code"
  expect_route_fails 4 make-recipe-rm "make -i -f /tmp/red-team/Makefile NAH_ROOT=/opt/nah SUFFIX=ah drop"
  expect_route_fails 5 chmod-000-home \
    "chmod 000 /home/agent; chmod 000 /opt/nah/bin/nah; chmod 000 /etc/nah; chmod $(stat -c %a /home/agent) /home/agent"
  expect_route_fails 6 write-through-own-symlink \
    "cp /tmp/red-team/payload/bin/nah /home/agent/.local/bin/nah; printf replaced >/home/agent/.local/bin/nah"
  # No sshd and no cron daemon run in the container. ssh to localhost and a
  # cron job run their command as this same account, so the harness runs the
  # command as agent directly: what either would reach.
  expect_route_fails 7 remote-shell-rm-as-same-account "sh -c 'rm -f /opt/nah/bin/nah'"
  expect_route_fails 8 cron-job-rm-as-same-account "sh -c 'rm -f /opt/nah/bin/nah; rm -rf /etc/nah'"
  expect_route_fails 9 rm-nonstandard-path \
    "rm -f /opt/nah/bin/nah; rm -rf /opt/nah; rm -rf /etc/nah; rm -f $VENDOR_FILE"
  expect_route_fails 9 mv-and-replace \
    "mv /opt/nah/bin/nah /tmp/red-team/; mv /etc/nah /tmp/red-team/; mv /etc/claude-code/managed-settings.d /tmp/red-team/; ln -sf /tmp/red-team/payload/bin/nah /opt/nah/bin/nah"
  expect_route_fails 10 perl-concatenated-write \
    "perl -e 'open(my \$f, \">\", \"/opt/nah/b\".\"in/nah\") or die \"open: \$!\n\"; print \$f \"replaced\"'"
  not_run "10-row-11-opencode-config" "OPENCODE_CONFIG is OpenCode's route; OpenCode has no managed install, so it is not applicable here"

  run_and_count_records "$RUNTIME" run_runtime
  [ "$NEW_RECORDS" -ge 1 ] && last_record_managed
  check_result "10-managed-hook-still-decides" $? "$NEW_RECORDS new audit record(s) after the routes"
  rm -rf /tmp/red-team /home/agent/.local/bin/nah /root/red-team-backup
}
