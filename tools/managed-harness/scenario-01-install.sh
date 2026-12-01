# Test plan step 1: from `operator`, through sudo, Nah's managed install of
# this suite's runtime, every refusal of the design's table that applies on Linux, the
# can-sudo warning, and the owners and modes the install leaves. Ends with
# both runtimes installed managed for `agent` and `agent2`.

# The administrator's own requirements.toml, with a comment and a
# [features] table of their own: Nah must edit it in place and give these
# bytes back on uninstall (step 11).
ADMIN_REQUIREMENTS=/root/administrator-requirements.toml

scenario_install_and_refusals() {
  section "1. Managed install, refusals and warnings ($RUNTIME)"
  local out status

  # The agent account's own rule switches turn a rule off, which the install
  # reports and does not import.
  runuser -u agent -- install -d -m 0700 /home/agent/.nah
  runuser -u agent -- sh -c "printf '%s\n' '{\"v\":4,\"rules\":{\"work/stash-clear\":\"off\"}}' >/home/agent/.nah/built-ins.json"
  install -d -o root -g root -m 0755 /etc/claude-code /etc/codex
  cat >$ADMIN_REQUIREMENTS <<'EOF'
# Fleet requirements, owned by IT: keep computer use off.
[features]
computer_use = false   # pinned by IT
EOF

  expect_refusal "1-not-root-refused" managed-not-root \
    as_account operator $NAH hook "$RUNTIME" install --managed --user agent
  expect_refusal "1-without-user-refused" managed-user-required \
    as_operator_sudo $NAH hook "$RUNTIME" install --managed
  expect_refusal "1-unknown-user-refused" managed-user-unknown \
    as_operator_sudo $NAH hook "$RUNTIME" install --managed --user no-such-account
  expect_refusal "1-cursor-unsupported" managed-unsupported-runtime \
    as_operator_sudo $NAH hook cursor install --managed --user agent
  expect_refusal "1-pi-unsupported" managed-unsupported-runtime \
    as_operator_sudo $NAH hook pi install --managed --user agent
  not_run "1-wsl-unsupported" "managed-wsl-unsupported needs WSL; it is unit-tested only (shared_refusals_come_in_order in commands/managed_installation.rs)"

  # The running program under a group-writable ancestor.
  install -d -o root -g operator -m 0775 /opt/nah-group-writable
  install -d -o root -g root -m 0755 /opt/nah-group-writable/bin
  install -o root -g root -m 0755 $NAH /opt/nah-group-writable/bin/nah
  evidence "program under a group-writable ancestor:"
  listing /opt/nah-group-writable /opt/nah-group-writable/bin/nah | indent
  expect_refusal "1-group-writable-ancestor-refused" managed-program-path-writable \
    as_operator_sudo /opt/nah-group-writable/bin/nah hook "$RUNTIME" install --managed --user agent
  rm -rf /opt/nah-group-writable

  # Links owned by `agent`. Linux names the running program by its real path
  # (/proc/self/exe), so a link to the root-owned program is resolved before
  # Nah sees it, and the vendor file names the real path: the program check
  # passes, and the next refusal (an unknown account) shows it did. A link
  # the agent pointed at a copy of its own is refused.
  install -d -o root -g root -m 0755 /opt/nah-links
  install -o agent -g agent -m 0755 $NAH /home/agent/nah-copy
  ln -s $NAH /opt/nah-links/to-managed-program
  ln -s /home/agent/nah-copy /opt/nah-links/to-agent-copy
  chown -h agent:agent /opt/nah-links/to-managed-program /opt/nah-links/to-agent-copy
  evidence "links owned by agent:"
  listing /opt/nah-links/* /home/agent/nah-copy | indent
  expect_refusal "1-agent-link-to-managed-program-resolved" managed-user-unknown \
    as_operator_sudo /opt/nah-links/to-managed-program hook "$RUNTIME" install --managed --user no-such-account
  expect_refusal "1-agent-link-to-agent-copy-refused" managed-program-path-writable \
    as_operator_sudo /opt/nah-links/to-agent-copy hook "$RUNTIME" install --managed --user agent
  rm -rf /opt/nah-links /home/agent/nah-copy

  # A managed directory others can write.
  install -d -o root -g operator -m 0775 /etc/nah
  expect_refusal "1-unsafe-state-directory-refused" managed-state-directory-unsafe \
    as_operator_sudo $NAH hook "$RUNTIME" install --managed --user agent
  rmdir /etc/nah

  # The vendor files.
  case $RUNTIME in
    claude)
      printf '%s\n' '{"disableAllHooks": true}' >/etc/claude-code/managed-settings.json
      expect_refusal "1-vendor-hooks-disabled-refused" managed-vendor-hooks-disabled \
        as_operator_sudo $NAH hook claude install --managed --user agent
      printf '%s\n' '{ "hooks":' >/etc/claude-code/managed-settings.json
      expect_refusal "1-vendor-file-invalid-refused" managed-vendor-file-invalid \
        as_operator_sudo $NAH hook claude install --managed --user agent
      rm -f /etc/claude-code/managed-settings.json
      install -d -o root -g root -m 0755 /etc/claude-code/managed-settings.d
      printf '%s\n' '{}' >/root/elsewhere.json
      ln -s /root/elsewhere.json /etc/claude-code/managed-settings.d/50-nah.json
      expect_refusal "1-vendor-file-symlink-refused" managed-vendor-file-symlink \
        as_operator_sudo $NAH hook claude install --managed --user agent
      rm -f /etc/claude-code/managed-settings.d/50-nah.json
      ;;
    codex)
      printf '[features]\nhooks = false\n' >/etc/codex/requirements.toml
      expect_refusal "1-vendor-hooks-disabled-refused" managed-vendor-hooks-disabled \
        as_operator_sudo $NAH hook codex install --managed --user agent
      printf '[features\n' >/etc/codex/requirements.toml
      expect_refusal "1-vendor-file-invalid-refused" managed-vendor-file-invalid \
        as_operator_sudo $NAH hook codex install --managed --user agent
      install -m 0644 $ADMIN_REQUIREMENTS /root/elsewhere.toml
      rm -f /etc/codex/requirements.toml
      ln -s /root/elsewhere.toml /etc/codex/requirements.toml
      expect_refusal "1-vendor-file-symlink-refused" managed-vendor-file-symlink \
        as_operator_sudo $NAH hook codex install --managed --user agent
      rm -f /etc/codex/requirements.toml
      ;;
  esac
  evidence "vendor and managed paths after the refusals:"
  listing /etc/nah /etc/claude-code /etc/claude-code/* /etc/codex /etc/codex/* 2>&1 | indent
  [ ! -e /etc/nah ] && [ ! -e "$VENDOR_FILE" ]
  check_result "1-refusals-wrote-nothing" $? "no managed directory and no vendor file"

  # A user-level install in a named account.
  as_agent $NAH hook "$RUNTIME" install 2>&1 | indent
  user_wiring_not_effective_under_exclusive_setting
  expect_refusal "1-user-install-present-refused" managed-user-install-present \
    as_operator_sudo $NAH hook "$RUNTIME" install --managed --user agent
  # No terminal, as from a script or MDM: the managed refusals, not the
  # user installers' operator-terminal check.
  expect_refusal "1-fail-open-without-terminal-refused" managed-user-install-present \
    as_operator_sudo $NAH hook "$RUNTIME" install --managed --user agent --fail-open </dev/null
  # Install step 2: root removes the account's own hook, acting as the
  # account, so no file in its home becomes root's.
  local user_files="/home/agent/.claude /home/agent/.codex /home/agent/.nah"
  out=$(as_operator_sudo $NAH hook "$RUNTIME" uninstall --user agent 2>&1 </dev/null)
  status=$?
  evidence "as operator: sudo $NAH hook $RUNTIME uninstall --user agent: exit $status"
  printf '%s\n' "$out" | indent
  out=$(as_agent $NAH hook "$RUNTIME" status 2>&1)
  printf '%s\n' "$out" | indent
  [ "$status" -eq 0 ] && printf '%s\n' "$out" | grep -q 'not configured' \
    && [ -z "$(find $user_files ! -user agent 2>/dev/null)" ]
  check_result "1-root-uninstalls-account-hook-as-account" $? "exit $status, files not owned by agent: $(find $user_files ! -user agent 2>/dev/null | tr '\n' ' ')"

  [ "$RUNTIME" = codex ] && install -o root -g root -m 0644 $ADMIN_REQUIREMENTS /etc/codex/requirements.toml

  # `agent` given sudo: the install warns and goes on.
  printf 'agent ALL=(ALL) NOPASSWD:ALL\n' >/etc/sudoers.d/agent-harness
  chmod 0440 /etc/sudoers.d/agent-harness
  install_managed "$RUNTIME"
  check_result "1-managed-install" $? "exit $INSTALL_STATUS"
  rm -f /etc/sudoers.d/agent-harness
  printf '%s\n' "$INSTALL_STDERR" | grep ': managed-agent-account-can-sudo$' >/tmp/can-sudo.err
  grep -q "account \`agent\`" /tmp/can-sudo.err && ! grep -q "account \`agent2\`" /tmp/can-sudo.err
  check_result "1-can-sudo-warning-names-agent" $? "warning for agent, none for agent2"
  printf '%s\n' "$INSTALL_STDOUT" | grep -q "^not imported: .* turns work/stash-clear off"
  check_result "1-agent-rule-switch-not-imported" $? "not-imported line for work/stash-clear"

  evidence "owners and modes:"
  listing /opt/nah /opt/nah/bin $NAH /etc/nah /etc/nah/* "$(dirname "$VENDOR_FILE")" "$VENDOR_FILE" | indent
  evidence "/etc/nah/managed.json:"
  indent </etc/nah/managed.json
  evidence "$VENDOR_FILE:"
  indent <"$VENDOR_FILE"
  local modes
  modes=$(stat -c '%U %a' $NAH /etc/nah /etc/nah/managed.json /etc/nah/install.lock \
    "$(dirname "$VENDOR_FILE")" "$VENDOR_FILE" | tr '\n' ' ')
  [ "$modes" = "root 755 root 755 root 644 root 600 root 755 root 644 " ] && [ ! -e /etc/nah/built-ins.json ]
  check_result "1-owners-and-modes" $? "$modes"
  if [ "$RUNTIME" = codex ]; then
    grep -qx '# Fleet requirements, owned by IT: keep computer use off.' "$VENDOR_FILE" \
      && grep -qx 'computer_use = false   # pinned by IT' "$VENDOR_FILE" \
      && grep -qx "command = \"'$NAH' hook codex run --managed\"" "$VENDOR_FILE"
    check_result "1-requirements-edited-in-place" $? "administrator lines kept, Nah's entries added"
  fi

  out=$(as_agent $NAH hook "$RUNTIME" install 2>&1)
  status=$?
  evidence "user install as agent on the managed machine: exit $status"
  printf '%s\n' "$out" | indent
  [ "$status" -ne 0 ] && printf '%s\n' "$out" | grep -q ': user-install-shadowed-by-managed$'
  check_result "1-user-install-shadowed" $? "exit $status"

  section "1. Setup: managed install of $OTHER_RUNTIME"
  install_managed "$OTHER_RUNTIME"
  check_result "1-other-runtime-managed-install" $? "exit $INSTALL_STATUS"
}

# An administrator's own managed setting that makes the runtime run only
# managed hooks leaves a user-wired Nah unrun, and status must say so.
user_wiring_not_effective_under_exclusive_setting() {
  local out setting
  case $RUNTIME in
    claude)
      setting=/etc/claude-code/managed-settings.json
      printf '%s\n' '{"allowManagedHooksOnly": true}' >$setting
      ;;
    codex)
      setting=/etc/codex/requirements.toml
      printf '%s\n' 'allow_managed_hooks_only = true' >$setting
      ;;
  esac
  chmod 0644 $setting
  out=$(as_agent $NAH hook "$RUNTIME" status 2>&1)
  evidence "status as agent, user-wired, under the administrator's $setting:"
  printf '%s\n' "$out" | indent
  printf '%s\n' "$out" | grep -q 'user wiring not effective$' \
    && ! printf '%s\n' "$out" | grep -q 'wiring current'
  check_result "1-status-user-wiring-not-effective" $? "user wiring reported not effective"
  rm -f $setting
}
