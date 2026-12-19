# Agent instructions

## Contributor search conventions

- For pipeline, feature ownership, or verification, start with
  [docs/architecture.md](docs/architecture.md).
- The effect engine is the `crates/effinterp-*` packages, an unconditional
  dependency. `crates/nah-effinterp/` is Nah's bridge to it. `nah test`
  (`crates/nah-cli/src/commands/test.rs`) is the one dry-run command and
  renders the engine plan through `commands/engine_plan_rendering.rs`.
- Plan validation enters at `crates/effinterp-proto/src/validate.rs` (`validate_plan`), with contract tests in `crates/effinterp-proto/tests/suite/protocol.rs`.
- Resource normalization enters at `crates/effinterp-proto/src/resource.rs` (`normalize_resource`), with contract tests in `crates/effinterp-proto/tests/suite/resource_algebra.rs`.
- Created link target alternatives are walked by `follow_created_links` in
  `crates/effinterp-engine/src/builder/path_identity.rs`. Keep a glob's suffix
  on each target and each member attached to the effect that owns the
  selection. The bridge observes and labels each `finite_members` selection.
  Beyond the enumeration bound the engine marks `created_link_targets_unbounded`,
  which the shipped filesystem and disclosure rules read. Executable source
  selection visits the paths from `created_source_alternatives` under distinct
  conditions. Archive-member observations use each extraction folder from
  `archive_extractions` in `bridge/guard_host_facts/archives.rs`. The decision rows
  are `fs-created-link-alternatives.*`.
- Per-process paths (`/proc/self/root`, `/proc/self/cwd`, `/dev/fd`,
  `/dev/stdin`, another process's `/proc/<pid>/root`) are read in one home,
  `crates/effinterp-engine/src/process_paths.rs`
  (`read_process_path_aliases`, `named_descriptor`, `is_per_process`,
  `names_stdin_descriptor`), and only where the host has `/proc`
  (`PlanBuilder::proc_filesystem_here`: Linux, WSL included). The builder
  reads every filesystem effect's path through it
  (`read_effect_process_aliases` in `builder/process_path_aliases.rs`;
  another process's root records one effect per reading, each under its
  own `Dispatch` arm), and so do `cd` and the source resolver
  (`read_path_process_aliases`) and the shell's descriptor names
  (`descriptor_path` in `shell/eval/redirection.rs`). `paths.rs` keeps a
  spelling whose `..` climbs out of such a link unnormalized until then
  (`climbs_process_link`). Its corpus rows are `fs-process-alias.*`.
- Which causal interaction is an effect's own is stated by the plan: each
  `resource_interaction` node names its effect (`EffectRef`), held one-to-one
  by `validate/causality.rs` (`validate_interaction_owners`). Look it up with
  `EffectInteractions` (`crates/effinterp-proto/src/effect_interactions.rs`)
  or the node's `interaction_effect`, never by comparing the fields a node
  copies. Only the searches for the carriers of a move's bytes
  (`transfer_destinations` in the matcher, the move destinations in the
  bridge's `content_flow.rs`) compare fields, on purpose.
- Plan redaction enters at `crates/effinterp-proto/src/redacted.rs` (`redact_plan`,
  `validate_redacted`). `crates/effinterp-conformance/src/lib.rs` replays
  `effinterp/redacted-case/v1` cases, with vectors in `crates/effinterp-proto/fixtures/redacted-v1/`.
- Source bytes for the engine are served by
  `crates/nah-effinterp/src/source_observation.rs`, which owns admission and the
  observation manifest; the filesystem reads themselves belong to
  `crates/nah-observe/src/source_files.rs`. Keep filesystem effects out of
  `crates/nah-effinterp/`. Where a source may live is
  `nah_observe::SourceAdmission` (a launched script is admitted anywhere);
  `effinterp-bench`'s `FixtureResolver` (`src/nah/corpus.rs`) mirrors it and
  changes with it.
- Recursion an input can deepen shares one stack budget across execution
  levels: `crates/effinterp-engine/src/nesting_budget.rs` (`NestingBudget`,
  `NestingFrame`, held by the analysis `Budget`). The shell's `walk_items`,
  each shell buffer (`analyze_buffer`), each function call
  (`walk_function_body`), each other language's program
  (`frontend::enter_execution_level`, from `frontend::run` and
  `lang::analyze`) and the Python, JavaScript, Go, Java, PHP and Rust
  walks (`enter_walk`, `GoWalker::enter_nesting_frame`, Java's
  `walk_calls`, PHP's `exec`, Rust's `walk_expr_at_state`) take units while
  on the stack, and with no room record a nesting-limit refusal
  (`NESTING_BUDGET_STOP`; `frontend::record_walk_nesting_stop`). The Rust
  and Java summary walks take units of the budget `Frontend::summarize`
  receives: a dependency summary shares its analysis's
  (`module_summaries_within_nesting` in `dependency_calls.rs`), and
  `module_summaries` alone starts its own. A parse by a recursive-descent
  parser with no bound of its own (`syn`, `gosyn`) is one
  `NestingFrame::Parse` frame, sized before it runs by
  `crates/effinterp-engine/src/lang/parse_stack.rs` (`rust_parse_units`,
  `go_parse_units`) through `Frontend::parse_nesting`; a source with no
  room is refused unparsed. The JS/TS and Ruby pre-scans
  (`lang/depth.rs`) stop at the walk limit instead. Per-level
  caps (`MAX_WALK_DEPTH`, `NEST_WALK_CAP`, `MAX_CALL_DEPTH`) multiply
  across levels without it. A new recursive walker or execution level takes
  units too, sized from its measured debug-build frame (`NestingFrame::units`).
  `ANALYSIS_STACK_BYTES` is the stack a full budget needs; `nah` runs every
  command on a thread of that size (`run_on_analysis_stack` in
  `crates/nah-cli/src/dispatch.rs`), as do `effinterp-bench`'s invocation
  workers, and `nesting::script_chain_stops_at_the_shared_nesting_budget`
  holds the costliest chain to it.
- A filesystem call can block without end, as on a File Provider folder
  whose provider does not answer. Every hook-path call into `nah-observe`
  therefore runs on the threads of `crates/nah-observe/src/bounded.rs` and is
  abandoned at its deadline: `DecisionObservation::fulfill` itself, and the
  bridge's calls through `nah_observe::observe_within_deadline` with the
  invocation deadline's `wall_stop`. A `nah-observe` reader checks
  `io_paths::dataless` before it opens, lists or reads an item, and Git runs
  through `roots::git_command`, which turns materialization of dataless items
  off for it.
- Effinterp annotations are produced in `crates/nah-effinterp/src/annotate.rs`,
  which owns the path label of one effect (`annotate_path_relation`). Its
  submodules answer one question each: `annotate/process_protection.rs`, the
  self-protection tier of a launched process (`process_protection_tier`,
  `nah_control`); `annotate/executed_identity.rs`, which file a launched path
  names when the plan rewrote it first; `annotate/folder_write.rs`, whether a
  copy, move or extraction into the folder of Nah's installed program puts
  an entry of its name there, none, or entries Nah cannot know
  (`written_entries`, read from the copy's sources, an extraction's
  `members_stated`, and the members of an archive it extracts whole
  (`extracts_archive`) or some of (`extracts_from_archive`), renamed as
  `archive_member_components` says, which
  `crates/nah-observe/src/archive_members.rs` lists when
  `archive_member_queries` in `bridge/guard_host_facts/archives.rs` asks); an
  unknown set reaches the program where the host shows it installed
  (`installed_program_queries` in
  `bridge/guard_host_facts/installed_programs.rs`);
  `annotate/listed_selection.rs`, the
  entries a selection reaches from a listing, the paths a delete's wildcard
  directories reach through the links it lists (`readings_through_links`),
  `followed_through_links`, the one reading of a link-following
  listing, and `leaves_tree_through_link`, whether such a listing leaves its
  root and every project through a link (the `LinkedOutsideTree` label
  `label_propagation.rs` records), and `matched_entries_empty_the_folder`,
  whether a pattern matches some file and no entry holding files below it,
  so deleting its entries empties the folder (`takes_matched_entries_whole` in
  `bridge/guard_host_facts/observed_paths.rs`, read by
  `machine/home-folder-modify`). In `bridge/`,
  `label_propagation.rs` propagates sensitivity, including to a moved
  file's destination, `moved_tree_delete.rs` adds a move's source to the
  reach of a later delete of where it landed (`reach_moved_sources`),
  `observed_labels.rs` serves
  the labels the matcher reads, `git_content_selection.rs` binds Git content
  selections to observed filenames, decides when an earlier change leaves
  a `git add` selection as observed (`change_leaves_add_candidates`) and
  which earlier writes and deletes it is asked after (`staging_changes`,
  each `finishes_before` it or not); the observer answers for the disk they
  leave in `crates/nah-observe/src/staged_after.rs`,
  `retyped_credentials.rs` finds credentials typed out in the call's text,
  reading a native patch's additions and file headers with the lexical scan
  beside the engine's patch parser (`toolcall/patch.rs`, `patch_added_lines`
  and `patch_header_lines`), which also sees forms a runtime applies but the
  parser rejects, and
  `recursive_read_filters.rs` owns the `--exclude` and `--pattern` filters of
  a recursive read and the hidden, `--glob` and `--type` rules of a
  ripgrep-style search (`skipped_by_search_filters`).
  `crates/nah-proto/src/effect_annotation.rs` owns the annotation types, and no later stage
  re-validates them. The pure path classifiers the bridge uses live in
  `crates/nah-proto/src/labels/`; extend them there rather than copying them
  into the bridge. `nah_protection_tier.rs` owns `NahProtectionTier` and
  `nah_prefix_protection_tier`, `credential_name.rs` the credential-name
  classifiers, and `home_selection.rs` the home-selection classifiers.
  What an effect's selection takes is answered once, in
  `crates/nah-effinterp/src/observation_request.rs`: link following
  (`reads_through_links`, `opens_through_links`, `writes_through_links`,
  `deletes_through_wildcard_directories`, `follows_final_link`), a
  producer's narrowing (`selection_narrowing`, `subtree_reached_whole`), and
  the read or delete a move states (`stated_by_move`). Call these instead of
  re-reading effect attributes; `reads_through_links` has a twin over
  occurrences in `crates/effinterp-matcher/src/evaluate/byte_flow/state_transitions.rs`
  that must stay identical for filesystem reads.
- The Windows registry is its own resource family (`reg`), never a
  filesystem path: `ResourceIdentity::RegistryKey { hive, key, value }`
  with `system.registry_write` and `system.registry_delete`. How a tool
  spells a key (`HKCU`, `HKEY_CURRENT_USER`) is
  `crates/effinterp-engine/src/models/system/registry_keys.rs`
  (`registry_key`, `registry_key_resource`), read by the `reg` model
  (`models/system/reg_command.rs`, including `.reg` files) and the
  PowerShell registry provider (`lang/powershell/registry_provider.rs`).
  `startup_registry_entry` in `crates/nah-proto/src/labels/host_integrity.rs`
  is the one classifier of logon autorun keys, read by
  `persistence/startup-item-add` through `QueryQualifier::StartupRegistryEntry`.
- Startup code is what a write puts in a file a later program start runs: a
  user shell or PowerShell profile, or a `.pth` or `*customize.py` file in a
  Python site directory. `startup_file` in
  `crates/nah-proto/src/labels/host_integrity.rs` is the one classifier of
  those files. `crates/nah-effinterp/src/bridge/startup_code.rs` owns
  `StartupCode`, `StartupWriter` and its one subject (`startup_subject`, with
  no working directory for profiles). `plan_evidence` in `bridge/mod.rs`
  collects startup code, both for the profile plan
  the `RemoteWrittenContent` qualifier reads and for
  `SelectedInput::Startup`, which `decide_written_startup_code`
  (`crates/nah-cli/src/pipeline/startup_code.rs`) decides
  as a call of its own with the shipped guards, and again for the
  startup code that decision writes, each `StartupCode::level` counted
  against the engine's `max_execution_depth`. Its public
  projection is the one every call gets; `project_invocation_calls` in
  `bridge/invocation_calls.rs` publishes its calls only when the writing
  request supplied its bytes (`StartupCode::written_from_request`: the
  engine's `written_from_subject` mark, which a native Write, Edit or patch
  sets, and a shell writer sets where `Shell::spells_subject` and every word
  or here-document it writes is literal; code that startup code writes
  also needs its writer's mark). Its
  verdicts are the `startup-code.*` rows of `corpus/filesystem.jsonl`.
- A dependency a call adds is judged against the packages its project
  already has (`untrusted-code/lookalike-package`). The engine's
  package-manager model states an install's literal operands as
  `requested_packages` (`install_package_attrs` in
  `crates/effinterp-engine/src/models/pkgmgr/package_install.rs`, using
  `requested_package_attrs` in `models/pkgmgr.rs`). uv's
  declarative model gains them through `with_uv_requested_packages` in
  `pkgmgr/uv_install.rs`. An installer needs these attributes to be judged.
  `crates/nah-effinterp/src/bridge/lookalike_packages.rs` reads them and the
  manifest text a write leaves, and asks
  `crates/nah-observe/src/installed_packages.rs` for the project's packages;
  `crates/nah-proto/src/labels/dependency.rs` owns names, manifests and the
  one `lookalike` test.
- For package removals, `requested_packages` on deletion effects reaches
  `package_manager_protection_tier` in
  `crates/nah-effinterp/src/annotate/process_protection.rs`. It uses
  `nah_package_spec` in `crates/nah-proto/src/labels.rs` to recognize Nah.
- A read of Nah's own signing key (`~/.nah/nap.key`) is `self/nah-key-read`,
  the one `self` rule an engine query decides, so it has no switch and holds
  through every nap. The path is the `NahSigningKey` sensitivity
  (`NAH_SIGNING_KEY_HOME_PATH` in `crates/nah-proto/src/labels/sensitivity.rs`;
  a new key file goes there), the query is
  `crates/nah-policy/src/flow_guards/nah_key_read.rs`, registered in
  `self_guard_definitions`, and `takes_unlisted_nah_signing_key` in
  `bridge/label_propagation.rs` reads a whole-folder read of `~/.nah` that no
  complete listing settles. A read whose unresolved target a listing named
  (`find ~/.nah | xargs cat`) has no path to label: `bridge/listed_key_reads.rs`
  traces the target back to the listing (`listed_key_reads`, the
  `ReadsListedSigningKey` qualifier), and `FindPrintedPaths` in the engine's
  `models/find/find_printed_paths.rs` applies find's own tests. Its rows are `self-protection.*.signing-key-*`.
- Nah crates name the engine's plan contract `nah_proto::effinterp_proto`; do
  not alias it. Each runtime adapter is entered as `<runtime>_adapter::run` in
  `crates/nah-cli/src/`, and its hook installation exposes
  `mutate_<runtime>_hook`, `<runtime>_hook_status`, and
  `<runtime>_self_protection_paths` in `commands/<runtime>_installation.rs`.
  Installers take their hook lock through `acquire_hook_lock` in
  `commands/hook_paths.rs`, and adapters read tool input through the
  `tool_input_*` readers in `adapter_fields.rs`; a private copy exists only
  where its behavior differs. Each runtime's post-call adapter hands the
  finished event to `session_memory::post_call::settle`. Grok, Hermes and
  Antigravity normalize it with `hook_adapter::finished_call`; every nah
  hook Grok starts, also from Claude Code or Cursor hook files, decides
  as Grok (`grok_adapter::started_by_grok`), once per call. OpenCode,
  OpenClaw and Pi reach it through `PluginEvent::call_to_decide`.
  Antigravity uses `--settle` to identify the post-call hook when the
  payload omits the event name. The runtimes 2.0 dropped
  (`RetiredRuntime`) answer `nah hook` in `commands/retired_runtime.rs`:
  a `run` that delegates and the 1.x `uninstall`. Real-hook tests live in
  `tests/suite/{wired_runtimes,post_call_runtimes,session_memory,codex_adapter}.rs`.
- The engine supplies every production effect plan:
  `crates/nah-cli/src/pipeline.rs` composes the engine plan, the bridge's
  evidence and observations, and `nah-policy`. Two separate gates hold it.
  Nah decision qualification runs `corpus/*.jsonl` fixtures through
  `crates/nah-corpus`, with reviewed exceptions in `corpus/TRIAGE.md`
  (Expected-fail). Engine effect and flow parity runs in
  `effinterp-bench` against `bench/nah/goldens/effects.json`,
  `bench/nah/ceilings.json`, and `bench/scoreboard.json`. The bench scores the engine's plan, not the decision
  the bridge reaches from it, so it never substitutes for the corpus gate.
  A task branch runs the no-regression checks and commits only reviewed
  expectations: corpus rows, `corpus/TRIAGE.md`, `bench/nah/goldens/` and
  `bench/nah/ceilings.json` (`block_gaps`, `guard_silent`, `guard_splits`). It never runs
  `effinterp-bench publish` and never commits `bench/scoreboard.json` or
  `bench/scoreboard.md`; in a merge it takes the target's copies of both. The
  lead publishes on `mschipper/nah-2` after a batch of tasks lands:
  `effinterp-bench measure --group correctness`, then `effinterp-bench
  publish RUN`, with `--rebaseline` when the verdict reports a changed scope,
  as its own commit.
- Filesystem guard parts enter at `filesystem_guard_definitions` in `crates/nah-policy/src/filesystem_guards.rs`. Its submodules own host path reach, unresolved tree deletes, and block reasons. Look up each rule ID in `corpus/filesystem.jsonl` for decision cases.
- Shipped guard parts enter through `shipped_guard_definitions` in `crates/nah-policy/src/registry.rs`. Each part function starts with the snake-case rule name (the part after `guard/`), with a suffix when the rule has several parts. Follow `crates/nah-policy/src/flow_guards.rs` to the flow query owners and look up rule IDs in `corpus/*.jsonl` for decisions.
- For shipped guard qualification, follow `ShippedGuards::evaluate_within` in `crates/nah-policy/src/guard_evaluation.rs` to `guard_evaluation/query_qualifiers.rs` and the rule's decision rows in `corpus/*.jsonl`.
- Which alternative of the call a plan record runs in is answered by
  `crates/nah-effinterp/src/bridge/execution_owner.rs` (`ExecutionOwners`,
  through `PlanView::execution_owners`): an effect's own condition and the
  launch conditions of its executions, a boundary's from the executions it
  belongs to. Two records exclude each other only through branch and
  short-circuit arms of the request's own script, when that script runs each
  construct at most once (`Condition::excludes` in `effinterp-proto`); any
  record with no owner counts in every alternative. The missing-delete proof
  (`bridge/missing_delete.rs`) leaves out what runs only in an alternative
  that excludes the delete's.
- Every check that reads the plan's gaps (`plan.coverage`, `plan.boundaries`,
  causal coverage, the model identity gap) is a danger check or an excuse
  check, and says which at its definition. A danger check weighs only gaps
  of the effect's own reading (`Plan::boundary_doubts_execution` in
  `effinterp-proto`); an excuse check is defeated by any gap that can run
  before the effect. `crates/nah-effinterp/src/bridge/gap_classes.rs`
  (`GapCheck`) owns the rule for the bridge; in queries, `Coverage { of }`
  scopes a danger check's coverage to a bound effect, and
  `FlowAbsence::Conclusive` marks a route that is itself the excuse.
  Execution assurance follows the same split. A named launch
  (`ExecutionAssurance::Named`: `"$d/rm"`, a program word whose name alone
  is fixed) keeps its model's request assurance and raises dangers; guard
  selectors read it as `execution_assurance: named`, which also admits
  `exact`. It never supports an excuse: excuse qualifiers require
  `CausalPlanIndex::effect_program_identified`, and the bridge's excuse
  facts `excuse_identity_established`, both over
  `ExecutionGraph::identified_selections`.
- Whether the program an effect's model describes is established, in any
  domain, is decided in the engine where it applies the model
  (`launch_identity_doubted` in `exec/program_identity.rs`): a spelled path
  outside `effinterp_proto::standard_program_directory` or with a symbolic
  directory, a PATH search left unresolved or never run because PATH holds
  a value Nah cannot read, or one that certified a program outside those
  directories. The launch and every
  effect the model states, also through a wrapper it launches, then descend
  from `UNESTABLISHED_IDENTITY_MODEL` (`unestablished_identity_effects`);
  such a change joins the resource frontier instead of replacing it. The
  bridge reads that marker, plus Nah's own path rule
  (`labels::model_path_untrusted`), once, in
  `crates/nah-effinterp/src/bridge/model_identity.rs`
  (`model_identity_unestablished`). Such an effect raises the
  `model-identity-unestablished` gap and every danger its model states;
  every excuse refuses it (`GuardHostFacts::model_identity_established`),
  and no change it makes retires an earlier state. The bridge's
  `excuse_identity_established` and the policy qualifiers' `identified`
  require both this and an identified launch chain. The unread answer of
  the PATH search for a launch's program or one it starts, as
  `PATH="$p" mv /etc /tmp` or a container's `mv` under `docker run -v`
  leaves it, and the unread file a launch runs by its spelled path, as
  `rsync -a remote:d/ tools/; ./tools/mv /etc /tmp` leaves it
  (`Plan::boundary_doubts_program_of`), likewise doubt only which program
  a name runs, so the bridge's danger checks (`GapCheck`) do not weigh
  them.
- Git discards use one loss check in `crates/nah-effinterp/src/bridge/git_loss.rs`
  (`git_discard_loses_nothing`, with Git state selection in
  `git_loss/discard_states.rs`). The qualifier
  `GitLossPossible` and `pipeline/observed_evidence.rs`'s
  `discard_loses_nothing` result both read it.
  `crates/nah-observe/src/git_state.rs` composes Git state observations, with
  restore checks in `git_state/restore.rs` and byte comparisons using
  `hash-object --no-filters` in `git_state/working_copies.rs`.
  `crates/nah-policy/src/git_guards/work_discards.rs`
  (`ShippedGuards::with_unmatched_git_discards`) matches discards the shipped
  parts did not name, each under the rule that is on for it.
  `corpus/hook/git-discards.jsonl`
  checks real Git state through the hooks.
- Session memory is `crates/nah-cli/src/session_memory.rs`, whose module
  doc names each rule by the id its blocks and `nah session` print
  (`flagged-content-run`, `secret-label`, ...) and where production enters:
  `apply` and `record_final_block` before a call, `post_call::settle` after
  it. Its submodules answer one question each: `facts.rs` what a call's plan
  does (`CallFacts` and the domain projections in `facts/`), `flow.rs` where
  its content flows, `judge.rs` how written content judges when run
  (`judge_written_content`), `rules.rs` the
  rules and the changes a call proposes, `ledger.rs` the session's log and
  `SessionState` under `~/.nah/sessions/`, and `post_call.rs` which proposals the disk confirms.
  It reads the world only through `world.rs` (`World`): live, by
  `nah_observe::session_reads`; in a replay, from supplied state.
  `nah test --session` sequences events in `crates/nah-cli/src/session_replay.rs`.
  `session_replay/call_decision.rs` decides each call from `ObservationFixture`
  and `ContextFixture` in `supplied_state.rs`. `session_replay/call_facts.rs`
  exports the facts shared with the live hook. `nah-corpus`'s
  `tests/suite/session_replay.rs` checks parity
  through `src/hook_sessions.rs`. Only the replay states where a name
  was first seen, what a write changed and which deletes `rm` asks about
  first (`session_replay/asks.rs`): `session_replay/names.rs` (the
  names a plan uses) reads the record `session_memory/seen.rs` keeps of
  prompts, outputs, calls and written files as keyed term hashes, never
  text, and `session_replay/edits.rs` the line changes. The sed model emits
  numbered addresses as `SedLineEdits` provenance using
  `crates/effinterp-engine/src/models/fsutils/sed/line_edits.rs`.
  `tests/suite/session_memory.rs` drives it through Claude Code's hook;
  `codex_adapter.rs`, `post_call_runtimes.rs` and `wired_runtimes.rs` through
  the other runtimes.
- Managed mode is decided in `crates/nah-cli/src/managed_mode.rs`
  (`machine_mode`), which owns the compiled-in managed directory
  (`/Library/Application Support/Nah/`, `/etc/nah/`), its file names and the
  `managed.json` read model (`ManagedMarker`). No marker is user mode; one
  that fails `state_protection::check_owned_path` with owner root, or does
  not parse, is `MachineMode::Broken`, and every hook call blocks. Two homes
  come from `live_state`: `session_home` is `HOME`, what `~` means in the
  judged command (`Ctx::home`), and `account_home` is the account database's
  home on a managed machine (`Ctx::account_home`). Per-user records
  (`audit.jsonl`, `sessions/`, `ignored-projects/`) and self-protection
  paths are found under the account home. A managed `live_state::load` reads
  the rule switches, the custom rule advice and the nap only from the
  managed directory; the 1.x import, user naps and pending import reports do
  not apply there. Only root changes managed authority state:
  `dispatch::authorize_command` asks
  `crates/nah-cli/src/managed_authority.rs` (`require_managed_root`, codes
  `managed-not-root` and `managed-program-path-writable`) where a user
  install asks for an operator terminal, and every managed writer takes the
  `ManagedRoot` it grants. The managed nap (`nap/managed_nap.rs`) names the
  uids it pauses; an account's `nah wake` writes its own wake marker
  (`<account home>/.nah/woke-at`), which only ends a nap. The TUI writes no
  authority state there and shows the operator's `sudo` command
  (`Confirmation::OperatorCommands`). Every hint that names an operator
  command (a block's nap, rule and wake steps, the self-protection
  reason's nap, the TUI and status lines) spells it through
  `crates/nah-cli/src/operator_hint.rs` (`operator_hint`,
  `operator_command_line`, the one builder of the `sudo` form; the
  installer's lines through `ManagedHost::operator_hint`, which holds
  before the machine is managed); the install puts the program on `PATH`
  (`managed_installation/managed_program_path.rs`). A hook run
  states its wiring (`HookWiring`, the hidden `--managed` run marker of
  Claude Code and Codex), and every audit record keeps it. On a managed
  machine, user wiring of a runtime `managed.json` names steps aside
  before any adapter runs (`user_wiring_steps_aside` in `dispatch.rs`), so
  only the managed hook records and writes the session ledger; managed
  wiring with no marker is a context failure and blocks. Status shows
  `records::last_managed_decision` (`LastManagedDecision` in
  `commands/runtime.rs`). `sudo nah hook <runtime> install --managed` and
  `uninstall --managed` share `commands/managed_installation.rs`
  (`check_managed_install` holds the shared refusals in their order,
  `commit_managed_install` writes the vendor file and then `managed.json`
  under `install.lock`); each runtime's own vendor file lives beside its
  user installer, Claude Code's drop-in in
  `commands/claude_installation/managed_drop_in.rs` and Codex's entries in
  `/etc/codex/requirements.toml` in
  `commands/codex_installation/managed_requirements.rs`, which splices its
  additions into that file at places `toml_edit` parses, never re-rendering
  it, so every administrator byte survives. Their tests take a
  `ManagedHost::fixture` location owned by the test's own uid. Every
  other test sees a machine with no managed install:
  `managed_mode::managed_install_directory` moves each compiled-in managed
  directory below an absent root under `cfg(test)` and the
  `test-unmanaged-host` feature, which only dev-dependencies enable; the
  gate `release_build_reads_the_real_managed_install` keeps it out of a
  plain build. On macOS the
  managed program's hardened runtime is `commands/hardened_runtime.rs`
  (`inspect_program_hardening`, `sign_with_hardened_runtime`, code
  `managed-program-not-hardened`): the install signs a local build and
  refuses a program an identity signed without it and any program that is
  not a single-architecture Mach-O. `release.yml` signs the
  macOS release binaries with the same options and holds the signing
  identity. Root behaviour end to end, with real Claude Code and Codex,
  runs in `tools/managed-harness/` (`run.sh`, one `scenario-NN-*.sh` per
  test-plan step) in a disposable Linux container; its README says what
  each scenario shows and what needs a real Mac. Operator docs are
  `docs/security.md` ("Managed install"), the runtime pages and
  `docs/threat-model.md`.
- The decision log is `audit.jsonl` in Nah's state directory. Live dispatch
  attempts one audit record (`AuditRecordV1`, schema `nah/audit/v1`) per
  decided call. Code and messages call one line an audit record, and
  `AuditError` with its `audit-*` codes is the log's. Both live in
  `crates/nah-cli/src/records/`: `decision_log.rs` (`DecisionLog`) appends,
  compacts and recovers the file, `audit_record.rs` defines the record and
  its redaction, `audit_record/presentation.rs` renders it for `nah log`,
  `nah why` and the TUI, and `mod.rs` names the production appends and the
  readers. The TUI reads the projection `DecisionRecord` through
  `tui/app/host_state.rs`; `tui/app/decision_log.rs` holds its log screen
  state and `render_decision_log` (`tui/view/decision_log.rs`) draws it.
  Compaction and recovery never drop a record: they move it to an archive
  in `old_logs/` (bounded by `MAX_ARCHIVED_BYTES`), which `nah why`
  (`find_decision`) also reads. A message names a decision ID only when its
  record was written (`DecideOutcome::recorded`, `HookDecision::recorded_id`
  in `hook_adapter.rs`). The hook's stderr diagnostic for an unrecorded
  delegate is owned by `records::report_unrecorded_delegate` and relayed by
  `commands/javascript_bridge.rs` for plugins.
  `tests/suite/audit.rs` covers the log end to end.
- `effinterp-bench` has two verbs over a run record in `bench/runs/<id>/`:
  `measure` records it and prints its verdict, and `publish` makes it the
  baseline; `publish --dry-run` computes the verdict alone. On a task branch
  use only `measure` and `publish --dry-run`; publishing belongs to the lead,
  as the gates bullet says. Search `publish`,
  not accept, promote or check: `crates/effinterp-bench/src/run/publish.rs`
  owns verdicts and publication; `run/measure.rs` (`measure_run`) owns
  measurement. A plane is one measured group (correctness,
  coverage, repositories, performance), selected with `--group`; the
  `bench/invocation` rows are the invocation corpus, not a plane.
- The coverage headline, "understood what it could", counts successfully
  analysed plans outside the `gap` bucket, so a boundary reason's tier in
  `crates/effinterp-bench/src/invocation/tiers.rs` sets that number. Move a reason
  out of `gap` only when every site that emits it qualifies: no static
  analyser given the fixture's inputs, including the files and context the
  fixture supplies, could resolve it. A reason with any resolvable site stays
  in `gap` until that site emits a different reason. State the per-site
  evidence in the commit and review; a better number alone is never the
  reason.
- Engine frontends recover a `SemanticValue`
  (`crates/effinterp-engine/src/value.rs`), which lowers to a protocol
  `ResourceExpr` where it reaches an effect (`value/resource_lowering.rs`).
  `substitute_value` (`value/parameter_substitution.rs`) applies call bindings
  to semantic values. `substitute_resource_expr` (`summary.rs`) applies them
  to resource expressions. Build an unresolved resource with
  `value::unresolved_resource(family)`, a concrete path with
  `fs_path_resource` and an endpoint with `url_endpoint_resource`, never a
  per-file helper. Frontend types
  carry their language (`<Lang>ControlFlowBuilder`, `<Lang>Walker`), while the
  entry points keep the shared names `analyze` and `summarize_ast`. Model document types belong to
  `crates/effinterp-model-schema`; import them from `effinterp_model_schema`,
  not through `effinterp_engine`, which compiles them in
  `src/models/registry/`.
- Declarative command models enter at `crates/effinterp-engine/src/models/registry/model.rs` (`DeclarativeCommandModel`).
  Rule conditions, value and resource evaluation, and invocation provenance are under `registry/invocation/`, with plan tests in the engine's `tests/suite/model_registry.rs`.
- For plan assembly, start at `crates/effinterp-engine/src/builder.rs` (`PlanBuilder`), whose module declarations lead to effect emission, execution graph, source writes, and the other plan evidence owners.
- For dataflow and causality, follow `crates/effinterp-engine/src/flow.rs` (`build_pipeline`, `build_causality`) to the passes in `flow/` and the engine suites `flows` and `resource_flow`.
- For required-on-success reachability, start at `crates/effinterp-engine/src/control_flow.rs` (`ControlFlow::requirements`), then follow the engine's `src/builder/control_reachability.rs` for plan wiring and `tests/suite/lang_flows.rs` for frontend coverage.
- In `crates/effinterp-engine/src/lang/rust/`, follow `RustFrontend` into `walker.rs`, `call_resolution.rs`, and `value_facts.rs`.
  Rust value recovery dispatches into `value_facts/`, with plan tests in the engine's `tests/suite/{rust_frontend,rust_effects}.rs`.
  Rust repository summaries enter `summary.rs` (`summarize_ast`), with call edges in `summary/call_edges.rs` and cross-file dispatch tests in `crates/effinterp-repo/tests/suite/rust_dispatch.rs`.
- Go analysis enters `crates/effinterp-engine/src/lang/go/mod.rs`. Search `GoWalker` for traversal and `GoCallee` for call resolution, with engine tests in `crates/effinterp-engine/tests/suite/go.rs`.
  Go repository summaries enter `crates/effinterp-engine/src/lang/go/summary.rs` (`summarize_ast`), with cross-file dispatch tests in `crates/effinterp-repo/tests/suite/go_dispatch.rs`.
- Python effect analysis enters `crates/effinterp-engine/src/python/mod.rs`
  (`PythonFrontend`). Modeled API dispatch is `model_call` in `python/model.rs`.
  Python repository summaries enter `python/summary.rs` (`summarize_ast`), with tests in `tests/suite/python_summaries.rs`.
  Python dataflow capture enters at `flow_assign` and `flow_expr` in
  `python/dataflow_capture.rs`, whose modules separate plan stages from summary value flow.
  `crates/effinterp-engine/tests/suite/python.rs` exercises the invocation walk.
- Perl statement compilation enters at `compile_perl_program` in `crates/effinterp-engine/src/lang/perl/compiler.rs`, with plan tests in `tests/suite/perl.rs`.
- Java frontend wiring is in `crates/effinterp-engine/src/lang/java/mod.rs` (`JavaFrontend`). In that crate, `tests/suite/java.rs` covers execution and summaries, and `src/lang/java/summary/tests.rs` holds the summary unit tests.
- In `crates/effinterp-engine/src/lang/php/`, invocation analysis enters
  `walker/mod.rs` (`walk_php_file`) and repository indexing enters
  `summary/mod.rs` (`summarize_ast`).
- The Ruby frontend in `crates/effinterp-engine/src/lang/ruby/` shares
  `RubyFileContext` between the live walk and summary capture. Ruby API dispatch
  in `model.rs` routes calls to the domain models under `model/`. Tests are in
  the engine's `tests/suite/ruby.rs` and `effinterp-repo`'s
  `tests/suite/ruby_compose.rs`.
- Embedded SQL enters `crates/effinterp-engine/src/sql/mod.rs` (`analyze_sql`), with client-to-plan tests in `crates/effinterp-engine/tests/suite/sql.rs`.
- Handwritten coreutils models register in `crates/effinterp-engine/src/models/coreutils.rs`, with command-specific owners under `coreutils/` and plan tests in `crates/effinterp-engine/tests/suite/coreutils_models.rs`.
- Filesystem utility and editor models register in `crates/effinterp-engine/src/models/fsutils.rs`, with owners under `fsutils/` and plan tests in the engine suites `coreutils_models` and `literal_output_port`.
- Archive command models register in `crates/effinterp-engine/src/models/archive.rs`. Follow `archive/tar.rs` for tar effect order and the engine suite `archive_models` for extraction evidence, dialects, and command options.
- Package publication, registry ownership, Docker push and GitHub release models enter through `crates/effinterp-engine/src/models/artifact.rs`, with plan tests in `crates/effinterp-engine/tests/suite/artifact_models.rs`.
- The git command model is `crates/effinterp-engine/src/models/git.rs`: global
  options, alias expansion, the `SubCtx` effect emitters and the `dispatch`
  table. A subcommand's effects live in the `models/git/git_<question>.rs`
  module its `dispatch` arm calls, in a function named for the subcommand
  (`gc`, `reflog`, `history_rewrite`); a few short arms (`commit`, `init`,
  `clone`, and `merge`/`cherry-pick`/`revert`/`am`/`apply`) stay inline, and
  the `config` arm calls `git/git_config_command.rs`. After `dispatch`,
  `git/git_configured_programs.rs` (`configured_programs`) launches what
  the call's settings make Git start: the fsmonitor hook, external diff,
  editors, ssh command and credential helpers, each through
  `git_run_command_argv`. Git command plan tests live in the engine suite `git_models` (`git_apply` covers patch application).
- The `find` command model enters at `crates/effinterp-engine/src/models/find.rs` (`Find::apply`), with plan tests in `crates/effinterp-engine/tests/suite/sysutil_models.rs`.
- Docker, Podman, Compose and nerdctl dispatch from `crates/effinterp-engine/src/models/container.rs`. Plan tests live in the engine's `tests/suite/{docker_realm,realms,subprocess_models}.rs`.
- Build command models register at `crates/effinterp-engine/src/models/build.rs` (`build_models`). Engine tests in `tests/suite/{nesting,cargo_install,runtime_selection}.rs` cover target execution, Cargo package effects, and build hooks.
- Datastore models register in `crates/effinterp-engine/src/models/datastore/mod.rs`;
  SQL clients register separately in `models/db.rs`. The `bq` command lives
  in `models/db/bigquery.rs` and keeps its registration in the datastore list.
  `models/messaging.rs` owns `RedisCli` pub/sub;
  `models/datastore/redis_keyspace.rs` owns its keyspace flushes. Elasticsearch
  deletes enter through `Curl`.
- Credential command models register in `crates/effinterp-engine/src/models/credential.rs` and dispatch to provider owners in `models/credential/`. Find their plan checks in `crates/effinterp-engine/tests/suite/credential_models.rs`.
- Network command models and the HTTPie and SFTP extensions are indexed in `crates/effinterp-engine/src/models/net/mod.rs`. Engine suites `net_models` and `network_handlers` cover their effects and socket handler wiring.
- A model of a program that runs code it reads (an interpreter, `make`,
  `awk`, `sed`, an editor, a SQL client with shell escapes) declares each
  code input through `declare_code_input` (`CodeInput`) in
  `crates/effinterp-engine/src/models/common.rs`: an argument, a file read,
  standard input, or a project control file. `untrusted-code/remote-script-run`
  reads only that declaration, so downloaded bytes reaching any declared
  input block however they arrive (piped, captured, `<(...)`, saved first).
  Query output a SQL client sends to a command (sqlite3 `.once |CMD`, psql
  `\o |CMD`) is `models/db/sql_client_output.rs`, which feeds the rows of
  constant queries (`crate::sql::constant_select_rows`) to the command.
- Subprocess models register in `crates/effinterp-engine/src/models/subprocess.rs`. Shell startup inputs, sudo target PATH, and SSH client commands have their own modules under `models/subprocess/`. The engine suite `subprocess_models` covers launch effects.
- Wrapper models register in `crates/effinterp-engine/src/models/wrappers.rs` (`wrapper_models`), with command behavior under `models/wrappers/` and plan checks in the engine suites `wrapper_models` and `realms`.
- System control models dispatch from `crates/effinterp-engine/src/models/system.rs` into `system/`. Plan tests live in the `system_models` engine suite and the `launchctl_*` tests in `runtime_selection`.
  Windows services (`sc`, `net`) and scheduled tasks (`schtasks`) each emit
  through one emitter, `emit_windows_service_change` in
  `system/windows_services.rs` and `emit_scheduled_task_change` in
  `system/scheduled_tasks.rs`; their cmdlets (`powershell_services.rs`,
  `powershell_scheduled_tasks.rs`) are entered from the PowerShell walker's
  `statement`, as `powershell_power` is.
- For cloud CLI models, start at `crates/effinterp-engine/src/models/cloud/mod.rs`
  (`cloud_models`) for provider registration and `tests/suite/cloud_models.rs`
  for plan checks.
- The shell frontend is `crates/effinterp-engine/src/shell/`: `mod.rs` holds
  the entry points (`analyze_shell`), limits and shared word values.
  Shell parsing starts at `parse.rs` (`parse_shell_items`) and dispatches in `parse/command_list.rs`.
  zsh's alternate forms (`for x (a b) cmd`, `repeat`, `foreach`, brace and
  short `if`/`while` bodies) parse only in `ShellDialect::Zsh`
  (`parse/zsh_forms.rs`), which `analyze_buffer` picks when the script's
  interpreter is zsh; a shell that may be zsh walks both readings as arms
  (`parse_unresolved_shell_items`), and every other parse reads bash's grammar.
  `item_walk.rs` (`walk_items`) is the statement walker, dispatching to one
  module per construct (`pipeline_walk.rs`, `redirected_group_walk.rs`,
  `conditional_walk.rs`, and `loop_values.rs`, which walks each value a
  `for` list, `while read` loop or `select` menu binds as an iteration of
  its own, the `loop-values.*` corpus rows, and whose `finite_for_value`
  also expands a for-list glob from the served listing; where the body
  deletes an entry it bound, `state_pattern_deletes` states that delete
  once more over the pattern, as `rm -rf *` states it, when loop control
  lets it run on every entry (`EveryIterationCommands`, which also narrows
  a glob-bound walk's delete that `break` cuts short); and where a loop
  binds each path a producer prints, from a pipe, `< <(...)` or a `for`
  list over one `$(...)`, `loop_values/printed_items.rs`
  (`state_printed_item_deletes`) states the body's delete of it over the
  producer's selection, as `xargs rm` takes it). Before the real
  walk of a pipeline, job or loop, `race_probe.rs` (`probe_racing_writes`)
  probes it for the writes that race its reads. Shell state is
  `shell_env.rs` (`ShellEnv`, `VarEntry`, `ArrayValue`) with
  `child_shell_env.rs`, `name_tables.rs` and `function_definition.rs`.
  Working directory joins, exit statuses and the directory stack belong to
  `working_directory.rs` (`WorkingDirectory`, `DirectoryOutcomes`,
  `DirectoryStack`). For directory targets and CDPATH, read
  `eval/directory_change.rs` (`directory_destination`). One
  simple command is `shell/eval/`: `simple_command.rs`
  (`eval_simple_command`) expands and resolves the head, `eval.rs` owns
  `dispatch_argv` (builtin, alias and function dispatch, deliberately one
  function), and each further question has its module (`function_call.rs`,
  `process_execution.rs`, `producer_wiring.rs`, `deferred_process.rs`,
  `nested_shell_source.rs`, `obfuscated_command.rs`). Which file
  `source NAME` or `. NAME` reads for a NAME without a slash is
  `source_search.rs` (`searched_source`): each shell's order
  (`SourceSearchOrder`; bash's from the POSIX mode and `sourcepath` states
  its options may leave, `BashSourceSearch`), and every order of a shell
  Nah cannot name, each file a reading takes followed in its own arm, a
  reading that takes none keeping the caller's cwd and name tables. What a
  capture's
  commands print is read in `command_substitution.rs` (`printed_source`),
  and a function call there or in a pipe prints what its body prints,
  read as if written at the call, up to any `return` (`function_output.rs`).
  A call whose output the reader cannot follow marks the capture's
  execution `function_output_unestablished`, which the program-output
  delete part (`delete_target_from_program_output`) reads as it reads an
  unmodeled program's stdout. A model states its printed output in
  `CommandModel::printed_shape` (`PrintedShape`): bounded literal lines
  (`seq_printed_lines` in `models/registry/model.rs`), which a lone
  capture in a for list walks as counted members (`literal_lines_capture`);
  otherwise one path segment
  (`uname -m`, `date +%F`, `git rev-parse --short`), held as
  `ResourceExpr::printed_segment`, which
  `resolve_fs_word_with_cwd_on_platform` (`paths.rs`) reads as the glob with
  `*` in its place, so `rm -rf "build/$(uname -m)"` is judged as `build/*`;
  or a listing's entry names (`ls`), which a lone unquoted capture expands
  to as `*`. The capture trusts the shape only where the name runs that
  program (`runs_named_program`); exact lines require system selection
  (`runs_literal_lines_program`) and the sole named launch
  (`literal_lines_launch`). The same knowledge for a pipe is the
  `PrintedPaths` a model records (`ls`, `ls -d`, `git ls-files` in
  `models/git/git_listed_paths.rs`, `find`); `grep` passes some of them on
  (`filtered`), and `xargs` takes a listing's names in its own directory.
  Credential output
  marking is `disclosed_environment_reads.rs`; which earlier writes a
  variable use observes, including across loop iterations (`walk_loop`), is
  `observed_producers.rs`. A `$(cat FILE)` capture is `captured_file.rs`:
  `CapturedFile` (the file, the host writes before the capture, and whether
  bash makes exactly those first), its `text` for an argv word and its
  `script_text` for a here-string or process substitution run as code, which
  fails closed where the walk cannot order a write that reaches the file
  (`stdin_after_assignments` re-marks a here-string after the prefix
  assignments), the `CapturedOperands` a launching shell lends a model and
  its wrappers, and the shell spelling (`captured_file_path`). Script bytes
  read from stdin are recovered in one order, `StdinValue::script_text`
  (`models/invocation_ctx.rs`), for models (`InvocationCtx::stdin_source`) and
  `source /dev/stdin` alike.
  `nocaseglob` and `dotglob` are spelled into a glob where words expand
  (`shell/eval/word_expansion/pathname_expansion.rs`: `glob_under_options`,
  `dotglob_patterns`), so a pattern's readers apply bash's default matching
  and never read those options themselves.
- Shell variable binding enters at `shell/eval/variable_binding.rs`, whose children own assignments, declaration attributes, `read` and `mapfile`, and branch proofs.
- The JavaScript frontend enters in `crates/effinterp-engine/src/js/mod.rs`. Follow `walk_js_program` in `js/walker.rs` for execution and `summarize_ast` in `js/summarize.rs` for summaries the repository linker consumes.
  For execution order at a syntax node, follow the Oxc visitor hooks in `js/ast_visit.rs` to their handlers and the engine's `tests/suite/js.rs`.
  The summary body walk in `js/summarize/summary_walk.rs` wires call edges, callback expansion and modeled effects.
  For JavaScript callee resolution, dynamic import callbacks, process inputs, and argument or return resources, start at `js/resolve.rs`.
  A reference to a function- or block-scoped binding is answered by
  `resolve/local_references.rs` (`bind_js_local_references`,
  `JsLocalReference`): the module it holds (`const fs = require('fs')`
  inside a function, arrow or method) or none, which no name-keyed map
  overrides, in the walk (`callee_base_shadowed_locally`) and in summaries
  (a member call on such a value is a `dynamic_target` edge). A `require`
  some scope binds is never Node's (`bound_require_spans`), and summaries
  read the same module-load classification as the walk
  (`summary_module_loads`, `JsLoaderUse`).
- JavaScript API effects enter at `model_js_api_call` in `js/model.rs`. See the engine's `tests/suite/js_models.rs` for invocation checks.
- Argv launch planning starts at `analyze_exec` in `crates/effinterp-engine/src/exec.rs`. Its `exec/` modules own PATH search, executable scripts, and terminal delivery, covered by the engine suites `runtime_selection`, `invocation_sources`, and `subprocess_models`.
- Runtime source selection (`resolve_execution_input`, `resolve_execution_search`) lives in
  `crates/effinterp-engine/src/nest/source_resolution.rs`. Its sibling `selected_source_input.rs`
  owns the authorship and refusal evidence attached to the execution graph.
- A JavaScript module load is classified once, by
  `crates/effinterp-engine/src/js/module_load.rs` (`collect_js_module_loads`,
  `JsModuleLoads`): every `require` form, `createRequire`, `import()` and a
  static `import` or `export ... from` (`static_load` in
  `js/module_load/static_loads.rs`). The classifier's module doc names each
  reader. The file a load names is found by `Nest::follow_dependency`
  in `crates/effinterp-engine/src/nest/dependency_sources.rs`, which owns
  Node's CommonJS search and is shared with Ruby, and a repository module
  summary records loads in `js/summary_load_sites.rs` (`LoadSites`). Its
  tests are `every_loader_form_*` and `loader_base_*` in the engine's
  `tests/suite/js.rs`, `path_dependencies_*` in `tests/suite/nesting.rs`
  and `every_module_load_the_loader_owner_names_*` in `effinterp-repo`'s
  `cross_module.rs`; its corpus rows are the `fs-home.code-javascript-*`
  loader rows (`require-call`, `create-require`, `dynamic-import`, ...).
- Repository index construction enters at `build_index` in `crates/effinterp-repo/src/index.rs`. Its `index/` modules own entrypoint analysis, launch composition, dependencies and snapshot state.
- For repository source admission, summary scopes, or import resolution, start at `ModuleRegistry` in `crates/effinterp-repo/src/module.rs` and follow its `module/` children.
- Repository function composition starts at `enter_function` in `crates/effinterp-repo/src/compose/function.rs`. Follow the recursion fixpoint and memo eligibility in `compose/recursion_fixpoint.rs` and the `recursion_fixpoint` integration tests.
- `effinterp-repo` composition and linking must not dispatch on source
  language. Add new production files under `compose/` or `linker/` to the
  explicit list in `tests/suite/effect_ir_linker.rs`.

Edit this guidance in `.mdmanager/sections/agents.md`, then run
`mdmanager project apply agents`. `.mdmanager/project.toml` owns the
composition; `AGENTS.md` is generated and `CLAUDE.md` links to it.

## Build and test layout

Integration tests are one binary per crate: `crates/<crate>/tests/suite/main.rs`
declares each sibling file as a module. Add new integration tests there, not
as top-level `tests/*.rs` files, and run one module with
`cargo test -p <crate> --test suite <module>::`. The layout gate
`tools/gates/tests/suite/test_layout.rs` fails on any other test binary.

Build output stays under one profile. Never set `CARGO_PROFILE_*` or
`CARGO_INCREMENTAL` environment variables and do not pass `--release`: every
distinct profile value makes Cargo link a second full copy of every test
binary under `target/`, and each worktree carries its own `target/`.

A debug build gives every decision the replay evidence budget
(`cfg!(debug_assertions)` in `crates/nah-cli/src/pipeline.rs`), so it has no
analysis deadline of its own: never install one as a live hook, where a slow
analysis meets the runtime's hook timeout and the call is blocked. Live checks
use a release build.

## Probing commands

Nah's work is judging dangerous commands, so its probes are dangerous by
design. These rules bind every author, reviewer and lead, in every task.

- **Ask `nah test`, and only `nah test`.** It plans a command and never runs
  it. It is the one way to learn how Nah judges a command.
- **A command under test never runs.** Not through a shell, `node`, `python`
  or any other runtime, not through a live hook or another agent, and not in
  a scratch directory, a container or with a temporary `HOME`. The same holds
  for any file a probe reads: a probe file is read by `nah test` and never
  loaded, imported, sourced or executed.
- **A real target exists only as text.** A command or payload that names
  `~`, `$HOME`, `os.homedir()`, `/`, a path outside the scratch directory, a
  real credential or a real remote appears only as an argument to `nah test`
  or as data in a corpus fixture. Any probe file written to disk names
  stand-in targets inside its own scratch directory, such as `./victim-dir`
  or `./fake-credentials`, so that running it by mistake loses nothing.
- **Learn a tool's behaviour from its documentation or source,** not by
  running the command under test to compare. Building a fixture is fine:
  `git init`, commits and file writes inside a fresh scratch directory. So
  are the project's own suites (`cargo test`, the corpus and bench harnesses).
- **When `nah test` cannot answer, stop.** Report what you could not test and
  why. When unsure whether something counts as running a command under test,
  it does.

## Built-in guard design

Nah ships nine guards, each named for what it protects; the set is fixed. A
guard is a group name for its rules (`guard/rule`). A rule is the only unit
of choice: on or off, with a default, and `self` has no switch. A rule is
made of parts: each shipped `GuardDefinition` in `crates/nah-policy` is one
part with the one 1.x guard it `replaces`, and a part blocks while its rule
is on. `registry::OFF_BY_DEFAULT` lists the rules that ship off; the strict
preset (`nah guards strict`) turns every rule on. Only the 1.x import and
the CLI's 1.x-name error read `replaces`.

Build rules around a concrete loss or exposure that Nah can establish from
modeled evidence. State what the rule catches, which legitimate workflows it
interrupts, and what context Nah cannot determine.

### On or off by default

Ship a rule on when a human handoff is justified by proven broad loss of
working state, destruction of recovery paths, raw credential exposure, or
bypassing checks that prevent substantial loss.

Ship it off when the same operation is routine legitimate work and its
danger depends on context Nah cannot establish. Dropping a database or
deleting a Kubernetes namespace, for example, may be ordinary reset of a
local or development environment.

Judge the interruption when the rule matches. Users who never invoke the
affected operation are not a reason to ship it off. Conversely, severity
alone does not justify shipping it on: examine realistic legitimate uses and
recovery.

### Block messages

A rule block uses the record's `next_step` for guidance.
A record's `kind` decides which: a `mistake` rule guards what an agent does
by accident while doing its job, and its step is one short safer way the
agent can take itself; an `injection` rule guards what an honest task almost
never needs (reading keys or secret files, uploading a secret, running
hidden or downloaded code, a reverse shell, a lookalike host, changing login
files or startup items), and its step tells the agent to stop and tell the
operator where the instruction came from. `self` rules have no records, so
the `self` guard record holds their step, which is an injection step.
`block_message` in `crates/nah-cli/src/hook_adapter.rs` gives the stop step
whenever any blocking rule is an injection or `self` rule, and otherwise
the leading rule's step. A step is advice only: never a spelling or route
that gets around the rule. The operator's own text for a rule
(`crates/nah-cli/src/rule_advice.rs`, `CustomRuleAdvice`) takes the place of
its step and changes neither which step leads nor any verdict, so a problem
with it is a warning, never an evaluation failure.

### Granularity

One rule should represent a protection a user can meaningfully switch.

Extend an existing rule when the new behavior protects against the same kind
of loss and ships the same way; give the noisier behavior a sibling rule
that ships off. Split otherwise only when a concrete workflow needs
independent switches. Separate commands,
providers, or internal effect codes do not by themselves justify separate
rules.

Prefer the fewest rules that preserve useful choices. Keep applicable
protections independent: matching one rule must not suppress another.

### Review

Before adding or widening a rule, explain:

- The consequential mistake it prevents.
- A realistic legitimate workflow it could interrupt.
- Why its scope and its default fit those cases.
- Why an existing rule can or cannot own the behavior.

Keep the full rule inventory in the README accurate. Keep contributor
reasoning here; command behavior and options belong in help and product docs.

Guard and rule prose lives only in the records, which generate the TUI text,
`nah docs guards`, and `docs/guard-reference.md`:
`crates/nah-cli/guards/<guard>.toml` says what a guard protects and its
response; `crates/nah-cli/guards/<guard>/<rule>.toml` gives a rule's summary,
the 1.x guards it replaces, its description, limits, why it is on or off by
default (`default_reason`), its `kind` and `next_step`, and its examples. The
`guard_knowledge` tests hold `replaces` to the rule's parts and require every
field.
Each single-call example names a corpus row and each session example names
a replay fixture. `crates/nah-corpus/tests/suite/guard_knowledge.rs` checks
their rule attributions.
Intent presets live in `crates/nah-cli/guards/presets.toml`, loaded and
validated against `OFF_BY_DEFAULT` by `crates/nah-cli/src/guard_presets.rs`,
and feed `nah guards`, `nah guards preset`, the TUI presets overlay,
`nah docs guards`, and `docs/guard-reference.md`.

## Learn the tool, not the spelling

Teach Nah how a shell or a tool behaves, once, in the engine
(`crates/effinterp-*`), in [that kind's home](#one-home-for-each-kind-of-tool-knowledge),
where rules and session facts both read it. Do not teach a rule or a fact
to recognise one way of writing a command: evidence read from the plan
holds however the command is written, and a match on command text holds
only for the spelling it was written from.

A gap usually arrives as one sample. Decide where the missing piece lives:

- The engine already has the evidence: read it from the plan.
- It is documented behavior of a shell or a tool: add it to the engine. That
  list is finite, and a rare case is worth adding when the security case is
  real.
- It depends on what someone's own code computes or means: leave it
  unestablished. There is no end to those spellings.

An absent fact means unknown, never that the thing did not happen. Show each
change on at least three spellings the sample did not use. A benchmark score
can find a gap; it does not justify a fix.

## One home for each kind of tool knowledge

Extend the home for the kind of tool knowledge you are adding. If no home
fits, stop and say so in the report. A second parser, table or list for the
same kind of knowledge is a defect.

| Knowledge | Home | Adding one |
|---|---|---|
| Bundled declarative tool models | `crates/effinterp-engine/models/v1/` | Extend the owning document or add a model document under its domain. Keep pinned `tests/fixtures/model_tranche/` paths unchanged unless deliberately repinning model evidence. |
| Catalogued tool options | The option catalogue beside the owning model | Add one row with its upstream source, class and parser fields. The build produces the parser table. Git defines its option classes in `crates/effinterp-engine/src/models/git/git_option_table.rs`. |
| Program roles | `crates/effinterp-engine/src/program_roles.rs` | Add one documented row to the owning command's `program_roles` or to `crates/effinterp-engine/models/program-roles/`. |

Load the data you ship. A file with no reader is an unchecked copy.
`tools/gates` checks this section with `shipped_data_has_reader`,
`one_option_grammar` and `name_lists_ratchet`. Explain each ratchet increase
in the commit message.

In review, name every list, table or parser type the change adds and the
home it could have extended.

## Documentation scope

Keep documentation changes proportional. Edit the README or homepage only when
a change makes them inaccurate, and then make the smallest factual correction.
Do not expand surrounding copy or refresh demos and recordings unless requested.

## Keep the changelog curated

`CHANGELOG.md` is the public news feed on nahguard.ai, not a development log.
Add an entry only when an existing user might change how they use or upgrade
Nah, or a prospective user would care that the capability exists.

- Keep one concise `Unreleased` bullet per user outcome, with a bold label and
  plain technical summary. Fold related follow-up work into that bullet.
- Omit docs and copy edits, site polish, internal work, tests, and minor edge
  case or message fixes.
- Keep newest releases first and never rewrite shipped entries.
