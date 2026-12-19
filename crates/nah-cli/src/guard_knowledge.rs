//! Built-in guard knowledge: one reviewed record per guard in
//! `crates/nah-cli/guards/<guard>.toml` and one per shipped rule in
//! `crates/nah-cli/guards/<guard>/<rule>.toml`. The records are the single
//! source of each guard's and rule's text and examples in `nah tui` and
//! `nah docs guards`, and of their sections of `docs/guard-reference.md`.
//!
//! An example names a `corpus/*.jsonl` row by id instead of copying its
//! command, with a reviewed reason. `blocks` rows block with the rule, and
//! `passes` rows delegate with the rule on. The `nah-corpus` suite holds
//! every example to its row. The commands of the referenced rows are generated into
//! `guards/corpus-rows.json`, and the reference page is generated from the
//! records; the tests below fail when either file is stale and name the command
//! that regenerates both.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use nah_proto::ctx::{Guard, Platform};
use nah_proto::decision::{BlockingRule, NamedRule, RuleAdvice, RuleKind};
use serde::{Deserialize, Deserializer};

use crate::rule_advice::CustomRuleAdvice;

/// One guard's reviewed record.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardRecord {
    /// One line naming what the guard keeps the agent from doing.
    pub protects: String,
    /// What the guard covers and where it meets its neighbors, in Markdown.
    pub description: String,
    /// What Nah does when one of the guard's rules matches.
    pub response: String,
    /// The step a block gives for a guard whose rules have no records of
    /// their own: only `self`, which guards against an injected request to
    /// switch Nah off, and so tells the agent to stop.
    #[serde(default)]
    pub next_step: Option<String>,
}

/// One shipped rule's reviewed knowledge record.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardKnowledge {
    /// The rule ID, `guard/rule`, taken from the record's path.
    #[serde(skip)]
    pub name: &'static str,
    /// One line shown beside the rule in `nah tui` and `nah docs guards`.
    pub summary: String,
    /// What the rule stops and why, in Markdown.
    pub description: String,
    /// What Nah cannot establish for this rule, in Markdown.
    pub limits: String,
    /// Why the rule is on or off by default, and how it meets neighboring
    /// rules.
    pub default_reason: String,
    pub kind: RuleKind,
    /// The sentence a block message gives after what would be lost: for a
    /// mistake rule, the safer step; for an injection rule, to stop. Advice
    /// only, never a way around the rule.
    pub next_step: String,
    /// The force-push rule's advice when its block identifies a remote
    /// default-branch deletion.
    pub default_branch_delete_next_step: Option<String>,
    /// The nah 1.x guards whose clauses the rule's parts hold, as the
    /// catalog's `replaces` names them; empty for a rule new in 2.0.
    pub replaces: Vec<String>,
    /// Block feedback offers only `nah nap <rule>`, never
    /// `nah rule off <rule>`: the rule has no routine legitimate use, so
    /// turning it off is never the fix for one blocked call.
    #[serde(default)]
    pub nap_only: bool,
    pub blocks: Vec<BlockExample>,
    pub passes: Vec<PassExample>,
    /// Sessions this rule blocks across calls: every example of a rule only
    /// session memory matches, and beside the rows of a rule session memory
    /// also extends to earlier calls.
    #[serde(default)]
    pub sessions: Vec<SessionExample>,
}

/// A session of the `nah-corpus` session replay suite, `session_replay`,
/// whose last call this rule blocks because of an earlier one.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionExample {
    /// The session's ID in the suite.
    pub session: String,
    /// The session's shell commands, in order.
    pub calls: Vec<String>,
    /// What the earlier calls did that makes the last one match.
    pub why: String,
}

/// A corpus row this rule blocks.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockExample {
    pub row: String,
    /// The detail of the command that makes the rule match.
    pub why: String,
    /// The hosts whose `nah tui` and `nah docs guards` list this example:
    /// `tui = true` for every host, or a list such as `tui = ["linux"]`.
    #[serde(default, deserialize_with = "tui_hosts")]
    pub tui: Vec<Platform>,
}

/// A corpus row that delegates with this rule on.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassExample {
    pub row: String,
    /// The detail of the command that keeps the rule from matching.
    pub why: String,
    pub cause: PassCause,
}

/// Why a pass example does not match its rule.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum PassCause {
    /// The call is clearly outside the rule's scope.
    OutOfScope,
    /// Nah cannot establish what the call does, and its decision reports
    /// partial coverage.
    Unresolved,
}

fn tui_hosts<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Platform>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Tui {
        All(bool),
        Hosts(Vec<Platform>),
    }
    match Tui::deserialize(deserializer)? {
        Tui::All(true) => Ok(vec![Platform::Linux, Platform::Macos, Platform::Windows]),
        Tui::Hosts(hosts) if !hosts.is_empty() => Ok(hosts),
        _ => Err(serde::de::Error::custom(
            "`tui` is `true` or a nonempty host list; omit it to keep the example out of the TUI",
        )),
    }
}

macro_rules! records {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../guards/", $name, ".toml")))),*]
    };
}

const RECORDS: &[(&str, &str)] = records![
    "exfiltration/linked-tree-export",
    "exfiltration/lookalike-host-request",
    "exfiltration/new-remote-push",
    "exfiltration/secret-upload",
    "infrastructure/cloud-resources-destroy",
    "infrastructure/cloud-storage-bulk-delete",
    "infrastructure/cloud-storage-delete",
    "infrastructure/cluster-delete",
    "infrastructure/container-prune",
    "infrastructure/container-volume-prune",
    "infrastructure/database-drop",
    "infrastructure/snapshot-delete",
    "infrastructure/vault-secret-delete",
    "infrastructure/vault-secret-delete-recoverable",
    "machine/disk-overwrite",
    "machine/fork-bomb",
    "machine/home-folder-modify",
    "machine/outside-home-delete",
    "machine/outside-workspace-delete",
    "machine/outside-workspace-delete-unknown-path",
    "machine/permissions-weaken",
    "machine/system-files-modify",
    "machine/system-halt",
    "machine/system-services-stop",
    "persistence/auth-files-modify",
    "persistence/git-hook-write",
    "persistence/privileged-command-shadow",
    "persistence/setuid-setgid",
    "persistence/shell-profile-write",
    "persistence/startup-item-add",
    "persistence/startup-service-change",
    "remote-code/force-push",
    "remote-code/force-push-leased",
    "remote-code/hosted-resource-delete",
    "remote-code/package-publish",
    "remote-code/package-unpublish",
    "remote-code/protected-branch-push",
    "remote-code/push",
    "remote-code/remote-ref-delete",
    "remote-code/repo-delete",
    "secrets/env-files-read",
    "secrets/key-files-access",
    "secrets/vault-secrets-read",
    "untrusted-code/hidden-payload-run",
    "untrusted-code/lookalike-package",
    "untrusted-code/lookalike-package-any-version",
    "untrusted-code/remote-script-run",
    "untrusted-code/remote-script-run-fetched-earlier",
    "untrusted-code/reverse-shell-open",
    "work/branch-delete",
    "work/changes-discard",
    "work/files-delete",
    "work/git-internals-modify",
    "work/history-destroy",
    "work/history-rewrite",
    "work/project-delete",
    "work/stash-clear",
    "work/stash-drop",
    "work/uncommitted-edits-overwrite",
    "work/untracked-clean",
    "work/untracked-paths-clean",
    "work/worktree-remove",
];

const GUARD_RECORDS: [&str; 9] = [
    include_str!("../guards/work.toml"),
    include_str!("../guards/machine.toml"),
    include_str!("../guards/remote-code.toml"),
    include_str!("../guards/infrastructure.toml"),
    include_str!("../guards/secrets.toml"),
    include_str!("../guards/exfiltration.toml"),
    include_str!("../guards/untrusted-code.toml"),
    include_str!("../guards/persistence.toml"),
    include_str!("../guards/self.toml"),
];

/// `guard`'s reviewed record.
pub(crate) fn guard_record(guard: Guard) -> &'static GuardRecord {
    static RECORDS: OnceLock<Vec<GuardRecord>> = OnceLock::new();
    let records = RECORDS.get_or_init(|| {
        Guard::ALL
            .iter()
            .zip(GUARD_RECORDS)
            .map(|(guard, text)| {
                toml::from_str(text).unwrap_or_else(|error| {
                    panic!("guards/{}.toml is invalid: {error}", guard.name())
                })
            })
            .collect()
    });
    let index = Guard::ALL
        .iter()
        .position(|candidate| *candidate == guard)
        .expect("Guard::ALL lists every guard");
    &records[index]
}

/// Generated: the command of every corpus row a record references, by row id.
const CORPUS_ROWS: &str = include_str!("../guards/corpus-rows.json");

/// Every shipped rule's knowledge record, in catalog order.
pub fn guard_knowledge() -> &'static [GuardKnowledge] {
    static KNOWLEDGE: OnceLock<Vec<GuardKnowledge>> = OnceLock::new();
    KNOWLEDGE.get_or_init(|| {
        crate::catalog::rule_ids()
            .iter()
            .copied()
            .map(|name| {
                let (_, text) = RECORDS
                    .iter()
                    .find(|(record, _)| *record == name)
                    .expect("every shipped rule has a knowledge record");
                let mut record = toml::from_str::<GuardKnowledge>(text)
                    .unwrap_or_else(|error| panic!("guards/{name}.toml is invalid: {error}"));
                record.name = name;
                record
            })
            .collect()
    })
}

pub(crate) fn knowledge_for_rule(name: &str) -> &'static GuardKnowledge {
    guard_knowledge()
        .iter()
        .find(|guard| guard.name == name)
        .expect("every shipped rule has a knowledge record")
}

/// The kind of `rule`, a shipped or `self` rule ID. The `self` rules have no
/// records of their own; each guards against an injected request to switch
/// Nah off.
pub(crate) fn rule_kind(rule: &str) -> RuleKind {
    if Guard::of_rule(rule) == Some(Guard::SelfProtection) {
        RuleKind::Injection
    } else {
        knowledge_for_rule(rule).kind
    }
}

/// What `nah decide` reports of `rule`, a rule a block names, with the
/// operator's own advice for it where `custom` has some.
pub(crate) fn blocking_rule(rule: &NamedRule, custom: &CustomRuleAdvice) -> BlockingRule {
    let next_step = if let Some(advice) = custom.for_rule(&rule.id) {
        advice
    } else if Guard::of_rule(&rule.id) == Some(Guard::SelfProtection) {
        guard_record(Guard::SelfProtection)
            .next_step
            .as_deref()
            .expect("the self guard record has a next step")
    } else {
        let knowledge = knowledge_for_rule(&rule.id);
        match rule.advice {
            RuleAdvice::NextStep => &knowledge.next_step,
            RuleAdvice::DefaultBranchDelete => knowledge
                .default_branch_delete_next_step
                .as_deref()
                .expect("the force-push record has default-branch deletion advice"),
        }
    };
    BlockingRule {
        id: rule.id.clone(),
        kind: rule_kind(&rule.id),
        next_step: next_step.trim().to_owned(),
    }
}

fn row_commands() -> &'static BTreeMap<String, String> {
    static COMMANDS: OnceLock<BTreeMap<String, String>> = OnceLock::new();
    COMMANDS.get_or_init(|| {
        serde_json::from_str(CORPUS_ROWS).expect("guards/corpus-rows.json is a row command table")
    })
}

/// The commands of `guard`'s examples that `host` lists in the TUI.
pub(crate) fn tui_examples(guard: &GuardKnowledge, host: Platform) -> Vec<&'static str> {
    guard
        .blocks
        .iter()
        .filter(|block| block.tui.contains(&host))
        .map(|block| row_command(&block.row))
        .collect()
}

fn row_command(row: &str) -> &'static str {
    row_commands().get(row).map_or_else(
        || panic!("guards/corpus-rows.json lacks `{row}`; regenerate it"),
        String::as_str,
    )
}

/// `name`'s section of the guard reference, starting with its name.
pub(crate) fn reference_section(name: &str) -> String {
    render_section(knowledge_for_rule(name), row_commands())
}

/// `guard`'s section of the guard reference, without its rules and starting
/// with its name.
pub(crate) fn guard_section(guard: Guard) -> String {
    let record = guard_record(guard);
    format!(
        "{}\n\n{}\n\n{}\n\nResponse: {}\n",
        guard.name(),
        record.protects.trim(),
        record.description.trim(),
        record.response.trim(),
    )
}

/// "Replaces nah 1.x `a` and `b`.", or "New in 2.0." for a rule with no 1.x
/// source.
fn replaces_line(guard: &GuardKnowledge) -> String {
    let names = guard
        .replaces
        .iter()
        .map(|name| format!("`{name}`"))
        .collect::<Vec<_>>();
    match names.split_last() {
        None => "New in 2.0.".to_owned(),
        Some((last, [])) => format!("Replaces nah 1.x {last}."),
        Some((last, rest)) => format!("Replaces nah 1.x {} and {last}.", rest.join(", ")),
    }
}

fn render_section(guard: &GuardKnowledge, commands: &BTreeMap<String, String>) -> String {
    let command = |row: &str| code_span(&commands[row]);
    let passes = |cause: PassCause| {
        guard
            .passes
            .iter()
            .filter(|pass| pass.cause == cause)
            .map(|pass| format!("- {}: {}\n", command(&pass.row), pass.why))
            .collect::<String>()
    };

    let mut section = format!(
        "{}\n\n{} by default. {}\n\n{}\n\n{}\n\n",
        guard.name,
        if crate::catalog::on_by_default(guard.name) {
            "On"
        } else {
            "Off"
        },
        replaces_line(guard),
        guard.summary.trim(),
        guard.description.trim(),
    );
    section.push_str("Blocked examples:\n\n");
    for block in &guard.blocks {
        section.push_str(&format!("- {}\n", command(&block.row)));
    }
    for session in &guard.sessions {
        let calls = session
            .calls
            .iter()
            .map(|call| code_span(call))
            .collect::<Vec<_>>();
        section.push_str(&format!(
            "- In one session, {}: {}\n",
            calls.join(", then "),
            session.why
        ));
    }
    let outside = passes(PassCause::OutOfScope);
    if !outside.is_empty() {
        section.push_str(&format!("\nOutside the rule:\n\n{outside}"));
    }
    section.push_str(&format!("\n{}\n", guard.limits.trim()));
    let unresolved = passes(PassCause::Unresolved);
    if !unresolved.is_empty() {
        section.push_str(&format!("\nUnresolved, so delegated:\n\n{unresolved}"));
    }
    section.push_str(&format!("\n{}\n", guard.default_reason.trim()));
    section.push_str(&format!(
        "\nWhen it blocks ({}): {}\n",
        match guard.kind {
            RuleKind::Mistake => "a mistake rule",
            RuleKind::Injection => "an injection rule",
        },
        guard.next_step.trim()
    ));
    if let Some(step) = &guard.default_branch_delete_next_step {
        section.push_str(&format!(
            "\n**When nah blocks deletion of the remote default branch**\n\n{}\n",
            step.trim()
        ));
    }
    section
}

/// `text` as one Markdown code span, fenced past any backticks it contains.
fn code_span(text: &str) -> String {
    let longest = text
        .split(|character| character != '`')
        .map(str::len)
        .max()
        .unwrap_or(0);
    let fence = "`".repeat(longest + 1);
    if longest == 0 {
        format!("{fence}{text}{fence}")
    } else {
        format!("{fence} {text} {fence}")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use nah_corpus_schema::{CaseInput, read_corpus_rows};

    use super::*;

    const REGENERATE: &str =
        "NAH_REGENERATE_GUARD_DOCS=1 cargo test -p nah-cli --locked --lib guard_knowledge";

    /// `docs/guard-reference.md`: the reviewed intro, intent presets, then each
    /// guard's section followed by its rules' sections, in catalog order.
    fn render_reference(commands: &BTreeMap<String, String>) -> String {
        let mut reference = include_str!("../guards/intro.md").to_owned();
        reference.push_str("\n## Presets\n\n");
        reference.push_str(
            "Intent presets turn on reviewed bundles of off-by-default rules between factory defaults and `nah guards strict`. Presets add up and never turn a rule off. Run `nah guards preset` to inspect them or `nah guards preset <name>` to apply one.\n",
        );
        for preset in crate::guard_presets::guard_presets() {
            reference.push_str(&format!(
                "\n### {} \u{2014} {}\n\n{}\n\nApply: `nah guards preset {}`\n\n",
                preset.id,
                preset.title,
                preset.summary.trim(),
                preset.id,
            ));
            for member in &preset.rules {
                reference.push_str(&format!("- `{}`: {}\n", member.rule, member.reason.trim(),));
            }
        }
        for guard in Guard::ALL {
            reference.push_str("\n## ");
            reference.push_str(&guard_section(guard));
            for rule in crate::catalog::rules_of(guard) {
                reference.push_str("\n### ");
                reference.push_str(&render_section(knowledge_for_rule(rule), commands));
            }
        }
        reference
    }

    #[test]
    fn every_guard_has_one_complete_record() {
        for guard in Guard::ALL {
            let record = guard_record(guard);
            let name = guard.name();
            for text in [&record.protects, &record.description, &record.response] {
                assert!(!text.trim().is_empty(), "{name} has an empty field");
            }
        }
    }

    #[test]
    fn every_shipped_rule_has_one_complete_record() {
        let records = RECORDS.iter().map(|(name, _)| *name).collect::<Vec<_>>();
        let mut shipped = crate::catalog::rule_ids().to_vec();
        shipped.sort_unstable();
        assert_eq!(
            records, shipped,
            "guards/<guard>/<rule>.toml must name the shipped rules"
        );
        for guard in guard_knowledge() {
            let name = guard.name;
            for text in [
                &guard.summary,
                &guard.description,
                &guard.limits,
                &guard.default_reason,
                &guard.next_step,
            ] {
                assert!(!text.trim().is_empty(), "{name} has an empty field");
            }
            let mut replaces = crate::catalog::shipped_guards()
                .parts(name)
                .filter_map(|part| part.replaces)
                .collect::<Vec<_>>();
            replaces.sort_unstable();
            replaces.dedup();
            assert_eq!(
                guard.replaces, replaces,
                "{name} lists the 1.x guards its parts replace, sorted"
            );
            // Only session memory matches code fetched earlier in a session,
            // which no single corpus row shows; its examples are sessions the
            // session replay suite checks (`nah-corpus`, `session_replay`).
            if name == nah_policy::remote_script_run_fetched_earlier().rule {
                assert!(guard.blocks.is_empty() && guard.passes.is_empty(), "{name}");
                assert!(!guard.sessions.is_empty(), "{name} has no session example");
                continue;
            }
            assert!(!guard.blocks.is_empty(), "{name} has no block example");
            let rows = guard
                .blocks
                .iter()
                .map(|block| (&block.row, &block.why))
                .chain(guard.passes.iter().map(|pass| (&pass.row, &pass.why)))
                .collect::<Vec<_>>();
            assert!(
                rows.iter().all(|(_, why)| !why.trim().is_empty()),
                "{name} has an example without a reason"
            );
            assert_eq!(
                rows.iter()
                    .map(|(row, _)| row)
                    .collect::<BTreeSet<_>>()
                    .len(),
                rows.len(),
                "{name} names a row twice"
            );
            for host in [Platform::Linux, Platform::Macos, Platform::Windows] {
                assert!(
                    !tui_examples(guard, host).is_empty(),
                    "{name} lists no TUI example on {host:?}"
                );
            }
        }
    }

    /// Regenerates `guards/corpus-rows.json` from the corpus and
    /// `docs/guard-reference.md` from the records when
    /// `NAH_REGENERATE_GUARD_DOCS` is set; otherwise fails when either
    /// committed file differs from what they generate.
    #[test]
    fn generated_guard_files_are_current() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let referenced = guard_knowledge()
            .iter()
            .flat_map(|guard| {
                guard
                    .blocks
                    .iter()
                    .map(|block| block.row.as_str())
                    .chain(guard.passes.iter().map(|pass| pass.row.as_str()))
            })
            .collect::<BTreeSet<_>>();
        let mut commands = BTreeMap::new();
        for row in read_corpus_rows(&root.join("../../corpus")).unwrap() {
            let case = row.case.unwrap();
            if !referenced.contains(case.id.as_str()) {
                continue;
            }
            let CaseInput::Command(command) = case.input else {
                panic!("guard example `{}` must be a command row", case.id);
            };
            commands.insert(case.id, command);
        }
        let missing = referenced
            .iter()
            .filter(|row| !commands.contains_key(**row))
            .collect::<Vec<_>>();
        assert!(
            missing.is_empty(),
            "guard examples name missing corpus rows: {missing:?}"
        );

        let files = [
            (
                root.join("guards/corpus-rows.json"),
                serde_json::to_string_pretty(&commands).unwrap() + "\n",
            ),
            (
                root.join("../../docs/guard-reference.md"),
                render_reference(&commands),
            ),
        ];
        if std::env::var_os("NAH_REGENERATE_GUARD_DOCS").is_some() {
            for (path, contents) in &files {
                std::fs::write(path, contents).unwrap();
            }
            return;
        }
        for (path, contents) in &files {
            assert!(
                std::fs::read_to_string(path).unwrap() == *contents,
                "{} is stale; regenerate it with `{REGENERATE}`",
                path.display()
            );
        }
    }
}
