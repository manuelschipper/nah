use std::collections::BTreeSet;

use nah_proto::effinterp_proto;
use serde_json::{Value, json};

use crate::pipeline::DecisionResult;
use crate::session_memory;

use super::unobserved::UnobservedQuestion;

/// One call's facts as the export states them, from its decision with
/// session memory applied (`applied`), the rules whose parts matched before
/// it, what the state could not answer, and which of that choosing the
/// call's shell asked (`shell`).
pub(crate) fn export_call_facts(
    result: &DecisionResult,
    matched_rules: &[&str],
    applied: &session_memory::Applied,
    unobserved: Vec<UnobservedQuestion>,
    shell: &BTreeSet<UnobservedQuestion>,
) -> Value {
    let (mut call_facts, ledger) = applied.export();
    let analysis = result.effinterp();
    if applied.facts.is_some()
        && let Some(analysis) = analysis
    {
        let plan = analysis.plan();
        let all_effects: Vec<&effinterp_proto::Effect> = result
            .effinterp_analyses()
            .flat_map(|analysis| analysis.plan().effects.iter())
            .collect();
        for collection in ["touches", "selections"] {
            for entry in call_facts[collection]
                .as_array_mut()
                .expect("effect references serialize as an array")
            {
                let index = entry["effect"]
                    .as_u64()
                    .expect("effect index serializes as an integer")
                    as usize;
                if let Some(effect) = all_effects.get(index) {
                    entry["effect_id"] = json!(effect.id);
                }
            }
        }
        session_memory::CallFacts::export_content_sources(plan, &mut call_facts);
        session_memory::CallFacts::export_shell_diagnostics(plan, &mut call_facts);
    }
    let rested_on = rested_on(result, applied, &unobserved, shell);
    json!({
        "decision": result.core(),
        "matched_rules": matched_rules,
        "session_rule": applied.rule,
        "failures": result.failures().iter().map(|failure| json!({
            "source": failure.source(),
            "component": failure.component(),
            "code": failure.code(),
        })).collect::<Vec<_>>(),
        "plan": analysis.map(|analysis| analysis.plan()),
        "annotations": analysis.map_or(&[][..], |analysis| analysis.annotations()),
        "call_facts": call_facts,
        "ledger": ledger,
        "unobserved": unobserved,
        "rested_on": rested_on,
    })
}

/// Which of the call's unobserved questions its verdict rested on, by
/// position in `unobserved`: those the step that reached the verdict
/// followed (`unobserved`), whether that is all of them (`complete`), and
/// so whether the verdict is open to change had they been answered
/// (`open`: `true`, `false`, or `"unknown"` where the step cannot say).
///
/// A shell command is planned in the shell choosing it asked about; a plan
/// of anything else never reads that choice. A session rule's block names
/// the rest (`session_memory::Basis`); a
/// decision the guards reached says what it rested on only when it
/// delegated because the plan could not read a source the state left out.
/// When session memory adds an injection attribution to a block, its basis
/// records what that attribution rested on.
fn rested_on(
    result: &DecisionResult,
    applied: &session_memory::Applied,
    unobserved: &[UnobservedQuestion],
    shell: &BTreeSet<UnobservedQuestion>,
) -> Value {
    let positions = |test: &dyn Fn(&UnobservedQuestion) -> bool| -> BTreeSet<usize> {
        unobserved
            .iter()
            .enumerate()
            .filter(|(_, entry)| test(entry))
            .map(|(position, _)| position)
            .collect()
    };
    let choosing = positions(&|entry| shell.contains(entry));
    // `None` without a plan, which cannot say what it read.
    let in_shell = result.effinterp().map(|analysis| {
        matches!(
            analysis.plan().subject,
            effinterp_proto::Subject::Shell { .. }
        )
    });
    let (mut used, unread_choice) = match in_shell {
        Some(true) => (choosing, BTreeSet::new()),
        Some(false) => (BTreeSet::new(), choosing),
        None => Default::default(),
    };
    let complete = match (applied.rule, &applied.rested_on) {
        (Some(_), Some(basis)) => {
            used.extend(positions(&|entry| {
                basis.iter().any(|basis| answers(entry, basis))
            }));
            true
        }
        (Some(_), None) => false,
        (None, _) if result.core().verdict() == nah_proto::decision::Verdict::Block => {
            positions(&|entry| entry.by == "decision" && !shell.contains(entry)).is_empty()
        }
        (None, _) => {
            // A plan that could not read a source the state left out is
            // partial there, and a delegate for partial coverage rests on it.
            let unread: Vec<&str> = result
                .effinterp()
                .map(|analysis| analysis.plan())
                .filter(|_| result.core().coverage() == nah_proto::action::Coverage::Partial)
                .into_iter()
                .flat_map(|plan| &plan.boundaries)
                .filter_map(|boundary| match &boundary.affected_resource {
                    Some(effinterp_proto::ResourceExpr::Concrete {
                        identity: effinterp_proto::ResourceIdentity::FsPath { path },
                    }) => Some(path.as_str()),
                    _ => None,
                })
                .collect();
            used.extend(positions(&|entry| {
                entry.by == "decision"
                    && matches!(entry.question, "source" | "path")
                    && unread.contains(&entry.subject.as_str())
            }));
            false
        }
    };
    // Where every question is followed or never read, there is no other.
    let complete = complete || used.len() + unread_choice.len() == unobserved.len();
    let open = match (used.is_empty(), complete) {
        (false, _) => json!(true),
        (true, true) => json!(false),
        (true, false) => json!("unknown"),
    };
    json!({"unobserved": used, "complete": complete, "open": open})
}

/// Whether `entry` is the answer `basis` names: the world's answer to its
/// question, or which file a path names, which every question about the
/// path or a folder above it settles.
fn answers(entry: &UnobservedQuestion, basis: &session_memory::Basis) -> bool {
    match basis {
        session_memory::Basis::World { question, subject } => {
            entry.by == "session-memory" && entry.question == *question && entry.subject == *subject
        }
        session_memory::Basis::Path(path) => {
            matches!(entry.question, "path" | "followed" | "canonical" | "kind")
                && (entry.subject == *path
                    || path
                        .strip_prefix(entry.subject.as_str())
                        .is_some_and(|rest| rest.starts_with('/') || entry.subject.ends_with('/')))
        }
    }
}

/// Debug builds only: appends the value `record` makes, as one line, to the
/// file `NAH_DEBUG_FACTS` names, so a test can hold the live hook's facts to
/// a replay's. Release builds never look.
#[cfg(debug_assertions)]
pub(crate) fn append_debug_facts(record: impl FnOnce() -> Value) {
    use std::io::Write;
    let Some(path) = std::env::var_os("NAH_DEBUG_FACTS") else {
        return;
    };
    let mut line = record().to_string();
    line.push('\n');
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(line.as_bytes()));
}

/// The shipped rules whose parts matched, in evaluation order.
pub(crate) fn matched_guard_rules(result: &DecisionResult) -> Vec<&'static str> {
    let definitions = crate::catalog::shipped_guards().definitions();
    let mut rules: Vec<&'static str> = Vec::new();
    for part in result.matched_parts() {
        let rule = definitions[*part].rule;
        if !rules.contains(&rule) {
            rules.push(rule);
        }
    }
    rules
}

#[cfg(test)]
mod tests;
