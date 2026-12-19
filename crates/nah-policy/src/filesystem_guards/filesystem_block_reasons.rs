//! Block reasons that account for every filesystem effect a rule matched.

use nah_proto::effects::{Knowledge, Reach};
use nah_proto::effinterp_proto;
use nah_proto::guard_host::GuardHostFacts;

use super::host_path_reach::{PathRule, ReachEndpoint, ReachRule, ReachedPath};
use super::unresolved_tree_delete::unresolved_tree_delete;

/// The rules whose reason names every effect they matched in the call
/// ([`filesystem_effects_reason`]). A reason built from one effect could hide
/// another kind of change in the same call.
pub(crate) fn describes_every_filesystem_effect(rule: &str) -> bool {
    matches!(
        rule,
        "work/project-delete"
            | "machine/system-files-modify"
            | "machine/outside-home-delete"
            | "machine/outside-workspace-delete"
            | "machine/home-folder-modify"
    )
}

/// What a matched filesystem effect does to its target, most severe first:
/// deleted and overwritten files are gone, old permissions can be restored
/// entry by entry, and a move can be moved back.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Change {
    Delete,
    Overwrite,
    Permissions,
    Move,
}

/// The reason a rule [`describes_every_filesystem_effect`] gives for every
/// plan effect its parts matched in the call: each kind of
/// change, most severe first, with what it reaches, then how to recover from
/// the most severe. Only the fixed folder names are spelled: a reason is
/// logged, and the audit log never holds paths.
pub(crate) fn filesystem_effects_reason(
    rule: &str,
    plan: &effinterp_proto::Plan,
    host: &dyn GuardHostFacts,
    effects: &[usize],
) -> String {
    let mut changes = effects
        .iter()
        .map(|&effect| {
            let change = match plan.effects[effect].operation.as_str() {
                "filesystem.delete" => Change::Delete,
                "filesystem.metadata" => Change::Permissions,
                "filesystem.move" => Change::Move,
                _ => Change::Overwrite,
            };
            let target = match (rule, change) {
                _ if plan.effects[effect]
                    .attributes
                    .get(effinterp_proto::CREATED_LINK_TARGETS_UNBOUNDED)
                    == Some(&effinterp_proto::AttrValue::Bool(true)) =>
                {
                    "a location reached through a link with too many possible targets".to_owned()
                }
                ("machine/outside-workspace-delete", _)
                    if unresolved_tree_delete(plan, host, effect) =>
                {
                    match unresolved_operand(plan, effect) {
                        Some(spelled) => format!("{UNRESOLVED_TARGET} ({spelled})"),
                        None => UNRESOLVED_TARGET.to_owned(),
                    }
                }
                ("work/project-delete", _)
                    if selects_path(host, effect, PathRule::ProjectRoot, false) =>
                {
                    "the project folder".to_owned()
                }
                ("work/project-delete", _) => "files in the project".to_owned(),
                ("machine/system-files-modify", Change::Delete | Change::Move)
                    if host.filesystem_selection_covers_subtrees(effect)
                        && (change == Change::Delete
                            || !host.moves_observed_regular_file(effect))
                        && selects_path(
                            host,
                            effect,
                            PathRule::MachineWideFolder,
                            change == Change::Delete,
                        ) =>
                {
                    "a machine-wide folder or all its entries".to_owned()
                }
                ("machine/system-files-modify", Change::Move) => {
                    "the entries of the filesystem root".to_owned()
                }
                ("machine/system-files-modify", _) => {
                    "the filesystem root or a system folder".to_owned()
                }
                _ => home_target(host, effect)
                    .unwrap_or_else(|| "a folder outside the project".to_owned()),
            };
            (change, target)
        })
        .collect::<Vec<_>>();
    changes.sort();
    changes.dedup();
    let clauses = changes
        .chunk_by(|a, b| a.0 == b.0)
        .map(|group| {
            let targets = group
                .iter()
                .map(|(_, target)| target.as_str())
                .collect::<Vec<_>>()
                .join(" and ");
            match group[0].0 {
                Change::Delete => format!("delete {targets}"),
                Change::Overwrite => format!("overwrite files in {targets}"),
                Change::Permissions => {
                    format!("change the permissions or owner of everything in {targets}")
                }
                Change::Move => format!("move away {targets}"),
            }
        })
        .collect::<Vec<_>>();
    let action = match clauses.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => unreachable!("a matched part names at least one effect"),
    };
    let system = rule == "machine/system-files-modify";
    let recovery = match changes[0].0 {
        Change::Delete | Change::Overwrite => match rule {
            "work/project-delete" if changes[0].1 == "files in the project" => {
                "Only what Git has committed can be brought back; uncommitted changes and other files there are lost"
            }
            "work/project-delete" => "Whatever is not pushed elsewhere cannot be recovered",
            _ if system => "It can break this computer and cannot be undone",
            _ if changes[0].1.starts_with(UNRESOLVED_TARGET) => {
                "nah cannot tell what would be lost. Name the path in the command so nah can judge the delete"
            }
            _ => "The files could be lost permanently",
        },
        Change::Permissions => match rule {
            "work/project-delete" => {
                "No file is deleted, but you and your tools may be locked out until the old settings are restored entry by entry"
            }
            _ if system => {
                "No file is deleted, but it can break this computer until the old settings are restored entry by entry"
            }
            _ => {
                "No file is deleted, but you may be locked out until the old settings are restored entry by entry"
            }
        },
        Change::Move if system => "Moving them back undoes it, but this computer breaks until then",
        Change::Move => "Moving it back undoes it, but programs that use it break until then",
    };
    format!("this would {action}. {recovery}")
}

/// The target phrase in the reason for an unresolved tree delete.
const UNRESOLVED_TARGET: &str = "a folder whose path nah could not work out";

/// What the shell spelled for an unresolved delete's target, as the reason
/// may show it: the parameters its operand word names, such as `$D` or
/// `${OUT}`, or a command substitution's place in it. Only names are shown,
/// never the rest of the word, which may hold a path, and a reason is logged.
/// A wrapper such as `sudo` or `env` passes its own argument on, so the
/// argument a wrapped command received leads back to the word spelled.
/// `None` when the delete is not an operand of a command a shell spelled,
/// such as a delete a Python program makes.
fn unresolved_operand(plan: &effinterp_proto::Plan, effect: usize) -> Option<String> {
    use effinterp_proto::{ProvenanceKind, Subject};
    let provenance = &plan.provenance;
    let mut pending: std::collections::VecDeque<_> =
        plan.effects[effect].provenance.iter().copied().collect();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(node) = pending.pop_front() {
        if !seen.insert(node.0) {
            continue;
        }
        let Some(argument) = provenance.get(node.0 as usize) else {
            continue;
        };
        let ProvenanceKind::Argument { index } = argument.kind else {
            continue;
        };
        for parent in &argument.antecedents {
            match provenance.get(parent.0 as usize).map(|parent| &parent.kind) {
                Some(ProvenanceKind::Argument { .. }) => pending.push_back(*parent),
                // A command's execution keeps its words as spelled.
                Some(ProvenanceKind::Execution { node }) => {
                    let Some(Subject::Exec { argv, .. }) = plan
                        .execution_graph
                        .nodes
                        .get(*node as usize)
                        .map(|node| &node.subject)
                    else {
                        continue;
                    };
                    let Some(word) = argv.get(index as usize) else {
                        continue;
                    };
                    let names = spelled_parameters(word);
                    if !names.is_empty() {
                        return Some(names.join(" and "));
                    }
                    if word.contains("$(") || word.contains('`') {
                        return Some("a command's output".to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    None
}

/// The parameters a word expands outside single quotes, spelled `$NAME`,
/// `$1` or `${NAME}`, without what a `${...}` modifier adds.
fn spelled_parameters(word: &str) -> Vec<String> {
    let bytes = word.as_bytes();
    let mut names = Vec::new();
    let (mut index, mut single, mut double) = (0, false, false);
    while index < bytes.len() {
        match bytes[index] {
            b'\\' if !single => index += 1,
            b'"' if !single => double = !double,
            b'\'' if !double => single = !single,
            b'$' if !single => {
                let braced = bytes.get(index + 1) == Some(&b'{');
                let begin = index + 1 + usize::from(braced);
                let end = if bytes.get(begin).is_some_and(u8::is_ascii_digit) {
                    begin + 1
                } else {
                    begin
                        + bytes[begin..]
                            .iter()
                            .take_while(|&&c| c.is_ascii_alphanumeric() || c == b'_')
                            .count()
                };
                if end > begin {
                    let name = format!("`${}`", &word[begin..end]);
                    if !names.contains(&name) {
                        names.push(name);
                    }
                }
                index = end.max(index + 1);
                continue;
            }
            _ => {}
        }
        index += 1;
    }
    names
}

fn selects_path(host: &dyn GuardHostFacts, effect: usize, path: PathRule, recursive: bool) -> bool {
    host.selected_host_paths(effect).iter().any(|reached| {
        ReachRule {
            endpoint: ReachEndpoint::Selected,
            recursive,
            path,
        }
        .matches_reached_path(
            &ReachedPath {
                resource: reached.resource,
                entry: true,
                recursive: reached.recursive,
                device: reached.device,
                linked_readings: reached.linked_readings.as_deref(),
                matched_entries_taken_whole: reached.matched_entries_taken_whole,
            },
            host,
        )
    })
}

/// The home folder itself or the standard personal folder in it that the
/// effect at `effect` reaches, or `None` when it reaches neither.
fn home_target(host: &dyn GuardHostFacts, effect: usize) -> Option<String> {
    let reached = host.selected_host_paths(effect);
    let labels = || {
        reached
            .iter()
            .filter_map(|reached| reached.resource.labels.as_ref())
    };
    let names_home = |labels: &nah_proto::effects::ResourceLabels| {
        [&labels.canonical, &labels.lexical]
            .into_iter()
            .any(|path| {
                matches!(path, Knowledge::Known(path)
                if nah_proto::labels::lexical_path::same_path(
                    path.as_str(),
                    host.home().as_str(),
                    host.platform(),
                ))
            })
    };
    Some(
        if labels().any(|labels| labels.selects_home == Reach::Yes && names_home(labels)) {
            "your home folder".to_owned()
        } else if labels().any(|labels| labels.selects_home == Reach::Yes) {
            "a folder that holds your home folder".to_owned()
        } else {
            let folder = labels().find(|labels| labels.selects_home_folder == Reach::Yes)?;
            match &folder.lexical {
                Knowledge::Known(path) => {
                    let name = path.as_str().rsplit(['/', '\\']).next().unwrap_or_default();
                    if [
                        "Desktop",
                        "Documents",
                        "Pictures",
                        "Movies",
                        "Videos",
                        "Music",
                    ]
                    .contains(&name)
                    {
                        format!("your {name} folder")
                    } else {
                        "a personal folder in your home folder".to_owned()
                    }
                }
                Knowledge::Unknown => "a personal folder in your home folder".to_owned(),
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::spelled_parameters;

    /// A block reason is logged, so the operand it names keeps only the
    /// parameters, never the path text around them or inside a substitution.
    #[test]
    fn an_unresolved_operand_is_named_by_its_parameters_alone() {
        assert!(spelled_parameters(r#""$(cat /srv/secret/out.txt)""#).is_empty());
        assert_eq!(spelled_parameters(r#""${D:-/srv/a}/b c""#), ["`$D`"]);
        assert_eq!(spelled_parameters(r#""$OUT/$1"/x"#), ["`$OUT`", "`$1`"]);
        assert!(spelled_parameters("'$NOT_EXPANDED'").is_empty());
        assert_eq!(spelled_parameters(r#""it's $D""#), ["`$D`"]);
    }
}
