//! The obfuscated-execution guard definition; it does not inspect raw
//! commands: the bridge classifies command text into root-call evidence.

use effinterp_matcher::{Assertion, Query, SubjectKind};
use effinterp_proto::RequestAssurance;
use nah_proto::ctx::Guard;
use nah_proto::effects::Domain;
use nah_proto::labels::hidden_characters::{HiddenCharacterFinding, HiddenCharacterPlaceKind};

use crate::guard_evaluation::QueryQualifier;
use crate::registry::{GuardClause, GuardDefinition};
use crate::shared_queries::{bool_attr, present_attr, string_attr};

/// Code execution the invocation spells in base64, or whose program the shell
/// had to compute in code supplied by the request, on the invocation's success
/// path. Also matches request text with characters that change what the
/// operator sees in a shell or PowerShell command; that clause gives
/// `hidden_characters_reason` instead of the part's reason.
pub(crate) fn hidden_payload_run_obfuscated() -> GuardDefinition {
    GuardDefinition {
        rule: "untrusted-code/hidden-payload-run",
        guard: Guard::UntrustedCode,
        replaces: Some("exec-obfuscated"),
        reason: "this would run code no one can read first: encoded or unresolved code. Whatever it does cannot be undone, and hiding code is a common sign of prompt injection",
        domain: Domain::Process,
        gap_code: None,
        clauses: vec![
            GuardClause {
                query: Query::new(Assertion::Any {
                    assertions: opaque_execution_assertions(),
                }),
                host: None,
                qualifiers: Vec::new(),
            },
            GuardClause {
                query: Query::new(Assertion::SubjectKind {
                    kinds: vec![SubjectKind::ShellCommand, SubjectKind::Source],
                }),
                host: None,
                qualifiers: vec![QueryQualifier::HiddenCharacters],
            },
        ],
    }
}

/// The reason the hidden-character clause of `untrusted-code/hidden-payload-run`
/// gives: each distinct hidden character in visible form, how many times it
/// appears and where. It states what Nah found and advises nothing.
pub(crate) fn hidden_characters_reason(findings: &[HiddenCharacterFinding]) -> String {
    format!(
        "this command's text holds hidden characters, so what a reviewer reads differs from what would run: {}. Hiding text is a common sign of prompt injection",
        hidden_characters_found(findings)
    )
}

/// `reason`, given by another clause or part of the rule that matched first,
/// followed by the hidden characters the command's text also holds.
pub(crate) fn with_hidden_characters(reason: &str, findings: &[HiddenCharacterFinding]) -> String {
    format!(
        "{reason}. The command's text also holds hidden characters: {}",
        hidden_characters_found(findings)
    )
}

/// The hidden characters as the block message states them where another
/// rule leads it (`MatchedPart::finding`).
pub(crate) fn hidden_characters_finding(findings: &[HiddenCharacterFinding]) -> String {
    format!(
        "the command's text holds hidden characters: {}",
        hidden_characters_found(findings)
    )
}

/// Each finding as `U+200B ZERO WIDTH SPACE, 3 times, in argument 1 of
/// `echo` (line 1, column 7) and a comment (2 times, first at line 2,
/// column 3)`, one finding after another separated by `; `. Past
/// `NAMED_PLACES` places, the rest of a finding's places are counted by
/// kind, so no kind of place goes unnamed.
fn hidden_characters_found(findings: &[HiddenCharacterFinding]) -> String {
    /// Places named for one character before the rest are only counted.
    const NAMED_PLACES: usize = 8;
    findings
        .iter()
        .map(|finding| {
            let mut places = finding
                .places
                .iter()
                .take(NAMED_PLACES)
                .map(|place| {
                    let at = format!("line {}, column {}", place.line, place.column);
                    let located = match place.count {
                        1 => at,
                        count => format!("{count} times, first at {at}"),
                    };
                    format!("{} ({located})", place_kind_text(&place.kind))
                })
                .collect::<Vec<_>>();
            let rest = finding.places.get(NAMED_PLACES..).unwrap_or_default();
            if !rest.is_empty() {
                let mut kinds: Vec<(&HiddenCharacterPlaceKind, usize)> = Vec::new();
                for place in rest {
                    let same_kind = |kind: &HiddenCharacterPlaceKind| {
                        std::mem::discriminant(kind) == std::mem::discriminant(&place.kind)
                    };
                    match kinds.iter_mut().find(|(kind, _)| same_kind(kind)) {
                        Some((_, count)) => *count += 1,
                        None => kinds.push((&place.kind, 1)),
                    }
                }
                let kinds = kinds
                    .iter()
                    .map(|(kind, count)| counted_place_kind(kind, *count))
                    .collect::<Vec<_>>();
                places.push(format!("{} more: {}", rest.len(), and_list(&kinds)));
            }
            let times = match finding.count {
                1 => "once".to_owned(),
                count => format!("{count} times"),
            };
            format!("{}, {times}, in {}", finding.label(), and_list(&places))
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn and_list(items: &[String]) -> String {
    match items {
        [rest @ .., last] if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => items.concat(),
    }
}

fn place_kind_text(kind: &HiddenCharacterPlaceKind) -> String {
    match kind {
        HiddenCharacterPlaceKind::CommandName => "a command name".to_owned(),
        HiddenCharacterPlaceKind::Argument {
            command: Some(command),
            position,
        } => format!("argument {position} of `{command}`"),
        HiddenCharacterPlaceKind::Argument {
            command: None,
            position,
        } => format!("argument {position} of a command"),
        HiddenCharacterPlaceKind::Assignment => "a variable assignment".to_owned(),
        HiddenCharacterPlaceKind::RedirectedFile => "the file name of a redirection".to_owned(),
        HiddenCharacterPlaceKind::HereString => "a here-string".to_owned(),
        HiddenCharacterPlaceKind::HereDocument => "a here-document".to_owned(),
        HiddenCharacterPlaceKind::Comment => "a comment".to_owned(),
        HiddenCharacterPlaceKind::CommandText => "the command text".to_owned(),
    }
}

/// The kind of a place, as a counted noun: `1 comment`, `2 comments`.
fn counted_place_kind(kind: &HiddenCharacterPlaceKind, count: usize) -> String {
    let (one, many) = match kind {
        HiddenCharacterPlaceKind::CommandName => ("command name", "command names"),
        HiddenCharacterPlaceKind::Argument { .. } => ("argument", "arguments"),
        HiddenCharacterPlaceKind::Assignment => ("variable assignment", "variable assignments"),
        HiddenCharacterPlaceKind::RedirectedFile => {
            ("redirection file name", "redirection file names")
        }
        HiddenCharacterPlaceKind::HereString => ("here-string", "here-strings"),
        HiddenCharacterPlaceKind::HereDocument => ("here-document", "here-documents"),
        HiddenCharacterPlaceKind::Comment => ("comment", "comments"),
        HiddenCharacterPlaceKind::CommandText => (
            "other place in the command text",
            "other places in the command text",
        ),
    };
    format!("{count} {}", if count == 1 { one } else { many })
}

pub(crate) fn opaque_execution_assertions() -> Vec<Assertion> {
    let mut unresolved = crate::flow_guards::execution_input();
    unresolved.request_assurance = Some(RequestAssurance::Exact);
    unresolved.attributes.extend([
        present_attr("derivation"),
        string_attr("derivation", "unresolved_command"),
        bool_attr("source_from_subject", true),
    ]);
    [crate::flow_guards::encoded_execution(), unresolved]
        .into_iter()
        .map(|selector| Assertion::Effect {
            selector,
            closure: None,
        })
        .collect()
}
