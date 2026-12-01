use effinterp_proto::{ProvenanceRef, ResourceExpr};

use crate::builder::PlanBuilder;
use crate::program_roles::folder_printer::prints_path;
use crate::word::Word;

/// The operand of a one-line link query, and whether it prints a canonical
/// path or the exact spelling stored in the link.
fn link_stdout_operand<'a>(name: &str, args: &'a [Word]) -> Option<(&'a Word, bool)> {
    let (args, canonical) = match (name, args) {
        ("realpath", args) => (args, true),
        ("readlink", [flag, args @ ..])
            if matches!(flag.as_literal(), Some("-f" | "--canonicalize")) =>
        {
            (args, true)
        }
        ("readlink", args) => (args, false),
        _ => return None,
    };
    let args = if args.first().and_then(Word::as_literal) == Some("--") {
        &args[1..]
    } else {
        if args
            .first()
            .and_then(Word::as_literal)
            .is_some_and(|arg| arg.starts_with('-'))
        {
            return None;
        }
        args
    };
    let [operand] = args else { return None };
    Some((operand, canonical))
}

/// Exact stdout bytes of a link query, with the observation that establishes
/// them. A bare readlink prints the stored spelling, which can name a
/// different file when a consumer interprets it from its own directory.
pub(crate) fn resolved_link_stdout(
    builder: &mut PlanBuilder,
    name: &str,
    args: &[Word],
    cwd: Option<ResourceExpr>,
    use_site: &[ProvenanceRef],
) -> Option<(String, ProvenanceRef)> {
    use effinterp_proto::{ObservationOutcome, ObservationQuery, ProvenanceKind};

    let (operand, canonical) = link_stdout_operand(name, args)?;
    // Lexical normalization could collapse a parent reached through a link.
    if !builder.is_host_realm() || operand.as_literal()?.split('/').any(|part| part == "..") {
        return None;
    }
    let resource = crate::paths::resolve_fs_word_with_cwd(operand, cwd);
    let path = crate::models::common::concrete_fs_path(&resource)?;
    let (text, node) = if canonical {
        crate::models::common::observed_canonical_path(builder, &path, use_site)?
    } else {
        if !path.starts_with('/') {
            return None;
        }
        let outcome = builder.budget().observe_path(&path);
        let ObservationOutcome::Path(fact) = &outcome else {
            return None;
        };
        let text = fact.link_text.clone()?;
        let node = builder.node(
            ProvenanceKind::HostObservation {
                query: ObservationQuery::Path { path },
                outcome,
            },
            use_site,
        );
        (text, node)
    };
    Some((format!("{text}\n"), node))
}

/// Recover stdout for reviewed shell substitutions, omitting the trailing newline.
/// Path queries that depend on host state stay symbolic.
pub(crate) fn coreutils_stdout_value(
    words: &[Word],
    cwd: Option<ResourceExpr>,
) -> Option<ResourceExpr> {
    let name = words.first()?.as_literal()?;
    let args = &words[1..];
    let cwd = || {
        cwd.clone()
            .unwrap_or(ResourceExpr::Parameter { name: "cwd".into() })
    };
    let prints_folder = || prints_path(name, args.iter().map(Word::as_literal));
    match name {
        "pwd" if prints_folder() => Some(cwd()),
        "git" if prints_folder() => {
            Some(ResourceExpr::Property {
                base: Box::new(cwd()),
                name: "git_toplevel".into(),
            })
        }
        "command" if matches!(args, [a, b] if a.as_literal() == Some("-v") && b.as_literal().is_some_and(|s| !s.starts_with('-'))) => {
            Some(ResourceExpr::Property {
                base: Box::new(ResourceExpr::Parameter {
                    name: "PATH".into(),
                }),
                name: args[1].as_literal()?.into(),
            })
        }
        // Only a leading word can be an option: `echo reset --hard` prints
        // `reset --hard`.
        "echo" if args.iter().enumerate().all(|(index, arg)| {
            let prefix = arg.literal_prefix();
            (arg.as_literal().is_some() || !prefix.is_empty())
                && (index > 0 || !prefix.starts_with('-'))
                && arg.parts.iter().all(|part| !matches!(part, crate::word::WordPart::Literal(text) if text.contains('\\')))
        }) => {
            let mut parts = Vec::new();
            for (index, arg) in args.iter().enumerate() {
                if index > 0 {
                    parts.push(crate::word::WordPart::Literal(" ".into()));
                }
                parts.extend(arg.parts.clone());
            }
            if let Some(crate::word::WordPart::Literal(tail)) = parts.last_mut() {
                tail.truncate(tail.trim_end_matches('\n').len());
            }
            Some(crate::nest::word_resource(&Word::new(parts)))
        }
        "realpath" | "readlink" => {
            let (operand, canonical) = link_stdout_operand(name, args)?;
            canonical.then(|| ResourceExpr::Property {
                base: Box::new(crate::paths::resolve_fs_word_with_cwd(operand, Some(cwd()))),
                name: "realpath".into(),
            })
        }
        "dirname" | "basename" => {
            let args = if args.first().and_then(Word::as_literal) == Some("--") {
                &args[1..]
            } else {
                args
            };
            let [operand] = args else {
                return None;
            };
            if operand
                .as_literal()
                .is_some_and(|value| value.starts_with('-'))
            {
                return None;
            }
            if let Some(value) = operand.as_literal() {
                let path = value.trim_end_matches('/');
                let value = if value.is_empty() {
                    if name == "basename" { "" } else { "." }
                } else if path.is_empty() {
                    "/"
                } else if name == "basename" {
                    path.rsplit('/').next().unwrap()
                } else {
                    path.rsplit_once('/')
                        .map(|(parent, _)| parent.trim_end_matches('/'))
                        .map(|parent| if parent.is_empty() { "/" } else { parent })
                        .unwrap_or(".")
                };
                return Some(ResourceExpr::Literal {
                    value: value.into(),
                });
            }
            Some(ResourceExpr::Property {
                base: Box::new(crate::nest::word_resource(operand)),
                name: name.into(),
            })
        }
        _ => None,
    }
}
