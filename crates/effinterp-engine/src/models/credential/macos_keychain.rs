//! The macOS Keychain model needs a resolved home directory for a relative explicit Keychain path.

use super::credential_read_output::credential_read_output_bindings;
use super::credential_resource::credential_resource;
use super::{CREDENTIAL_READ, CREDENTIAL_READ_REQUEST};
use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{
    Attrs, arg_effect, arg_node, credential_full, fs_full_no_spawn, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelBindingEnd, ModelCausalBinding};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};
use effinterp_model_schema::EffectSelection;
use effinterp_proto::{
    AttrValue, Boundary, BoundaryClass, BoundaryReason, BoundaryScope, Domain, Effect, Modality,
    Operation, Port, ProvenanceRef, ResourceExpr,
};

const SECURITY_DUMP_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-o"],
    known_flags: &["-a", "-d", "-h", "-i", "-r"],
};
// Item lookups select by attribute. `-g` and `-w` disclose the stored value;
// without them the lookup prints only the item's attributes.
const SECURITY_FIND_GENERIC_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-a", "-c", "-C", "-D", "-G", "-j", "-l", "-s"],
    known_flags: &["-g", "-w"],
};
const SECURITY_FIND_INTERNET_FLAGS: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "-a", "-c", "-C", "-d", "-D", "-j", "-l", "-p", "-P", "-r", "-s", "-t",
    ],
    known_flags: &["-g", "-w"],
};

/// The global getopt recognizes short options only. Keep an unlisted long
/// option separate from the subcommand and from the global mode switches.
fn security_subcommand(argv: &[Word], unknown: &mut Vec<(u32, String)>) -> Option<usize> {
    let mut index = 1;
    loop {
        let word = argv.get(index)?.as_literal()?;
        if word == "--" {
            return Some(index + 1);
        }
        let Some(options) = word.strip_prefix('-') else {
            return Some(index);
        };
        if options.starts_with('-') {
            unknown.push((index as u32, word.to_string()));
        } else if options.is_empty() || !options.chars().all(|option| matches!(option, 'q' | 'v')) {
            return None;
        }
        index += 1;
    }
}

/// The subcommand's position, its flag grammar, and whether it is an item
/// lookup. Other subcommands scan as `dump-keychain` and stay unmodeled; an
/// unfound subcommand is reported at position 1, which names none.
fn security_flags(
    argv: &[Word],
    unknown: &mut Vec<(u32, String)>,
) -> (usize, &'static FlagSpec<'static>, bool) {
    let subcommand = security_subcommand(argv, unknown).unwrap_or(1);
    let (spec, find) = match argv.get(subcommand).and_then(Word::as_literal) {
        Some("find-generic-password") => (&SECURITY_FIND_GENERIC_FLAGS, true),
        Some("find-internet-password") => (&SECURITY_FIND_INTERNET_FLAGS, true),
        _ => (&SECURITY_DUMP_FLAGS, false),
    };
    (subcommand, spec, find)
}

pub(super) struct MacosKeychain;
impl CommandModel for MacosKeychain {
    fn domains(&self) -> &'static [&'static str] {
        &["credential", "filesystem", "process"]
    }
    fn id(&self) -> &'static str {
        "credential/security@v0"
    }
    fn command_names(&self) -> &'static [&'static str] {
        &["security"]
    }
    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        let (subcommand, spec, find) = security_flags(argv, &mut Vec::new());
        let args = scan(argv.get(subcommand..).unwrap_or_default(), spec);
        let mut bindings = credential_read_output_bindings(args.has(&["-o"]));
        if find && !args.has(&["-w"]) {
            // `-g` alone prints the value to stderr, beside the attributes.
            for binding in &mut bindings {
                binding.to = ModelBindingEnd::Port(Port::Stderr);
            }
        }
        bindings.push(ModelCausalBinding {
            assurance: effinterp_proto::CausalAssurance::Conservative,
            from: ModelBindingEnd::Effect {
                operation: "filesystem.read".into(),
                selection: EffectSelection::All,
            },
            to: ModelBindingEnd::Effect {
                operation: CREDENTIAL_READ.into(),
                selection: EffectSelection::All,
            },
        });
        bindings
    }
    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        fs_full_no_spawn(builder);
        credential_full(builder);
        let mut unknown = Vec::new();
        let (subcommand, spec, find) = security_flags(ctx.argv, &mut unknown);
        let args = scan(ctx.argv.get(subcommand..).unwrap_or_default(), spec);
        let subcommand_name = ctx.argv.get(subcommand).and_then(Word::as_literal);
        if subcommand_name == Some("help") || args.has(&["-h"]) {
            return;
        }
        unknown.extend(
            args.unknown_flags
                .iter()
                .map(|(i, flag)| (i + subcommand as u32, flag.clone())),
        );
        if !unknown.is_empty() {
            unrecognized_arguments_boundary(builder, node, self.domains(), &unknown);
            builder.argument_rejection(node, "security may reject these options");
        }
        let dump = subcommand_name == Some("dump-keychain");
        let discloses = args.has(&["-g", "-w"]);
        // Only a lookup's attribute values may be symbolic: an unknown service
        // still selects one item whose value is disclosed. A detached value is
        // its own word. An attached one (`-s"$SERVICE"`) is proven by the
        // flag's literal spelling, but getopt takes the next word instead if
        // it expands empty, so it is admitted only when some literal text
        // keeps it non-empty or no word follows it.
        let symbolic_value = |index: usize| {
            find && args.flags.iter().any(|flag| {
                let Some(value_index) = flag.value_index else {
                    return false;
                };
                value_index as usize + subcommand == index
                    && (value_index != flag.index
                        || index + 1 == ctx.argv.len()
                        || flag.value.as_ref().is_some_and(|value| {
                            value.parts.iter().any(
                                |part| matches!(part, WordPart::Literal(text) if !text.is_empty()),
                            )
                        }))
            })
        };
        // Apple's getopt stops at the first keychain operand. Do not reinterpret
        // later dashed filenames as controls, or certify interactive ACL edits.
        // A lookup without `-g` or `-w` prints only attributes of the item it
        // finds, which discloses no stored value, so it is not a keychain
        // read the credential guard should stop.
        if !(dump || find && discloses)
            || args.has(&["-i"])
            || args.unknown_flags.iter().any(|(i, _)| {
                args.operands
                    .first()
                    .is_some_and(|(operand, _)| operand < i)
                    || args.operands.iter().any(|(operand, _)| operand == &(i + 1))
            })
            || ctx
                .argv
                .iter()
                .enumerate()
                .any(|(index, word)| word.as_literal().is_none() && !symbolic_value(index))
            || args
                .operands
                .iter()
                .any(|(_, word)| word.as_literal() == Some(""))
            || args.flags.iter().any(|flag| {
                (spec.value_flags.contains(&flag.name) && flag.value.is_none())
                    || args.operands.first().is_some_and(|(i, _)| *i < flag.index)
            })
        {
            builder.boundary(Boundary {
                reason: if dump || find && discloses {
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS
                } else {
                    BoundaryReason::UNMODELED_SUBCOMMAND
                },
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: crate::builder::KNOWN_DOMAINS
                    .into_iter()
                    .map(Domain::new)
                    .collect(),
                provenance: vec![node],
                limit: None,
                detail: Some(
                    "security supports noninteractive dump-keychain arguments and \
                     find-generic-password or find-internet-password value reads (-g or -w)"
                        .into(),
                ),
            });
            return;
        }
        let output = args.value_of(&["-o"]);
        let mut attributes = Attrs::from([
            (
                "mode".into(),
                AttrValue::String(
                    if find || args.has(&["-d"]) {
                        "value"
                    } else {
                        "metadata"
                    }
                    .into(),
                ),
            ),
            ("workflow".into(), AttrValue::String("ordinary".into())),
            ("purpose".into(), AttrValue::String("explicit".into())),
            (
                "selector".into(),
                AttrValue::String(if find { "item" } else { "store" }.into()),
            ),
            (
                "output".into(),
                AttrValue::String(
                    if output.is_some() {
                        "file"
                    } else if find && !args.has(&["-w"]) {
                        "stderr"
                    } else {
                        "stdout"
                    }
                    .into(),
                ),
            ),
        ]);
        if find {
            // The item's identity, where the invocation names it literally.
            let server = subcommand_name == Some("find-internet-password");
            for (name, flag) in [
                (if server { "server" } else { "service" }, "-s"),
                ("account", "-a"),
                ("label", "-l"),
            ] {
                if let Some(value) = args
                    .value_of(&[flag])
                    .and_then(Word::as_literal)
                    .filter(|value| !value.is_empty())
                {
                    attributes.insert(name.into(), AttrValue::String(value.into()));
                }
            }
        }
        // No operands means the configured search list, not a fixed login file.
        // SecKeychainOpen resolves relative names under ~/Library/Keychains.
        let targets: Vec<_> = if args.operands.is_empty() {
            vec![(subcommand as u32, None)]
        } else {
            args.operands
                .iter()
                .map(|(i, word)| (i + subcommand as u32, Some(*word)))
                .collect()
        };
        for (index, target) in targets {
            let mut provenance = vec![node];
            let path = target.and_then(|word| {
                let name = word.as_literal()?;
                if name.starts_with('/') {
                    return Some(word.clone());
                }
                if let Some(input) = ctx.nest.current_environment_node("HOME") {
                    provenance.push(input);
                }
                match ctx.environment_value("HOME") {
                    Some(ResourceExpr::Literal { value }) if value.starts_with('/') => {
                        Some(Word::literal(crate::paths::join_cwd(
                            &value,
                            &format!("Library/Keychains/{name}"),
                        )))
                    }
                    _ => None,
                }
            });
            if let Some(path) = &path {
                arg_effect(
                    builder,
                    ctx,
                    node,
                    index,
                    "filesystem.read",
                    ctx.resolve_fs_word(path),
                    Attrs::from([(
                        "access_purpose".into(),
                        AttrValue::String("program_input".into()),
                    )]),
                );
            } else {
                builder.boundary(Boundary {
                    reason: BoundaryReason::PARTIAL_ANALYSIS,
                    class: BoundaryClass::Unresolved,
                    scope: BoundaryScope::Invocation,
                    affected_resource: Some(unresolved_resource("filesystem")),
                    callee: None,
                    domains: if target.is_none() {
                        vec![Domain::new("filesystem")]
                    } else {
                        vec![Domain::new("filesystem"), Domain::new("credential")]
                    },
                    provenance: provenance.clone(),
                    limit: None,
                    detail: Some(if target.is_none() {
                        "keychain selection requires the configured search list".into()
                    } else {
                        "relative keychain location requires the user's HOME/Library/Keychains"
                            .into()
                    }),
                });
                if target.is_some() {
                    continue;
                }
            }
            let target = credential_resource(
                "macos-keychain",
                Some(path.as_ref().unwrap_or(&Word::literal("search-list"))),
                None,
            );
            for (operation, request_assurance, modality) in [
                (
                    CREDENTIAL_READ_REQUEST,
                    effinterp_proto::RequestAssurance::Exact,
                    Modality::MustOnSuccess,
                ),
                (
                    CREDENTIAL_READ,
                    effinterp_proto::RequestAssurance::Conservative,
                    Modality::May,
                ),
            ] {
                let mut provenance = provenance.clone();
                provenance.push(arg_node(builder, ctx, index));
                builder.effect(Effect {
                    id: Default::default(),
                    operation: Operation::new(operation),
                    resource: target.clone(),
                    attributes: attributes.clone(),
                    request_assurance,
                    modality,
                    realm: effinterp_proto::ExecutionRealm::Host,
                    condition: None,
                    execution: effinterp_proto::ExecutionNodeRef(0),
                    provenance,
                });
            }
        }
        if let Some(output) = output {
            arg_effect(
                builder,
                ctx,
                node,
                subcommand as u32,
                "filesystem.write",
                ctx.resolve_fs_word(output),
                Attrs::new(),
            );
        }
    }
}
