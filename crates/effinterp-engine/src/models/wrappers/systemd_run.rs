use std::collections::{BTreeMap, BTreeSet};

use effinterp_proto::{
    CoverageLevel, Domain, ExecutionEdge, ExecutionEdgeKind, ExecutionRealm, Plan, ProcessTable,
    ProvenanceKind, ProvenanceRef, ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::args::assignment;
use crate::models::common::{arg_node, unrecognized_arguments_boundary};
use crate::models::subprocess::WRAP_DOMAINS;
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::{Transition, argument_word, word_resource};
use crate::word::{Word, WordPart};

/// systemd-run passes caller stdin through `--pipe` or `--scope` only when options leave it intact.
pub(super) struct SystemdRun;

/// The launch edge proves that each computed description occupies one argv field.
const FIXED_DESCRIPTION_MODEL: &str = "systemd/fixed-description-operand@v0";

impl CommandModel for SystemdRun {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "systemd/systemd-run@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["systemd-run"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let tracks_environment = ctx.tracks_host_context_environment();
        let mut environment = BTreeMap::new();
        let mut environment_nodes = BTreeMap::new();
        let mut cwd: Option<(usize, Word)> = None;
        let mut same_dir = false;
        let mut realm = None;
        let mut shell = false;
        // A service reads the caller's stdin only with `--pipe`, or in a
        // `--scope`, which runs in the caller's own process. Otherwise it
        // reads /dev/null, a terminal, or what a `StandardInput*` property
        // names.
        let mut pipe = false;
        let mut scope = false;
        let mut stdin_property = false;
        let mut timed = false;
        let mut computed_description = None;
        let (start, unknown) = systemd_options(ctx.argv, |option, value| {
            timed |= timer_option(
                option,
                value.as_ref().and_then(|(_, word)| word.as_literal()),
            );
            if let Some((index, value)) = value {
                if option == "--description" && value.as_literal().is_none() {
                    *computed_description.get_or_insert(true) &=
                        ctx.nest.budget.argv_has_fixed_field(ctx.argv, index);
                }
                stdin_property |= sets_standard_input(option, &value);
                systemd_value(
                    builder,
                    ctx,
                    index,
                    option,
                    &value,
                    tracks_environment,
                    &mut environment,
                    &mut environment_nodes,
                    &mut cwd,
                    &mut realm,
                );
            } else {
                match option {
                    "--same-dir" => same_dir = true,
                    "--shell" => shell = true,
                    "--pipe" => pipe = true,
                    "--scope" => scope = true,
                    _ => {}
                }
            }
        });
        let stdin = ctx
            .stdin
            .filter(|_| (pipe || scope) && !stdin_property && unknown.is_empty());
        unrecognized_arguments_boundary(builder, model_node, &WRAP_DOMAINS, &unknown);
        let rest = &ctx.argv[start.min(ctx.argv.len())..];
        if shell || rest.is_empty() {
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        }
        if same_dir && cwd.is_none() {
            cwd = ctx.cwd.map(|value| (0, Word::literal(value)));
        }
        let model_node = if timed {
            crate::deferred_launch(builder, model_node)
        } else {
            model_node
        };
        let arg = arg_node(builder, ctx, start as u32);
        let mut evidence = vec![model_node, arg];
        if timed && computed_description == Some(true) {
            evidence.push(builder.node(
                ProvenanceKind::ModelApplication {
                    model: FIXED_DESCRIPTION_MODEL.into(),
                },
                &[model_node],
            ));
        }
        let argv_provenance = ctx.argv_provenance_range(builder, start..ctx.argv.len());
        if let Some(realm) = realm {
            // A machine systemd-nspawn runs shares this kernel; `--host`
            // reaches another machine's.
            let process_table = match realm {
                ExecutionRealm::Container { .. } => builder.current_process_table(),
                _ => ProcessTable::entering(&realm, builder.current_process_table()),
            };
            let cwd_node = cwd.as_ref().and_then(|(index, _)| {
                tracks_environment.then(|| arg_node(builder, ctx, *index as u32))
            });
            {
                let cwd: Option<&Word> = cwd.as_ref().map(|(_, word)| word);
                {
                    let words: &[Word] = rest;
                    ctx.nest.nest(
                        builder,
                        Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                            .exec_cwd(cwd.and_then(Word::as_literal))
                            .cwd(
                                cwd.map(|cwd| crate::paths::resolve_fs_word(cwd, None)),
                                cwd_node,
                            )
                            .stdin(stdin)
                            .runtime_cwd(ctx.nest.current_runtime_cwd().as_deref())
                            .argv_provenance(Some(argv_provenance.as_slice()))
                            .kind(ExecutionEdgeKind::ContainerRealm)
                            .realm(realm)
                            .process_table(process_table)
                            .mounts(Vec::new())
                            .environment(environment, environment_nodes, Default::default()),
                        &evidence,
                        ctx.depth,
                    )
                };
            };
        } else {
            {
                let cwd: Option<(u32, &Word)> =
                    cwd.as_ref().map(|(index, word)| (*index as u32, word));
                let (cwd, cwd_resource, runtime_cwd, cwd_node) = ctx.command_cwd(builder, cwd);
                {
                    let words: &[Word] = rest;
                    ctx.nest.nest(
                        builder,
                        Transition::exec(words.iter().map(word_resource).collect(), words.to_vec())
                            .exec_cwd(cwd.as_deref())
                            .cwd(cwd_resource, cwd_node)
                            .stdin(stdin)
                            .runtime_cwd(runtime_cwd.as_deref())
                            .argv_provenance(Some(argv_provenance.as_slice()))
                            .kind(ExecutionEdgeKind::ToolModel)
                            .environment(environment, environment_nodes, BTreeSet::new()),
                        &evidence,
                        ctx.depth,
                    )
                };
            };
        }
    }
}

// systemd-run's getopt_long table (src/run/run.c). Each short alias has
// the same arity as its long option.
const OPTIONS: &[(&str, Option<char>, bool)] = &[
    ("--help", Some('h'), false),
    ("--version", None, false),
    ("--user", None, false),
    ("--system", None, false),
    ("--capsule", Some('C'), true),
    ("--scope", None, false),
    ("--unit", Some('u'), true),
    ("--description", None, true),
    ("--slice", None, true),
    ("--slice-inherit", None, false),
    ("--remain-after-exit", Some('r'), false),
    ("--expand-environment", None, true),
    ("--send-sighup", None, false),
    ("--host", Some('H'), true),
    ("--machine", Some('M'), true),
    ("--service-type", None, true),
    ("--wait", None, false),
    ("--uid", None, true),
    ("--gid", None, true),
    ("--nice", None, true),
    ("--setenv", Some('E'), true),
    ("--property", Some('p'), true),
    ("--tty", None, false),
    ("--pty", Some('t'), false),
    ("--pty-late", Some('T'), false),
    ("--pipe", Some('P'), false),
    ("--quiet", Some('q'), false),
    ("--verbose", Some('v'), false),
    ("--output", None, true),
    ("--on-active", None, true),
    ("--on-boot", None, true),
    ("--on-startup", None, true),
    ("--on-unit-active", None, true),
    ("--on-unit-inactive", None, true),
    ("--on-calendar", None, true),
    ("--on-timezone-change", None, false),
    ("--on-clock-change", None, false),
    ("--timer-property", None, true),
    ("--path-property", None, true),
    ("--socket-property", None, true),
    ("--no-block", None, false),
    ("--no-ask-password", None, false),
    ("--collect", Some('G'), false),
    ("--working-directory", None, true),
    ("--same-dir", Some('d'), false),
    ("--root-directory", None, true),
    ("--same-root-dir", Some('R'), false),
    ("--shell", Some('S'), false),
    ("--job-mode", None, true),
    ("--ignore-failure", None, false),
    ("--background", None, true),
    ("--no-pager", None, false),
    ("--json", None, true),
];

fn systemd_options(
    argv: &[Word],
    mut visit: impl FnMut(&'static str, Option<(usize, Word)>),
) -> (usize, Vec<(u32, String)>) {
    let mut i = 1;
    let mut unknown = Vec::new();
    while let Some(word) = argv.get(i) {
        if word.as_literal() == Some("--") {
            return (i + 1, unknown);
        }
        let prefix = word.literal_prefix();
        let assignment = word
            .split_assignment()
            .filter(|(name, _)| name.starts_with("--"));
        if assignment.is_none() && (!prefix.starts_with('-') || word.as_literal() == Some("-")) {
            break;
        }
        let read_value = |i: &mut usize, attached: Option<Word>| {
            attached.map(|value| (*i, value)).or_else(|| {
                *i += 1;
                argv.get(*i).cloned().map(|value| (*i, value))
            })
        };
        let index = i;
        let recognized = if assignment.is_some() || prefix.starts_with("--") {
            let name = assignment
                .as_ref()
                .map(|(name, _)| *name)
                .or(word.as_literal());
            match OPTIONS.iter().find(|&&(long, _, _)| Some(long) == name) {
                Some(&(long, _, true)) => read_value(&mut i, assignment.map(|(_, value)| value))
                    .is_some_and(|value| {
                        visit(long, Some(value));
                        true
                    }),
                Some(&(long, _, false)) if assignment.is_none() => {
                    visit(long, None);
                    true
                }
                _ => false,
            }
        } else {
            let mut recognized = word.as_literal().is_some();
            for (offset, short) in prefix[1..].char_indices() {
                let Some(&(long, _, takes_value)) =
                    OPTIONS.iter().find(|&&(_, alias, _)| alias == Some(short))
                else {
                    recognized = false;
                    break;
                };
                if takes_value {
                    let tail = &prefix[offset + short.len_utf8() + 1..];
                    let attached = (!tail.is_empty() || word.as_literal().is_none()).then(|| {
                        Word::new(
                            std::iter::once(WordPart::Literal(tail.into()))
                                .chain(word.parts.iter().skip(1).cloned())
                                .collect(),
                        )
                    });
                    recognized = read_value(&mut i, attached).is_some_and(|value| {
                        visit(long, Some(value));
                        true
                    });
                    break;
                }
                visit(long, None);
            }
            recognized
        };
        if !recognized {
            unknown.push((index as u32, word.render_raw()));
        }
        i += 1;
    }
    (i.min(argv.len()), unknown)
}

fn timer_option(option: &str, value: Option<&str>) -> bool {
    match option {
        "--on-active"
        | "--on-boot"
        | "--on-startup"
        | "--on-unit-active"
        | "--on-unit-inactive"
        | "--on-calendar"
        | "--on-timezone-change"
        | "--on-clock-change" => true,
        "--timer-property" => {
            value
                .and_then(|value| value.split_once('='))
                .is_some_and(|(name, _)| {
                    matches!(
                        name,
                        "OnActiveSec"
                            | "OnBootSec"
                            | "OnStartupSec"
                            | "OnUnitActiveSec"
                            | "OnUnitInactiveSec"
                            | "OnCalendar"
                    )
                })
        }
        _ => false,
    }
}

/// The settings a timed, local systemd-run invocation establishes from argv.
pub struct SystemdTimerService {
    pub unit: Option<String>,
    pub private_tmp: Option<&'static str>,
    pub working_directory: Option<String>,
    pub property_cwd: Option<String>,
    pub same_dir: bool,
    pub system: bool,
    pub reads_host_paths: bool,
}

/// Interpret the option prefix of a planned timer launch, up to its child argv.
pub fn systemd_timer_service(plan: &Plan, edge: &ExecutionEdge) -> Option<SystemdTimerService> {
    let launcher = plan.execution_graph.nodes.get(edge.from.0 as usize)?;
    let child = plan.execution_graph.nodes.get(edge.to.0 as usize)?;
    let prefix = launcher.argv.strip_suffix(child.argv.as_slice())?;
    let argv: Vec<_> = prefix.iter().map(argument_word).collect();
    let fixed_description = edge.evidence.iter().any(|reference| {
        matches!(
            &plan.provenance[reference.0 as usize].kind,
            ProvenanceKind::ModelApplication { model } if model == FIXED_DESCRIPTION_MODEL
        )
    });
    let mut service = SystemdTimerService {
        unit: None,
        private_tmp: None,
        working_directory: None,
        property_cwd: None,
        same_dir: false,
        system: true,
        reads_host_paths: true,
    };
    let mut unit = None;
    let mut timed = false;
    let mut unproved = false;
    let (start, unknown) = systemd_options(&argv, |option, value| {
        let literal = value.as_ref().and_then(|(_, word)| word.as_literal());
        timed |= timer_option(option, literal);
        // A description with a proved argv field only labels the service.
        if value.is_some() && literal.is_none() && !(option == "--description" && fixed_description)
        {
            unproved = true;
        }
        match (option, literal) {
            ("--system", _) => service.system = true,
            ("--user", _) => service.system = false,
            ("--same-dir", _) => service.same_dir = true,
            ("--unit", Some(value)) => unit = Some(value.to_owned()),
            ("--working-directory", Some(value)) => {
                service.working_directory = Some(value.to_owned())
            }
            ("--property", Some(property)) => match property.split_once('=') {
                Some(("PrivateTmp" | "PrivateTmpEx", value)) => {
                    service.private_tmp = systemd_private_tmp_value(value);
                    unproved |= service.private_tmp.is_none();
                }
                Some(("WorkingDirectory", value)) => service.property_cwd = Some(value.to_owned()),
                Some(("Nice", value)) => unproved |= !valid_nice(value),
                Some(("Description", _)) => {}
                Some((name, _)) if !name.is_empty() => service.reads_host_paths = false,
                _ => unproved = true,
            },
            ("--timer-property", Some(property)) if property.starts_with("Unit=") => {
                unproved = true
            }
            ("--json", Some(mode)) if mode != "off" => unproved = true,
            ("--job-mode", Some(mode)) => {
                // unit-def.c: the other values, including "help", exit parsing.
                unproved |= !matches!(
                    mode,
                    "fail"
                        | "lenient"
                        | "replace"
                        | "replace-irreversibly"
                        | "isolate"
                        | "flush"
                        | "ignore-dependencies"
                        | "ignore-requirements"
                        | "triggering"
                        | "restart-dependencies"
                );
            }
            ("--output", Some(mode)) => {
                // output-mode.c: "help" lists these modes and exits.
                unproved |= !matches!(
                    mode,
                    "short"
                        | "short-full"
                        | "short-iso"
                        | "short-iso-precise"
                        | "short-precise"
                        | "short-monotonic"
                        | "short-delta"
                        | "short-unix"
                        | "verbose"
                        | "export"
                        | "json"
                        | "json-pretty"
                        | "json-sse"
                        | "json-seq"
                        | "cat"
                        | "with-unit"
                );
            }
            ("--nice", Some(value)) => unproved |= !valid_nice(value),
            ("--root-directory" | "--same-root-dir" | "--expand-environment" | "--setenv", _) => {
                service.reads_host_paths = false;
            }
            (
                "--host" | "--machine" | "--capsule" | "--help" | "--version" | "--scope"
                | "--shell" | "--tty" | "--pty" | "--pty-late" | "--pipe" | "--wait"
                | "--path-property" | "--socket-property",
                _,
            ) => unproved = true,
            _ => {}
        }
    });
    if !timed || unproved || !unknown.is_empty() || start != argv.len() {
        return None;
    }
    if service.system
        && let Some(unit) = unit
    {
        service.unit = timer_service_unit(&unit);
    }
    Some(service)
}

fn valid_nice(value: &str) -> bool {
    // parse_nice uses safe_atoi: an explicit binary or octal prefix, or
    // strtol's base-zero notation (leading zero for octal, 0x for hex).
    let value = value.trim_start_matches(|byte: char| byte.is_ascii_whitespace());
    let explicit = match value.as_bytes() {
        [b'0', b'b' | b'B', ..] => Some(2),
        [b'0', b'o' | b'O', ..] => Some(8),
        _ => None,
    };
    let value = if explicit.is_some() {
        value[2..].trim_start_matches(|byte: char| byte.is_ascii_whitespace())
    } else {
        value
    };
    let negative = value.starts_with('-');
    let digits = value.strip_prefix(['-', '+']).unwrap_or(value);
    let (digits, radix) = match (explicit, digits.as_bytes()) {
        (Some(radix), _) => (digits, radix),
        (None, [b'0', b'x' | b'X', ..]) => (&digits[2..], 16),
        (None, [b'0', ..]) => (digits, 8),
        (None, _) => (digits, 10),
    };
    !digits.starts_with('+')
        && u8::from_str_radix(digits, radix)
            .is_ok_and(|nice| nice <= if negative { 20 } else { 19 })
}

fn timer_service_unit(unit: &str) -> Option<String> {
    let (stem, suffix) = unit.rsplit_once('.').unwrap_or((unit, ""));
    let stem = match suffix {
        "service" | "timer" => stem,
        "automount" | "device" | "mount" | "path" | "scope" | "slice" | "socket" | "swap"
        | "target" => return None,
        _ => unit,
    };
    // Fully spelled unit stems can contain dots, escaped bytes and an
    // instance name. Names that require mangling do not prove a file path.
    if stem.is_empty()
        || stem.starts_with('@')
        || stem.ends_with('@') && stem.matches('@').count() == 1
        || stem.len() + ".service".len() > 255
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte))
    {
        return None;
    }
    Some(format!("{stem}.service"))
}

pub fn systemd_private_tmp_value(value: &str) -> Option<&'static str> {
    if ["1", "yes", "y", "true", "t", "on"]
        .iter()
        .any(|name| value.eq_ignore_ascii_case(name))
    {
        Some("yes")
    } else if ["0", "no", "n", "false", "f", "off"]
        .iter()
        .any(|name| value.eq_ignore_ascii_case(name))
    {
        Some("no")
    } else {
        (value == "disconnected").then_some("disconnected")
    }
}

/// Whether a `-p`/`--property` value may set the service's standard input.
fn sets_standard_input(option: &str, value: &Word) -> bool {
    option == "--property"
        && value
            .as_literal()
            .is_none_or(|property| property.starts_with("StandardInput"))
}

#[allow(clippy::too_many_arguments)]
fn systemd_value(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    index: usize,
    option: &str,
    value: &Word,
    tracks_environment: bool,
    environment: &mut BTreeMap<String, Option<ResourceExpr>>,
    environment_nodes: &mut BTreeMap<String, ProvenanceRef>,
    cwd: &mut Option<(usize, Word)>,
    realm: &mut Option<ExecutionRealm>,
) {
    match option {
        "--setenv" => {
            if let Some((name, value)) = assignment(value) {
                environment.insert(name.to_string(), Some(word_resource(&value)));
                if tracks_environment {
                    environment_nodes
                        .insert(name.to_string(), arg_node(builder, ctx, index as u32));
                }
            }
        }
        "--working-directory" => *cwd = Some((index, value.clone())),
        "--machine" => {
            *realm = Some(ExecutionRealm::Container {
                runtime: "systemd-nspawn".to_string(),
                name: value.render_raw(),
            });
        }
        "--host" => {
            let endpoint = value
                .render_raw()
                .rsplit('@')
                .next()
                .unwrap_or_default()
                .to_string();
            *realm = Some(ExecutionRealm::Remote { endpoint });
        }
        _ => {}
    }
}
