use effinterp_proto::{
    CoverageLevel, Domain, ExecutionContent, ExecutionInputReason, ExecutionInputRole,
    ExecutionPhase, ExecutionSelector, ProvenanceRef, RequestAssurance, ResourceExpr,
};

use super::{
    PerlFailure, PerlImports, PerlRequireSearch, analyze_perl_source, perl_boundary,
    perl_module_candidates, perl_module_file, record_perl_module_search,
};
use crate::SourcePurpose;
use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::models::common::{boundary, code_execution, operand_effect, program_input_attrs};
use crate::models::{CommandModel, InvocationCtx};
use crate::nest::SourceResolution;

/// `perlMAJOR.MINOR` or `perlMAJOR.MINOR.PATCH`, as installed beside `perl`.
pub(crate) fn versioned_interpreter(name: &str) -> bool {
    let Some(version) = name.strip_prefix("perl") else {
        return false;
    };
    let parts = version.split('.').collect::<Vec<_>>();
    matches!(parts.len(), 2 | 3)
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
}

pub(crate) struct Perl;

impl CommandModel for Perl {
    fn id(&self) -> &'static str {
        "perl/perl@v1"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["perl"]
    }

    fn domains(&self) -> &'static [&'static str] {
        &KNOWN_DOMAINS
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, node: ProvenanceRef) {
        if !crate::nest::charge_analysis_steps(
            builder,
            ctx.nest.budget,
            ctx.argv.len() as u64,
            None,
        ) {
            return;
        }
        let mut launch = match Launch::parse(ctx) {
            Ok(launch) => launch,
            Err(PerlFailure::SourceBytes) => {
                builder.note_saturated_at("max_source_bytes", None);
                return;
            }
            Err(PerlFailure::AnalysisBytes | PerlFailure::AnalysisSteps) => {
                unreachable!("the launcher charges no analysis budget")
            }
            Err(PerlFailure::Refused(detail)) => {
                crate::models::common::unrecognized_arguments_boundary(
                    builder,
                    node,
                    &KNOWN_DOMAINS,
                    &[(0, detail)],
                );
                return;
            }
        };
        if launch.display {
            return;
        }
        for (index, option) in &launch.unknown {
            let detail = if !option.contains('=')
                && ctx.argv.get(index + 1).is_some_and(|word| {
                    word.as_literal() == Some("-") || !word.literal_prefix().starts_with('-')
                }) {
                format!(
                    "Perl launcher option {option} may take argument {}",
                    index + 1
                )
            } else {
                format!("unrecognized Perl launcher option: {option}")
            };
            boundary(
                builder,
                node,
                effinterp_proto::BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                effinterp_proto::BoundaryClass::Unmodeled,
                &KNOWN_DOMAINS,
                &detail,
            );
        }
        load_modules(builder, ctx, &launch);
        // Startup options and library paths can replace builtin/import ownership.
        if let Some(name) = ["PERL5OPT", "PERL5LIB", "PERLLIB"].into_iter().find(|name| {
            ctx.environment_value(name).is_some_and(|value| {
                !matches!(value, effinterp_proto::ResourceExpr::Literal { value } if value.is_empty())
            })
        }) {
            let boundary = format!("Perl {name} startup selection is not modeled");
            if name == "PERL5OPT"
                || launch.unsupported.is_some()
                || launch.modules.iter().any(|(module, _)| *module != "lib")
                || !matches!(ctx.environment_value(name), Some(ResourceExpr::Literal { .. }))
            {
                perl_boundary(builder, node, &boundary);
                return;
            }
            launch.search_boundary = Some(boundary);
        }
        if let Some(boundary) = launch.search_boundary.take() {
            let directories = launch
                .libraries
                .iter()
                .rev()
                .copied()
                .map(|directory| Some(directory.to_string()))
                .chain(inherited_module_directories(ctx, &launch))
                .collect::<Vec<_>>();
            if launch.unknown_libraries
                || launch.modules.iter().any(|(module, _)| *module != "lib")
                || directories.is_empty()
            {
                launch.unsupported.get_or_insert(boundary);
            } else {
                launch.imports.require_search = Some(PerlRequireSearch {
                    directories,
                    boundary,
                });
            }
        }
        // The configuration preamble replaces the implicit script, while
        // explicit -e/-E code still supplies a program.
        if launch.configuration && launch.sources.is_empty() {
            return;
        }
        if launch.sources.is_empty() {
            let script = ctx.argv.get(launch.operands);
            let file = script.is_some_and(|word| word.as_literal() != Some("-"));
            // Without a script operand, or with `-`, the program is stdin.
            if !file
                && launch.unmodeled_source().is_none()
                && let Some(source) = ctx.stdin_literal()
            {
                code_execution(
                    RequestAssurance::Conservative,
                    builder,
                    ctx,
                    node,
                    script.map(|_| launch.operands as u32),
                    "stdin",
                    Default::default(),
                );
                let mut antecedents = vec![node];
                antecedents.extend(ctx.stdin.unwrap().provenance.iter().copied());
                let source_node = builder.node(
                    effinterp_proto::ProvenanceKind::ModelApplication {
                        model: "perl/literal-source@v1".into(),
                    },
                    &antecedents,
                );
                input_operands(
                    builder,
                    ctx,
                    node,
                    &launch,
                    launch.operands + usize::from(script.is_some()),
                );
                analyze_perl_source(
                    builder,
                    ctx.nest,
                    source,
                    ctx.cwd,
                    ctx.runtime_cwd,
                    Some(source_node),
                    &launch.imports,
                    ctx.depth,
                );
                for domain in ["filesystem", "process"] {
                    builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
                }
                return;
            }
            if file {
                operand_effect(
                    builder,
                    ctx,
                    node,
                    launch.operands as u32,
                    script.unwrap(),
                    "filesystem.read",
                    Default::default(),
                );
            }
            code_execution(
                RequestAssurance::Conservative,
                builder,
                ctx,
                node,
                script.map(|_| launch.operands as u32),
                if file { "file" } else { "stdin" },
                Default::default(),
            );
            if file {
                input_operands(builder, ctx, node, &launch, launch.operands + 1);
            }
            // A script file whose bytes the invocation supplies is read like
            // `-e` source; any other stays a program this launch never sees.
            if file
                && launch.unmodeled_source().is_none()
                && let Some(path) = ctx.script_operand_path(script.unwrap())
                && let SourceResolution::Source { source, .. } =
                    ctx.resolve_source_operand(builder, &path, SourcePurpose::LaunchedScript)
            {
                let argument =
                    crate::models::common::arg_node(builder, ctx, launch.operands as u32);
                let source_node = builder.node(
                    effinterp_proto::ProvenanceKind::ModelApplication {
                        model: "perl/literal-source@v1".into(),
                    },
                    &[node, argument],
                );
                analyze_perl_source(
                    builder,
                    ctx.nest,
                    &source,
                    ctx.cwd,
                    ctx.runtime_cwd,
                    Some(source_node),
                    &launch.imports,
                    ctx.depth,
                );
                for domain in ["filesystem", "process"] {
                    builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
                }
                return;
            }
            if launch.compile_only {
                perl_boundary(builder, node, "Perl -c compile-time code is not modeled");
            } else {
                crate::models::common::dynamic_source(
                    builder,
                    node,
                    launch.unsupported.as_deref().unwrap_or(
                        "Perl file or stdin source is not supplied as literal -e/-E source",
                    ),
                );
            }
            return;
        }
        code_execution(
            if launch.sources.iter().all(|(_, source)| source.is_some()) {
                RequestAssurance::Exact
            } else {
                RequestAssurance::Conservative
            },
            builder,
            ctx,
            node,
            Some(launch.sources[0].0 as u32),
            "argument",
            Default::default(),
        );
        if let Some(detail) = launch.unmodeled_source() {
            input_operands(builder, ctx, node, &launch, launch.operands);
            perl_boundary(builder, node, detail);
            return;
        }
        if launch.sources.iter().any(|(_, source)| source.is_none()) {
            input_operands(builder, ctx, node, &launch, launch.operands);
            perl_boundary(builder, node, "Perl -e/-E source is runtime-selected");
            return;
        }
        let mut antecedents = vec![node];
        for (index, _) in &launch.sources {
            antecedents.push(crate::models::common::arg_node(builder, ctx, *index as u32));
        }
        let source_node = builder.node(
            effinterp_proto::ProvenanceKind::ModelApplication {
                model: "perl/literal-source@v1".into(),
            },
            &antecedents,
        );
        // Each -e contributes a line, not an implicit statement terminator.
        let source = launch
            .sources
            .iter()
            .filter_map(|(_, s)| *s)
            .collect::<Vec<_>>()
            .join("\n");
        input_operands(builder, ctx, node, &launch, launch.operands);
        if launch.literal_substitution().is_none() {
            analyze_perl_source(
                builder,
                ctx.nest,
                &source,
                ctx.cwd,
                ctx.runtime_cwd,
                Some(source_node),
                &launch.imports,
                ctx.depth,
            );
        }
        for domain in ["filesystem", "process"] {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
        }
    }
}

/// A `-M` module found under a `-Mlib=DIR`, `-I`, `PERL5LIB` or `PERLLIB`
/// directory is that file: those directories precede the installed ones in
/// `@INC`, `lib`'s first and the latest of them before the earlier. Its
/// source is not read as Perl, so it is recorded as code the launch runs. A
/// module found in none of them comes from the installed directories, which
/// this search does not cover.
fn load_modules(builder: &mut PlanBuilder, ctx: &InvocationCtx, launch: &Launch<'_>) {
    // An unknown startup option can install earlier search directories.
    if launch.unknown_libraries
        || ctx.environment_value("PERL5OPT").is_some_and(
            |value| !matches!(value, ResourceExpr::Literal { value } if value.is_empty()),
        )
    {
        return;
    }
    let inherited = inherited_module_directories(ctx, launch);
    for (module, libraries) in &launch.modules {
        let directories = launch.libraries[..*libraries]
            .iter()
            .rev()
            .copied()
            .map(Some)
            .chain(inherited.iter().map(Option::as_deref));
        let mut input = ctx.nest.source_input(
            builder,
            module,
            SourcePurpose::DependencySource,
            ExecutionContent::Unobserved {
                reason: ExecutionInputReason::ResolverUnavailable,
            },
            &builder.current_execution_component(),
        );
        input.role = ExecutionInputRole::UnexpectedSelected;
        input.phase = ExecutionPhase::Preload;
        input.selector = ExecutionSelector::RuntimeOption {
            option: "-M".into(),
        };
        record_perl_module_search(
            builder,
            ctx.nest,
            module,
            perl_module_candidates(
                ctx.runtime_cwd,
                &perl_module_file(module),
                true,
                directories,
            ),
            input,
        );
    }
}

/// Explicit include directories precede inherited Perl library paths.
/// PERLLIB is used only when PERL5LIB is unset.
fn inherited_module_directories(
    ctx: &InvocationCtx<'_>,
    launch: &Launch<'_>,
) -> Vec<Option<String>> {
    let library = ["PERL5LIB", "PERLLIB"]
        .into_iter()
        .find_map(|name| ctx.environment_value(name));
    let mut inherited = launch
        .include
        .iter()
        .map(|directory| directory.map(str::to_string))
        .collect::<Vec<_>>();
    if let Some(ResourceExpr::Literal { value }) = library {
        inherited.extend(
            value
                .split(':')
                .filter(|directory| !directory.is_empty())
                .map(|directory| Some(directory.to_string())),
        );
    } else if library.is_some() {
        inherited.push(None);
    }
    inherited
}

/// The files the implicit `-n`/`-p` input loop reads and `-i` rewrites in
/// place, from argument `first` on. The loop opens them whatever the program
/// is, so a script whose source is unknown still names them.
fn input_operands(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    launch: &Launch<'_>,
    first: usize,
) {
    if !launch.compile_only && (launch.in_place.is_some() || launch.loop_input) {
        // Stdin the command spells out or redirects from a file could be
        // replayed through the loop; only stdin from elsewhere is decided at
        // run time.
        let supplied_stdin = ctx
            .stdin
            .is_some_and(|stdin| stdin.file.is_some() || stdin.word.as_literal().is_some());
        let stdin_detail = if supplied_stdin {
            "Perl implicit input loop over supplied stdin is not analyzed"
        } else {
            "Perl implicit input loop selects stdin"
        };
        if first == ctx.argv.len() {
            perl_boundary(builder, node, stdin_detail);
        }
        for (index, operand) in ctx.argv.iter().enumerate().skip(first) {
            let Some(path) = operand
                .as_literal()
                .filter(|path| *path != "-" && !path.is_empty())
            else {
                perl_boundary(
                    builder,
                    node,
                    if operand.as_literal().is_some() {
                        stdin_detail
                    } else {
                        "Perl input operand is dynamic or selects stdin"
                    },
                );
                continue;
            };
            if launch.in_place.is_none()
                && (path.starts_with('|')
                    || path.ends_with('|')
                    || path.trim() != path
                    || path.starts_with(['<', '>', '+', '&']))
            {
                perl_boundary(
                    builder,
                    node,
                    "Perl diamond input operand can select a pipe or trimmed filename",
                );
                continue;
            }
            let content = launch.literal_substitution().and_then(|substitution| {
                let (namespace, path) = crate::paths::join_source_path(ctx.runtime_cwd, path)?;
                let SourceResolution::Source { source, .. } =
                    ctx.nest.resolve_data_file(builder, &path, namespace)
                else {
                    return None;
                };
                let output = substitution.apply(&source, ctx.nest.limits.max_source_bytes);
                if output.is_none() {
                    builder.note_saturated("max_source_bytes");
                }
                output
            });
            // The loop hands every line to the program as `$_`, which `-p`
            // and a bare `print` write out, so the read is program input as
            // awk's and sed's operands are.
            if launch.loop_input {
                operand_effect(
                    builder,
                    ctx,
                    node,
                    index as u32,
                    operand,
                    "filesystem.read",
                    program_input_attrs(),
                );
            }
            if let Some(extension) = launch.in_place {
                operand_effect(
                    builder,
                    ctx,
                    node,
                    index as u32,
                    operand,
                    "filesystem.write",
                    content
                        .map(|content| {
                            std::collections::BTreeMap::from([(
                                "resulting_content".into(),
                                effinterp_proto::AttrValue::String(content),
                            )])
                        })
                        .unwrap_or_default(),
                );
                if !extension.is_empty() {
                    let backup = if extension.contains('*') {
                        extension.replace('*', path)
                    } else {
                        format!("{path}{extension}")
                    };
                    operand_effect(
                        builder,
                        ctx,
                        node,
                        index as u32,
                        &crate::word::Word::literal(backup),
                        "filesystem.write",
                        Default::default(),
                    );
                }
            }
        }
    }
}

#[derive(Default)]
struct Launch<'a> {
    sources: Vec<(usize, Option<&'a str>)>,
    unknown: Vec<(usize, &'a str)>,
    display: bool,
    configuration: bool,
    compile_only: bool,
    unsupported: Option<String>,
    search_boundary: Option<String>,
    operands: usize,
    in_place: Option<&'a str>,
    loop_input: bool,
    print_input: bool,
    imports: PerlImports,
    /// `-I` directories, in order.
    include: Vec<Option<&'a str>>,
    unknown_libraries: bool,
    /// Directories `-Mlib=DIR` and `-M'lib DIR'` add, in order.
    libraries: Vec<&'a str>,
    /// Modules named by `-M` and `-m`, in order, each with how many of
    /// `libraries` were added before it.
    modules: Vec<(&'a str, usize)>,
}

impl<'a> Launch<'a> {
    fn unmodeled_source(&self) -> Option<&str> {
        if self.compile_only {
            Some("Perl -c compile-time code is not modeled")
        } else {
            self.unsupported.as_deref()
        }
    }

    fn literal_substitution(
        &self,
    ) -> Option<crate::models::literal_substitution::LiteralSubstitution<'_>> {
        let [(_, Some(source))] = self.sources.as_slice() else {
            return None;
        };
        (self.unsupported.is_none()
            && self.print_input
            && self.in_place.is_some()
            && self.modules.is_empty()
            && self.imports.require_search.is_none()
            && !source.contains(['$', '@']))
        .then(|| crate::models::literal_substitution::parse(source))
        .flatten()
    }

    fn parse(ctx: &'a InvocationCtx) -> Result<Self, PerlFailure> {
        let mut launch = Self::default();
        let mut i = 1;
        let mut bytes = 0;
        while i < ctx.argv.len() {
            if ctx.argv[i].as_literal().is_none()
                && crate::models::common::is_attached_inline_source(&ctx.argv[i], &["-e", "-E"])
            {
                launch.sources.push((i, None));
                i += 1;
                continue;
            }
            let Some(word) = ctx.argv[i].as_literal() else {
                // Before any -e source, a dynamic word is most likely the
                // script, whose source stays unknown either way; after one, it
                // could add source this launch never sees.
                if !launch.sources.is_empty() {
                    return Err("Perl launcher argument is dynamic".into());
                }
                // A `<(...)` operand is the script, named by a descriptor
                // the shell allocates.
                if ctx.script_operand_path(&ctx.argv[i]).is_some() {
                    break;
                }
                launch.unsupported = Some("Perl launcher argument is dynamic".into());
                break;
            };
            if word == "--" {
                i += 1;
                break;
            }
            if !word.starts_with('-') || word == "-" {
                break;
            }
            if matches!(word, "--help" | "--version") {
                launch.display = true;
                return Ok(launch);
            }
            if word.starts_with("--") {
                launch.unknown.push((i, word));
                i += 1;
                continue;
            }
            // Digits a -0 or -l switch consumes; clustered switches may follow them.
            let mut value_end = 0;
            for (offset, flag) in word[1..].char_indices() {
                if offset < value_end {
                    continue;
                }
                match flag {
                    'w' | 'X' => {}
                    'h' | '?' | 'v' => {
                        launch.display = true;
                        return Ok(launch);
                    }
                    'V' => {
                        launch.configuration = true;
                        launch.modules.push(("Config", launch.libraries.len()));
                        if word[offset + 2..].starts_with(':') {
                            break;
                        }
                    }
                    'c' => launch.compile_only = true,
                    'W' | 'T' | 't' | 'f' | 's' | 'U' | 'a' => {
                        launch.unsupported =
                            Some(format!("Perl -{flag} execution semantics are not modeled"));
                    }
                    'S' | 'u' | 'g' => {
                        launch.unsupported =
                            Some(format!("Perl -{flag} execution semantics are not modeled"));
                    }
                    'x' => return Err("Perl -x embedded script selection is not modeled".into()),
                    'd' | 'D' | 'F' => {
                        launch.unsupported =
                            Some(format!("Perl -{flag} execution semantics are not modeled"));
                        break;
                    }
                    'l' | '0' => {
                        launch.unsupported =
                            Some(format!("Perl -{flag} execution semantics are not modeled"));
                        value_end = offset
                            + 1
                            + word[offset + 2..]
                                .bytes()
                                .take_while(u8::is_ascii_digit)
                                .count();
                    }
                    'C' => {
                        launch.unsupported =
                            Some(format!("Perl -{flag} execution semantics are not modeled"));
                        if !word[offset + 2..].is_empty() {
                            if !word[offset + 2..].bytes().all(|c| c.is_ascii_digit()) {
                                return Err(
                                    format!("Perl -{flag} option suffix is not modeled").into()
                                );
                            }
                            break;
                        }
                    }
                    'I' => {
                        launch.search_boundary =
                            Some("Perl -I module search path is not modeled".into());
                        let mut directory = Some(&word[offset + 2..]);
                        if word[offset + 2..].is_empty() {
                            i += 1;
                            if i == ctx.argv.len() {
                                return Err("Perl -I directory is missing".into());
                            }
                            directory = ctx.argv[i].as_literal();
                        }
                        launch
                            .include
                            .push(directory.filter(|directory| !directory.is_empty()));
                        break;
                    }
                    'p' | 'n' => {
                        launch.loop_input = true;
                        launch.print_input |= flag == 'p';
                    }
                    'i' => {
                        launch.in_place = Some(&word[offset + 2..]);
                        break;
                    }
                    'e' | 'E' | 'M' | 'm' => {
                        let mut value = &word[offset + 2..];
                        if value.is_empty() {
                            if matches!(flag, 'M' | 'm') {
                                return Err(format!(
                                    "Perl -{flag} requires an attached module name"
                                )
                                .into());
                            }
                            i += 1;
                            let source = ctx
                                .argv
                                .get(i)
                                .ok_or_else(|| format!("Perl -{flag} source is missing"))?;
                            let Some(literal) = source.as_literal() else {
                                launch.sources.push((i, None));
                                break;
                            };
                            value = literal;
                        }
                        if matches!(flag, 'e' | 'E') {
                            bytes += value.len() + 1;
                            if bytes as u64 > ctx.nest.limits.max_source_bytes {
                                return Err(PerlFailure::SourceBytes);
                            }
                            launch.sources.push((i, Some(value)));
                        } else {
                            // `-M-Module` unimports, and `-MModule=a,b` or
                            // `-M'Module qw(a b)'` names an import list.
                            let module = value.strip_prefix('-').unwrap_or(value);
                            let (name, list) =
                                module.split_once(['=', ' ']).unwrap_or((module, ""));
                            launch.modules.push((name, launch.libraries.len()));
                            // `use lib` takes effect before the next module
                            // loads; `-M-lib` removes directories instead.
                            // Only plain directory names are read. One
                            // list is stored last first, because the search
                            // reads `libraries` backwards.
                            let mut literal_lib =
                                name == "lib" && !value.starts_with('-') && flag == 'M';
                            if name == "lib" && !value.starts_with('-') {
                                for directory in list
                                    .split([',', ' '])
                                    .rev()
                                    .map(|directory| directory.trim_matches(['"', '\'']))
                                {
                                    if directory.is_empty()
                                        || directory.contains(['$', '@', '(', ')', '`'])
                                    {
                                        literal_lib = false;
                                        launch.unknown_libraries = true;
                                    } else {
                                        launch.libraries.push(directory);
                                    }
                                }
                            }
                            if literal_lib {
                                launch.search_boundary =
                                    Some("Perl module import \"lib\" is not modeled".into());
                            } else if let Err(detail) = launch.imports.add(value, flag == 'M') {
                                launch.unsupported = Some(detail);
                            }
                        }
                        break;
                    }
                    _ => {
                        // A suffix may be the option's attached value rather
                        // than more short switches. Resume at the next word.
                        launch.unknown.push((i, word));
                        break;
                    }
                }
            }
            i += 1;
        }
        launch.operands = i;
        Ok(launch)
    }
}
