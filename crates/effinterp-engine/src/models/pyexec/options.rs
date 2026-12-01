use super::{PythonControls, apply_python_environment};
use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::models::args::strip_literal_prefix;
use crate::models::common::unrecognized_arguments_boundary;
use crate::models::registry::launcher::LauncherArgument;
use crate::word::Word;
use effinterp_proto::{OsDialect, ProvenanceRef, ResourceExpr};
use std::collections::BTreeSet;

enum InitialOption {
    End,
    Stdin,
    Help,
    Version,
}

enum ClusterLong {
    Help,
    HashBasedPycs,
}

enum ShortOption {
    Simple(ShortFlag),
    Argument(ShortArgument),
}

enum ShortFlag {
    Help,
    Version,
    Isolated,
    IgnoreEnvironment,
    NoSite,
    NoUserSite,
    SafePath,
    Inspect,
    Optimize,
    SkipFirstLine,
    NoBytecode,
    Silent,
}

enum ShortArgument {
    Inline,
    Module,
    WarningFilter,
    XOption,
}

enum XOption {
    Utf8,
    Tracemalloc,
    IntMaxStrDigits,
    CpuCount,
    Gil,
    NumericBoolean,
    ImportTime,
    FrozenModules,
    Presite,
    PycachePrefix,
    BuildDependentOutput,
}

include!(concat!(env!("OUT_DIR"), "/python_options.rs"));

pub(super) enum PythonProgram {
    Exit,
    Inline(LauncherArgument),
    Module(LauncherArgument),
    File(LauncherArgument),
    Stdin(Option<u32>),
}

impl PythonProgram {
    pub(super) fn operand(argument: Option<LauncherArgument>) -> Self {
        match argument {
            None => Self::Stdin(None),
            Some(arg) if arg.word.as_literal() == Some("-") => Self::Stdin(Some(arg.index)),
            Some(arg) => Self::File(arg),
        }
    }
}

fn component(argv: &[Word]) -> Option<&str> {
    argv.first()?.as_literal()?.rsplit('/').next()
}

pub(super) fn python_minor(argv: &[Word]) -> Option<u8> {
    component(argv)?.strip_prefix("python3.")?.parse().ok()
}

pub(super) fn is_cpython_3(argv: &[Word]) -> bool {
    matches!(component(argv), Some("python" | "python3")) || python_minor(argv).is_some()
}

pub(super) fn python_options(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) -> (PythonProgram, PythonControls) {
    let mut controls = PythonControls::default();
    let mut rejected = Vec::new();
    let program = read_options(
        ctx.argv,
        ctx.os_dialect(builder),
        &mut controls,
        &mut rejected,
        |reason| builder.argument_rejection(model_node, reason),
    );
    if !rejected.is_empty() {
        builder.argument_rejection(model_node, "Python may reject an interpreter option");
    }
    unrecognized_arguments_boundary(builder, model_node, &["process"], &rejected);
    apply_python_environment(ctx, &mut controls);
    (program, controls)
}

/// The external program selected by CPython's argv before it evaluates code.
pub enum PythonLaunchSource {
    /// Index in the process arguments, which exclude the executable.
    File(usize),
    Module(String),
}

/// Read the CPython selector for a process whose arguments exclude argv[0].
pub fn python_launch_source(
    executable: &str,
    arguments: &[ResourceExpr],
) -> Option<PythonLaunchSource> {
    let argv = std::iter::once(Word::literal(executable))
        .chain(arguments.iter().map(crate::nest::argument_word))
        .collect::<Vec<_>>();
    if !is_cpython_3(&argv) {
        return None;
    }
    match read_options(
        &argv,
        OsDialect::Unknown,
        &mut PythonControls::default(),
        &mut Vec::new(),
        |_| {},
    ) {
        PythonProgram::File(argument) => {
            Some(PythonLaunchSource::File(argument.index as usize - 1))
        }
        PythonProgram::Module(argument) => Some(PythonLaunchSource::Module(
            argument.word.as_literal()?.into(),
        )),
        PythonProgram::Exit | PythonProgram::Inline(_) | PythonProgram::Stdin(_) => None,
    }
}

// CPython 3.13.9 and 3.14.0, Python/getopt.c and config_parse_cmdline in
// Python/initconfig.c. Help exits immediately. Version accumulates until
// getopt stops, and -c and -m end option parsing even inside a short cluster.
fn read_options(
    argv: &[Word],
    os: OsDialect,
    controls: &mut PythonControls,
    rejected: &mut Vec<(u32, String)>,
    mut reject: impl FnMut(&str),
) -> PythonProgram {
    let minor = python_minor(argv);
    let mut seen_xoptions = BTreeSet::new();
    let mut version = false;
    let mut index = 1;
    'argv: while let Some(word) = argv.get(index) {
        let option_index = index;
        let literal = word.as_literal();
        match literal.and_then(|option| initial_option(option, os)) {
            Some(InitialOption::End) => {
                index += 1;
                break;
            }
            Some(InitialOption::Stdin) => break,
            Some(InitialOption::Help) => return PythonProgram::Exit,
            Some(InitialOption::Version) => {
                version = true;
                index += 1;
                continue;
            }
            None => {}
        }
        let Some(cluster) = word.literal_prefix().strip_prefix('-') else {
            break;
        };
        if cluster.is_empty() {
            break;
        }
        let mut invalid = false;
        for (offset, letter) in cluster.char_indices() {
            let tail = &cluster[offset + letter.len_utf8()..];
            if letter == '-' {
                match literal.and_then(|_| cluster_long_option(tail, minor)) {
                    Some(ClusterLong::Help) if !invalid => return PythonProgram::Exit,
                    Some(ClusterLong::HashBasedPycs) => {
                        index += 1;
                        let Some(value) = argv.get(index) else {
                            reject("Python --check-hash-based-pycs requires a value");
                            return PythonProgram::Exit;
                        };
                        match value.as_literal() {
                            Some("default") => {}
                            Some("always" | "never") => controls.boundaries.push(
                                "Python --check-hash-based-pycs cache validation is unobserved"
                                    .into(),
                            ),
                            Some(_) => reject(
                                "Python --check-hash-based-pycs requires default, always, or never",
                            ),
                            None => controls
                                .boundaries
                                .push("Python --check-hash-based-pycs value is unknown".into()),
                        }
                    }
                    _ if tail.is_empty() && literal.is_some() => {
                        index += 1;
                        break 'argv;
                    }
                    _ => invalid = true,
                }
                break;
            }
            match short_option(letter, minor) {
                Some(ShortOption::Argument(argument)) => {
                    if invalid {
                        rejected.push((index as u32, word.render_raw()));
                    }
                    let value = if tail.is_empty() && literal.is_some() {
                        index += 1;
                        argv.get(index).cloned()
                    } else {
                        Some(strip_literal_prefix(word, 1 + offset + letter.len_utf8()))
                    };
                    let Some(value) = value else {
                        reject(&format!("Python -{letter} requires a value"));
                        return PythonProgram::Exit;
                    };
                    let arg = || LauncherArgument {
                        index: index as u32,
                        word: value.clone(),
                    };
                    match argument {
                        ShortArgument::Inline if !version => return PythonProgram::Inline(arg()),
                        ShortArgument::Module if !version => return PythonProgram::Module(arg()),
                        ShortArgument::Inline | ShortArgument::Module => {
                            return PythonProgram::Exit;
                        }
                        ShortArgument::WarningFilter => warning_filter(controls, &value),
                        ShortArgument::XOption => {
                            xoption(controls, &value, minor, &mut seen_xoptions)
                        }
                    }
                    invalid = false;
                    break;
                }
                Some(ShortOption::Simple(flag)) => match flag {
                    ShortFlag::Help if !invalid => return PythonProgram::Exit,
                    ShortFlag::Version if !invalid => version = true,
                    ShortFlag::Isolated => {
                        controls.isolated = true;
                        controls.ignore_environment = true;
                        controls.no_user_site = true;
                        controls.safe_path = true;
                    }
                    ShortFlag::IgnoreEnvironment => controls.ignore_environment = true,
                    ShortFlag::NoSite => controls.no_site = true,
                    ShortFlag::NoUserSite => controls.no_user_site = true,
                    ShortFlag::SafePath => controls.safe_path = true,
                    ShortFlag::Inspect => controls.inspect = true,
                    ShortFlag::Optimize => controls.optimize += 1,
                    ShortFlag::SkipFirstLine => controls.skip_first_line = true,
                    ShortFlag::NoBytecode => controls.no_bytecode = true,
                    ShortFlag::Silent => {}
                    ShortFlag::Help | ShortFlag::Version => invalid = true,
                },
                None => invalid = true,
            }
        }
        if invalid {
            rejected.push((option_index as u32, word.render_raw()));
        } else if literal.is_none()
            && !cluster
                .chars()
                .any(|letter| matches!(short_option(letter, minor), Some(ShortOption::Argument(_))))
        {
            controls.boundaries.push(format!(
                "Python {} option word is unknown",
                word.literal_prefix()
            ));
        }
        index += 1;
    }
    if version {
        PythonProgram::Exit
    } else {
        PythonProgram::operand(argv.get(index).map(|word| LauncherArgument {
            index: index as u32,
            word: word.clone(),
        }))
    }
}

fn warning_filter(controls: &mut PythonControls, value: &Word) {
    controls.warnings = true;
    let Some(value) = value.as_literal() else {
        controls
            .boundaries
            .push("Python -W filter value is unknown".into());
        return;
    };
    // warnings._setoption accepts action prefixes; a dotted category imports
    // its module. An invalid action is ignored before the category is read.
    let fields = value.split(':').map(str::trim).collect::<Vec<_>>();
    if fields.len() > 5 {
        return;
    }
    let action = fields[0];
    if [
        "default", "always", "all", "error", "ignore", "module", "once",
    ]
    .iter()
    .any(|name| name.starts_with(action))
        && fields.get(2).is_some_and(|category| category.contains('.'))
    {
        controls
            .boundaries
            .push("Python -W warning category module source is unknown".into());
    }
}

fn xoption(
    controls: &mut PythonControls,
    word: &Word,
    minor: Option<u8>,
    seen: &mut BTreeSet<String>,
) {
    let Some(value) = word.as_literal() else {
        controls
            .boundaries
            .push("Python -X option value is unknown".into());
        return;
    };
    let (name, value) = value
        .split_once('=')
        .map_or((value, None), |(name, value)| (name, Some(value)));
    if !seen.insert(name.to_string()) {
        return;
    }
    let number = |value: &str| {
        if value.is_empty() {
            Some(0)
        } else {
            value.trim_start().parse::<i32>().ok()
        }
    };
    let boolean = matches!(value, Some("0" | "1"));
    let valid = match xoption_class(name, minor) {
        Some(XOption::Utf8) => value.is_none() || boolean,
        Some(XOption::Tracemalloc) => {
            value.is_none_or(|value| number(value).is_some_and(|n| n >= 0))
        }
        Some(XOption::IntMaxStrDigits) => {
            value.is_some_and(|value| number(value).is_some_and(|n| n == 0 || n >= 640))
        }
        Some(XOption::CpuCount) => {
            value.is_some_and(|value| value == "default" || number(value).is_some_and(|n| n > 0))
        }
        Some(XOption::Gil) => {
            if value == Some("0") {
                controls
                    .boundaries
                    .push("Python -X gil=0 requires a free-threaded build".into());
            }
            boolean
        }
        Some(XOption::NumericBoolean) => value.and_then(number).is_some_and(|n| matches!(n, 0 | 1)),
        Some(XOption::ImportTime) => value.and_then(number).is_none_or(|n| (0..=2).contains(&n)),
        Some(XOption::FrozenModules) => {
            controls.frozen_modules_off = value == Some("off");
            matches!(value, None | Some("" | "on" | "off"))
        }
        Some(XOption::Presite) if value.is_some_and(|value| !value.is_empty()) => {
            // Only a debug build uses the name. The executable spelling
            // alone supplies neither its build configuration nor its sys.path.
            controls
                .boundaries
                .push("Python -X presite startup module is unobserved".into());
            true
        }
        Some(XOption::PycachePrefix) if value.is_some_and(|value| !value.is_empty()) => {
            controls
                .boundaries
                .push("Python -X pycache_prefix bytecode cache paths are unobserved".into());
            true
        }
        Some(XOption::BuildDependentOutput) => {
            controls.boundaries.push(format!(
                "Python -X {name} output depends on the interpreter build and platform"
            ));
            true
        }
        // All remaining built-in names with no independent resource effect,
        // and arbitrary values made available only through sys._xoptions.
        _ => true,
    };
    if !valid {
        controls
            .boundaries
            .push(format!("Python -X {name} has an invalid value"));
    }
}
