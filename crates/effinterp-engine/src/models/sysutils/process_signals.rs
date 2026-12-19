use effinterp_proto::{
    AttrValue, CoverageLevel, Domain, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, scan};
use crate::models::common::{Attrs, arg_effect};
use crate::models::{CommandModel, InvocationCtx};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

/// Process signals name executable targets for `killall` and `pkill`.
/// A PID can name a specific launch when its shell supplied the value.
pub(super) struct ProcessSignals;

impl CommandModel for ProcessSignals {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "process"]
    }

    fn id(&self) -> &'static str {
        "util/kill@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["kill", "killall", "pkill"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let head = ctx.argv[0].as_literal();
        let direct_pid = head.and_then(|name| name.rsplit('/').next()) == Some("kill");
        if direct_pid {
            self.signal_pids(
                builder,
                ctx,
                model_node,
                head == Some("kill") && builder.is_shell_launch(),
            );
        } else {
            record_process_name_comparisons(builder, ctx, model_node);
            let args = scan(
                ctx.argv,
                &FlagSpec {
                    allow_abbreviation: false,
                    value_flags: &["-s", "--signal"],
                    known_flags: &[],
                },
            );
            let force = ctx.argv[1..]
                .iter()
                .any(|word| matches!(word.as_literal(), Some("-9" | "-KILL" | "-SIGKILL")))
                || args
                    .value_of(&["-s", "--signal"])
                    .and_then(Word::as_literal)
                    .is_some_and(force_signal);
            let attributes = signal_attributes(force);
            for (index, operand) in args.operands {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    "process.signal",
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::Process {
                            executable: operand.render_raw(),
                            path: None,
                            argv: Vec::new(),
                            cwd: None,
                        },
                    },
                    attributes.clone(),
                );
            }
        }
        builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
    }
}

/// Read comparison options separately from the existing signal-effect model.
/// BSD killall's -I is interactive, not the Linux psmisc case-folding option.
fn record_process_name_comparisons(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    model_node: ProvenanceRef,
) {
    use crate::locale_match::{LocaleCategory, record_invocation_locale_match};
    use effinterp_proto::OsDialect;

    let dialect = ctx.utility_dialect(builder);
    let (kind, case_flag, value_flags, known_flags): (&str, &str, &[&str], &[&str]) =
        match crate::models::utility_name(ctx.argv, ctx.os_dialect(builder)).as_ref() {
            "pkill" if dialect != OsDialect::Windows => (
                "pkill_ignore_case",
                "-i",
                &[
                    "-F",
                    "-G",
                    "-P",
                    "-U",
                    "-g",
                    "-s",
                    "-t",
                    "-u",
                    "-O",
                    "-r",
                    "--signal",
                    "--pidfile",
                    "--group",
                    "--parent",
                    "--uid",
                    "--pgroup",
                    "--session",
                    "--terminal",
                    "--euid",
                    "--older",
                    "--runstates",
                    "--ns",
                    "--nslist",
                ],
                &[
                    "-i",
                    "-f",
                    "-x",
                    "-n",
                    "-o",
                    "-v",
                    "-c",
                    "-e",
                    "-l",
                    "-L",
                    "-V",
                    "--ignore-case",
                    "--full",
                    "--exact",
                    "--newest",
                    "--oldest",
                    "--inverse",
                    "--count",
                    "--echo",
                    "--logpidfile",
                    "--help",
                    "--version",
                ],
            ),
            "killall" if dialect == OsDialect::Linux => (
                "killall_ignore_case",
                "-I",
                &[
                    "-s",
                    "-u",
                    "-y",
                    "-o",
                    "-n",
                    "-Z",
                    "--signal",
                    "--user",
                    "--younger-than",
                    "--older-than",
                    "--ns",
                    "--context",
                ],
                &[
                    "-I",
                    "-e",
                    "-g",
                    "-i",
                    "-q",
                    "-r",
                    "-v",
                    "-w",
                    "-l",
                    "-V",
                    "--ignore-case",
                    "--exact",
                    "--process-group",
                    "--interactive",
                    "--quiet",
                    "--regexp",
                    "--verbose",
                    "--wait",
                    "--list",
                    "--help",
                    "--version",
                ],
            ),
            _ => return,
        };
    let parsed = scan(
        ctx.argv,
        &FlagSpec {
            allow_abbreviation: false,
            value_flags,
            known_flags,
        },
    );
    if parsed.operands.is_empty()
        || parsed.informational(ctx.argv)
        || parsed.has(&["-V", "--list"])
        || kind == "killall_ignore_case" && parsed.has(&["-l"])
        || parsed
            .unknown_flags
            .iter()
            .any(|(_, name)| !name.strip_prefix('-').is_some_and(signal_name))
    {
        return;
    }
    if let Some(flag) = parsed.flags.iter().find(|flag| {
        flag.name == case_flag || dialect == OsDialect::Linux && flag.name == "--ignore-case"
    }) {
        record_invocation_locale_match(
            builder,
            ctx,
            model_node,
            flag.index,
            kind,
            LocaleCategory::CharacterType,
        );
    }
}

impl ProcessSignals {
    fn signal_pids(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        shell_builtin: bool,
    ) {
        let Some(request) = kill_request(ctx.argv, Word::as_literal, shell_builtin) else {
            return;
        };
        let operands = &ctx.argv[request.operands..];
        let group_separator = ctx.argv[1..request.operands]
            .iter()
            .any(|word| word.as_literal() == Some("--"));
        let targets_known = request.signal_known
            && operands.iter().all(|word| {
                word.as_literal()
                    .is_some_and(|text| positive_pid(text).is_some())
                    || symbolic_signal_target(word, group_separator).is_some()
            });
        let attributes = signal_attributes(request.force);
        for (offset, operand) in operands.iter().enumerate() {
            let resource = targets_known
                .then(|| symbolic_signal_target(operand, group_separator))
                .flatten()
                .unwrap_or_else(|| unresolved_resource("process"));
            arg_effect(
                builder,
                ctx,
                model_node,
                (request.operands + offset) as u32,
                "process.signal",
                resource,
                attributes.clone(),
            );
        }
    }
}

fn force_signal(signal: &str) -> bool {
    signal == "9" || signal.eq_ignore_ascii_case("KILL") || signal.eq_ignore_ascii_case("SIGKILL")
}

fn signal_attributes(force: bool) -> Attrs {
    let mut attributes = Attrs::new();
    if force {
        attributes.insert("force".into(), AttrValue::Bool(true));
    }
    attributes
}

fn symbolic_signal_target(operand: &Word, group_separator: bool) -> Option<ResourceExpr> {
    match operand.parts.as_slice() {
        [WordPart::Value(value)]
            if value.background_launch().is_some()
                || value.selected_background_job().is_some()
                || value.captured_file_path().is_some() =>
        {
            Some(value.clone())
        }
        [WordPart::Literal(sign), WordPart::Value(value)]
            if group_separator && sign == "-" && value.background_launch().is_some() =>
        {
            Some(ResourceExpr::Property {
                base: Box::new(value.clone()),
                name: "process.group".into(),
            })
        }
        _ => None,
    }
}

struct KillRequest {
    operands: usize,
    force: bool,
    signal_known: bool,
}

/// Owns which positions the kill grammar can treat as PID operands.
fn kill_request<'a, T>(
    argv: &'a [T],
    literal: impl Fn(&'a T) -> Option<&'a str>,
    shell_builtin: bool,
) -> Option<KillRequest> {
    let at = |index| argv.get(index).and_then(&literal);
    let (start, signal, signal_known) = match at(1) {
        Some(option @ ("-s" | "-n" | "--signal"))
            if option == "-s" || option == if shell_builtin { "-n" } else { "--signal" } =>
        {
            argv.get(2)?;
            let signal = at(2);
            let known = if option == "-n" {
                signal.is_some_and(|number| number.parse::<u8>().is_ok_and(|number| number <= 31))
            } else {
                signal.is_some_and(signal_name)
            };
            (3, signal, known)
        }
        Some("--") => {
            return Some(KillRequest {
                operands: 2,
                force: false,
                signal_known: true,
            });
        }
        Some("-l" | "-L" | "--list" | "--table" | "--help" | "--version") => return None,
        Some(option) if shell_builtin && option.starts_with("--") => return None,
        Some(option) if option.starts_with('-') => {
            let signal = option
                .strip_prefix("--signal=")
                .or_else(|| option.strip_prefix('-'));
            (2, signal, signal.is_some_and(signal_name))
        }
        _ => (1, None, true),
    };
    Some(KillRequest {
        operands: start + usize::from(at(start) == Some("--")),
        force: signal.is_some_and(force_signal),
        signal_known,
    })
}

pub(crate) fn shell_kill_operands<'a, T>(
    argv: &'a [T],
    literal: impl Fn(&'a T) -> Option<&'a str>,
) -> Option<usize> {
    let request = kill_request(argv, literal, true)?;
    request.signal_known.then_some(request.operands)
}

fn signal_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let name = upper.strip_prefix("SIG").unwrap_or(&upper);
    matches!(
        name,
        "HUP"
            | "INT"
            | "QUIT"
            | "ILL"
            | "TRAP"
            | "ABRT"
            | "BUS"
            | "FPE"
            | "KILL"
            | "USR1"
            | "SEGV"
            | "USR2"
            | "PIPE"
            | "ALRM"
            | "TERM"
            | "CHLD"
            | "CONT"
            | "STOP"
            | "TSTP"
            | "TTIN"
            | "TTOU"
            | "URG"
            | "XCPU"
            | "XFSZ"
            | "VTALRM"
            | "PROF"
            | "WINCH"
            | "IO"
            | "SYS"
    ) || name.parse::<u8>().is_ok_and(|value| value <= 31)
}

/// A positive literal PID requested by a modeled kill, independent of any
/// evidence tying it to a background launch.
pub fn literal_kill_pid(argv: &[ResourceExpr], index: usize, shell_launch: bool) -> Option<u32> {
    fn word_text(word: &ResourceExpr) -> Option<&str> {
        match word {
            ResourceExpr::Literal { value } => Some(value),
            _ => None,
        }
    }
    let head = word_text(argv.first()?)?;
    if head.rsplit('/').next()? != "kill" {
        return None;
    }
    let request = kill_request(argv, word_text, shell_launch && head == "kill")?;
    let operands = request.operands;
    if !request.signal_known
        || index < operands
        || !argv.get(operands..)?.iter().all(|word| {
            word_text(word).and_then(positive_pid).is_some()
                || word.background_launch().is_some()
                || word.selected_background_job().is_some()
                || word.captured_file_path().is_some()
        })
    {
        return None;
    }
    positive_pid(word_text(argv.get(index)?)?)
}

pub fn positive_pid(text: &str) -> Option<u32> {
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let pid = text.parse::<i32>().ok()?;
    (pid > 0).then_some(pid as u32)
}
