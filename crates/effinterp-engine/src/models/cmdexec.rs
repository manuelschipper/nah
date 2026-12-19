//! The Windows command models. `cmd`'s `/c` and `/k` run the rest of the
//! command line, which is analyzed as a nested cmd subject; cmd takes that
//! string from the raw line, so the value may be attached to the switch itself
//! (`/Cdel x`). `certutil` models the URL cache verb, which fetches a URL and
//! writes what it fetched, and its codec verbs, which decode or encode one
//! file into another. `findstr` (in `findstr.rs`) searches files or stdin.
//! `bitsadmin /transfer` downloads or uploads its file pairs. `xcopy` and
//! `robocopy` read their source and write their destination.

use std::collections::BTreeMap;

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, CoverageLevel, Domain, PathPlatform, ProvenanceRef,
    ResourceExpr, Subject, filesystem_path,
};

use crate::TransferBinding;
use crate::builder::PlanBuilder;
use crate::models::common::{
    CodeInput, arg_effect, arg_node, boundary, code_execution, declare_code_input, dynamic_source,
    executed_file_read, fs_arg_effect, program_input_attrs, program_output_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::word::Word;

mod findstr;
use findstr::Findstr;

pub(super) fn cmdexec_models() -> Vec<Box<dyn CommandModel>> {
    vec![
        Box::new(Cmd),
        Box::new(Certutil),
        Box::new(Findstr),
        Box::new(Bitsadmin),
        Box::new(Copier::Xcopy),
        Box::new(Copier::Robocopy),
    ]
}

/// Switches accepted before the command string. `/e`, `/f` and `/v` carry an
/// `:on`/`:off` value; the rest are plain selectors.
const SWITCHES: [&str; 9] = ["a", "u", "q", "d", "s", "e", "f", "v", "t"];

struct Cmd;

impl CommandModel for Cmd {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "cmd/cmd@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["cmd", "cmd.exe"]
    }

    /// An interactive cmd runs the lines its standard input supplies, as
    /// `sh` with no script does, so those bytes are its code.
    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        use crate::models::{ModelBindingEnd, ModelCausalBinding};
        use effinterp_model_schema::EffectSelection;
        use effinterp_proto::{CausalAssurance, Port};
        if !matches!(
            cmd_start(argv),
            CmdStart::Interactive | CmdStart::UnknownSwitches(_) | CmdStart::Unread(_)
        ) {
            return Vec::new();
        }
        vec![
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Stdin),
                to: ModelBindingEnd::Port(Port::Code),
            },
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: ModelBindingEnd::Port(Port::Code),
                to: ModelBindingEnd::Effect {
                    operation: "process.code_execution".into(),
                    selection: EffectSelection::All,
                },
            },
        ]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        match cmd_start(ctx.argv) {
            CmdStart::Help => {}
            CmdStart::Command {
                index,
                attached,
                unknown_switches,
            } => {
                for _ in 0..unknown_switches {
                    unknown_switch_boundary(builder, model_node);
                }
                self.command(builder, ctx, model_node, index, &attached)
            }
            CmdStart::UnknownSwitches(count) => {
                for _ in 0..count {
                    unknown_switch_boundary(builder, model_node);
                }
                declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
                dynamic_source(builder, model_node, "cmd interactive interpreter");
            }
            CmdStart::Unread(detail) => {
                declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
                dynamic_source(builder, model_node, detail);
            }
            // The lines cmd reads are whatever reaches its standard input:
            // a pipe, a redirected file, or the connection a socket handler
            // (`ncat -e cmd.exe`) gives it.
            CmdStart::Interactive => {
                declare_code_input(builder, ctx, model_node, CodeInput::Stdin);
                dynamic_source(builder, model_node, "cmd interactive interpreter");
            }
        }
    }
}

/// What a cmd invocation runs, read from the switches before `/c` or `/k`.
enum CmdStart {
    /// `/?` prints help and runs nothing.
    Help,
    /// `/c` or `/k` at argv `index`, with the text attached to the switch,
    /// after `unknown_switches` switches this model does not read.
    Command {
        index: usize,
        attached: String,
        unknown_switches: usize,
    },
    /// No `/c` or `/k`: cmd reads its commands from standard input.
    Interactive,
    /// No `/c` or `/k`, after switches this model does not read, which may
    /// change how cmd reads its input.
    UnknownSwitches(usize),
    /// An argument this model cannot read as a switch or operand.
    Unread(&'static str),
}

/// cmd may refuse a switch outside `SWITCHES`, or read it in a way this
/// model does not know.
fn unknown_switch_boundary(builder: &mut PlanBuilder, model_node: ProvenanceRef) {
    builder.argument_rejection(model_node, "cmd may reject a switch before /c or /k");
    dynamic_source(builder, model_node, "cmd switch is not modeled");
}

fn cmd_start(argv: &[Word]) -> CmdStart {
    let mut unknown_switches = 0;
    for (index, word) in argv.iter().enumerate().skip(1) {
        let Some(argument) = word.as_literal() else {
            return CmdStart::Unread("cmd switch is not a literal argument");
        };
        // Git Bash rewrites a lone `/c` as a path, so a command run from
        // it spells the switch `//c`, which reaches cmd as `/c`.
        let argument = argument
            .strip_prefix('/')
            .filter(|switch| switch.starts_with('/'))
            .unwrap_or(argument);
        let Some(switch) = argument.strip_prefix('/') else {
            // Wine and ReactOS scan the raw line for slash switches.
            // Text before a switch can be ignored on that reading.
            if argument.contains('/') {
                return CmdStart::Unread("cmd switch is embedded in an operand");
            }
            continue;
        };
        if switch == "?" {
            return CmdStart::Help;
        }
        let name = switch
            .chars()
            .next()
            .map(|name| name.to_ascii_lowercase())
            .unwrap_or_default();
        if name == 'c' || name == 'k' {
            return CmdStart::Command {
                index,
                attached: switch[name.len_utf8()..].to_string(),
                unknown_switches,
            };
        }
        let value = switch.split_once(':').map_or(switch, |(name, _)| name);
        unknown_switches += usize::from(
            value.len() != 1 || !SWITCHES.contains(&value.to_ascii_lowercase().as_str()),
        );
    }
    match unknown_switches {
        0 => CmdStart::Interactive,
        count => CmdStart::UnknownSwitches(count),
    }
}

impl Cmd {
    /// The command string is the text attached to `/c` plus every remaining
    /// argument; cmd reads it from the raw command line, not from argv.
    fn command(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        index: usize,
        attached: &str,
    ) {
        let words = ctx.argv[index + 1..]
            .iter()
            .map(|word| word.as_literal())
            .collect::<Option<Vec<_>>>();
        let Some(words) = words else {
            let dynamic = ctx.argv[index + 1..]
                .iter()
                .position(|word| word.as_literal().is_none())
                .map(|offset| index + 1 + offset)
                .expect("nonliteral cmd tail has a dynamic argument");
            if attached.is_empty()
                && ctx.argv.len() == index + 2
                && crate::paths::bound_shell_path(&ctx.argv[dynamic], ctx.cwd_resource.as_ref())
                    .is_some_and(|path| builder.has_bound_shell_write(&path))
            {
                let read = executed_file_read(
                    builder,
                    ctx,
                    model_node,
                    dynamic as u32,
                    &ctx.argv[dynamic],
                    program_input_attrs(),
                );
                declare_code_input(builder, ctx, model_node, CodeInput::File(read));
            } else {
                declare_code_input(
                    builder,
                    ctx,
                    model_node,
                    CodeInput::Argument(dynamic as u32),
                );
            }
            dynamic_source(
                builder,
                model_node,
                "cmd command string contains a dynamic argument",
            );
            return;
        };
        let source = std::iter::once(attached)
            .filter(|attached| !attached.is_empty())
            .chain(words)
            .collect::<Vec<_>>()
            .join(" ");
        if source.is_empty() {
            return;
        }
        code_execution(
            effinterp_proto::RequestAssurance::Conservative,
            builder,
            ctx,
            model_node,
            Some(index as u32),
            "argument",
            BTreeMap::new(),
        );
        let mut provenance = vec![model_node];
        provenance
            .extend((index..ctx.argv.len()).map(|index| arg_node(builder, ctx, index as u32)));
        ctx.nest_subject(
            builder,
            Subject::Source {
                dialect: None,
                language: "cmd".to_string(),
                source,
                cwd: ctx.cwd.map(str::to_string),
                context: Default::default(),
            },
            &provenance,
        );
    }
}

/// certutil's file-transfer verbs. Microsoft documents the URL cache verb as
/// `certutil [options] -URLcache [URL | CRL | * [delete]]` accepting `[-f]
/// [-split]`, where `-f` "forces fetching a specific URL and updating the
/// cache" and `-split` "Split embedded ASN.1 elements, and save to files".
/// The LOLBAS catalogue records that `-URLcache -f URL FILE` also saves the
/// fetched bytes as FILE, so either option gives them a name on disk. The
/// codec verbs `-decode`, `-decodehex`, `-encode` and `-encodehex` read
/// `InFile` and write its decoded or encoded bytes to `OutFile`, taking `[-f]`
/// to overwrite. Every other verb, and every cache selector whose entries
/// this invocation does not name, stays unmodeled.
struct Certutil;

/// The options the modeled verbs document, after stripping the switch prefix.
const CERTUTIL_OPTIONS: [&str; 2] = ["f", "split"];

/// Domains the modeled verbs can reach.
const CERTUTIL_DOMAINS: [&str; 3] = ["filesystem", "network", "process"];

/// The verb one certutil invocation runs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CertutilVerb {
    UrlCache,
    VerifyCtl,
    /// `-decode`/`-decodehex` (`decode`) or `-encode`/`-encodehex`.
    Codec {
        decode: bool,
        hex: bool,
    },
}

/// The verb, its argv index, the options it was given, the switches
/// outside them, and the operands after the verb.
struct CertutilArguments<'w> {
    verb: Option<(usize, CertutilVerb)>,
    split: bool,
    force: bool,
    unknown: Vec<(u32, String)>,
    operands: Vec<(u32, &'w Word)>,
}

fn certutil_arguments(argv: &[Word]) -> CertutilArguments<'_> {
    let mut arguments = CertutilArguments {
        verb: None,
        split: false,
        force: false,
        unknown: Vec::new(),
        operands: Vec::new(),
    };
    for (index, word) in argv.iter().enumerate().skip(1) {
        let switch = word.as_literal().filter(|text| {
            text.starts_with('-')
                || text
                    .strip_prefix('/')
                    .is_some_and(|rest| !rest.contains(['/', '\\']))
        });
        match switch {
            Some(text) => {
                let lower = text[1..].to_ascii_lowercase();
                let verb = match lower.as_str() {
                    "urlcache" => Some(CertutilVerb::UrlCache),
                    "verifyctl" => Some(CertutilVerb::VerifyCtl),
                    "decode" => Some(CertutilVerb::Codec {
                        decode: true,
                        hex: false,
                    }),
                    "decodehex" => Some(CertutilVerb::Codec {
                        decode: true,
                        hex: true,
                    }),
                    "encode" => Some(CertutilVerb::Codec {
                        decode: false,
                        hex: false,
                    }),
                    "encodehex" => Some(CertutilVerb::Codec {
                        decode: false,
                        hex: true,
                    }),
                    _ => None,
                };
                match verb {
                    // A second verb leaves which one certutil runs to its own
                    // argument reading.
                    Some(_) if arguments.verb.is_some() => {
                        arguments.unknown.push((index as u32, text.to_string()))
                    }
                    Some(verb) => arguments.verb = Some((index, verb)),
                    None if CERTUTIL_OPTIONS.contains(&lower.as_str()) => {
                        arguments.split |= lower == "split";
                        arguments.force |= lower == "f";
                    }
                    None => arguments.unknown.push((index as u32, text.to_string())),
                }
            }
            _ => {
                if arguments.verb.is_some() {
                    arguments.operands.push((index as u32, word));
                }
            }
        }
    }
    arguments
}

impl<'w> CertutilArguments<'w> {
    /// The two file operands of a codec verb, whose hex forms may end in a
    /// numeric CRYPT_STRING type.
    fn codec_files(&self) -> Option<[(u32, &'w Word); 2]> {
        let Some((_, CertutilVerb::Codec { hex, .. })) = self.verb else {
            return None;
        };
        if self.split {
            return None;
        }
        match self.operands.as_slice() {
            [input, output] => Some([*input, *output]),
            [input, output, (_, format)]
                if hex
                    && format.as_literal().is_some_and(|text| {
                        let text = text.to_ascii_lowercase();
                        text.strip_prefix("0x").map_or_else(
                            || text.parse::<u32>().is_ok(),
                            |digits| u32::from_str_radix(digits, 16).is_ok(),
                        )
                    }) =>
            {
                Some([*input, *output])
            }
            _ => None,
        }
    }
}

impl CommandModel for Certutil {
    fn domains(&self) -> &'static [&'static str] {
        &CERTUTIL_DOMAINS
    }

    fn id(&self) -> &'static str {
        "windows/certutil@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["certutil", "certutil.exe"]
    }

    /// A codec verb passes `InFile`'s bytes through its transform into
    /// `OutFile`, as `openssl base64 -d -in IN -out OUT` does.
    fn causal_bindings(&self, argv: &[Word]) -> Vec<crate::models::ModelCausalBinding> {
        use crate::models::{ModelBindingEnd, ModelCausalBinding};
        use effinterp_model_schema::EffectSelection;
        use effinterp_proto::CausalAssurance;
        let arguments = certutil_arguments(argv);
        if !arguments.unknown.is_empty() || arguments.codec_files().is_none() {
            return Vec::new();
        }
        let effect = |operation: &str| ModelBindingEnd::Effect {
            operation: operation.into(),
            selection: EffectSelection::All,
        };
        vec![
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: effect("filesystem.read"),
                to: effect("process.stream_transform"),
            },
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: effect("process.stream_transform"),
                to: effect("filesystem.write"),
            },
        ]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        if ctx.argv[1..]
            .iter()
            .any(|word| matches!(word.as_literal(), Some("-?" | "/?")))
        {
            return;
        }
        let arguments = certutil_arguments(ctx.argv);
        let Some((_, verb)) = arguments.verb else {
            boundary(
                builder,
                model_node,
                BoundaryReason::UNMODELED_SUBCOMMAND,
                BoundaryClass::Unmodeled,
                &CERTUTIL_DOMAINS,
                "certutil verbs other than -URLcache, -verifyCTL and the codec verbs are not modeled",
            );
            return;
        };
        if !arguments.unknown.is_empty() {
            builder.argument_rejection(model_node, "certutil may reject an option");
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &CERTUTIL_DOMAINS,
                &arguments.unknown,
            );
        }
        match verb {
            CertutilVerb::UrlCache | CertutilVerb::VerifyCtl => {
                self.download(builder, ctx, model_node, &arguments, verb)
            }
            CertutilVerb::Codec { decode, .. } => {
                self.codec(builder, ctx, model_node, &arguments, decode)
            }
        }
    }
}

impl Certutil {
    /// `-URLcache URL FILE` with `-split` or `-f`: the fetch reaches the URL
    /// and its bytes land in the named file. For `-URLcache`, `CRL`, `*`,
    /// `delete`, a missing selector and the forms with neither option all
    /// operate on cache entries this invocation does not name. `-verifyCTL`
    /// requires `-f` and the same URL and output operands.
    fn download(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        arguments: &CertutilArguments,
        verb: CertutilVerb,
    ) {
        let [(url_index, url), (file_index, file)] = arguments.operands.as_slice() else {
            self.unnamed_download(builder, model_node, verb);
            return;
        };
        let endpoint_text = url.as_literal();
        let endpoint = endpoint_text
            .filter(|text| !text.eq_ignore_ascii_case("crl") && *text != "*")
            .and_then(super::net::parse_network_endpoint_operand);
        let deleting = verb == CertutilVerb::UrlCache
            && file
                .as_literal()
                .is_some_and(|text| text.eq_ignore_ascii_case("delete"));
        let downloads = match verb {
            CertutilVerb::UrlCache => arguments.split || arguments.force,
            CertutilVerb::VerifyCtl => arguments.force,
            CertutilVerb::Codec { .. } => false,
        };
        if !downloads || deleting {
            self.unnamed_download(builder, model_node, verb);
            return;
        }
        let resource = match endpoint {
            Some(identity) => ResourceExpr::Concrete { identity },
            None if endpoint_text.is_none() => {
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    BoundaryClass::Unresolved,
                    &CERTUTIL_DOMAINS,
                    "certutil download URL is not recoverable",
                );
                crate::value::unresolved_resource("network")
            }
            None => {
                self.unnamed_download(builder, model_node, verb);
                return;
            }
        };
        let fetched = arg_effect(
            builder,
            ctx,
            model_node,
            *url_index,
            "network.download",
            resource,
            Default::default(),
        );
        let written = fs_arg_effect(
            builder,
            ctx,
            model_node,
            *file_index,
            file,
            "filesystem.write",
            windows_operand(ctx, file),
            program_output_attrs(),
        );
        if let (Some(fetched), Some(written)) = (fetched, written) {
            builder.transfer_binding(TransferBinding::exact(fetched, written));
        }
        if endpoint_text.is_some() {
            for domain in CERTUTIL_DOMAINS {
                builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
            }
        }
    }

    /// `-decode InFile OutFile` (and its hex and encoding siblings) reads
    /// `InFile`, transforms its bytes, and writes them to `OutFile`.
    fn codec(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        arguments: &CertutilArguments,
        decode: bool,
    ) {
        let Some([(input_index, input), (output_index, output)]) = arguments.codec_files() else {
            boundary(
                builder,
                model_node,
                BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                BoundaryClass::Unsupported,
                &CERTUTIL_DOMAINS,
                "certutil codec verb does not name one input and one output file",
            );
            return;
        };
        builder.effect(effinterp_proto::Effect {
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            id: Default::default(),
            operation: effinterp_proto::Operation::new("process.stream_transform"),
            resource: crate::models::common::code_execution_resource(ctx),
            attributes: BTreeMap::from([(
                "transform".into(),
                AttrValue::String(if decode { "decode" } else { "encode" }.into()),
            )]),
            modality: effinterp_proto::Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![model_node],
        });
        fs_arg_effect(
            builder,
            ctx,
            model_node,
            input_index,
            input,
            "filesystem.read",
            windows_operand(ctx, input),
            program_input_attrs(),
        );
        fs_arg_effect(
            builder,
            ctx,
            model_node,
            output_index,
            output,
            "filesystem.write",
            windows_operand(ctx, output),
            program_output_attrs(),
        );
        for domain in ["filesystem", "process"] {
            builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
        }
    }

    /// The download this invocation reaches is not named by its operands, so
    /// neither the fetch nor the files it leaves are attributable.
    fn unnamed_download(
        &self,
        builder: &mut PlanBuilder,
        model_node: ProvenanceRef,
        verb: CertutilVerb,
    ) {
        let detail = match verb {
            CertutilVerb::UrlCache => {
                "certutil -URLcache operates on cache entries this invocation does not name"
            }
            CertutilVerb::VerifyCtl => {
                "certutil -verifyCTL does not name one forced remote download and output file"
            }
            CertutilVerb::Codec { .. } => unreachable!(),
        };
        boundary(
            builder,
            model_node,
            BoundaryReason::MODEL_COVERAGE,
            BoundaryClass::Unmodeled,
            &CERTUTIL_DOMAINS,
            detail,
        );
    }
}

/// The Background Intelligent Transfer Service client. Microsoft documents
/// `bitsadmin /transfer <name> [<type>] [/priority <job_priority>]
/// [/ACLflags <flags>] [/DYNAMIC] <remotefilename> <localfilename>
/// [<remotefilename> <localfilename>...]`, where `<type>` is `/download` (the
/// default) or `/upload`, and `/rawreturn`, `/wrap` and `/nowrap` may come
/// before the verb. A download fetches each remote name into its local file;
/// an upload sends each local file to its remote name. The job verbs
/// (`/create`, `/addfile`, `/resume`, `/SetNotifyCmdLine`, ...) stay
/// unmodeled: they act on a job this invocation does not finish, and
/// `/SetNotifyCmdLine` names a program BITS runs later.
struct Bitsadmin;

/// Domains `/transfer` can reach.
const BITSADMIN_DOMAINS: [&str; 3] = ["filesystem", "network", "process"];

/// Switches `/transfer` documents after the job name, each with whether it
/// takes a value.
const BITSADMIN_TRANSFER_SWITCHES: [(&str, bool); 5] = [
    ("/download", false),
    ("/upload", false),
    ("/dynamic", false),
    ("/priority", true),
    ("/aclflags", true),
];

impl CommandModel for Bitsadmin {
    fn domains(&self) -> &'static [&'static str] {
        &BITSADMIN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "windows/bitsadmin@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["bitsadmin", "bitsadmin.exe"]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let lower = |word: &Word| word.as_literal().map(str::to_ascii_lowercase);
        let mut index = 1;
        while ctx
            .argv
            .get(index)
            .and_then(lower)
            .is_some_and(|word| ["/rawreturn", "/wrap", "/nowrap"].contains(&word.as_str()))
        {
            index += 1;
        }
        let Some(verb) = ctx.argv.get(index) else {
            return;
        };
        match lower(verb).as_deref() {
            Some("/transfer") => {}
            Some("/?" | "/help") => return,
            None => {
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNMODELED_SUBCOMMAND,
                    BoundaryClass::Unresolved,
                    &BITSADMIN_DOMAINS,
                    "bitsadmin verb is not a recoverable switch",
                );
                return;
            }
            Some(_) => {
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNMODELED_SUBCOMMAND,
                    BoundaryClass::Unmodeled,
                    &BITSADMIN_DOMAINS,
                    "bitsadmin verbs other than /transfer are not modeled",
                );
                return;
            }
        }
        // The job name comes first and only labels the job.
        index += 2;
        let mut upload = false;
        let mut unknown: Vec<(u32, String)> = Vec::new();
        let mut missing_values = Vec::new();
        let mut operands: Vec<(u32, &Word)> = Vec::new();
        while let Some(word) = ctx.argv.get(index) {
            match lower(word).filter(|text| text.starts_with('/')) {
                Some(switch) => match BITSADMIN_TRANSFER_SWITCHES
                    .iter()
                    .find(|(name, _)| *name == switch)
                {
                    Some((name, takes_value)) => {
                        upload |= *name == "/upload";
                        if *takes_value {
                            let following_switch = ctx
                                .argv
                                .get(index + 1)
                                .and_then(lower)
                                .is_some_and(|value| value.starts_with('/'));
                            if ctx.argv.get(index + 1).is_none() || following_switch {
                                missing_values.push(*name);
                            } else {
                                index += 1;
                            }
                        }
                    }
                    None => unknown.push((index as u32, switch)),
                },
                None => operands.push((index as u32, word)),
            }
            index += 1;
        }
        if !unknown.is_empty() {
            builder.argument_rejection(model_node, "bitsadmin may reject a /transfer switch");
            unrecognized_arguments_boundary(builder, model_node, &BITSADMIN_DOMAINS, &unknown);
        }
        if !missing_values.is_empty() {
            boundary(
                builder,
                model_node,
                BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &BITSADMIN_DOMAINS,
                &format!(
                    "bitsadmin /transfer switches require values: {}",
                    missing_values.join(", ")
                ),
            );
        }
        if operands.is_empty() || !operands.len().is_multiple_of(2) {
            boundary(
                builder,
                model_node,
                BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &BITSADMIN_DOMAINS,
                "bitsadmin /transfer does not name remote and local file pairs",
            );
            return;
        }
        let mut understood = true;
        for pair in operands.chunks_exact(2) {
            let ((remote_index, remote), (local_index, local)) = (pair[0], pair[1]);
            let endpoint = remote.as_literal();
            let identity = endpoint.and_then(super::net::parse_network_endpoint_operand);
            if identity.is_none() {
                understood = false;
                boundary(
                    builder,
                    model_node,
                    BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                    BoundaryClass::Unresolved,
                    &BITSADMIN_DOMAINS,
                    "bitsadmin remote file name is not a recoverable URL",
                );
            }
            let remote = match identity {
                Some(identity) => ResourceExpr::Concrete { identity },
                // A symbolic remote file is still a URL bitsadmin transfers:
                // the named local file and the download into it, or the
                // upload out of it, stay in the plan with an unknown host.
                None if endpoint.is_none() => crate::value::unresolved_resource("network"),
                None => continue,
            };
            let local_resource = windows_operand(ctx, local);
            let (source, destination) = if upload {
                let read = fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    local_index,
                    local,
                    "filesystem.read",
                    local_resource,
                    program_input_attrs(),
                );
                let sent = arg_effect(
                    builder,
                    ctx,
                    model_node,
                    remote_index,
                    "network.upload",
                    remote,
                    Default::default(),
                );
                (read, sent)
            } else {
                let fetched = arg_effect(
                    builder,
                    ctx,
                    model_node,
                    remote_index,
                    "network.download",
                    remote,
                    Default::default(),
                );
                let written = fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    local_index,
                    local,
                    "filesystem.write",
                    local_resource,
                    program_output_attrs(),
                );
                (fetched, written)
            };
            if let (Some(source), Some(destination)) = (source, destination) {
                builder.transfer_binding(TransferBinding::exact(source, destination));
            }
        }
        if understood && unknown.is_empty() && missing_values.is_empty() {
            for domain in BITSADMIN_DOMAINS {
                builder.declare_coverage(Domain::new(domain), CoverageLevel::Full);
            }
        }
    }
}

/// `xcopy SOURCE DESTINATION [/switch...]` and `robocopy SOURCE DESTINATION
/// [FILE...] [/option...]`. Both read the source and write the destination,
/// but which entries land where is decided at run time: xcopy asks whether a
/// destination that does not exist names a file or a directory, and robocopy
/// copies the selected files into its destination directory. Coverage stays
/// Partial for that reason. A switch outside the reviewed set may list, delete,
/// move, log, or change source attributes, so it leaves its own boundary.
enum Copier {
    Xcopy,
    Robocopy,
}

/// Switches that only select or pace what is copied.
const XCOPY_SWITCHES: [&str; 19] = [
    "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "n", "o", "q", "r", "s", "t", "v", "y",
];
const ROBOCOPY_OPTIONS: [&str; 19] = [
    "s", "e", "z", "b", "zb", "j", "r", "w", "np", "nfl", "ndl", "njh", "njs", "xo", "xn", "xc",
    "mt", "copy", "dcopy",
];

const COPIER_DOMAINS: [&str; 1] = ["filesystem"];

impl CommandModel for Copier {
    fn domains(&self) -> &'static [&'static str] {
        &COPIER_DOMAINS
    }

    fn id(&self) -> &'static str {
        match self {
            Self::Xcopy => "windows/xcopy@v0",
            Self::Robocopy => "windows/robocopy@v0",
        }
    }

    fn command_names(&self) -> &'static [&'static str] {
        match self {
            Self::Xcopy => &["xcopy", "xcopy.exe"],
            Self::Robocopy => &["robocopy", "robocopy.exe"],
        }
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let accepted: &[&str] = match self {
            Self::Xcopy => &XCOPY_SWITCHES,
            Self::Robocopy => &ROBOCOPY_OPTIONS,
        };
        let mut unknown: Vec<(u32, String)> = Vec::new();
        let mut operands: Vec<(u32, &Word)> = Vec::new();
        // robocopy `/MIR` and `/PURGE` delete every destination entry the
        // source does not hold.
        let mut purges = false;
        for (index, word) in ctx.argv.iter().enumerate().skip(1) {
            match word.as_literal().and_then(|text| text.strip_prefix('/')) {
                Some(switch) => {
                    let name = switch.split_once(':').map_or(switch, |(name, _)| name);
                    if matches!(self, Self::Robocopy)
                        && ["mir", "purge"].contains(&name.to_ascii_lowercase().as_str())
                    {
                        purges = true;
                    } else if !accepted.contains(&name.to_ascii_lowercase().as_str()) {
                        unknown.push((index as u32, format!("/{switch}")));
                    }
                }
                None => operands.push((index as u32, word)),
            }
        }
        unrecognized_arguments_boundary(builder, model_node, &COPIER_DOMAINS, &unknown);
        // robocopy's further operands only narrow which files are copied.
        let [(source_index, source), (target_index, target), ..] = operands.as_slice() else {
            boundary(
                builder,
                model_node,
                BoundaryReason::MISSING_REQUIRED_ARGUMENTS,
                BoundaryClass::Unmodeled,
                &COPIER_DOMAINS,
                "copy names no source and destination",
            );
            return;
        };
        let read = fs_arg_effect(
            builder,
            ctx,
            model_node,
            *source_index,
            source,
            "filesystem.read",
            windows_operand(ctx, source),
            Default::default(),
        );
        let written = fs_arg_effect(
            builder,
            ctx,
            model_node,
            *target_index,
            target,
            "filesystem.write",
            windows_operand(ctx, target),
            Default::default(),
        );
        if let (Some(read), Some(written)) = (read, written) {
            builder.transfer_binding(TransferBinding::exact(read, written));
        }
        if purges {
            fs_arg_effect(
                builder,
                ctx,
                model_node,
                *target_index,
                target,
                "filesystem.delete",
                windows_operand(ctx, target),
                BTreeMap::from([("recursive".to_string(), AttrValue::Bool(true))]),
            );
        }
        boundary(
            builder,
            model_node,
            BoundaryReason::MODEL_COVERAGE,
            BoundaryClass::Unmodeled,
            &COPIER_DOMAINS,
            "the entries written under the destination are decided at run time",
        );
    }
}

/// A Windows program's operand resolves in the Windows dialect, so a
/// drive-rooted name is already absolute.
fn windows_operand(ctx: &InvocationCtx, word: &Word) -> ResourceExpr {
    match word.as_literal().filter(|path| !path.is_empty()) {
        Some(path) => filesystem_path(
            path,
            ctx.cwd
                .map(|cwd| filesystem_path(cwd, None, PathPlatform::Windows)),
            PathPlatform::Windows,
        ),
        None => ctx.resolve_fs_content_word(word),
    }
}
