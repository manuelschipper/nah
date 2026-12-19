use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CausalAssurance, CoverageLevel, Domain,
    Effect, Modality, Operation, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan_with_value_indices};
use crate::models::common::{
    Attrs, arg_effect, arg_node, emit_unnamed_download_write, fs_arg_effect, fs_arg_node,
    fs_full_no_spawn, operand_effect, program_input_attrs, program_output_attrs,
    record_rejected_options, unnamed_download_attrs, unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx};
use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};

use super::http_transfer::{
    SentArguments, authentication_header_kind, certifiable_https_url,
    declare_full_network_coverage, host_environment_header, http_transfer_endpoint_expr,
    names_stdout, plain_literal_header, record_http_transfer, url_basename,
};
use super::network_endpoint::parse_network_endpoint_operand;

/// Wget writes downloads to a local file unless the output option selects standard output.
pub(super) struct Wget;

const WGET_BODY_DATA_FLAGS: &[&str] = &["--post-data", "--body-data"];
const WGET_BODY_FILE_FLAGS: &[&str] = &["--post-file", "--body-file"];
const WGET_UPLOAD_FLAGS: &[&str] = &["--post-data", "--post-file", "--body-data", "--body-file"];
const WGET_HEADER_FLAGS: &[&str] = &["--header", "--user", "--password"];
const WGET_CONFIG_FLAGS: &[&str] = &[
    "--ca-certificate",
    "--certificate",
    "--private-key",
    "--load-cookies",
    "--config",
];
const WGET_FLAG_SPEC: FlagSpec<'static> = FlagSpec {
    // wget parses long options with getopt_long, which accepts an unambiguous
    // prefix of an option name.
    allow_abbreviation: true,
    value_flags: &[
        "-O",
        "--output-document",
        "-P",
        "--directory-prefix",
        "-i",
        "--input-file",
        "--post-data",
        "--post-file",
        "--body-data",
        "--body-file",
        "-o",
        "--output-file",
        "-a",
        "--append-output",
        "--header",
        "-U",
        "--user-agent",
        "-t",
        "--tries",
        "-T",
        "--timeout",
        "--limit-rate",
        "--load-cookies",
        "--save-cookies",
        "--ca-certificate",
        "--certificate",
        "--private-key",
        "--config",
        "--method",
        "--user",
        "--password",
        "--http-user",
        "--http-password",
        "-A",
        "--accept",
        "-R",
        "--reject",
        "--domains",
        "--exclude-domains",
        "-l",
        "--level",
        "-e",
        "--execute",
        "-w",
        "--wait",
    ],
    known_flags: &[
        "-h",
        "--help",
        "-V",
        "--version",
        "-v",
        "--verbose",
        "-q",
        "--quiet",
        "-c",
        "--continue",
        "-b",
        "--background",
        "-N",
        "--timestamping",
        "-r",
        "--recursive",
        "--no-recursive",
        "-m",
        "--mirror",
        "--no-mirror",
        "-k",
        "--convert-links",
        "-p",
        "--page-requisites",
        "-np",
        "--no-parent",
        "-nd",
        "--no-directories",
        "-x",
        "--force-directories",
        "-nH",
        "--no-host-directories",
        "-4",
        "-6",
        "--no-check-certificate",
        "-S",
        "--server-response",
        "--spider",
        "--no-spider",
        "--no-config",
        "-nv",
        "--no-verbose",
        "-nc",
        "--no-clobber",
        "-H",
        "--span-hosts",
        "--no-span-hosts",
        "--content-disposition",
        "--no-content-disposition",
        "--trust-server-names",
        "--no-trust-server-names",
        "--ignore-case",
        "--no-ignore-case",
    ],
};

fn no_response_body(words: &[Word], scanned: &Scanned<'_>, named_config: bool) -> Result<bool, ()> {
    // GNU wget loads its startup file before applying the command line.
    // A named file can enable recursion even when --spider then sets spider mode.
    let explicit_config = scanned
        .flags
        .iter()
        .find(|flag| matches!(flag.name, "--config" | "--no-config"))
        .map(|flag| flag.name);
    let mut recursive = match explicit_config {
        Some("--config") => None,
        Some(_) => Some(false),
        None if named_config => None,
        None => Some(false),
    };
    let mut spider = None;
    for flag in &scanned.flags {
        let (name, value) = match flag.name {
            "-e" | "--execute" => {
                let Some(command) = flag.value.as_ref().and_then(Word::as_literal) else {
                    spider = None;
                    recursive = None;
                    continue;
                };
                let Some((name, value)) = command.split_once('=') else {
                    continue;
                };
                (
                    name.trim_ascii()
                        .replace(['-', '_'], "")
                        .to_ascii_lowercase(),
                    value.trim_ascii(),
                )
            }
            "-r" => ("recursive".into(), "on"),
            "-m" => ("mirror".into(), "on"),
            "--no-spider" | "--no-recursive" | "--no-mirror" => {
                if words[flag.index as usize]
                    .as_literal()
                    .is_some_and(|word| word.contains('='))
                {
                    // An attached value on a negated switch is unsupported.
                    // The model cannot use it to prove spider-only behavior.
                    return Err(());
                }
                (flag.name[5..].into(), "off")
            }
            "--spider" | "--recursive" | "--mirror" => {
                let value = words[flag.index as usize]
                    .as_literal()
                    .and_then(|word| word.split_once('=').map(|(_, value)| value))
                    .unwrap_or("on");
                (flag.name[2..].into(), value)
            }
            _ => continue,
        };
        if !matches!(name.as_str(), "spider" | "recursive" | "mirror") {
            continue;
        }
        let enabled = match value.to_ascii_lowercase().as_str() {
            "on" | "1" | "yes" => true,
            "off" | "0" | "no" => false,
            _ => return Err(()),
        };
        match name.as_str() {
            "spider" => spider = Some(enabled),
            "recursive" => recursive = Some(enabled),
            "mirror" if enabled => recursive = Some(true),
            _ => {}
        }
    }
    Ok(spider == Some(true) && recursive == Some(false))
}

/// The wget operands that supply request bytes or select a local destination.
pub(crate) struct WgetFlowInfo {
    pub(crate) assurance: effinterp_proto::CausalAssurance,
    /// `--post-file=-`/`--body-file=-` send wget's standard input as the body.
    pub(crate) stdin_upload: bool,
    pub(crate) body_read_arguments: Vec<u32>,
    pub(crate) body_value_arguments: Vec<u32>,
    pub(crate) header_arguments: Vec<u32>,
    /// TLS material and cookie-file values. Producer fallback must not carry
    /// these onto the request; they configure the transfer rather than supply
    /// its body or headers.
    pub(crate) config_arguments: Vec<u32>,
    /// Output-path values (`-O`, `-P`, `-o`, `-a`). Local destinations and log
    /// files, not bytes wget sends, so the fallback must not bind them onto
    /// the request's network effect.
    pub(crate) output_value_arguments: Vec<u32>,
    /// The words whose own text the request sends: inline body data,
    /// headers and credentials, and URL operands up to any fragment.
    pub(crate) sent_arguments: SentArguments,
}

#[derive(Clone, Copy, PartialEq)]
enum WgetDialect {
    Gnu,
    Wget2,
}

/// The executable and environment facts used by both transfer and flow planning.
#[derive(Clone, Copy)]
pub(crate) struct WgetOptionOrder {
    dialect: Option<WgetDialect>,
    posix: bool,
}

#[derive(PartialEq)]
enum WgetReading<'a> {
    Ends { rejection: Option<&'static str> },
    Transfer(Scanned<'a>, Vec<(u32, String)>),
}

impl WgetOptionOrder {
    fn readings(self, words: &[Word], value_indices: bool) -> Vec<WgetReading<'_>> {
        if let Some(dialect) = self.dialect {
            return vec![wget_transfer_options(
                words,
                value_indices,
                dialect,
                self.posix,
            )];
        }
        let gnu = wget_transfer_options(words, value_indices, WgetDialect::Gnu, self.posix);
        let wget2 = wget_transfer_options(words, value_indices, WgetDialect::Wget2, false);
        if gnu == wget2 {
            vec![gnu]
        } else {
            vec![gnu, wget2]
        }
    }
}

fn selected_wget_dialect(builder: &PlanBuilder, words: &[Word]) -> Option<WgetDialect> {
    let program = builder
        .certified_executable
        .as_deref()
        .or_else(|| words.first()?.as_literal())?;
    let name = crate::models::invoked_utility(&[Word::literal(program)], builder.os_dialect())
        .into_owned();
    let dir = program.rsplit_once('/').map_or("", |(dir, _)| dir);
    if name == "wget2" {
        return Some(WgetDialect::Wget2);
    }
    // Homebrew's two formulae install different executables. A resolved
    // symlink into the wget keg identifies the GNU 1.x implementation.
    let homebrew_wget = [
        "/opt/homebrew/",
        "/usr/local/",
        "/home/linuxbrew/.linuxbrew/",
    ]
    .iter()
    .find_map(|prefix| dir.strip_prefix(prefix))
    .and_then(|dir| dir.strip_suffix("/bin"))
    .is_some_and(|keg| {
        keg == "opt/wget"
            || keg
                .rsplit_once('/')
                .is_some_and(|(formula, _)| formula == "Cellar/wget")
    });
    if name == "wget" && homebrew_wget {
        return Some(WgetDialect::Gnu);
    }
    None
}

fn wget_transfer_options(
    words: &[Word],
    value_indices: bool,
    dialect: WgetDialect,
    posix: bool,
) -> WgetReading<'_> {
    let wget2 = dialect == WgetDialect::Wget2;
    let spec = FlagSpec {
        allow_abbreviation: !wget2,
        ..WGET_FLAG_SPEC
    };
    let mut scanned = scan_with_value_indices(words, &spec, value_indices);
    if posix
        && !wget2
        && let Some(&(first, _)) = scanned.operands.first()
        && scanned.dashdash.is_none_or(|separator| first < separator)
    {
        scanned.flags.retain(|flag| flag.index < first);
        scanned.unknown_flags.retain(|(index, _)| *index < first);
        scanned.operands = (first..words.len() as u32)
            .map(|index| (index, &words[index as usize]))
            .collect();
        scanned.dashdash = None;
    }
    let rejected = scanned.take_rejected_long_options(words, |name| {
        if wget2 {
            // Wget2 uses exact names. The prefixes of these ending options
            // select no option in its own table.
            !["--help", "--version"]
                .iter()
                .any(|ending| *ending != name && ending.starts_with(name))
        } else {
            // The getopt scan already removed exact names and unique
            // prefixes. Two matching names establish an ambiguous option.
            WGET_FLAG_SPEC
                .value_flags
                .iter()
                .chain(WGET_FLAG_SPEC.known_flags)
                .filter(|option| option.starts_with(name))
                .take(2)
                .count()
                < 2
        }
    });
    let ending = scanned.flags.iter().filter_map(|flag| {
        let raw = words[flag.index as usize].as_literal()?;
        (matches!(flag.name, "-h" | "-V")
            || matches!(flag.name, "--help" | "--version") && !raw.contains('='))
        .then_some((flag.index, false))
    });
    // Wget2's callbacks ignore `no-`. Version 2.2.0 rejects `no_`,
    // while newer versions also strip it before looking up the callback.
    let wget2_ending = scanned.unknown_flags.iter().filter_map(|(index, _)| {
        let raw = words[*index as usize].as_literal()?.strip_prefix("--")?;
        let name = raw.strip_prefix("--").unwrap_or(raw);
        let may_reject = name.starts_with("no_");
        let name = name
            .strip_prefix("no-")
            .or_else(|| name.strip_prefix("no_"))
            .unwrap_or(name);
        (wget2 && matches!(name, "help" | "version")).then_some((*index, may_reject))
    });
    if let Some((_, may_reject)) = ending
        .chain(wget2_ending)
        .filter(|(index, _)| wget_option_position(words, &scanned, *index))
        .min_by_key(|(index, _)| *index)
    {
        return WgetReading::Ends {
            rejection: may_reject
                .then_some("Wget2 2.2.0 rejects underscore negation of help and version"),
        };
    }
    WgetReading::Transfer(scanned, rejected)
}

fn wget_option_position(words: &[Word], scanned: &Scanned<'_>, index: u32) -> bool {
    // A detached option immediately before this word may take it as a value.
    scanned.unknown_flags.iter().all(|(unknown, _)| {
        *unknown + 1 != index || words[*unknown as usize].literal_prefix().contains('=')
    }) && scanned.operands.iter().all(|(operand, word)| {
        *operand >= index
            || word.as_literal().is_some()
            || word.literal_prefix().starts_with(|c: char| c != '-')
    })
}

/// Classify wget flow operands with the same option grammar as the effect
/// model. Without the order the model recorded, the program's name read on
/// `dialect` (`invoked_utility`) picks wget2's grammar.
pub(crate) fn wget_flow_info(
    words: &[Word],
    order: Option<WgetOptionOrder>,
    dialect: effinterp_proto::OsDialect,
) -> Option<WgetFlowInfo> {
    let order = order.unwrap_or_else(|| WgetOptionOrder {
        dialect: (crate::models::invoked_utility(words, dialect) == "wget2")
            .then_some(WgetDialect::Wget2),
        posix: false,
    });
    let readings = order.readings(words, false);
    let mut transfers = readings.iter().filter_map(|reading| match reading {
        WgetReading::Transfer(scanned, _) => Some(wget_transfer_flow(words, scanned)),
        WgetReading::Ends { .. } => None,
    });
    let mut info = transfers.next()?;
    if let Some(other) = transfers.next() {
        info.assurance = CausalAssurance::Conservative;
        info.stdin_upload |= other.stdin_upload;
        info.sent_arguments.merge(other.sent_arguments);
        for (indices, other) in [
            (&mut info.body_read_arguments, other.body_read_arguments),
            (&mut info.body_value_arguments, other.body_value_arguments),
            (&mut info.header_arguments, other.header_arguments),
            (&mut info.config_arguments, other.config_arguments),
            (
                &mut info.output_value_arguments,
                other.output_value_arguments,
            ),
        ] {
            indices.extend(other);
            indices.sort_unstable();
            indices.dedup();
        }
    }
    Some(info)
}

fn wget_transfer_flow(words: &[Word], scanned: &Scanned<'_>) -> WgetFlowInfo {
    let value_arguments = |names: &[&str]| {
        scanned
            .flags
            .iter()
            .filter(|f| names.contains(&f.name))
            .filter_map(|f| f.value_index)
            .collect()
    };
    let mut body_read_arguments = scanned
        .flags
        .iter()
        .filter(|flag| WGET_UPLOAD_FLAGS.contains(&flag.name))
        .filter_map(|flag| Some([flag.index, flag.value_index?]))
        .flatten()
        .collect::<Vec<_>>();
    body_read_arguments.sort_unstable();
    body_read_arguments.dedup();
    let body_flags = scanned
        .flags
        .iter()
        .filter(|flag| WGET_UPLOAD_FLAGS.contains(&flag.name))
        .collect::<Vec<_>>();
    let method_flags = scanned
        .flags
        .iter()
        .filter(|flag| flag.name == "--method")
        .collect::<Vec<_>>();
    let output_flags = scanned
        .flags
        .iter()
        .filter(|flag| matches!(flag.name, "-O" | "--output-document"))
        .collect::<Vec<_>>();
    let stdin_upload = scanned
        .values_of(WGET_BODY_FILE_FLAGS)
        .iter()
        .any(|(_, value)| value.as_literal() == Some("-"));
    let direct_url = (scanned.operands.len() == 1)
        .then(|| scanned.operands[0].1.as_literal())
        .flatten()
        .filter(|url| !url.contains(['{', '}', '[', ']']))
        .and_then(|url| parse_network_endpoint_operand(url).map(|endpoint| (url, endpoint)));
    let one_wget_url = direct_url.as_ref().is_some_and(|(url, endpoint)| {
        let ResourceIdentity::NetworkEndpoint { scheme, .. } = endpoint else {
            return false;
        };
        scheme.as_deref().is_some_and(|scheme| {
            ["http", "https", "ftp", "ftps"]
                .iter()
                .any(|supported| scheme.eq_ignore_ascii_case(supported))
        }) || scheme.is_none() && !url.contains([':', '@'])
    });
    let one_http_url = direct_url.as_ref().is_some_and(|(url, endpoint)| {
        let ResourceIdentity::NetworkEndpoint { scheme, .. } = endpoint else {
            return false;
        };
        scheme.as_deref().is_some_and(|scheme| {
            ["http", "https"]
                .iter()
                .any(|supported| scheme.eq_ignore_ascii_case(supported))
        }) || scheme.is_none() && !url.contains([':', '@'])
    });
    let literal_value = |flag: &&crate::models::args::Flag<'_>| {
        flag.value
            .as_ref()
            .and_then(Word::as_literal)
            .is_some_and(|value| !value.is_empty())
    };
    let quiet_flag = |flag: &crate::models::args::Flag<'_>| {
        flag.value.is_none()
            && (flag.name == "-q"
                || words
                    .get(flag.index as usize)
                    .and_then(Word::as_literal)
                    .is_some_and(|word| !word.contains('=')))
    };
    let reviewed_method = method_flags.len() == 1
        && method_flags[0]
            .value
            .as_ref()
            .and_then(Word::as_literal)
            .is_some_and(|method| matches!(method, "POST" | "PUT" | "PATCH"));
    let common = scanned.unknown_flags.is_empty()
        && words.iter().all(|word| word.as_literal().is_some())
        && one_wget_url;
    let audited_download = common
        && body_flags.is_empty()
        && output_flags.len() == 1
        && literal_value(&output_flags[0])
        && scanned.flags.iter().all(|flag| match flag.name {
            "-q" | "--quiet" => quiet_flag(flag),
            "-O" | "--output-document" => literal_value(&flag),
            _ => false,
        });
    let audited_body = common
        && one_http_url
        && body_flags.len() == 1
        && output_flags.len() <= 1
        && literal_value(&body_flags[0])
        && if matches!(body_flags[0].name, "--post-data" | "--post-file") {
            method_flags.is_empty()
        } else {
            reviewed_method
        }
        && scanned.flags.iter().all(|flag| match flag.name {
            "-q" | "--quiet" => quiet_flag(flag),
            name if WGET_UPLOAD_FLAGS.contains(&name) => true,
            "--method" => true,
            "-O" | "--output-document" => literal_value(&flag),
            _ => false,
        });
    WgetFlowInfo {
        assurance: if audited_download || audited_body {
            effinterp_proto::CausalAssurance::Exact
        } else {
            effinterp_proto::CausalAssurance::Conservative
        },
        stdin_upload,
        body_read_arguments,
        body_value_arguments: value_arguments(WGET_BODY_DATA_FLAGS),
        header_arguments: value_arguments(WGET_HEADER_FLAGS),
        sent_arguments: {
            let mut sent = SentArguments {
                whole: value_arguments(WGET_BODY_DATA_FLAGS),
                before: Vec::new(),
            };
            sent.whole.extend(value_arguments(WGET_HEADER_FLAGS));
            for (index, word) in &scanned.operands {
                sent.push_url(*index, word);
            }
            sent.normalize();
            sent
        },
        config_arguments: value_arguments(WGET_CONFIG_FLAGS),
        output_value_arguments: value_arguments(&[
            "-O",
            "--output-document",
            "-o",
            "--output-file",
            "-a",
            "--append-output",
            "-P",
            "--directory-prefix",
        ]),
    }
}

/// A single HTTPS request whose one computed value is an `Authorization:
/// Bearer` or `token` header given with `--header`, as curl's
/// `authentication_header` certifies `-H`: its argv position and scheme.
/// Only quiet and output-document options may accompany it, and other
/// headers must be plain literals. wget follows redirects, and withholds an
/// `Authorization` header from another origin as curl does; other
/// authentication headers would follow the redirect, so they stay
/// uncertified.
fn wget_authentication_header(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    scanned: &Scanned<'_>,
) -> Option<(u32, &'static str)> {
    let [(_, url)] = scanned.operands.as_slice() else {
        return None;
    };
    if !scanned.unknown_flags.is_empty() || !certifiable_https_url(url.as_literal()?) {
        return None;
    }
    let mut authentication = None;
    for flag in &scanned.flags {
        let literal = flag.value.as_ref().and_then(Word::as_literal);
        match flag.name {
            "-q" | "--quiet" | "-nv" | "--no-verbose" => {}
            "-O" | "--output-document" if literal.is_some() => {}
            "--header" => {
                let value = flag.value.as_ref()?;
                let expanded = flag
                    .value_index
                    .zip(literal)
                    .and_then(|(index, text)| host_environment_header(builder, ctx, index, text));
                let header = expanded.as_ref().unwrap_or(value);
                if let Some(literal) = header.as_literal() {
                    if !plain_literal_header(literal) {
                        return None;
                    }
                    continue;
                }
                let kind = authentication_header_kind(header)
                    .filter(|kind| matches!(*kind, "bearer" | "token"))?;
                if authentication.replace((flag.value_index?, kind)).is_some() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    authentication
}

impl CommandModel for Wget {
    fn domains(&self) -> &'static [&'static str] {
        &["filesystem", "network", "process"]
    }

    fn id(&self) -> &'static str {
        "net/wget@v0"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["wget", "wget2"]
    }

    fn keeps_unanswered_path_candidate(&self, _: &InvocationCtx) -> bool {
        true
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let order = WgetOptionOrder {
            dialect: selected_wget_dialect(builder, ctx.argv),
            posix: ctx.environment_value("POSIXLY_CORRECT").is_some(),
        };
        builder.record_wget_option_order(order);
        let value_indices = ctx.tracks_host_context_environment();
        let readings = order.readings(ctx.argv, value_indices);
        let request_environment = |builder: &mut PlanBuilder, name: &str| {
            if !ctx.nest.environment_is_closed()
                && !ctx.nest.current_environment_unsets().contains(name)
                && !ctx
                    .nest
                    .host_environment_context()
                    .is_some_and(|context| context.env_unset.contains(name))
            {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    0,
                    "environment.read",
                    ResourceExpr::Concrete {
                        identity: ResourceIdentity::EnvironmentVariable { name: name.into() },
                    },
                    Default::default(),
                );
            }
        };
        if order.dialect != Some(WgetDialect::Wget2)
            && !order.posix
            && wget_transfer_options(ctx.argv, value_indices, WgetDialect::Gnu, false)
                != wget_transfer_options(ctx.argv, value_indices, WgetDialect::Gnu, true)
        {
            request_environment(builder, "POSIXLY_CORRECT");
        }
        if readings.len() > 1
            && ctx.argv[0].as_literal() == Some("wget")
            && ctx.environment_value("PATH").is_none()
        {
            request_environment(builder, "PATH");
        }
        let ambiguous_transfer = readings
            .iter()
            .filter(|reading| matches!(reading, WgetReading::Transfer(..)))
            .count()
            > 1;
        if ambiguous_transfer {
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::ENVIRONMENT_CONFIGURATION,
                BoundaryClass::Unresolved,
                &["filesystem", "network"],
                "GNU Wget and Wget2 can read these arguments differently",
            );
        }
        for reading in &readings {
            match reading {
                WgetReading::Ends { rejection } => {
                    if let Some(detail) = rejection {
                        builder.argument_rejection(model_node, detail);
                    }
                    for domain in self.domains() {
                        builder.declare_coverage(Domain::new(*domain), CoverageLevel::Full);
                    }
                }
                WgetReading::Transfer(scanned, rejected) => {
                    record_rejected_options(builder, model_node, rejected);
                    let assurance = if ambiguous_transfer {
                        CausalAssurance::Conservative
                    } else {
                        wget_transfer_flow(ctx.argv, scanned).assurance
                    };
                    Self::apply_transfer(builder, ctx, model_node, scanned, assurance);
                }
            }
        }
    }
}

impl Wget {
    fn apply_transfer(
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        scanned: &Scanned<'_>,
        transfer_assurance: CausalAssurance,
    ) {
        // --ignore-case affects name filters rather than HTTP header names.
        if scanned.unknown_flags.is_empty() {
            use crate::locale_match::{
                LocaleCategory, bracket_locale_categories, record_invocation_locale_match,
            };
            let name_filters = scanned.values_of(&[
                "-A",
                "--accept",
                "-R",
                "--reject",
                "-I",
                "--include-directories",
                "-X",
                "--exclude-directories",
            ]);
            if !name_filters.is_empty()
                && let Some(flag) = scanned
                    .flags
                    .iter()
                    .rev()
                    .find(|flag| matches!(flag.name, "--ignore-case" | "--no-ignore-case"))
                && flag.name == "--ignore-case"
            {
                record_invocation_locale_match(
                    builder,
                    ctx,
                    model_node,
                    flag.index,
                    "wget_ignore_case",
                    LocaleCategory::CharacterType,
                );
            }
            for (index, pattern) in name_filters {
                if let Some(pattern) = pattern.as_literal() {
                    for category in bracket_locale_categories(pattern) {
                        record_invocation_locale_match(
                            builder,
                            ctx,
                            model_node,
                            index,
                            category.bracket_match_kind(),
                            category,
                        );
                    }
                }
            }
        }
        let uploading = scanned.has(WGET_UPLOAD_FLAGS);
        let config = ctx.environment_value("WGETRC");
        let named_config = config.as_ref().is_some_and(|value| {
            !matches!(value, effinterp_proto::ResourceExpr::Literal { value } if value.is_empty())
        });
        let response_body = no_response_body(ctx.argv, scanned, named_config);
        if response_body.is_err() {
            builder.argument_rejection(model_node, "wget may reject a response mode option value");
            builder.boundary(Boundary {
                reason: BoundaryReason::UNRECOGNIZED_ARGUMENTS,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem"), Domain::new("network")],
                provenance: vec![model_node],
                limit: None,
                detail: Some("wget response mode option value is unrecognized".into()),
            });
        }
        let no_body = response_body == Ok(true);
        // A plain spider check depends on whether wget inherits a named rc.
        // An environment read lets the host answer that question on replanning.
        if no_body
            && config.is_none()
            && !ctx.nest.current_environment_unsets().contains("WGETRC")
            && !ctx.nest.environment_is_closed()
            && !ctx
                .nest
                .host_environment_context()
                .is_some_and(|context| context.env_unset.contains("WGETRC"))
            && no_response_body(ctx.argv, scanned, true) != Ok(true)
        {
            arg_effect(
                builder,
                ctx,
                model_node,
                0,
                "environment.read",
                effinterp_proto::ResourceExpr::Concrete {
                    identity: ResourceIdentity::EnvironmentVariable {
                        name: "WGETRC".into(),
                    },
                },
                Default::default(),
            );
        }

        // An upload body read pairs with the URL it is sent to; a cookie jar
        // read is not a transfer source.
        let mut upload_reads: Vec<Option<u32>> = Vec::new();
        let upload_files = scanned.values_of(WGET_BODY_FILE_FLAGS);
        for (index, value) in scanned.values_of(&["--post-file", "--body-file", "--load-cookies"]) {
            let is_upload = upload_files
                .iter()
                .any(|(upload_index, _)| *upload_index == index);
            // `--post-file=-`/`--body-file=-` send standard input rather than a
            // file, so its bytes arrive through the stdin port, not a read here.
            if is_upload && value.as_literal() == Some("-") {
                continue;
            }
            let slot = operand_effect(
                builder,
                ctx,
                model_node,
                index,
                value,
                "filesystem.read",
                if is_upload {
                    program_input_attrs()
                } else {
                    Default::default()
                },
            );
            if is_upload {
                upload_reads.push(slot);
            }
        }
        for (index, value) in scanned.values_of(&[
            "--save-cookies",
            "-o",
            "--output-file",
            "-a",
            "--append-output",
        ]) {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                value,
                "filesystem.write",
                Default::default(),
            );
        }

        let explicit_output = scanned
            .values_of(&["-O", "--output-document"])
            .into_iter()
            .last();
        let prefix = scanned
            .values_of(&["-P", "--directory-prefix"])
            .into_iter()
            .last();
        let enabled = |on: &[&str], off: &[&str]| {
            scanned
                .flags
                .iter()
                .rev()
                .find_map(|flag| {
                    if on.contains(&flag.name) {
                        Some(true)
                    } else if off.contains(&flag.name) {
                        Some(false)
                    } else {
                        None
                    }
                })
                .unwrap_or(false)
        };
        let recursive = enabled(
            &["-r", "--recursive", "-m", "--mirror"],
            &["--no-recursive", "--no-mirror"],
        ) || scanned.has(&["-p", "--page-requisites", "-x", "--force-directories"]);
        let remote_names = enabled(&["--content-disposition"], &["--no-content-disposition"])
            || enabled(&["--trust-server-names"], &["--no-trust-server-names"])
            || recursive;
        let recursive_names = recursive && !scanned.has(&["-nd", "--no-directories"]);
        let unnamed_attributes = |builder: &PlanBuilder| {
            let mut attrs = unnamed_download_attrs(
                builder,
                ctx,
                prefix.map(|(_, directory)| directory),
                recursive_names,
            );
            if recursive {
                attrs.extend(wget_name_constraints(scanned));
            }
            attrs
        };
        let stdout = !no_body
            && explicit_output.is_some_and(|(_, output)| names_stdout(output.as_literal()));
        let download_attributes = || {
            if stdout {
                [(
                    "output".into(),
                    effinterp_proto::AttrValue::String("stdout".into()),
                )]
                .into()
            } else {
                Default::default()
            }
        };
        let authentication = wget_authentication_header(builder, ctx, scanned);
        for (position, (index, url)) in scanned.operands.iter().enumerate() {
            let operation = if uploading {
                "network.upload"
            } else {
                "network.download"
            };
            let mut attributes: crate::models::common::Attrs = if uploading {
                Default::default()
            } else {
                download_attributes()
            };
            if let Some((argument, kind)) = authentication {
                attributes.insert(
                    "authentication_argument".into(),
                    effinterp_proto::AttrValue::Int(argument.into()),
                );
                attributes.insert(
                    "authentication_header".into(),
                    effinterp_proto::AttrValue::String(kind.into()),
                );
            }
            let endpoint = arg_effect(
                builder,
                ctx,
                model_node,
                *index,
                operation,
                http_transfer_endpoint_expr(url),
                attributes,
            );
            if uploading {
                // One body is sent to every URL; otherwise each body pairs
                // with the URL at its own position.
                let source = if upload_reads.len() == 1 {
                    upload_reads[0]
                } else {
                    upload_reads.get(position).copied().flatten()
                };
                record_http_transfer(
                    builder,
                    source,
                    endpoint,
                    effinterp_proto::CausalAssurance::Conservative,
                );
            }
            if no_body {
                continue;
            }
            let (dest, target_index, target_word, cites_url) = match explicit_output {
                Some((_, output)) if names_stdout(output.as_literal()) => continue,
                Some((output_index, output)) => (
                    ctx.resolve_fs_content_word(output),
                    output_index,
                    output.clone(),
                    false,
                ),
                None => {
                    let name = if url.as_literal().is_some() {
                        Word::literal(url_basename(url).unwrap_or_else(|| "index.html".to_string()))
                    } else {
                        Word::new(vec![WordPart::Literal(String::new()), WordPart::Unknown])
                    };
                    match prefix {
                        Some((prefix_index, dir)) => (
                            crate::models::fsutils::dest_in_dir(
                                dir,
                                &name,
                                ctx.cwd_resource(),
                                ctx.nest.path_platform,
                            ),
                            prefix_index,
                            dir.clone(),
                            true,
                        ),
                        None => (ctx.resolve_fs_word(&name), *index, name, false),
                    }
                }
            };
            let mut attributes = program_output_attrs();
            if explicit_output.is_none()
                && (remote_names || url.as_literal().is_none())
                && !uploading
            {
                attributes.extend(unnamed_attributes(builder));
            }
            let written = if ctx.tracks_host_context_environment() {
                let mut provenance = vec![fs_arg_node(builder, ctx, target_index, &target_word)];
                if cites_url {
                    provenance.push(arg_node(builder, ctx, *index));
                }
                provenance.push(model_node);
                let attributes = crate::models::common::with_operand_cwd_spelling(
                    builder,
                    ctx,
                    &target_word,
                    &dest,
                    attributes,
                );
                builder.path_operand_effect(
                    Effect {
                        request_assurance: effinterp_proto::RequestAssurance::Conservative,
                        id: Default::default(),
                        operation: Operation::new("filesystem.write"),
                        resource: dest,
                        attributes,
                        modality: Modality::May,
                        realm: effinterp_proto::ExecutionRealm::Host,
                        condition: None,
                        execution: effinterp_proto::ExecutionNodeRef(0),
                        provenance,
                    },
                    &target_word,
                )
            } else {
                fs_arg_effect(
                    builder,
                    ctx,
                    model_node,
                    *index,
                    &target_word,
                    "filesystem.write",
                    dest,
                    attributes,
                )
            };
            if !uploading {
                record_http_transfer(builder, endpoint, written, transfer_assurance);
            }
        }

        // URLs loaded from a file are downloads the plan cannot enumerate.
        for (index, value) in scanned.values_of(&["-i", "--input-file"]) {
            operand_effect(
                builder,
                ctx,
                model_node,
                index,
                value,
                "filesystem.read",
                Default::default(),
            );
            let endpoint = arg_effect(
                builder,
                ctx,
                model_node,
                index,
                "network.download",
                unresolved_resource("network"),
                download_attributes(),
            );
            if !no_body
                && explicit_output.is_none()
                && let Some(download) = endpoint
            {
                let here = Word::literal(".");
                let (index, directory) = prefix.unwrap_or((index, &here));
                emit_unnamed_download_write(
                    builder,
                    ctx,
                    model_node,
                    index,
                    directory,
                    unnamed_attributes(builder),
                    download,
                );
            }
            builder.boundary(Boundary {
                reason: BoundaryReason::UNREAD_CONFIG,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem"), Domain::new("network")],
                provenance: vec![model_node],
                limit: None,
                detail: Some("wget URL list loaded from a file".to_string()),
            });
        }
        if scanned.value_of(&["-e", "--execute"]).is_some() {
            builder.boundary(Boundary {
                reason: BoundaryReason::UNREAD_CONFIG,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: vec![Domain::new("filesystem"), Domain::new("network")],
                provenance: vec![model_node],
                limit: None,
                detail: Some("wget -e injects wgetrc commands".to_string()),
            });
        }

        fs_full_no_spawn(builder);
        declare_full_network_coverage(builder);
        unrecognized_arguments_boundary(
            builder,
            model_node,
            &["filesystem", "network"],
            &scanned.unknown_flags,
        );
    }
}

// Recursive Wget accept/reject lists use shell patterns or literal suffixes.
fn wget_name_constraints(scanned: &Scanned<'_>) -> Attrs {
    use effinterp_proto::{AttrValue, UNNAMED_DOWNLOAD_NAME_GLOBS, UNNAMED_DOWNLOAD_REJECT_GLOBS};
    let mut attrs = Attrs::new();
    if scanned
        .flags
        .iter()
        .rev()
        .find(|flag| matches!(flag.name, "--ignore-case" | "--no-ignore-case"))
        .is_some_and(|flag| flag.name == "--ignore-case")
        || scanned.has(&["-p", "--page-requisites"])
    {
        return attrs;
    }
    for (flags, key) in [
        (&["-A", "--accept"][..], UNNAMED_DOWNLOAD_NAME_GLOBS),
        (&["-R", "--reject"][..], UNNAMED_DOWNLOAD_REJECT_GLOBS),
    ] {
        let mut patterns = Vec::new();
        let mut unknown = false;
        for (_, value) in scanned.values_of(flags) {
            match value.as_literal() {
                Some("") => {
                    patterns.clear();
                    unknown = false;
                }
                Some(value) => patterns.extend(
                    value
                        .split(',')
                        .filter(|part| !part.is_empty())
                        .map(|part| {
                            AttrValue::String(if part.contains(['*', '?', '[']) {
                                part.to_owned()
                            } else {
                                format!("*{}", crate::paths::escape_fs_glob_path(part))
                            })
                        }),
                ),
                None => {
                    // An opaque option may clear the accumulated list.
                    patterns.clear();
                    unknown = true;
                }
            }
        }
        if !patterns.is_empty() && (!unknown || key == UNNAMED_DOWNLOAD_REJECT_GLOBS) {
            attrs.insert(key.into(), AttrValue::List(patterns));
        }
    }
    attrs
}
