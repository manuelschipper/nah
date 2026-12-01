use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
    ResourceExpr,
};

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan_literal, scan_with_value_indices};
use crate::models::common::{
    arg_effect, fs_full_no_spawn, operand_effect, program_input_attrs,
    unrecognized_arguments_boundary,
};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// `openssl enc`, its `base64` alias and its cipher-named aliases
/// (`openssl aes-256-cbc`) transform one input byte stream; `openssl s_client`
/// relays standard input to a TLS peer.
pub(super) struct OpenSsl;

const OPENSSL_ENC_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &[
        "-in", "-out", "-k", "-K", "-iv", "-S", "-md", "-iter", "-bufsize", "-pass", "-kfile",
    ],
    known_flags: &[
        "-e", "-d", "-a", "-base64", "-A", "-none", "-help", "-list", "-ciphers", "-pbkdf2",
        "-salt", "-nosalt", "-p", "-P", "-z", "-nopad", "-v", "-debug",
    ],
};

/// A cipher option of `openssl enc` (`-aes-256-cbc`, `-des3`, `-chacha20`).
fn openssl_cipher(flag: &str) -> bool {
    const FAMILIES: &[&str] = &[
        "aes", "aria", "bf", "blowfish", "camellia", "cast", "chacha20", "des", "idea", "rc2",
        "rc4", "rc5", "seed", "sm4",
    ];
    flag.strip_prefix('-').is_some_and(|name| {
        FAMILIES.iter().any(|family| name.starts_with(family))
            && name
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

/// Whether `openssl SUBCOMMAND` is one of the `enc` stream operations.
fn openssl_enc_subcommand(subcommand: &str) -> bool {
    matches!(subcommand, "enc" | "base64") || openssl_cipher(&format!("-{subcommand}"))
}

/// The options after an `enc` subcommand and whether they, or the
/// subcommand, name a cipher. openssl reads each option as a whole word, so
/// a cipher option is one word rather than a cluster; a password read from
/// anywhere but the argument itself (`-kfile`, `-pass file:...`) stays
/// unrecognized.
fn openssl_enc_options(argv: &[Word]) -> (Scanned<'_>, bool) {
    let mut parsed = scan_literal(&argv[1..], &OPENSSL_ENC_SPEC);
    let named = parsed.unknown_flags.len();
    parsed
        .unknown_flags
        .retain(|(_, flag)| !openssl_cipher(flag));
    let cipher = parsed.unknown_flags.len() < named
        || argv
            .get(1)
            .and_then(Word::as_literal)
            .is_some_and(|subcommand| openssl_cipher(&format!("-{subcommand}")));
    let unread: Vec<(u32, String)> = parsed
        .flags
        .iter()
        .filter(|flag| {
            flag.name == "-kfile"
                || flag.name == "-pass"
                    && !flag
                        .value
                        .as_ref()
                        .and_then(Word::as_literal)
                        .is_some_and(|value| value.starts_with("pass:"))
        })
        .map(|flag| (flag.index, flag.name.to_string()))
        .collect();
    parsed.unknown_flags.extend(unread);
    (parsed, cipher)
}

/// An `enc` invocation that encodes or decodes its stream: base64, or a
/// cipher that decrypts what it reads.
fn openssl_enc_stream(argv: &[Word]) -> Option<Scanned<'_>> {
    let subcommand = argv.get(1).and_then(Word::as_literal)?;
    if !openssl_enc_subcommand(subcommand) {
        return None;
    }
    let (parsed, cipher) = openssl_enc_options(argv);
    (argv.iter().all(|word| word.as_literal().is_some())
        && parsed.unknown_flags.is_empty()
        && parsed.operands.is_empty()
        && parsed.flags.iter().all(|flag| {
            !OPENSSL_ENC_SPEC.value_flags.contains(&flag.name)
                || flag
                    .value
                    .as_ref()
                    .and_then(Word::as_literal)
                    .is_some_and(|value| !value.is_empty())
        })
        && !parsed.has(&["-help", "-list", "-ciphers"])
        // `-P` prints the key and IV and exits before reading any input.
        && !parsed.has(&["-P"])
        && (subcommand == "base64" || parsed.has(&["-a", "-base64"]) || cipher))
        .then_some(parsed)
}

/// The reviewed `openssl s_client` options: the peer and the session
/// options that leave its standard-input relay in place.
const OPENSSL_S_CLIENT_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-connect", "-servername"],
    known_flags: &[
        "-quiet",
        "-brief",
        "-ign_eof",
        "-no_ign_eof",
        "-nocommands",
        "-crlf",
        "-showcerts",
        "-tls1_2",
        "-tls1_3",
    ],
};

/// A literal `openssl s_client -connect HOST[:PORT]` over the reviewed
/// options: the index of the `-connect` value and the peer it names. Without
/// a port, s_client connects to 4433. After the handshake it sends every line
/// of standard input to the peer and prints what the peer sends.
fn openssl_s_client(argv: &[Word]) -> Option<(u32, String, u16)> {
    if argv.get(1).and_then(Word::as_literal) != Some("s_client")
        || argv.iter().any(|word| word.as_literal().is_none())
    {
        return None;
    }
    let parsed = scan_with_value_indices(&argv[1..], &OPENSSL_S_CLIENT_SPEC, true);
    if !parsed.unknown_flags.is_empty()
        || !parsed.operands.is_empty()
        || parsed.flags.iter().any(|flag| {
            OPENSSL_S_CLIENT_SPEC.value_flags.contains(&flag.name) && flag.value.is_none()
        })
    {
        return None;
    }
    let (index, target) = parsed.values_of(&["-connect"]).last().copied()?;
    let target = target.as_literal()?;
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') || host.starts_with('[') => (
            host.trim_start_matches('[').trim_end_matches(']'),
            port.parse().ok()?,
        ),
        Some(_) => return None,
        None => (target, 4433),
    };
    (!host.is_empty() && port != 0).then(|| (index + 1, host.to_owned(), port))
}

impl CommandModel for OpenSsl {
    fn domains(&self) -> &'static [&'static str] {
        &crate::builder::KNOWN_DOMAINS
    }

    fn id(&self) -> &'static str {
        "openssl/enc@v2"
    }

    fn command_names(&self) -> &'static [&'static str] {
        &["openssl"]
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        use crate::models::ModelBindingEnd;
        use effinterp_model_schema::EffectSelection;
        use effinterp_proto::{CausalAssurance, Port};

        if openssl_s_client(argv).is_some() {
            return vec![
                ModelCausalBinding {
                    assurance: CausalAssurance::Exact,
                    from: ModelBindingEnd::Effect {
                        operation: "network.download".into(),
                        selection: EffectSelection::All,
                    },
                    to: ModelBindingEnd::Port(Port::Stdout),
                },
                ModelCausalBinding {
                    assurance: CausalAssurance::Exact,
                    from: ModelBindingEnd::Port(Port::Stdin),
                    to: ModelBindingEnd::Effect {
                        operation: "network.upload".into(),
                        selection: EffectSelection::All,
                    },
                },
            ];
        }
        let parsed = if let Some(parsed) = openssl_enc_stream(argv) {
            parsed
        } else {
            if argv.get(1).and_then(Word::as_literal) != Some("enc") {
                return Vec::new();
            }
            let (parsed, _) = openssl_enc_options(argv);
            if !parsed.unknown_flags.is_empty()
                || !parsed.operands.is_empty()
                || parsed.flags.iter().any(|flag| {
                    OPENSSL_ENC_SPEC.value_flags.contains(&flag.name) && flag.value.is_none()
                })
                || parsed.has(&["-help", "-list", "-ciphers"])
            {
                return Vec::new();
            }
            return vec![ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: if parsed
                    .value_of(&["-in"])
                    .is_some_and(|file| file.as_literal() != Some("-"))
                {
                    ModelBindingEnd::Effect {
                        operation: "filesystem.read".into(),
                        selection: EffectSelection::All,
                    }
                } else {
                    ModelBindingEnd::Port(Port::Stdin)
                },
                to: if parsed
                    .value_of(&["-out"])
                    .is_some_and(|file| file.as_literal() != Some("-"))
                {
                    ModelBindingEnd::Effect {
                        operation: "filesystem.write".into(),
                        selection: EffectSelection::All,
                    }
                } else {
                    ModelBindingEnd::Port(Port::Stdout)
                },
            }];
        };
        let transform = ModelBindingEnd::Effect {
            operation: "process.stream_transform".into(),
            selection: EffectSelection::All,
        };
        vec![
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: if parsed
                    .value_of(&["-in"])
                    .is_some_and(|file| file.as_literal() != Some("-"))
                {
                    ModelBindingEnd::Effect {
                        operation: "filesystem.read".into(),
                        selection: EffectSelection::All,
                    }
                } else {
                    ModelBindingEnd::Port(Port::Stdin)
                },
                to: transform.clone(),
            },
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: transform,
                to: if parsed
                    .value_of(&["-out"])
                    .is_some_and(|file| file.as_literal() != Some("-"))
                {
                    ModelBindingEnd::Effect {
                        operation: "filesystem.write".into(),
                        selection: EffectSelection::All,
                    }
                } else {
                    ModelBindingEnd::Port(Port::Stdout)
                },
            },
        ]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        if let Some((index, host, port)) = openssl_s_client(ctx.argv) {
            let peer = ResourceExpr::Concrete {
                identity: effinterp_proto::ResourceIdentity::NetworkEndpoint {
                    host,
                    scheme: Some("tcp".into()),
                    port: Some(port),
                    path: None,
                },
            };
            let attributes = std::collections::BTreeMap::from([
                ("listen".into(), effinterp_proto::AttrValue::Bool(false)),
                (
                    "port".into(),
                    effinterp_proto::AttrValue::String(port.to_string()),
                ),
                (
                    "protocol".into(),
                    effinterp_proto::AttrValue::String("tcp".into()),
                ),
            ]);
            for operation in ["network.connect", "network.download", "network.upload"] {
                arg_effect(
                    builder,
                    ctx,
                    model_node,
                    index,
                    operation,
                    peer.clone(),
                    attributes.clone(),
                );
            }
            builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
            builder.declare_coverage(Domain::new("process"), CoverageLevel::Full);
            return;
        }
        if !ctx
            .argv
            .get(1)
            .and_then(Word::as_literal)
            .is_some_and(openssl_enc_subcommand)
        {
            builder.boundary_with_coverage(
                Boundary {
                    reason: BoundaryReason::UNMODELED_SUBCOMMAND,
                    class: BoundaryClass::Unmodeled,
                    scope: BoundaryScope::Invocation,
                    affected_resource: None,
                    callee: None,
                    domains: self
                        .domains()
                        .iter()
                        .map(|name| Domain::new(*name))
                        .collect(),
                    provenance: vec![model_node],
                    limit: None,
                    detail: Some(
                        "only the openssl enc, base64 and cipher stream operations and a reviewed s_client session are modeled".into(),
                    ),
                },
                CoverageLevel::Partial,
            );
            return;
        }
        let (parsed, _) = openssl_enc_options(ctx.argv);
        let mut unknown = parsed.unknown_flags.clone();
        for flag in &parsed.flags {
            if OPENSSL_ENC_SPEC.value_flags.contains(&flag.name) && flag.value.is_none() {
                unknown.push((flag.index, format!("{} requires a value", flag.name)));
            }
        }
        unknown.extend(
            parsed
                .operands
                .iter()
                .map(|(index, word)| (*index, word.render_raw())),
        );
        if !unknown.is_empty() {
            unrecognized_arguments_boundary(
                builder,
                model_node,
                &["filesystem", "process"],
                &unknown,
            );
            return;
        }
        fs_full_no_spawn(builder);
        if parsed.has(&["-help", "-list", "-ciphers"]) {
            return;
        }
        if openssl_enc_stream(ctx.argv).is_some() {
            builder.effect(effinterp_proto::Effect {
                request_assurance: effinterp_proto::RequestAssurance::Exact,
                id: Default::default(),
                operation: effinterp_proto::Operation::new("process.stream_transform"),
                resource: crate::models::common::code_execution_resource(ctx),
                attributes: std::collections::BTreeMap::from([(
                    "transform".into(),
                    effinterp_proto::AttrValue::String(if parsed.has(&["-d"]) {
                        "decode".into()
                    } else {
                        "encode".into()
                    }),
                )]),
                modality: effinterp_proto::Modality::May,
                realm: effinterp_proto::ExecutionRealm::Host,
                condition: None,
                execution: effinterp_proto::ExecutionNodeRef(0),
                provenance: vec![model_node],
            });
        }
        for (flag, operation) in [("-in", "filesystem.read"), ("-out", "filesystem.write")] {
            if let Some((index, file)) = parsed.values_of(&[flag]).last() {
                if file.as_literal() == Some("-") {
                    continue;
                }
                operand_effect(
                    builder,
                    ctx,
                    model_node,
                    index + 1,
                    file,
                    operation,
                    program_input_attrs(),
                );
            }
        }
    }
}
