use std::collections::BTreeSet;

use effinterp_proto::{
    CoverageLevel, Domain, Field, PortField, ResourceExpr, ResourceIdentity, ResourcePattern,
};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::resource_transfer::TransferBinding;
use crate::value::{parse_url_endpoint, unresolved_resource};
use crate::word::{Word, WordPart};

use super::network_endpoint::parse_network_endpoint_operand;

/// A curl or wget URL operand can contain a scheme-less single-label hostname
/// such as `intranet`.
fn http_transfer_endpoint(url: &str) -> Option<ResourceIdentity> {
    parse_network_endpoint_operand(url).or_else(|| {
        if url.contains("://") {
            return None;
        }
        let identity = parse_url_endpoint(url)?;
        let ResourceIdentity::NetworkEndpoint { host, .. } = &identity else {
            return None;
        };
        (host.as_bytes()[0].is_ascii_alphanumeric()
            && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .then_some(identity)
    })
}

/// An output option names standard output with either `-` or `/dev/stdout`.
pub(super) fn names_stdout(value: Option<&str>) -> bool {
    matches!(value, Some("-" | "/dev/stdout"))
}

/// A symbolic HTTP path can still name a fixed network authority.
pub(super) fn http_transfer_endpoint_expr(word: &Word) -> ResourceExpr {
    if let Some(url) = word.as_literal() {
        return http_transfer_endpoint(url)
            .map(|identity| ResourceExpr::Concrete { identity })
            .unwrap_or_else(|| unresolved_resource("network"));
    }
    fixed_http_authority(word).unwrap_or_else(|| unresolved_resource("network"))
}

fn fixed_http_authority(word: &Word) -> Option<ResourceExpr> {
    let prefix = match word.parts.as_slice() {
        [WordPart::Glob(pattern)] => pattern.as_str(),
        _ => word.literal_prefix(),
    };
    let (scheme, rest) = prefix.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let (authority, _) = rest.split_once('/')?;
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (
            host,
            PortField::Exact {
                value: port.parse().ok()?,
            },
        ),
        None => (authority, PortField::Any),
    };
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
    {
        return None;
    }
    Some(ResourceExpr::Pattern {
        pattern: ResourcePattern::NetworkEndpoint {
            host_glob: host.to_owned(),
            scheme: Field::Exact {
                value: scheme.to_ascii_lowercase(),
            },
            port,
            path_prefix: None,
        },
    })
}

/// For the URL basename, drop the prefix through the first `://` if present,
/// take the text after the final slash, then cut it at the first `?` or `#`.
pub(super) fn url_basename(word: &Word) -> Option<String> {
    let text = word.as_literal()?;
    let rest = text.split_once("://").map_or(text, |(_, r)| r);
    let name = rest
        .rsplit('/')
        .next()
        .filter(|n| !n.is_empty() && *n != rest)?;
    Some(name.split(['?', '#']).next().unwrap_or(name).to_string())
}

/// Declare full network coverage before recording any invocation-specific gaps.
pub(super) fn declare_full_network_coverage(builder: &mut PlanBuilder) {
    builder.declare_coverage(Domain::new("network"), CoverageLevel::Full);
}

/// Record one source-to-destination transfer pairing when both endpoint
/// effects were retained.
pub(super) fn record_http_transfer(
    builder: &mut PlanBuilder,
    source: Option<u32>,
    destination: Option<u32>,
    assurance: effinterp_proto::CausalAssurance,
) {
    if let (Some(source), Some(destination)) = (source, destination) {
        builder.transfer_binding(if assurance == effinterp_proto::CausalAssurance::Exact {
            TransferBinding::exact(source, destination)
        } else {
            TransferBinding::new(source, destination)
        });
    }
}

/// The header an argument spelled before one host environment value was
/// expanded at its end (`-H "Authorization: Bearer $GITHUB_TOKEN"` with the
/// token known): its literal prefix, then the variable. A value known to the
/// analysis reaches curl as plain text, which would otherwise read as a
/// header the request writes itself. The frontend records the bytes each
/// environment read supplied (`nested_source_value_producers`): the
/// variable's own expansion, a copy of it (`t=$GITHUB_TOKEN`), or text a
/// parent shell expanded into nested source.
pub(super) fn host_environment_header(
    builder: &PlanBuilder,
    ctx: &InvocationCtx,
    index: u32,
    option_value: &str,
) -> Option<Word> {
    // An attached option (`-HAuthorization: ...`, `--header=...`) holds its
    // value at the end of its argv word.
    let text = ctx.argv.get(index as usize)?.as_literal()?;
    if !text.ends_with(option_value) {
        return None;
    }
    let provenance = ctx.argv_provenance?.get(index as usize)?;
    let values = builder.nested_source_value_producers(provenance);
    let mut names = BTreeSet::new();
    for value in &values {
        if value.bytes.end != text.len() {
            return None;
        }
        for effect in builder.pending_flow_stage_effects(value.producer.stage) {
            if let Some(ResourceExpr::Concrete {
                identity: ResourceIdentity::EnvironmentVariable { name },
            }) = builder.effect_resource(*effect as usize)
            {
                names.insert(name.clone());
            }
        }
    }
    let mut names = names.into_iter();
    let name = names.next()?;
    if names.next().is_some() {
        return None;
    }
    let Some(ResourceExpr::Literal { value }) = ctx.environment_value(&name) else {
        return None;
    };
    let prefix = text
        .strip_suffix(value.as_str())
        .filter(|_| !value.is_empty())?;
    let prefix = prefix.get(text.len() - option_value.len()..)?;
    Some(Word::new(vec![
        WordPart::Literal(prefix.to_string()),
        WordPart::Env(name),
    ]))
}

/// Whether a literal header a request sends beside a certified
/// authentication header leaves the request's routing as written: a plain
/// header name other than `Host`, on one line.
pub(super) fn plain_literal_header(header: &str) -> bool {
    header.split_once(':').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.eq_ignore_ascii_case("host")
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) && !header.contains(['\r', '\n'])
}

/// Whether a request URL is one whose recipient a certification can name:
/// HTTPS on port 443 to a literal host, with nothing a shell or curl
/// glob could still rewrite.
pub(crate) fn certifiable_https_url(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    scheme.eq_ignore_ascii_case("https")
        && !authority.is_empty()
        && !authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| port.parse::<u16>() != Ok(443))
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
        && !url.contains(['{', '}', '[', ']', '\\', '\r', '\n'])
}

/// The authentication scheme of a header word whose credential is computed:
/// `Authorization: Bearer` or `token`, `x-amz-security-token` or `x-api-key`,
/// as curl writes `NAME: VALUE` and HTTPie `NAME:VALUE`.
pub(crate) fn authentication_header_kind(value: &Word) -> Option<&'static str> {
    let prefix = match value.parts.as_slice() {
        [WordPart::Union(alternatives)] => {
            // A conditional assignment may leave the credential absent. Each
            // possible expansion must still select the same header.
            let (first, rest) = alternatives.split_first()?;
            let kind = authentication_header_kind(first)?;
            return rest
                .iter()
                .all(|word| authentication_header_kind(word) == Some(kind))
                .then_some(kind);
        }
        [WordPart::Literal(prefix)]
        | [
            WordPart::Literal(prefix),
            WordPart::Env(_) | WordPart::Unknown | WordPart::Value(_),
        ] => prefix,
        _ => return None,
    };
    if prefix.contains(['\r', '\n']) {
        return None;
    }
    let (name, contents) = prefix.split_once(':')?;
    let scheme = contents.trim_start();
    if name.eq_ignore_ascii_case("authorization") && scheme.eq_ignore_ascii_case("bearer ") {
        Some("bearer")
    } else if name.eq_ignore_ascii_case("authorization") && scheme.eq_ignore_ascii_case("token ") {
        // GitHub's own scheme for the same token.
        Some("token")
    } else if name.eq_ignore_ascii_case("x-amz-security-token") && contents.trim().is_empty() {
        Some("aws_session_token")
    } else if name.eq_ignore_ascii_case("x-api-key") && contents.trim().is_empty() {
        // The whole value is the key, as Anthropic's API reads it.
        Some("api_key")
    } else {
        None
    }
}

/// The argv words an HTTP client request sends as its own text, by argv
/// index: a value expanded into one leaves with the request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SentArguments {
    /// Words the request sends whole: inline bodies, headers, credentials
    /// and URLs without a fragment.
    pub(crate) whole: Vec<u32>,
    /// URL words with a fragment, which stays on this machine: the request
    /// sends only each word's bytes before the offset, its first `#`.
    pub(crate) before: Vec<(u32, usize)>,
}

impl SentArguments {
    /// Record a URL word the request sends. Where the known text of the word
    /// holds a `#`, the bytes from it on are the fragment and are not sent; a
    /// word whose end is unknown is otherwise sent whole.
    pub(crate) fn push_url(&mut self, index: u32, word: &Word) {
        match word.as_literal().unwrap_or(word.literal_prefix()).find('#') {
            Some(fragment) => self.before.push((index, fragment)),
            None => self.whole.push(index),
        }
    }

    /// Add another reading's sent words, as when the same argv may run more
    /// than one way.
    pub(crate) fn merge(&mut self, other: SentArguments) {
        self.whole.extend(other.whole);
        self.before.extend(other.before);
        self.normalize();
    }

    pub(crate) fn normalize(&mut self) {
        self.whole.sort_unstable();
        self.whole.dedup();
        self.before.sort_unstable();
        self.before.dedup();
    }
}
