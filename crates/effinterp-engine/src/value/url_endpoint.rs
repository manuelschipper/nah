use effinterp_proto::{ResourceExpr, ResourceIdentity};

use super::unresolved_resource;

/// The network endpoint a literal URL names, or an unresolved network resource
/// when the URL has no authority.
pub(crate) fn url_endpoint_resource(url: &str) -> ResourceExpr {
    parse_url_endpoint(url)
        .map(|identity| ResourceExpr::Concrete { identity })
        .unwrap_or(unresolved_resource("network"))
}

/// Parse a URL authority, accepting a bare host. Return `None` when the
/// authority has no host.
pub(crate) fn parse_url_endpoint(url: &str) -> Option<ResourceIdentity> {
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_string()), rest),
        None => (None, url),
    };
    // The authority ends at the path, query or fragment, whichever comes first.
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = rest[..authority_end].rsplit('@').next().unwrap_or_default();
    let path = (authority_end < rest.len()).then(|| rest[authority_end..].to_string());
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((host, "")) => (host, None),
            Some((host, suffix))
                if suffix.strip_prefix(':').is_some_and(|port| {
                    !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
                }) =>
            {
                (host, suffix[1..].parse::<u16>().ok())
            }
            _ => (authority, None),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                (host, port.parse::<u16>().ok())
            }
            _ => (authority, None),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(ResourceIdentity::NetworkEndpoint {
        host: host.to_string(),
        scheme,
        port,
        path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Host, scheme, port, and path of a parsed network endpoint.
    type EndpointParts = (String, Option<String>, Option<u16>, Option<String>);

    fn endpoint_parts(url: &str) -> Option<EndpointParts> {
        match parse_url_endpoint(url)? {
            ResourceIdentity::NetworkEndpoint {
                host,
                scheme,
                port,
                path,
            } => Some((host, scheme, port, path)),
            _ => unreachable!(),
        }
    }

    #[test]
    fn url_endpoint_requires_an_authority_and_parses_endpoint_parts() {
        assert_eq!(
            endpoint_parts("https://api.example.com:8443/health"),
            Some((
                "api.example.com".into(),
                Some("https".into()),
                Some(8443),
                Some("/health".into()),
            ))
        );
        assert_eq!(
            endpoint_parts("example.com/x"),
            Some(("example.com".into(), None, None, Some("/x".into())))
        );
        assert_eq!(
            endpoint_parts("http://[::1]:8080/"),
            Some((
                "::1".into(),
                Some("http".into()),
                Some(8080),
                Some("/".into()),
            ))
        );
        assert_eq!(
            endpoint_parts("https://example.com#overview"),
            Some((
                "example.com".into(),
                Some("https".into()),
                None,
                Some("#overview".into()),
            ))
        );
        for url in ["/api/x", "", "http:///x", "https://user@/x"] {
            assert_eq!(parse_url_endpoint(url), None, "{url}");
        }
    }
}
