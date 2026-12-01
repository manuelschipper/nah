//! Cloud instance-metadata endpoints that hand out credentials: the paths of
//! the link-local metadata services that return a role's or service account's
//! temporary credentials, as opposed to the instance's own description (its
//! ID, region or placement), which stays unlabelled.

/// Whether a request to `host` at `path`, as a URL names them (the query
/// included), asks a cloud metadata service for credentials:
///
/// - AWS EC2 (`169.254.169.254`, `fd00:ec2::254`): `<version>/meta-data/iam/security-credentials`
///   and below, whose listing names the role whose keys the next path returns,
///   and the instance identity credentials under
///   `<version>/meta-data/identity-credentials/ec2/security-credentials`.
/// - Google Cloud (`metadata.google.internal`, `metadata`, `169.254.169.254`):
///   a service account's `token` or `identity` under
///   `computeMetadata/<version>/instance/service-accounts/<account>`.
/// - Azure (`169.254.169.254`): the managed identity's
///   `metadata/identity/oauth2/token`.
/// - Amazon ECS (`169.254.170.2`): a task role's `v2/credentials`, and EKS
///   Pod Identity (`169.254.170.23`): `v1/credentials`.
///
/// `host` is the lowercased name without brackets, as the engine states an
/// endpoint. The paths are case-sensitive, as the services read them.
pub fn metadata_credential_endpoint(host: &str, path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or_default();
    let segments = path
        .split('/')
        .filter(|segment| !segment.is_empty())
        .collect::<Vec<_>>();
    let aws = || {
        matches!(
            segments.as_slice(),
            [_, "meta-data", "iam", "security-credentials", ..]
                | [
                    _,
                    "meta-data",
                    "identity-credentials",
                    "ec2",
                    "security-credentials",
                    ..
                ]
        )
    };
    let google = || {
        matches!(
            segments.as_slice(),
            [
                "computeMetadata",
                _,
                "instance",
                "service-accounts",
                _,
                "token" | "identity"
            ]
        )
    };
    let azure = || {
        matches!(
            segments.as_slice(),
            ["metadata", "identity", "oauth2", "token"]
        )
    };
    match host {
        "169.254.169.254" => aws() || google() || azure(),
        "fd00:ec2::254" => aws(),
        "metadata.google.internal" | "metadata" => google(),
        "169.254.170.2" => matches!(segments.as_slice(), ["v2", "credentials", ..]),
        "169.254.170.23" => matches!(segments.as_slice(), ["v1", "credentials", ..]),
        _ => false,
    }
}
