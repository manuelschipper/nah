//! Credential-bearing file formats whose names alone do not establish a secret.

use super::lexical_path::{PathIdentity, comparison_key};
use super::{
    Sensitivity, credential_name::is_credential_shaped_name, git_config::holds_credentialed_url,
    sensitivity::template_suffix,
};

use base64::Engine;
use serde_json::Value;
use yaml_rust2::{
    Yaml, YamlLoader,
    parser::{Event, Parser},
};

pub const ENVIRONMENT_NAMES: &[&str] = &[".env", ".env.*", ".pgpass", ".boto", ".pypirc"];
pub const NAMED_STAGING_FILES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    ".netrc",
    ".git-credentials",
];
pub const CONTENT_CANDIDATES: &[&str] = &[
    ".aws/credentials",
    "credentials.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
    "service-account*.json",
    ".envrc",
    "*.env",
    ".npmrc",
    ".htpasswd",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "kubeconfig",
    ".kube/config",
    "terraform.tfvars",
    "*.auto.tfvars",
];

#[derive(Clone, Copy, PartialEq)]
pub enum CredentialFile {
    Json,
    Yaml,
    Environment,
    AwsCredentials,
    Npmrc,
    Pypirc,
    Pem,
    Pfx,
    Kubeconfig,
    Terraform,
    Htpasswd,
}

impl CredentialFile {
    pub fn at(path: &str, identity: impl Into<PathIdentity>) -> Option<Self> {
        let path = comparison_key(path, identity);
        let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
        Some(match name {
            "secrets.json" | "credentials.json" => Self::Json,
            "secrets.yaml" | "secrets.yml" => Self::Yaml,
            ".envrc" => Self::Environment,
            "credentials" if parent.rsplit('/').next() == Some(".aws") => Self::AwsCredentials,
            ".npmrc" => Self::Npmrc,
            ".pypirc" => Self::Pypirc,
            ".htpasswd" => Self::Htpasswd,
            "kubeconfig" => Self::Kubeconfig,
            "config" if parent.rsplit('/').next() == Some(".kube") => Self::Kubeconfig,
            "terraform.tfvars" => Self::Terraform,
            _ if name.strip_suffix(".env").is_some_and(|stem| {
                !stem.is_empty()
                    && !matches!(stem, "example" | "sample" | "template" | "dist")
                    && !template_suffix(stem)
            }) =>
            {
                Self::Environment
            }
            _ if name.starts_with("service-account") && name.ends_with(".json") => Self::Json,
            _ if name.ends_with(".auto.tfvars") => Self::Terraform,
            _ if name.ends_with(".pem") || name.ends_with(".key") => Self::Pem,
            _ if name.ends_with(".p12") || name.ends_with(".pfx") => Self::Pfx,
            _ => return None,
        })
    }

    pub(crate) fn environment(self) -> bool {
        matches!(self, Self::Environment | Self::Pypirc)
    }

    pub fn max_file_bytes(self) -> u64 {
        // Kubeconfigs can embed certificate data for several clusters.
        match self {
            Self::Kubeconfig => 256 * 1024,
            _ => 64 * 1024,
        }
    }

    /// What the file's bytes establish. An unavailable classification leaves
    /// any sensitivity established by the name in place.
    pub fn sensitivity(self, bytes: &[u8]) -> Option<Sensitivity> {
        if bytes.len() as u64 > self.max_file_bytes() {
            return None;
        }
        if matches!(self, Self::Pfx)
            && let Some(has_key) = pfx_key_bag(bytes)
        {
            return Some(if has_key {
                Sensitivity::KeyMaterial
            } else {
                Sensitivity::None
            });
        }
        if matches!(self, Self::Pem) && pkcs8_key(bytes) == Some(()) {
            return Some(Sensitivity::KeyMaterial);
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let (secret, label) = match self {
            Self::Json => (
                json_credentials(&serde_json::from_str(text).ok()?, true),
                Sensitivity::CredentialSecret,
            ),
            Self::Yaml => (
                yaml_documents(text)?
                    .iter()
                    .any(|document| yaml_credentials(document, true)),
                Sensitivity::CredentialSecret,
            ),
            Self::Environment => (
                text.lines().any(environment_assignment),
                Sensitivity::EnvironmentSecret,
            ),
            Self::AwsCredentials => (
                ini_credentials(text, |key, _| {
                    matches!(key, "aws_secret_access_key" | "aws_session_token")
                }),
                Sensitivity::CredentialSecret,
            ),
            Self::Npmrc => (
                ini_credentials(text, |key, value| {
                    let key = key.rsplit(':').next().unwrap_or(key);
                    matches!(key, "_authToken" | "_auth" | "_password")
                        || key == "registry" && holds_credentialed_url(value)
                }),
                Sensitivity::CredentialSecret,
            ),
            Self::Pypirc => (
                ini_credentials(text, pypirc_field),
                Sensitivity::EnvironmentSecret,
            ),
            Self::Pem => {
                if pem_private_key(text) {
                    return Some(Sensitivity::KeyMaterial);
                }
                return public_pem(text).then_some(Sensitivity::None);
            }
            Self::Pfx => {
                let body = text
                    .trim()
                    .strip_prefix("-----BEGIN PKCS12-----")?
                    .strip_suffix("-----END PKCS12-----")?;
                let body: String = body
                    .chars()
                    .filter(|ch| !ch.is_ascii_whitespace())
                    .collect();
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(body)
                    .ok()?;
                (pfx_key_bag(&bytes)?, Sensitivity::KeyMaterial)
            }
            Self::Kubeconfig => (
                kube_credentials(&yaml_documents(text)?)?,
                Sensitivity::CredentialSecret,
            ),
            Self::Terraform => (tfvars_credentials(text)?, Sensitivity::CredentialSecret),
            Self::Htpasswd => (
                text.lines().any(htpasswd_entry),
                Sensitivity::CredentialSecret,
            ),
        };
        Some(if secret { label } else { Sensitivity::None })
    }
}

/// How nah reads the settings of an environment credential file, one line
/// at a time: shell-style assignments in `.env`, `.env.*`, `*.env` and
/// `.envrc`; the `password` and credentialed `repository` keys of
/// `.pypirc`; the secret keys of `.boto`; the password field of a `.pgpass`
/// entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvironmentSettings {
    Assignments,
    Pypirc,
    Boto,
    Pgpass,
}

impl EnvironmentSettings {
    /// The settings format of the environment credential file at `path`,
    /// by name: one `sensitivity::environment_file` names, or a `*.env` or
    /// `.envrc` file whose content can make it one. A template such as
    /// `.env.example` has none.
    pub fn at(path: &str, identity: impl Into<PathIdentity>) -> Option<Self> {
        let identity = identity.into();
        if super::sensitivity::environment_file(path, identity) {
            let path = comparison_key(path, identity);
            let name = path.rsplit_once('/').map_or(&*path, |(_, name)| name);
            return Some(match name.to_ascii_lowercase().as_str() {
                ".pypirc" => Self::Pypirc,
                ".boto" => Self::Boto,
                ".pgpass" => Self::Pgpass,
                _ => Self::Assignments,
            });
        }
        match CredentialFile::at(path, identity)? {
            CredentialFile::Environment => Some(Self::Assignments),
            CredentialFile::Pypirc => Some(Self::Pypirc),
            _ => None,
        }
    }

    /// Whether `changed` adds a literal credential assignment to
    /// `committed`: a line `committed` does not hold that sets a credential
    /// in this format. A changed or rotated value counts; a removed or
    /// unchanged line does not. `None` when either text is past an
    /// environment file's byte limit or is not UTF-8: nothing is
    /// established then.
    pub fn change_adds_credential(self, committed: &[u8], changed: &[u8]) -> Option<bool> {
        fn text(bytes: &[u8]) -> Option<&str> {
            if bytes.len() as u64 > CredentialFile::Environment.max_file_bytes() {
                return None;
            }
            let text = std::str::from_utf8(bytes).ok()?;
            Some(text.strip_prefix('\u{feff}').unwrap_or(text))
        }
        let held = text(committed)?
            .lines()
            .collect::<std::collections::BTreeSet<_>>();
        Some(
            text(changed)?
                .lines()
                .filter(|line| !held.contains(line))
                .any(|line| self.assigns_credential(line)),
        )
    }

    fn assigns_credential(self, line: &str) -> bool {
        match self {
            Self::Assignments => environment_assignment(line),
            Self::Pypirc => ini_credential_line(line, pypirc_field),
            Self::Boto => ini_credential_line(line, boto_field),
            Self::Pgpass => pgpass_entry(line),
        }
    }
}

fn secret_name(name: &str) -> bool {
    let name = name.replace('-', "_");
    is_credential_shaped_name(&name)
        || matches!(
            name.replace('_', "").to_ascii_lowercase().as_str(),
            "clientkeydata"
                | "clientsecret"
                | "accesstoken"
                | "refreshtoken"
                | "privatekey"
                | "secretaccesskey"
                | "secretkey"
        )
}

fn json_credentials(value: &Value, document_root: bool) -> bool {
    match value {
        Value::Object(fields) => fields.iter().any(|(key, value)| {
            if document_root
                && key == "sops"
                && value["version"].is_string()
                && value["mac"].as_str().is_some_and(sops_ciphertext)
            {
                return false;
            }
            value
                .as_str()
                .is_some_and(|value| credential_value(key, value))
                || json_credentials(value, false)
        }),
        Value::Array(items) => items.iter().any(|item| json_credentials(item, false)),
        _ => false,
    }
}

fn tfvars_credentials(text: &str) -> Option<bool> {
    // Bound the syntax that can build recursive expressions or templates.
    // Assignment separators connect fields at the same nesting level.
    const MAX_SYNTAX: usize = 128;
    if text
        .matches([
            '{', '[', '(', '?', '!', '<', '>', '+', '-', '*', '/', '%', '&', '|',
        ])
        .chain(text.matches("=="))
        .take(MAX_SYNTAX + 1)
        .count()
        > MAX_SYNTAX
    {
        return None;
    }
    Some(json_credentials(&hcl::from_str(text).ok()?, false))
}

fn yaml_documents(text: &str) -> Option<Vec<Yaml>> {
    // The YAML loader expands aliases by cloning subtrees. Keep parsing
    // bounded even when this is a file the caller did not supply.
    let mut parser = Parser::new_from_str(text);
    let mut depth = 0;
    loop {
        match parser.next_token().ok()?.0 {
            Event::Alias(_) => return None,
            Event::MappingStart(..) | Event::SequenceStart(..) => {
                depth += 1;
                if depth > 32 {
                    return None;
                }
            }
            Event::MappingEnd | Event::SequenceEnd => depth -= 1,
            Event::StreamEnd => return YamlLoader::load_from_str(text).ok(),
            _ => {}
        }
    }
}

fn yaml_credentials(value: &Yaml, document_root: bool) -> bool {
    match value {
        Yaml::Hash(fields) => fields.iter().any(|(key, value)| {
            if document_root
                && key.as_str() == Some("sops")
                && value["version"].as_str().is_some()
                && value["mac"].as_str().is_some_and(sops_ciphertext)
            {
                return false;
            }
            key.as_str()
                .zip(value.as_str())
                .is_some_and(|(key, value)| credential_value(key, value))
                || yaml_credentials(value, false)
        }),
        Yaml::Array(items) => items.iter().any(|item| yaml_credentials(item, false)),
        _ => false,
    }
}

fn kube_credentials(documents: &[Yaml]) -> Option<bool> {
    let mut complete = !documents.is_empty();
    for document in documents {
        let users = &document["users"];
        complete &= document.as_hash().is_some()
            && matches!(users, Yaml::Array(_) | Yaml::Null | Yaml::BadValue);
        for user in users.as_vec().into_iter().flatten() {
            let auth = &user["user"];
            let exec = &auth["exec"];
            let env = &exec["env"];
            if ["token", "password", "client-key-data"]
                .iter()
                .any(|key| auth[*key].as_str().is_some_and(literal_credential))
                || yaml_credentials(&auth["auth-provider"]["config"], false)
                || env.as_vec().into_iter().flatten().any(|entry| {
                    entry["name"]
                        .as_str()
                        .zip(entry["value"].as_str())
                        .is_some_and(|(name, value)| credential_value(name, value))
                })
            {
                return Some(true);
            }
            // Providers and exec plug-ins can define their own credential inputs.
            complete &= auth.as_hash().is_some()
                && auth["auth-provider"].is_badvalue()
                && auth["extensions"].is_badvalue()
                && matches!(exec, Yaml::Hash(_) | Yaml::Null | Yaml::BadValue)
                && ["args", "env"].iter().all(|key| match &exec[*key] {
                    Yaml::Array(items) => items.is_empty(),
                    Yaml::Null | Yaml::BadValue => true,
                    _ => false,
                });
        }
    }
    complete.then_some(false)
}

fn uncommented_value(value: &str) -> &str {
    let value = value.trim();
    if let Some(quote @ ('"' | '\'')) = value.chars().next()
        && let Some(end) = value[1..].find(quote)
    {
        return &value[..end + 2];
    }
    value
        .split_once(" #")
        .map_or(value, |(value, _)| value)
        .trim()
}

/// Standalone assignments only. A quoted word can be followed by a command
/// in an envrc script. Only whitespace and a comment may follow the value.
fn environment_assignment(line: &str) -> bool {
    let line = line.trim_start();
    let line = line.strip_prefix("export ").map_or(line, str::trim_start);
    let Some((name, rest)) = line.split_once('=') else {
        return false;
    };
    let name = name.trim_end();
    if !name.starts_with(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return false;
    }
    let rest = rest.trim_start();
    let value = uncommented_value(rest);
    let tail = rest[value.len()..].trim_start();
    (tail.is_empty() || tail.starts_with('#'))
        && !value.contains([';', '$', '`', '\\', '&', '|', '<', '>', '(', ')'])
        && (value.starts_with(['"', '\'']) || !value.contains(char::is_whitespace))
        && credential_value(name, value)
}

fn credential_value(name: &str, value: &str) -> bool {
    literal_credential(value)
        && if name.eq_ignore_ascii_case("database_url") {
            holds_credentialed_url(value)
        } else {
            secret_name(name)
        }
}

fn ini_credentials(text: &str, secret_field: impl Fn(&str, &str) -> bool) -> bool {
    text.lines()
        .any(|line| ini_credential_line(line, &secret_field))
}

fn ini_credential_line(line: &str, secret_field: impl Fn(&str, &str) -> bool) -> bool {
    let line = line.trim();
    !line.starts_with(['#', ';'])
        // A registry-scoped npm key contains colons before the equals sign.
        && line.split_once('=').or_else(|| line.split_once(':')).is_some_and(|(key, value)| {
            let value = uncommented_value(value);
            literal_credential(value) && secret_field(key.trim(), value)
        })
}

fn pypirc_field(key: &str, value: &str) -> bool {
    key.eq_ignore_ascii_case("password")
        || key.eq_ignore_ascii_case("repository") && holds_credentialed_url(value)
}

/// A boto configuration's secret keys: `aws_secret_access_key`,
/// `gs_secret_access_key`, `gs_oauth2_refresh_token` and other
/// credential-shaped names.
fn boto_field(key: &str, _: &str) -> bool {
    secret_name(key) || key.to_ascii_lowercase().ends_with("secret_access_key")
}

/// A `.pgpass` entry, `hostname:port:database:username:password`, whose
/// password is a literal. A backslash escapes a colon or backslash.
fn pgpass_entry(line: &str) -> bool {
    if line.trim_start().starts_with('#') {
        return false;
    }
    let mut fields = 0;
    let mut escaped = false;
    for (at, ch) in line.char_indices() {
        match ch {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            ':' => {
                fields += 1;
                if fields == 4 {
                    return literal_credential(&line[at + 1..]);
                }
            }
            _ => {}
        }
    }
    false
}

fn literal_credential(value: &str) -> bool {
    let value = value.trim().trim_matches(['"', '\'']).trim();
    let lower = value.to_ascii_lowercase();
    !value.is_empty()
        && !value.starts_with(['<', '$', '#'])
        && !sops_ciphertext(value)
        && !["${", "{{", "%{"].iter().any(|word| value.contains(word))
        && !matches!(
            lower.as_str(),
            "example"
                | "sample"
                | "placeholder"
                | "dummy"
                | "changeme"
                | "change-me"
                | "redacted"
                | "none"
                | "null"
        )
        && ![
            "your_",
            "your-",
            "your ",
            "replace_me",
            "replace-me",
            "replace me",
        ]
        .iter()
        .any(|word| lower.starts_with(word))
        && !value.chars().all(|ch| matches!(ch, '*' | 'x' | 'X'))
}

fn sops_ciphertext(value: &str) -> bool {
    let Some(payload) = value
        .strip_prefix("ENC[AES256_GCM,data:")
        .and_then(|value| value.strip_suffix(']'))
    else {
        return false;
    };
    let Some((data, payload)) = payload.split_once(",iv:") else {
        return false;
    };
    let Some((iv, payload)) = payload.split_once(",tag:") else {
        return false;
    };
    let Some((tag, kind)) = payload.split_once(",type:") else {
        return false;
    };
    matches!(
        kind,
        "str" | "int" | "float" | "bytes" | "bool" | "time" | "comment"
    ) && [data, iv, tag].iter().all(|field| {
        !field.is_empty()
            && base64::engine::general_purpose::STANDARD
                .decode(field)
                .is_ok()
    })
}

fn htpasswd_entry(line: &str) -> bool {
    let Some((user, digest)) = line.trim().split_once(':') else {
        return false;
    };
    !user.is_empty()
        && !user.starts_with('#')
        && !digest.contains(char::is_whitespace)
        && (["$apr1$", "$2a$", "$2b$", "$2y$", "$5$", "$6$"]
            .iter()
            .any(|prefix| {
                digest
                    .strip_prefix(prefix)
                    .is_some_and(|hash| !hash.is_empty())
            }))
}

fn pem_block<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    let start = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let (_, rest) = text.split_once(&start)?;
    let (body, _) = rest.split_once(&end)?;
    (!body.trim().is_empty()).then_some(body)
}

fn pem_private_key(text: &str) -> bool {
    [
        "PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
        "RSA PRIVATE KEY",
        "DSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "PGP PRIVATE KEY BLOCK",
    ]
    .iter()
    .any(|label| pem_block(text, label).is_some())
}

/// A public bundle accounts for every byte, including everything after its first block.
fn public_pem(text: &str) -> bool {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let mut found = false;
    while let Some(header) = lines.next() {
        let (footer, signed) = match header {
            "-----BEGIN CERTIFICATE-----" => ("-----END CERTIFICATE-----", true),
            "-----BEGIN CERTIFICATE REQUEST-----" => ("-----END CERTIFICATE REQUEST-----", true),
            "-----BEGIN PUBLIC KEY-----" => ("-----END PUBLIC KEY-----", false),
            _ => return false,
        };
        let mut body = String::new();
        loop {
            let Some(line) = lines.next() else {
                return false;
            };
            if line == footer {
                break;
            }
            body.push_str(line);
        }
        if !base64::engine::general_purpose::STANDARD
            .decode(body)
            .is_ok_and(|bytes| public_der(&bytes, signed).is_some())
        {
            return false;
        }
        found = true;
    }
    found
}

fn public_der(mut bytes: &[u8], signed: bool) -> Option<()> {
    let (0x30, mut fields) = der_field(&mut bytes)? else {
        return None;
    };
    let (0x30, content) = der_field(&mut fields)? else {
        return None;
    };
    // A certificate or request has a body and signature algorithm. A public
    // key has just its algorithm before the BIT STRING.
    if signed && !matches!(der_field(&mut fields), Some((0x30, [_, ..]))) {
        return None;
    }
    let (0x03, [0..=7, _, ..]) = der_field(&mut fields)? else {
        return None;
    };
    (bytes.is_empty() && fields.is_empty() && !content.is_empty()).then_some(())
}

/// The fields that identify DER-encoded PKCS #8 private key information (RFC 5958).
fn pkcs8_key(mut bytes: &[u8]) -> Option<()> {
    let (0x30, mut key) = der_field(&mut bytes)? else {
        return None;
    };
    let (0x02, [0 | 1]) = der_field(&mut key)? else {
        return None;
    };
    let (0x30, mut algorithm) = der_field(&mut key)? else {
        return None;
    };
    let (0x06, oid) = der_field(&mut algorithm)? else {
        return None;
    };
    let (0x04, private) = der_field(&mut key)? else {
        return None;
    };
    (bytes.is_empty() && !oid.is_empty() && !private.is_empty()).then_some(())
}

/// The visible SafeBags in a DER PFX (RFC 7292). Encrypted SafeContents
/// disclose no bag type; an individually shrouded key bag still does.
fn pfx_key_bag(mut bytes: &[u8]) -> Option<bool> {
    const DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
    const KEY: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01";
    fn data(mut info: &[u8]) -> Option<&[u8]> {
        let (0x06, DATA) = der_field(&mut info)? else {
            return None;
        };
        let (0xa0, mut explicit) = der_field(&mut info)? else {
            return None;
        };
        let (0x04, content) = der_field(&mut explicit)? else {
            return None;
        };
        (info.is_empty() && explicit.is_empty()).then_some(content)
    }
    fn bags(mut bytes: &[u8], depth: usize) -> Option<bool> {
        let (0x30, mut list) = der_field(&mut bytes)? else {
            return None;
        };
        let mut complete = bytes.is_empty();
        while !list.is_empty() {
            let (0x30, mut bag) = der_field(&mut list)? else {
                return None;
            };
            let (0x06, oid) = der_field(&mut bag)? else {
                return None;
            };
            let (0xa0, value) = der_field(&mut bag)? else {
                return None;
            };
            match oid.strip_prefix(KEY) {
                Some([1 | 2]) if !value.is_empty() => return Some(true),
                Some([3 | 4]) => {}
                Some([6]) if depth < 8 => match bags(value, depth + 1) {
                    Some(true) => return Some(true),
                    Some(false) => {}
                    None => complete = false,
                },
                _ => complete = false,
            }
        }
        complete.then_some(false)
    }
    let (0x30, mut pfx) = der_field(&mut bytes)? else {
        return None;
    };
    let (0x02, [3]) = der_field(&mut pfx)? else {
        return None;
    };
    let (0x30, info) = der_field(&mut pfx)? else {
        return None;
    };
    let mut auth_safe = data(info)?;
    let (0x30, mut safe) = der_field(&mut auth_safe)? else {
        return None;
    };
    let mut complete = bytes.is_empty()
        && auth_safe.is_empty()
        && (pfx.is_empty() || matches!(der_field(&mut pfx), Some((0x30, _))) && pfx.is_empty());
    while !safe.is_empty() {
        let (0x30, info) = der_field(&mut safe)? else {
            return None;
        };
        match data(info).and_then(|bytes| bags(bytes, 0)) {
            Some(true) => return Some(true),
            Some(false) => {}
            None => complete = false,
        }
    }
    complete.then_some(false)
}

fn der_field<'a>(input: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let [tag, length, rest @ ..] = *input else {
        return None;
    };
    let (length, rest) = if *length < 128 {
        (usize::from(*length), rest)
    } else {
        let count = usize::from(length & 127);
        if count == 0 || count > 4 {
            return None;
        }
        let (length, rest) = rest.split_at_checked(count)?;
        (
            length
                .iter()
                .fold(0_usize, |n, byte| (n << 8) | usize::from(*byte)),
            rest,
        )
    };
    let (value, rest) = rest.split_at_checked(length)?;
    *input = rest;
    Some((*tag, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_key_readings_distinguish_private_keys_from_public_containers() {
        // Invented DER payloads with only the enclosing tags and types
        // the classifier needs: PKCS #8, PKCS #12 key bag and cert bag.
        let pkcs8 = b"\x30\x0e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x02\x01\x02";
        assert_eq!(
            CredentialFile::Pem.sensitivity(pkcs8),
            Some(Sensitivity::KeyMaterial)
        );
        let mut pfx = base64::engine::general_purpose::STANDARD
            .decode("MDwCAQMwNwYJKoZIhvcNAQcBoCoEKDAmMCQGCSqGSIb3DQEHAaAXBBUwEzARBgsqhkiG9w0BDAoBAqACMAA=")
            .unwrap();
        // The final OID component distinguishes
        // an individually shrouded key bag from a certificate bag.
        let suffix = pfx.len() - 5;
        pfx[suffix] = 2;
        assert_eq!(
            CredentialFile::Pfx.sensitivity(&pfx),
            Some(Sensitivity::KeyMaterial)
        );
        pfx[suffix] = 3;
        assert_eq!(
            CredentialFile::Pfx.sensitivity(&pfx),
            Some(Sensitivity::None)
        );
        pfx.extend_from_slice(b"unclassified trailing bytes");
        assert_eq!(CredentialFile::Pfx.sensitivity(&pfx), None);
    }

    /// Committing a tracked environment file is judged by the lines its
    /// change adds: a new or rotated credential counts in each format, a
    /// settings-only or removing change does not, and bytes nah cannot read
    /// establish nothing.
    #[test]
    fn environment_change_adds_credential_reads_only_added_lines() {
        use crate::ctx::Platform;
        let linux = PathIdentity::new(Platform::Linux, Some(false));
        let format = |path| EnvironmentSettings::at(path, linux);
        let adds = |path, committed: &str, changed: &str| {
            format(path)
                .unwrap()
                .change_adds_credential(committed.as_bytes(), changed.as_bytes())
        };
        assert_eq!(format("/p/.env.example"), None);
        assert_eq!(format("/p/README.md"), None);
        assert_eq!(
            format("/p/prod.env"),
            Some(EnvironmentSettings::Assignments)
        );
        assert_eq!(format("/p/.envrc"), Some(EnvironmentSettings::Assignments));
        let defaults = "DEBUG=0\nOPENAI_API_KEY=placeholder\n";
        for changed in [
            "DEBUG=0\nOPENAI_API_KEY=sk-fixture-value-123\n",
            "DEBUG=0\nOPENAI_API_KEY=placeholder\nexport GITHUB_TOKEN=ghp_fixture\n",
        ] {
            assert_eq!(adds("/p/.env", defaults, changed), Some(true), "{changed}");
        }
        for changed in [
            "DEBUG=1\nOPENAI_API_KEY=placeholder\nPORT=8080\n",
            "DEBUG=0\n",
            "OPENAI_API_KEY=placeholder\nDEBUG=0\n",
            "DEBUG=0\nOPENAI_API_KEY=${OPENAI_API_KEY}\n",
        ] {
            assert_eq!(
                adds("/p/.env.local", defaults, changed),
                Some(false),
                "{changed}"
            );
        }
        assert_eq!(
            adds(
                "/p/.pypirc",
                "[pypi]\nusername = __token__\n",
                "[pypi]\nusername = __token__\npassword = pypi-fixture\n"
            ),
            Some(true)
        );
        assert_eq!(
            adds("/p/.pgpass", "", "db:5432:app:app:fixture\\:value\n"),
            Some(true)
        );
        assert_eq!(
            adds("/p/.pgpass", "", "# db:5432:app:app:fixture\n"),
            Some(false)
        );
        assert_eq!(
            adds(
                "/p/.boto",
                "[Credentials]\n",
                "[Credentials]\ngs_secret_access_key = fixture\n"
            ),
            Some(true)
        );
        assert_eq!(
            format("/p/.env")
                .unwrap()
                .change_adds_credential(b"DEBUG=0\n", b"\xffKEY"),
            None
        );
    }
}
