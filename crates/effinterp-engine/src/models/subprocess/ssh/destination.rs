use super::option_walk::{SshOptions, ssh_config_option};
use crate::word::{Word, WordPart};
use effinterp_proto::{ResourceExpr, ResourceIdentity};

/// Recognize a loopback destination on the default port with command-line
/// options known to leave the destination unchanged. The caller records a
/// boundary for the default configuration files, which may redirect it.
pub(super) fn ssh_loopback(destination: &SshDestination, options: &SshOptions) -> bool {
    let host = destination
        .host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (host == "localhost"
        || inet_aton(&host).is_some_and(|address| address >> 24 == 127)
        || host
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|address| address.is_loopback()))
        && destination
            .port
            .or(options.port)
            .is_none_or(|port| port == 22)
        && options.jumps.is_empty()
        && options.config.iter().all(|option| {
            ssh_config_option(&option.value).is_some_and(|(key, _)| {
                matches!(
                    key.as_str(),
                    "batchmode" | "stricthostkeychecking" | "connecttimeout"
                )
            })
        })
        && !options.config_file
}

/// An IPv4 address as `inet_aton(3)` reads it, which is how OpenSSH takes a
/// numeric host: one to four parts, each decimal, `0x` hexadecimal or
/// `0`-prefixed octal, the last filling every remaining byte (`127.1` is
/// `127.0.0.1`).
fn inet_aton(text: &str) -> Option<u32> {
    let parts = text
        .split('.')
        .map(|part| {
            let lower = part.to_ascii_lowercase();
            if let Some(hex) = lower.strip_prefix("0x") {
                u32::from_str_radix(hex, 16).ok()
            } else if part.len() > 1 && part.starts_with('0') {
                u32::from_str_radix(part, 8).ok()
            } else if part.bytes().all(|byte| byte.is_ascii_digit()) {
                part.parse().ok()
            } else {
                None
            }
        })
        .collect::<Option<Vec<u32>>>()?;
    let (last, leading) = parts.split_last()?;
    if leading.len() > 3 || leading.iter().any(|part| *part > 0xff) {
        return None;
    }
    let free = 8 * (4 - leading.len() as u32);
    if free < 32 && *last >> free != 0 {
        return None;
    }
    Some(
        leading
            .iter()
            .enumerate()
            .fold(*last, |address, (index, part)| {
                address | part << (24 - 8 * index as u32)
            }),
    )
}

pub(super) struct SshDestination {
    pub(super) host: String,
    pub(super) port: Option<u16>,
    pub(super) user: Option<String>,
}

impl SshDestination {
    /// Use the selected port only when the invocation supplied one.
    pub(super) fn realm_endpoint(self) -> String {
        match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host,
        }
    }
}

/// Parse an ssh destination without requiring URL syntax for dotless hosts.
pub(super) fn ssh_destination(text: &str, port_flag: Option<u16>) -> ResourceIdentity {
    let destination = ssh_destination_parts(text, port_flag);
    ResourceIdentity::NetworkEndpoint {
        host: destination.host,
        scheme: Some("ssh".to_string()),
        port: destination.port,
        path: None,
    }
}

/// An explicit port in the SSH destination wins over the option port.
pub(super) fn ssh_destination_parts(text: &str, port_flag: Option<u16>) -> SshDestination {
    let target = text.strip_prefix("ssh://").unwrap_or(text);
    let (user, host_port) = match target.rsplit_once('@') {
        Some((user, host)) => (Some(user.to_string()), host),
        None => (None, target),
    };
    let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((host, suffix))
                if suffix.strip_prefix(':').is_some_and(|port| {
                    !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit())
                }) =>
            {
                (
                    &host_port[..host.len() + 2],
                    suffix[1..].parse::<u16>().ok(),
                )
            }
            _ => (host_port, None),
        }
    } else {
        match host_port.rsplit_once(':') {
            Some((host, port))
                if !port.is_empty()
                    && port.bytes().all(|byte| byte.is_ascii_digit())
                    && !host.contains(':') =>
            {
                (host, port.parse::<u16>().ok())
            }
            _ => (host_port, None),
        }
    };
    SshDestination {
        host: host.to_string(),
        port: port.or(port_flag),
        user,
    }
}

/// The SSH forwarding destination has its own host and port, separate from the login endpoint.
pub(super) fn ssh_forward_destination(text: &str) -> ResourceExpr {
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|ch| ch.is_ascii_digit()) => {
            (host, port.parse().ok())
        }
        _ => (text, None),
    };
    ResourceExpr::Concrete {
        identity: ResourceIdentity::NetworkEndpoint {
            host: host.to_string(),
            scheme: None,
            port,
            path: None,
        },
    }
}

/// Preserve symbolic SSH host parts while dropping the scheme and user.
pub(super) fn ssh_host_parts(word: &Word) -> Vec<WordPart> {
    let mut parts = word.parts.clone();
    if let Some(WordPart::Literal(first)) = parts.first_mut()
        && let Some(host) = first.strip_prefix("ssh://")
    {
        *first = host.to_string();
    }
    let Some((index, at)) = parts.iter().enumerate().rev().find_map(|(index, part)| {
        let WordPart::Literal(value) = part else {
            return None;
        };
        value.rfind('@').map(|at| (index, at))
    }) else {
        return Word::new(parts).parts;
    };
    let WordPart::Literal(value) = &parts[index] else {
        unreachable!();
    };
    let suffix = value[at + 1..].to_string();
    parts.drain(..=index);
    if !suffix.is_empty() {
        parts.insert(0, WordPart::Literal(suffix));
    }
    Word::new(parts).parts
}
