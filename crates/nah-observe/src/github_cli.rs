//! GitHub CLI's default hosts configuration. Export only configured host
//! names, leaving credential values inside the observer.

use std::{collections::BTreeSet, env};

use nah_proto::ctx::AbsolutePath;
use nah_proto::observation::GITHUB_CLI_AUTH_OVERRIDES;
use serde_yaml_ng::Value;

use crate::source_files::{SourceAdmission, observe_source_file};

pub(super) fn hosts(home: &AbsolutePath) -> BTreeSet<String> {
    if cfg!(windows)
        || env::var_os("HOME").is_none_or(|value| value != home.as_str())
        || GITHUB_CLI_AUTH_OVERRIDES
            .iter()
            .any(|name| env::var_os(name).is_some_and(|value| !value.is_empty()))
    {
        return BTreeSet::new();
    }
    let path = format!(
        "{}/.config/gh/hosts.yml",
        home.as_str().trim_end_matches('/')
    );
    let Ok(file) = observe_source_file(home, &path, 64 * 1024, SourceAdmission::WithinRoot) else {
        return BTreeSet::new();
    };
    if file.path.as_str() != path {
        return BTreeSet::new();
    }
    let Ok(Value::Mapping(hosts)) = serde_yaml_ng::from_slice(&file.bytes) else {
        return BTreeSet::new();
    };
    hosts
        .iter()
        .filter_map(|(host, config)| {
            let host = host.as_str()?;
            let user = config.get("user").and_then(Value::as_str);
            (user.is_some_and(|user| !user.is_empty())
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
                && !host.is_empty())
            .then(|| host.to_owned())
        })
        .collect()
}
