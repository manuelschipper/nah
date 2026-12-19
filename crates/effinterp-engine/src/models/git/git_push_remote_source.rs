//! Where a push's remote comes from: a remote whose URL this call set, a URL
//! the push names, or a remote the configuration files already held. The
//! push request states it as `remote_source`, and for a URL push whether a
//! configured remote has that URL (`remote_url_configured`), so a guard can
//! tell a push to the remote the user set up from one to a host the call
//! itself introduced. It also states which remotes the push may go to
//! (`push_remotes`), as Git selects one for a push without a repository
//! operand, so session memory can match a push with a remote an earlier
//! call re-pointed.

use effinterp_proto::{AttrValue, ResourceIdentity};

use crate::builder::PlanBuilder;
use crate::models::common::Attrs;
use crate::models::net::parse_network_endpoint_operand;

use super::SubCtx;
use super::git_config::{ConfigEntry, entry_values, file_configs};
use super::git_configured_programs::{Transport, url_transport};
use super::git_push::PushArgs;

/// `remote_source` of a push whose remote's URL or push URL this call set
/// before the push: `git remote add` or `set-url`, a `git config` write,
/// `-c` or a `GIT_CONFIG_*` setting, or a `url.<base>.insteadOf` or
/// `pushInsteadOf` rewrite that may re-point any remote.
const REMOTE_SET_IN_CALL: &str = "set_in_call";
/// `remote_source` of a push that names a network URL instead of a remote.
const REMOTE_NAMED_URL: &str = "url";
/// `remote_source` of a push to a named remote, or the branch's own remote,
/// whose URL this call did not set: the configuration files decide it.
const REMOTE_NAMED: &str = "named";

/// The keys that choose which remote a push without a repository operand
/// goes to (git-push(1) and git-config(1)): `remote.pushDefault`, and the
/// current branch's `pushRemote` and `remote`.
const PUSH_ROUTING_VARIABLES: [&str; 2] = ["pushremote", "remote"];

/// The operations by which an earlier step of the call may have changed
/// which branch `HEAD` names: a checkout or switch, or a ref update such as
/// `git branch -m` or `git symbolic-ref`.
const HEAD_MOVING_OPERATIONS: [&str; 4] = [
    "git.ref_update",
    "git.worktree_write",
    "git.worktree_discard_request",
    "git.history_rewrite",
];

/// Insert `remote_source` and, for a URL push, `remote_url_configured` and
/// the URL's `remote_repository` (`PushedUrl::repository`) into a push
/// request; for a push to a remote name, `push_remotes`, every remote it
/// may go to. Each is left out when the model cannot establish it: an
/// operand or option it cannot read, a setting written under a key it
/// cannot read, or a configuration file it could not observe.
pub(super) fn insert_push_remote_source(
    builder: &mut PlanBuilder,
    s: &SubCtx,
    args: &PushArgs,
    request: &mut Attrs,
) {
    if !args.complete {
        return;
    }
    let Some(spelled) = spelled_remote(args) else {
        return;
    };
    let call_set = CallSettings {
        entries: &s.globals.configs,
    };
    let mut before = ConfigBeforeCall {
        builder,
        s,
        entries: None,
    };
    let source = match spelled.and_then(|text| Some((text, network_url(text)?))) {
        Some((text, url)) => {
            request.insert(
                "remote_repository".into(),
                AttrValue::String(url.repository()),
            );
            url_push_source(&call_set, &mut before, text, &url)
        }
        None => {
            let selected = match spelled {
                Some(name) => Some(vec![name.to_string()]),
                None => before.bare_push_remotes(&call_set),
            };
            if let Some(remotes) = &selected {
                request.insert(
                    "push_remotes".into(),
                    AttrValue::List(
                        remotes
                            .iter()
                            .map(|remote| AttrValue::String(remote.clone()))
                            .collect(),
                    ),
                );
            }
            named_push_source(&call_set, &mut before, selected.as_deref())
        }
    };
    let Some(source) = source else {
        return;
    };
    request.insert(
        "remote_source".into(),
        AttrValue::String(source.kind.into()),
    );
    if let Some(configured) = source.url_configured {
        request.insert("remote_url_configured".into(), AttrValue::Bool(configured));
    }
}

/// The repository operand, else `--repo`: `Some(None)` when the push names
/// neither, so its branch's configuration chooses, and `None` when the one
/// it names is not literal.
fn spelled_remote<'a>(args: &'a PushArgs) -> Option<Option<&'a str>> {
    match (args.remote, &args.repo) {
        (Some((_, word)), _) => Some(Some(word.as_literal()?)),
        (None, Some(repo)) => Some(Some(repo.as_deref()?)),
        (None, None) => Some(None),
    }
}

struct PushRemoteSource {
    kind: &'static str,
    /// For a URL push, whether a remote in the configuration files has the
    /// URL; `None` when the files were not observed.
    url_configured: Option<bool>,
}

/// The source of a push to one of `selected`, the remotes it may go to;
/// `None` for selected when the model cannot name them. A remote whose URL
/// or push URL this call pointed at another repository, or whose URL a
/// rewrite this call set sends elsewhere, makes it `set_in_call`.
fn named_push_source(
    call_set: &CallSettings,
    before: &mut ConfigBeforeCall,
    selected: Option<&[String]>,
) -> Option<PushRemoteSource> {
    let Some(selected) = selected else {
        // Any remote may be the one: a re-pointing or rewrite this call made
        // may reach the push.
        let (set, _) = call_set.all_remote_url_settings();
        let repointed = set
            .iter()
            .any(|(remote, url)| before.points_elsewhere(remote, url));
        let rewritten = call_set
            .rewrites()
            .is_none_or(|rewrites| rewrites.iter().any(UrlRewrite::leads_elsewhere));
        return (repointed || rewritten).then(set_in_call);
    };
    let mut known = true;
    for remote in selected {
        // A routing key this call set may name a URL instead of a remote.
        if network_url(remote).is_some()
            && call_set
                .routing_values()
                .is_none_or(|routed| routed.contains(remote))
        {
            return Some(set_in_call());
        }
        let (set, unknown) = call_set.remote_urls(remote);
        known &= !unknown;
        if set.iter().any(|url| before.points_elsewhere(remote, url)) {
            return Some(set_in_call());
        }
        match call_set.rewrites() {
            Some(rewrites) if rewrites.is_empty() => {}
            Some(rewrites) => {
                // The remote's URLs as this push reads them: those this call
                // set, else those the files held.
                let urls = if set.is_empty() {
                    before.remote_urls(remote)
                } else {
                    Some(set)
                };
                // Where the files cannot be read, a rewrite that leads
                // to another repository may match the remote's URL.
                let moves = match urls {
                    Some(urls) => urls.iter().any(|url| rewrite_moves(&rewrites, url)),
                    None => rewrites.iter().any(UrlRewrite::leads_elsewhere),
                };
                if moves {
                    return Some(set_in_call());
                }
            }
            None => known = false,
        }
    }
    known.then_some(PushRemoteSource {
        kind: REMOTE_NAMED,
        url_configured: None,
    })
}

/// The source of a push to the URL `text`: set in this call when a rewrite
/// this call set sends it to another repository or this call gave a remote
/// that URL, otherwise a URL push, configured when a remote in the files
/// had the URL before the call.
fn url_push_source(
    call_set: &CallSettings,
    before: &mut ConfigBeforeCall,
    text: &str,
    url: &PushedUrl,
) -> Option<PushRemoteSource> {
    let mut known = true;
    match call_set.rewrites() {
        Some(rewrites) if rewrite_moves(&rewrites, text) => return Some(set_in_call()),
        Some(_) => {}
        None => known = false,
    }
    // A remote this call gave the URL counts only where it did not reach
    // that repository before: switching a remote to another spelling of its
    // own URL leaves the URL configured.
    let (set, unknown) = call_set.all_remote_url_settings();
    if set.iter().any(|(remote, value)| {
        network_url(value).as_ref() == Some(url) && before.points_elsewhere(remote, value)
    }) {
        return Some(set_in_call());
    }
    known &= !unknown;
    // Configured means configured before the call: whatever the call
    // writes first is the call's own setting, and the unconfigured URL
    // stays new however an earlier step changed the files.
    let configured = before.has_url(url)?;
    // A setting the model cannot read leaves a configured URL open: it may
    // send it elsewhere. An unconfigured URL is new either way.
    if configured && !known {
        return None;
    }
    Some(PushRemoteSource {
        kind: REMOTE_NAMED_URL,
        url_configured: Some(configured),
    })
}

fn set_in_call() -> PushRemoteSource {
    PushRemoteSource {
        kind: REMOTE_SET_IN_CALL,
        url_configured: None,
    }
}

/// The repository and global configuration files as they were before the
/// call (`Nest::reading_sources_before_call`), read once when first asked.
struct ConfigBeforeCall<'b, 's, 'c> {
    builder: &'b mut PlanBuilder,
    s: &'s SubCtx<'c>,
    /// `Some(None)` when the files could not be observed; an empty list
    /// and no path when no repository was found.
    entries: Option<Option<(Option<String>, Vec<ConfigEntry>)>>,
}

impl ConfigBeforeCall<'_, '_, '_> {
    fn read(&mut self) -> Option<&(Option<String>, Vec<ConfigEntry>)> {
        if self.entries.is_none() {
            let s = self.s;
            let builder = &mut *self.builder;
            let read = s.ctx.nest.reading_sources_before_call(|| {
                file_configs(builder, s.ctx, s.globals, s.model_node, s.sub_index)
            });
            self.entries = Some(match read {
                Ok(Some((path, entries))) => Some((Some(path), entries)),
                Ok(None) => Some((None, Vec::new())),
                Err(_) => None,
            });
        }
        self.entries.as_ref().and_then(Option::as_ref)
    }

    fn entries(&mut self) -> Option<&[ConfigEntry]> {
        self.read().map(|(_, entries)| entries.as_slice())
    }

    /// The branch `HEAD` named before the call, read beside the repository
    /// configuration: `Some(None)` for a detached `HEAD`, and `None` when
    /// it is not read or an earlier step of the call may have moved it.
    fn current_branch(&mut self) -> Option<Option<String>> {
        use crate::nest::SourceSearchObservation;
        use crate::{SourceNamespace, SourcePurpose};

        if self
            .builder
            .effects()
            .iter()
            .any(|effect| HEAD_MOVING_OPERATIONS.contains(&effect.operation.as_str()))
        {
            return None;
        }
        let config = self.read()?.0.clone()?;
        let head = format!("{}/HEAD", config.strip_suffix("/config")?);
        let s = self.s;
        let builder = &mut *self.builder;
        let observed = s.ctx.nest.reading_sources_before_call(|| {
            s.ctx.nest.observe_source_search(
                builder,
                &[(SourceNamespace::Host, head)],
                SourcePurpose::DependencySource,
            )
        });
        let SourceSearchObservation::Found { bytes, .. } = observed else {
            return None;
        };
        let text = std::str::from_utf8(&bytes).ok()?.trim();
        match text.strip_prefix("ref: ") {
            Some(reference) => Some(Some(reference.strip_prefix("refs/heads/")?.to_string())),
            None if text.len() >= 40 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
                Some(None)
            }
            None => None,
        }
    }

    /// The remotes a push without a repository operand may go to, as Git
    /// selects one (`pushremote_for_branch` in remote.c): the current
    /// branch's `pushRemote`, else `remote.pushDefault`, else the branch's
    /// `remote`, else `origin`, each read from the files before the call
    /// and the settings this call made. Where the current branch is not
    /// known, every branch's setting may be the one. `None` when a setting
    /// that may decide it cannot be read.
    fn bare_push_remotes(&mut self, call_set: &CallSettings) -> Option<Vec<String>> {
        let branch = self.current_branch();
        let files = self.entries()?;
        let merged = || files.iter().chain(call_set.entries.iter());
        let keys = match &branch {
            Some(Some(branch)) => vec![
                format!("branch.{branch}.pushremote"),
                "remote.pushdefault".to_string(),
                format!("branch.{branch}.remote"),
            ],
            Some(None) => vec!["remote.pushdefault".to_string()],
            None => {
                // Every branch named by a routing key, each in Git's order.
                let mut branches = Vec::new();
                for entry in merged() {
                    if entry.unobserved || entry.key.is_empty() {
                        return None;
                    }
                    let Some((section, rest)) = entry.key.split_once('.') else {
                        continue;
                    };
                    if let Some((branch, variable)) = rest.rsplit_once('.')
                        && section.eq_ignore_ascii_case("branch")
                        && PUSH_ROUTING_VARIABLES
                            .iter()
                            .any(|name| variable.eq_ignore_ascii_case(name))
                        && !branches.contains(&branch)
                    {
                        branches.push(branch);
                    }
                }
                let mut remotes = vec!["origin".to_string()];
                let mut keys = vec!["remote.pushdefault".to_string()];
                for branch in branches {
                    keys.push(format!("branch.{branch}.pushremote"));
                    keys.push(format!("branch.{branch}.remote"));
                }
                for key in keys {
                    let found = entry_values(merged(), &key);
                    if found.unknown {
                        return None;
                    }
                    for value in found.values {
                        remotes.push(value?.to_string());
                    }
                }
                remotes.dedup();
                return Some(remotes);
            }
        };
        let mut remotes = Vec::new();
        for key in keys {
            let found = entry_values(merged(), &key);
            if found.unknown {
                return None;
            }
            for value in &found.values {
                remotes.push((*value)?.to_string());
            }
            // A value every execution sets ends the search; one only some
            // executions set leaves the next key possible too.
            if !found.values.is_empty() && !found.unset {
                return Some(remotes);
            }
        }
        remotes.push("origin".to_string());
        Some(remotes)
    }

    /// The URLs and push URLs the files gave `remote`.
    fn remote_urls(&mut self, remote: &str) -> Option<Vec<String>> {
        let entries = self.entries()?;
        let mut urls = Vec::new();
        for variable in ["url", "pushurl"] {
            let found = entry_values(entries, &format!("remote.{remote}.{variable}"));
            if found.unknown {
                return None;
            }
            for value in found.values {
                urls.push(value?.to_string());
            }
        }
        Some(urls)
    }

    /// Whether a remote in the files had `url` as its URL or push URL.
    fn has_url(&mut self, url: &PushedUrl) -> Option<bool> {
        let entries = self.entries()?;
        if entries.iter().any(|entry| entry.unobserved) {
            return None;
        }
        Some(entries.iter().any(|entry| {
            remote_url_key(&entry.key)
                && entry
                    .value
                    .as_deref()
                    .and_then(network_url)
                    .is_some_and(|configured| configured == *url)
        }))
    }

    /// Whether setting `remote`'s URL to `url` points it at a repository it
    /// did not reach before the call. Switching between the HTTPS and SSH
    /// spelling of the same repository does not; a local path never leaves
    /// the machine. Where the files cannot be read, a network URL counts as
    /// another repository: nothing shows it is the remote's own.
    fn points_elsewhere(&mut self, remote: &str, url: &str) -> bool {
        let Some(new) = network_url(url) else {
            return false;
        };
        self.remote_urls(remote).is_none_or(|before| {
            !before
                .iter()
                .filter_map(|url| network_url(url))
                .any(|old| old == new)
        })
    }
}

/// One `url.<base>.insteadOf` or `pushInsteadOf` setting: a URL starting
/// with `prefix` is read with `base` in its place.
struct UrlRewrite {
    base: String,
    prefix: String,
    push: bool,
}

impl UrlRewrite {
    /// Whether a URL this rewrite matches may name another repository once
    /// rewritten: its base names a host other than its prefix, or the same
    /// host with another path, as `url.git@github.com:.insteadOf
    /// https://github.com/` does not.
    fn leads_elsewhere(&self) -> bool {
        network_url(&self.base)
            .is_some_and(|base| network_url(&self.prefix).is_none_or(|prefix| prefix != base))
    }
}

/// Whether the rewrites send a push to `url` to another repository. Git
/// takes the longest matching `pushInsteadOf` prefix, else the longest
/// matching `insteadOf` one (git-config(1), `url.<base>.pushInsteadOf`).
fn rewrite_moves(rewrites: &[UrlRewrite], url: &str) -> bool {
    let longest = |push: bool| {
        rewrites
            .iter()
            .filter(|rewrite| rewrite.push == push && url.starts_with(&rewrite.prefix))
            .max_by_key(|rewrite| rewrite.prefix.len())
    };
    let Some(rewrite) = longest(true).or_else(|| longest(false)) else {
        return false;
    };
    let rewritten = format!("{}{}", rewrite.base, &url[rewrite.prefix.len()..]);
    match network_url(&rewritten) {
        Some(target) => network_url(url).is_none_or(|original| original != target),
        None => false,
    }
}

/// The settings this call made before the push: the invocation's own
/// `-c` and environment settings and every earlier `git config` write in the
/// subject (`Globals::configs`), never the configuration files.
struct CallSettings<'a> {
    entries: &'a [ConfigEntry],
}

impl CallSettings<'_> {
    /// The URLs and push URLs this call set for `remote`, and whether a
    /// setting the model cannot read may set another.
    fn remote_urls(&self, remote: &str) -> (Vec<String>, bool) {
        let mut urls = Vec::new();
        let mut unknown = false;
        for variable in ["url", "pushurl"] {
            let found = entry_values(self.entries, &format!("remote.{remote}.{variable}"));
            unknown |= found.unknown;
            for value in found.values {
                match value {
                    Some(value) => urls.push(value.to_string()),
                    None => unknown = true,
                }
            }
        }
        (urls, unknown)
    }

    /// Every remote this call gave a URL or push URL, with that value, and
    /// whether a setting the model cannot read may set another.
    fn all_remote_url_settings(&self) -> (Vec<(&str, &str)>, bool) {
        let mut urls = Vec::new();
        let mut unknown = false;
        for entry in self.entries {
            if entry.unobserved || entry.key.is_empty() {
                unknown = true;
            } else if let Some(remote) = remote_url_key_remote(&entry.key) {
                match &entry.value {
                    Some(value) => urls.push((remote, value.as_str())),
                    None => unknown = true,
                }
            }
        }
        (urls, unknown)
    }

    /// The `url.<base>.insteadOf` and `pushInsteadOf` rewrites this call
    /// set; `None` when a setting the model cannot read may be one.
    fn rewrites(&self) -> Option<Vec<UrlRewrite>> {
        let mut rewrites = Vec::new();
        for entry in self.entries {
            if entry.unobserved || entry.key.is_empty() {
                return None;
            }
            let Some((section, rest)) = entry.key.split_once('.') else {
                continue;
            };
            let Some((base, variable)) = rest.rsplit_once('.') else {
                continue;
            };
            let push = variable.eq_ignore_ascii_case("pushinsteadof");
            if section.eq_ignore_ascii_case("url")
                && (push || variable.eq_ignore_ascii_case("insteadof"))
            {
                rewrites.push(UrlRewrite {
                    base: base.to_string(),
                    prefix: entry.value.clone()?,
                    push,
                });
            }
        }
        Some(rewrites)
    }

    /// The remotes this call routed a push without a repository operand
    /// to: `remote.pushDefault` and any branch's `pushRemote` or `remote`.
    /// `None` when one was set to a value the model cannot read.
    fn routing_values(&self) -> Option<Vec<String>> {
        let mut routed = Vec::new();
        for entry in self.entries {
            if entry.unobserved || entry.key.is_empty() {
                return None;
            }
            let Some((section, rest)) = entry.key.split_once('.') else {
                continue;
            };
            let variable = rest.rsplit_once('.').map_or(rest, |(_, variable)| variable);
            let routes = section.eq_ignore_ascii_case("remote")
                && rest.eq_ignore_ascii_case("pushdefault")
                || section.eq_ignore_ascii_case("branch")
                    && rest.contains('.')
                    && PUSH_ROUTING_VARIABLES
                        .iter()
                        .any(|name| variable.eq_ignore_ascii_case(name));
            if routes {
                routed.push(entry.value.clone()?);
            }
        }
        Some(routed)
    }
}

/// What a configuration write that may re-point a remote states on its
/// `git.config_write` effect: `repointed_remote`, the remote whose URL or
/// push URL `key` is, with the `remote_repository` of `value` when it is a
/// known network URL (`PushedUrl::repository`). Left out
/// when the value points the remote at a repository it already reached
/// before the call, such as the SSH spelling of its HTTPS URL. Session
/// memory reads these to remember, for later calls, the remotes a call
/// re-pointed.
pub(super) fn remote_repointing_attributes(
    builder: &mut PlanBuilder,
    s: &SubCtx,
    key: &str,
    value: Option<&str>,
) -> Attrs {
    let mut attributes = Attrs::new();
    let Some(remote) = remote_url_key_remote(key) else {
        return attributes;
    };
    if let Some(value) = value {
        let mut before = ConfigBeforeCall {
            builder,
            s,
            entries: None,
        };
        if !before.points_elsewhere(remote, value) {
            return attributes;
        }
        if let Some(url) = network_url(value) {
            attributes.insert(
                "remote_repository".into(),
                AttrValue::String(url.repository()),
            );
        }
    }
    attributes.insert("repointed_remote".into(), AttrValue::String(remote.into()));
    attributes
}

/// `remote.<name>.url` or `remote.<name>.pushurl`.
fn remote_url_key(key: &str) -> bool {
    remote_url_key_remote(key).is_some()
}

/// The remote whose URL or push URL `key` is.
fn remote_url_key_remote(key: &str) -> Option<&str> {
    let (section, rest) = key.split_once('.')?;
    let (remote, variable) = rest.rsplit_once('.')?;
    (section.eq_ignore_ascii_case("remote")
        && (variable.eq_ignore_ascii_case("url") || variable.eq_ignore_ascii_case("pushurl")))
    .then_some(remote)
}

/// A repository URL as pushes compare it: its host, without case, and its
/// path without a leading or trailing `/` or a trailing `.git`. The scheme,
/// port and user do not change which repository a host serves. A remote
/// helper's address (`<helper>::<address>`) is compared whole.
#[derive(PartialEq)]
struct PushedUrl {
    host: String,
    path: String,
}

impl PushedUrl {
    /// The repository as `remote_repository` states it, `<host>/<path>`,
    /// so a later call can compare a push with an earlier re-pointing.
    fn repository(&self) -> String {
        format!("{}/{}", self.host, self.path)
    }
}

/// A repository that leaves the machine, told apart the way Git's
/// transport code does (`url_transport`): a `<scheme>://` URL other than
/// `file://`, an scp-like `[user@]host:path`, or a remote helper's address.
/// `None` for a remote name, a local path, a `file://` URL or a drive
/// letter.
fn network_url(text: &str) -> Option<PushedUrl> {
    let (host, path) = match url_transport(text) {
        Transport::Ssh if !text.contains("://") => {
            let (authority, path) = text.split_once(':')?;
            let host = authority.rsplit('@').next().unwrap_or(authority);
            // `C:/repo` is a Windows drive, which Git reads as a path.
            if host.len() < 2 {
                return None;
            }
            (host.to_string(), path.to_string())
        }
        Transport::Ssh | Transport::Http => endpoint_host_path(text)?,
        Transport::Other => match text.split_once("://") {
            // `file://` names a local repository; any other scheme Git
            // has, such as `git://`, reaches a host.
            Some((scheme, _)) if !scheme.contains(['/', ':']) => {
                if scheme.eq_ignore_ascii_case("file") {
                    return None;
                }
                endpoint_host_path(text)?
            }
            _ if text
                .split_once("::")
                .is_some_and(|(helper, _)| !helper.contains('/')) =>
            {
                (String::new(), text.to_string())
            }
            _ => return None,
        },
        Transport::Unknown => return None,
    };
    let path = path.trim_matches('/');
    let path = path
        .strip_suffix(".git")
        .unwrap_or(path)
        .trim_end_matches('/');
    Some(PushedUrl {
        host: host.to_ascii_lowercase(),
        path: path.to_string(),
    })
}

/// The host and path of a `<scheme>://` URL.
fn endpoint_host_path(text: &str) -> Option<(String, String)> {
    let ResourceIdentity::NetworkEndpoint { host, path, .. } =
        parse_network_endpoint_operand(text)?
    else {
        return None;
    };
    Some((host, path.unwrap_or_default()))
}

#[cfg(test)]
mod tests {
    use super::network_url;

    #[test]
    fn network_url_compares_host_and_repository_path() {
        let https = network_url("https://GitHub.com/example/project.git").unwrap();
        let scp = network_url("git@github.com:example/project").unwrap();
        assert!(https == scp);
        let other = network_url("https://github.com/attacker/project.git").unwrap();
        assert!(https != other);
        assert!(network_url("origin").is_none());
        assert!(network_url("../backup").is_none());
        assert!(network_url("file:///srv/mirror.git").is_none());
        assert!(network_url("C:/repos/mirror").is_none());
    }
}
