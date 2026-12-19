//! The remotes a call points at another repository and the pushes it
//! makes, as the engine's Git model states them (`repointed_remote` on a
//! `git.config_write`; `remote_source` and `push_remotes` on a
//! `git.push_request`), each in the repository that owns it, for the
//! `repointed-remote-push` rule.

use nah_proto::effinterp_proto::{AttrValue, Effect, ResourceExpr, ResourceIdentity};
use serde::Serialize;

use super::{World, concrete_path};

/// A remote a configuration write of the call pointed at another
/// repository: `git remote add` or `set-url`, or a `remote.<name>.url` or
/// `pushurl` write.
#[derive(Serialize)]
pub(in crate::session_memory) struct RepointedRemote {
    /// The work tree of the repository that owns the remote
    /// (`RepositoryFiles::worktree`).
    pub(in crate::session_memory) worktree: String,
    pub(in crate::session_memory) remote: String,
    /// The repository it now names, `<host>/<path>`; `None` when the URL is
    /// unread.
    pub(in crate::session_memory) repository: Option<String>,
    /// The repository's configuration file, whose change after the call
    /// confirms the write ran; `None` for a linked worktree, whose `.git`
    /// is a file.
    pub(in crate::session_memory) config: Option<String>,
}

/// One push of the call that the engine did not already find new, in the
/// repository whose work tree is `worktree`.
#[derive(Serialize)]
pub(in crate::session_memory) struct RemotePush {
    pub(in crate::session_memory) worktree: String,
    pub(in crate::session_memory) target: PushTarget,
}

/// Where a push goes, as the engine states it.
#[derive(Serialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::session_memory) enum PushTarget {
    /// Every remote the push may go to (`push_remotes`): the one it names,
    /// or each Git may select for its branch.
    Remotes(Vec<String>),
    /// The repository a URL push names, `<host>/<path>`.
    Url(String),
    /// A destination the engine could not read, which may be any remote.
    Unknown,
}

/// The remote a `git.config_write` effect re-points, if any.
pub(super) fn repointed_remote(effect: &Effect, world: &dyn World) -> Option<RepointedRemote> {
    let remote = string_attribute(effect, "repointed_remote")?;
    let files = repository_files(&effect.resource, world)?;
    Some(RepointedRemote {
        worktree: files.worktree,
        remote: remote.to_owned(),
        repository: string_attribute(effect, "remote_repository").map(str::to_owned),
        config: files.config,
    })
}

/// The push a `git.push_request` effect makes, if it sends anything and
/// the engine did not already find its remote set in the same call.
pub(super) fn remote_push(effect: &Effect, world: &dyn World) -> Option<RemotePush> {
    if effect.attributes.get("dry_run") != Some(&AttrValue::Bool(false)) {
        return None;
    }
    let target = match string_attribute(effect, "remote_source") {
        Some("set_in_call") => return None,
        Some("url") => PushTarget::Url(string_attribute(effect, "remote_repository")?.to_owned()),
        _ => match effect.attributes.get("push_remotes") {
            Some(AttrValue::List(remotes)) => PushTarget::Remotes(
                remotes
                    .iter()
                    .filter_map(|remote| match remote {
                        AttrValue::String(remote) => Some(remote.clone()),
                        _ => None,
                    })
                    .collect(),
            ),
            _ => PushTarget::Unknown,
        },
    };
    Some(RemotePush {
        worktree: repository_files(&effect.resource, world)?.worktree,
        target,
    })
}

fn string_attribute<'a>(effect: &'a Effect, name: &str) -> Option<&'a str> {
    match effect.attributes.get(name) {
        Some(AttrValue::String(value)) => Some(value),
        _ => None,
    }
}

/// The repository a Git effect works in, found as Git finds it: the nearest
/// directory up from the effect's work tree that holds `.git`.
struct RepositoryFiles {
    /// That directory, which keys the remotes session memory remembers:
    /// remotes of the same name in two repositories are different remotes.
    worktree: String,
    /// Its `.git/config`; `None` when `.git` is a file (a linked worktree).
    config: Option<String>,
}

fn repository_files(resource: &ResourceExpr, world: &dyn World) -> Option<RepositoryFiles> {
    let ResourceExpr::Concrete {
        identity:
            ResourceIdentity::GitRepository {
                worktree: Some(worktree),
                ..
            },
    } = resource
    else {
        return None;
    };
    let mut directory = world.canonical(concrete_path(worktree)?);
    loop {
        let root = directory.trim_end_matches('/');
        let config = format!("{root}/.git/config");
        if world.digest(&config).is_some() {
            return Some(RepositoryFiles {
                worktree: root.to_owned(),
                config: Some(config),
            });
        }
        if world.digest(&format!("{root}/.git")).is_some() {
            return Some(RepositoryFiles {
                worktree: root.to_owned(),
                config: None,
            });
        }
        let (parent, _) = root.rsplit_once('/')?;
        if parent.is_empty() {
            return None;
        }
        directory = parent.to_owned();
    }
}
