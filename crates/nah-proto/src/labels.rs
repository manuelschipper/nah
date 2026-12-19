//! Nah-owned labels applied to interpreted effects. The submodules classify a
//! resolved path into those labels; every producer shares them.

pub mod autorun;
pub mod build_output;
pub mod credential_file;
pub mod credential_name;
pub mod dependency;
pub mod git_config;
pub mod hidden_characters;
pub mod home_selection;
pub mod host_integrity;
pub mod host_script;
pub mod lexical_path;
pub mod machine_wide_folder;
pub mod metadata_endpoint;
pub mod nah_protection_tier;
pub mod pattern;
pub mod permission_mode;
pub mod raw_storage;
pub mod scope;
pub mod sensitivity;
pub mod system_tree;
pub mod temporary_root;

use serde::{Deserialize, Serialize};

use crate::ctx::{AbsolutePath, Platform};
pub use build_output::{
    build_output_ancestor, build_output_directory, build_output_file, git_build_output_directory,
};
use lexical_path::{
    PathIdentity, fold_path_spelling, installed_binary_paths, lexically_normalized, same_path,
};
pub use lexical_path::{join_lexical_path, lexically_contains};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum PathScope {
    Project { root: AbsolutePath },
    Home,
    System,
    OutsideProject,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Sensitivity {
    None,
    EnvironmentSecret,
    /// A login, token or configuration credential its service can reissue.
    CredentialSecret,
    /// Private key or recovery material nothing can reissue: SSH and GnuPG
    /// private keys, GnuPG revocation certificates, keychains.
    KeyMaterial,
    /// The secret key Nah signs its own state with (`~/.nah/nap.key`).
    /// Whoever reads it can forge a nap, so `self/nah-key-read` keeps it from
    /// the agent.
    NahSigningKey,
    OtherSensitive,
}

/// The observation binding a Nah label predicate names: the snapshot the
/// bridge binds to the conversion whose guards it evaluates.
pub const LABEL_OBSERVATION: &str = "nah.observation";

/// A Nah label that guard queries name and the bridge's label provider
/// resolves: a sensitivity, which scope (project, home, root) a selection
/// reaches, which scope (system, home) the resource lies in, or a tree a
/// link-following read reaches outside what it names. Its label id
/// is its serde name, so a sensitivity keeps the one spelling `Sensitivity`
/// serializes.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum NahLabel {
    /// The selection reaches the project root itself.
    SelectsProject,
    /// The selection reaches the home directory itself.
    SelectsHome,
    /// The selection reaches the filesystem root itself.
    SelectsRoot,
    /// The resource lies in a system tree.
    SystemScope,
    /// The resource lies in the home directory. Unlike `SelectsHome`, it says
    /// where the selection is, not whether it reaches the home directory itself.
    HomeScope,
    /// A Git discard's selection names the observed root of the worktree it
    /// runs in: one of its `selections`, or the top `:/` names.
    GitSelectsRoot,
    /// A Git discard's selection names a path other than that observed root;
    /// with no observed root, any path it names.
    GitSelectsNamedPath,
    /// A recursive read that follows links reaches, through a link below
    /// the path it names, a directory outside both that path and every
    /// project: what it takes in is a tree the command never names.
    LinkedOutsideTree,
    #[serde(untagged)]
    Sensitivity(Sensitivity),
}

impl NahLabel {
    /// The label id a matcher query names for this Nah label: its serde name.
    pub fn label_id(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(id)) => id,
            _ => unreachable!("a nah label serializes as its name"),
        }
    }
}

/// The `self` rule a self-protection block falls under, chosen from the
/// evidence that triggered it: a change of Nah's own state and binary, a read
/// of the key Nah signs its state with, a change of the agent runtime's hook
/// and permission wiring, or a launch of an agent that would run without
/// Nah's hook.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SelfRule {
    NahConfigChange,
    NahKeyRead,
    AgentConfigChange,
    UnguardedAgentLaunch,
}

impl SelfRule {
    /// Every `self` rule, as `nah guards --json` lists them.
    pub const ALL: [Self; 4] = [
        Self::NahConfigChange,
        Self::NahKeyRead,
        Self::AgentConfigChange,
        Self::UnguardedAgentLaunch,
    ];

    /// Whether a nap that covers self-protection pauses this rule. Reading
    /// the signing key during a nap would let the reader extend it, so no nap
    /// covers that rule.
    pub const fn pauses_during_nap(self) -> bool {
        !matches!(self, Self::NahKeyRead)
    }

    /// The rule ID a block message names.
    pub const fn id(self) -> &'static str {
        match self {
            Self::NahConfigChange => "self/nah-config-change",
            Self::NahKeyRead => "self/nah-key-read",
            Self::AgentConfigChange => "self/agent-config-change",
            Self::UnguardedAgentLaunch => "self/unguarded-agent-launch",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HostIntegrityClass {
    ShellProfile,
    StartupPersistence,
    AuthIdentity,
}

/// The trusted-model-path rule for an effect of any domain: its execution's
/// first `process.exec` runs an absolute-path executable outside the standard
/// executable directories. A model selected by basename does not establish
/// that an arbitrary absolute-path executable implements that basename's
/// API, whether it states a file write, a Git discard or an authenticated
/// request; only an executable in a standard executable directory is
/// trusted to be the tool its name says.
/// Excuse check: an untrusted path keeps every danger its model's effects
/// raise and withholds only the proofs that clear them, so no danger depends
/// on whether the path is a standard directory. Reads only the identity of
/// the effect's own execution.
pub fn model_path_untrusted(
    plan: &effinterp_proto::Plan,
    effect: &effinterp_proto::Effect,
    platform: Platform,
) -> bool {
    plan.effects
        .iter()
        .find(|candidate| {
            candidate.operation.as_str() == "process.exec"
                && candidate.execution == effect.execution
        })
        .is_some_and(|process| model_executable_untrusted(plan, process, platform))
}

/// Whether a `process.exec` runs a slash-spelled executable path the
/// trusted-model-path rule does not trust: one outside the standard
/// executable directories, or one trusted only through a directory added
/// beyond the system bin directories whose selection climbed through `..`.
/// A bare name is trusted through the PATH entry that selected it
/// (`selecting_path_entry`) as well as through where that entry links:
/// Homebrew's `/opt/homebrew/bin/gh` links into its Cellar, a link in a
/// folder of the user's own can lead to `/bin/mv`, and a plan that left PATH
/// unsearched trusts the same bare name either way.
/// On Windows a slash-prefixed path is a UNC or POSIX-style spelling and is
/// judged by the POSIX list; a drive-qualified path is not refused, since
/// Windows tools commonly run by full path outside `System32`.
fn model_executable_untrusted(
    plan: &effinterp_proto::Plan,
    process: &effinterp_proto::Effect,
    platform: Platform,
) -> bool {
    let effinterp_proto::ResourceExpr::Concrete {
        identity:
            effinterp_proto::ResourceIdentity::Process {
                path: Some(path), ..
            },
    } = &process.resource
    else {
        return false;
    };
    if !path.starts_with('/') {
        return false;
    }
    let entry = selecting_path_entry(plan, process, path);
    let directories = [Some(path.as_str()), entry]
        .into_iter()
        .flatten()
        .map(|judged| {
            judged
                .rsplit_once('/')
                .map_or("", |(directory, _)| directory)
        })
        .collect::<Vec<_>>();
    let list_platform = match platform {
        Platform::Windows => Platform::Linux,
        platform => platform,
    };
    let trust_identity = PathIdentity::new(list_platform, Some(false));
    // The system bin directories were trusted before any spelling check
    // existed, and a guard that matched there keeps matching.
    if directories
        .iter()
        .any(|directory| spells_system_program_directory(directory, trust_identity))
    {
        return false;
    }
    // Discovering the dialect also resolves the process path. Preserve the
    // eligibility of a bare tar for the stable Homebrew GNU tar entry point.
    !(directories
        .iter()
        .any(|directory| spells_standard_program_directory(directory, trust_identity))
        || platform == Platform::Macos
            && entry.is_some_and(|entry| effinterp_proto::homebrew_gnu_tar_entry(entry, path)))
        || selection_climbs_named_component(plan, process.execution)
}

/// The PATH entry a bare-name launch selected as `selected`: the winning
/// entry of its PATH search, or the observed candidate a tool model edge from
/// the bare launch names when an earlier entry went unanswered. The entry is
/// `selected` itself or a link the host showed resolving to it.
fn selecting_path_entry<'p>(
    plan: &'p effinterp_proto::Plan,
    process: &effinterp_proto::Effect,
    selected: &str,
) -> Option<&'p str> {
    use effinterp_proto::{
        ExecutionEdgeKind, Fact, ObservationOutcome, ObservationQuery, PATH_CANDIDATE_MODEL,
        PATH_SEARCH_MODEL, ProvenanceKind, ResourceExpr,
    };
    let bare = |execution: effinterp_proto::ExecutionNodeRef| {
        matches!(
            plan.execution_graph.nodes.get(execution.0 as usize).and_then(|node| node.argv.first()),
            Some(ResourceExpr::Literal { value }) if !value.contains('/')
        )
    };
    let observed_entry = |reference: &effinterp_proto::ProvenanceRef, model_id: &str| {
        let certificate = plan.provenance.get(reference.0 as usize)?;
        if !matches!(&certificate.kind, ProvenanceKind::ModelApplication { model } if model == model_id)
        {
            return None;
        }
        // The last observation in the certificate is the winning PATH entry.
        let Some(ProvenanceKind::HostObservation {
            query: ObservationQuery::Path { path: entry },
            outcome: ObservationOutcome::Path(fact),
        }) = certificate
            .antecedents
            .last()
            .and_then(|reference| plan.provenance.get(reference.0 as usize))
            .map(|node| &node.kind)
        else {
            return None;
        };
        (entry == selected
            || matches!(&fact.followed, Fact::Known(target) if target.path == selected))
        .then_some(entry.as_str())
    };
    if bare(process.execution) {
        return process
            .provenance
            .iter()
            .find_map(|reference| observed_entry(reference, PATH_SEARCH_MODEL));
    }
    plan.execution_graph.edges.iter().find_map(|edge| {
        (edge.to == process.execution
            && edge.kind == ExecutionEdgeKind::ToolModel
            && bare(edge.from)
            && !selection_climbs_named_component(plan, edge.from))
        .then(|| {
            edge.evidence
                .iter()
                .find_map(|reference| observed_entry(reference, PATH_CANDIDATE_MODEL))
        })
        .flatten()
    })
}

/// Whether the executable a `process.exec` runs was selected through a
/// spelling that applies `..` after a named component: its own argv[0], or,
/// for a bare name, the PATH the command set for it
/// (`ExecutionNode::environment`). The engine cancels `dir/..` lexically, but
/// the kernel follows a symlinked `dir` before applying `..`:
/// `/usr/local/bin/link/../rm` runs `rm` beside the link's target, not
/// `/usr/local/bin/rm`. Nothing observes whether the traversed component is a
/// symlink, so such a selection never establishes the directory. A spelling
/// the plan does not state is not established either. An inherited PATH is
/// the host's, not the command's.
fn selection_climbs_named_component(
    plan: &effinterp_proto::Plan,
    execution: effinterp_proto::ExecutionNodeRef,
) -> bool {
    use effinterp_proto::ResourceExpr::Literal;
    let Some(node) = plan.execution_graph.nodes.get(execution.0 as usize) else {
        return true;
    };
    match node.argv.first() {
        Some(Literal { value }) if value.contains('/') => climbs_named_component(value),
        Some(Literal { .. }) => match node.environment.get("PATH") {
            None => false,
            Some(Some(Literal { value })) => value.split(':').any(climbs_named_component),
            Some(_) => true,
        },
        _ => true,
    }
}

/// Whether a `/`-separated spelling applies `..` after a named component. A
/// `..` at the root stays at the root, and `.` and repeated separators name
/// no component. A relative spelling climbs out of its working directory.
fn climbs_named_component(spelling: &str) -> bool {
    let mut named = !spelling.starts_with('/');
    spelling.split('/').any(|component| match component {
        "" | "." => false,
        ".." => named,
        _ => {
            named = true;
            false
        }
    })
}

/// `directory` as the program directory list compares it: `/` separators,
/// with no trailing separator past the root.
fn program_directory_spelling(directory: &str, identity: PathIdentity) -> String {
    let slashed = lexical_path::slash_path_spelling(directory, identity.platform());
    let trimmed = slashed.trim_end_matches('/');
    if trimmed.is_empty() && slashed.starts_with('/') {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Whether `directory`, spelled as `identity` reads paths, is a POSIX system
/// program directory (`effinterp_proto::system_program_directory`).
fn spells_system_program_directory(directory: &str, identity: PathIdentity) -> bool {
    effinterp_proto::system_program_directory(
        &program_directory_spelling(directory, identity),
        identity.folds_case(),
    )
}

/// Whether `directory`, spelled as `identity` reads paths, is a standard
/// program directory on its platform: the one list the engine also reads
/// (`effinterp_proto::standard_program_directory`), where a program is
/// trusted to be the tool its name says, so its effects may be excused.
pub fn spells_standard_program_directory(
    directory: &str,
    identity: impl Into<PathIdentity>,
) -> bool {
    let identity = identity.into();
    let dialect = match identity.platform() {
        Platform::Linux => effinterp_proto::OsDialect::Linux,
        Platform::Macos => effinterp_proto::OsDialect::Macos,
        Platform::Windows => effinterp_proto::OsDialect::Windows,
    };
    effinterp_proto::standard_program_directory(
        &program_directory_spelling(directory, identity),
        dialect,
        identity.folds_case(),
    )
}

/// Whether a single argument word requests terminal help or version output.
pub(crate) fn is_terminal_information_word(word: &str) -> bool {
    matches!(word, "-h" | "--help" | "-V" | "--version")
}

pub fn runtime_terminal_information(words: &[String]) -> bool {
    words
        .iter()
        .take_while(|word| word.as_str() != "--")
        .any(|word| is_terminal_information_word(word.as_str()))
}

/// Whether a package selector names Nah by its final component, including
/// versions, tap, bucket and npm scope names, and publisher-qualified IDs.
pub fn nah_package_spec(value: &str) -> bool {
    // A leading @ belongs to an npm scope. A later @ starts the version.
    let name = value
        .char_indices()
        .skip(1)
        .find_map(|(index, character)| (character == '@').then_some(&value[..index]))
        .unwrap_or(value);
    let identifier = |name: &str| {
        !name.is_empty()
            && !matches!(name, "." | "..")
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    };
    let name = if let Some((qualifier, package)) = name.rsplit_once('/') {
        let qualifier = qualifier.strip_prefix('@').unwrap_or(qualifier);
        if !qualifier.split('/').all(identifier) {
            return false;
        }
        package
    } else {
        name
    };
    let name = match name.rsplit_once('.') {
        Some((publisher, name)) if publisher.split('.').all(identifier) => name,
        _ => name,
    };
    name.eq_ignore_ascii_case("nah") || name.eq_ignore_ascii_case("nah-cli")
}

/// Whether a Cargo `--path` source directory is Nah's own crate.
pub fn nah_source_path(value: &str) -> bool {
    matches!(
        value
            .trim_end_matches(['/', '\\'])
            .rsplit(['/', '\\'])
            .next(),
        Some("nah" | "nah-cli")
    )
}

/// Normalizes lexical CLI identity without resolving an executable on any host.
pub fn normalized_program(program: &str) -> String {
    let basename = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let lowercase = basename.to_ascii_lowercase();
    [".exe", ".cmd", ".bat", ".ps1"]
        .iter()
        .find_map(|suffix| lowercase.strip_suffix(suffix).map(str::to_owned))
        .unwrap_or(lowercase)
}

/// The runtime program an npm package launch runs. `npx @opencode/cli` (like
/// `bunx`, `bun x` or `pnpm dlx`) runs that package's binary, which 2.0.18
/// installs as both `opencode` and `opencode2` (one `bin/opencode.exe`).
/// `package` is the operand a package launcher inferred the child's binary
/// from, known only when the engine certifies that inference; the exact `@opencode/cli` spec, optionally
/// versioned, maps to OpenCode, and any other program keeps its name.
pub fn package_launch_program<'a>(executable: &'a str, package: Option<&str>) -> &'a str {
    match package.and_then(|package| package.strip_prefix("@opencode/cli")) {
        Some(version) if version.is_empty() || version.starts_with('@') => "opencode",
        _ => executable,
    }
}

/// Whether `path` is a strict ancestor of protected Nah state: Nah's home
/// state, an installed binary under home, or a runtime's critical path. Outside
/// home only a critical path counts, and never through `/` or a top-level
/// directory.
pub fn protected_path_ancestor(
    path: &str,
    home: &str,
    critical_paths: &[AbsolutePath],
    identity: impl Into<PathIdentity>,
) -> bool {
    let identity = identity.into();
    let path = lexically_normalized(path, identity.platform());
    let home = lexically_normalized(home, identity.platform());
    if same_path(&path, &home, identity) {
        return false;
    }
    let ancestor_of = |candidate: &str| {
        let candidate = lexically_normalized(candidate, identity.platform());
        !same_path(&path, &candidate, identity) && lexically_contains(&path, &candidate, identity)
    };
    let mut owned = installed_binary_paths(&home, identity.platform());
    owned.push(join_lexical_path(&home, ".nah", identity.platform()));
    if lexically_contains(&home, &path, identity)
        && owned
            .iter()
            .map(String::as_str)
            .chain(critical_paths.iter().map(AbsolutePath::as_str))
            .any(&ancestor_of)
    {
        return true;
    }
    path.split(['/', '\\'])
        .filter(|component| !component.is_empty())
        .count()
        > 1
        && critical_paths
            .iter()
            .map(AbsolutePath::as_str)
            .any(ancestor_of)
}

/// An expanded pattern selects an unknown path bounded by its literal prefix, so
/// a known path that starts with the bound is still in reach.
///
/// An empty or `.` bound names no entry. Treating that directory as a prefix
/// would flag every ordinary glob, including an archive member `--exclude`
/// removed. A protected file whose parent is that directory is
/// [`directory_glob_selects_child`].
pub fn selects_known_path(
    known: &str,
    path: &str,
    identity: impl Into<PathIdentity>,
    pattern: bool,
) -> bool {
    let identity = identity.into();
    if lexically_contains(known, path, identity) {
        return true;
    }
    if !pattern {
        return false;
    }
    let bound = crate::action::pattern_bound(path);
    // A pattern without a wildcard names only itself, which `lexically_contains`
    // settled: `**/.py` does not select `.pypirc`.
    if bound.len() == path.len() {
        return false;
    }
    let bound = fold_path_spelling(bound, identity);
    let name = bound
        .rsplit_once('/')
        .map_or(bound.as_str(), |(_, name)| name);
    !matches!(name, "" | ".") && fold_path_spelling(known, identity).starts_with(&bound)
}

/// Whether `path` is a glob of one directory's own children (`dir/**`,
/// `dir/*`, or `dir/.*`) that can select `known` as a direct child.
///
/// `tar -xf archive -C ~/.claude` writes `~/.claude/**`, and `gtar` writes
/// `~/.claude/*`, without naming `settings.json`. A class glob such as
/// `dir/[a-z]*` stays with the guard that already answers it, and `~/**`
/// does not select a file nested another directory down.
fn directory_glob_selects_child(
    known: &str,
    path: &str,
    identity: impl Into<PathIdentity>,
    pattern: bool,
) -> bool {
    let identity = identity.into();
    if !pattern {
        return false;
    }
    let bound = crate::action::pattern_bound(path);
    if bound.len() == path.len() {
        return false;
    }
    let bound = lexical_path::slash_path_spelling(bound, identity.platform());
    let name = bound
        .rsplit_once('/')
        .map_or(bound.as_ref(), |(_, name)| name);
    if !name.is_empty() {
        return false;
    }
    let bound_dir = bound.trim_end_matches('/');
    if bound_dir.is_empty() {
        return false;
    }
    let known = lexical_path::slash_path_spelling(known, identity.platform());
    let Some((parent, _)) = known.trim_end_matches('/').rsplit_once('/') else {
        return false;
    };
    if !same_path(parent, bound_dir, identity) {
        return false;
    }
    let pattern = lexical_path::slash_path_spelling(path, identity.platform());
    let Some(rest) = pattern.strip_prefix(bound.as_ref()) else {
        return false;
    };
    // `*` and `.*` name every direct child. A class or suffix glob does not
    // take this path, so `/usr/bin/[a-z]*` keeps the guard that already
    // answers it.
    if !(rest == "**" || rest.starts_with("**/") || rest == "*" || rest == ".*") {
        return false;
    }
    // A glob the matcher will not run still leaves the parent directory open.
    pattern::protected_glob_match(&pattern, &known, identity, false).unwrap_or(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_glob_reaches_a_protected_child_and_not_a_broader_root() {
        let settings = "/home/test/.claude/settings.json";
        let extract = "/home/test/.claude/**";
        assert!(directory_glob_selects_child(
            settings,
            extract,
            Platform::Linux,
            true
        ));
        // The shared prefix rule stays false, so an excluded member under a
        // different directory is not newly selected.
        assert!(!selects_known_path(
            settings,
            extract,
            Platform::Linux,
            true
        ));
        assert!(!directory_glob_selects_child(
            settings,
            "/home/test/**",
            Platform::Linux,
            true
        ));
        assert!(!directory_glob_selects_child(
            settings,
            "/home/test/.claude/*.log",
            Platform::Linux,
            true
        ));
        assert!(directory_glob_selects_child(
            settings,
            "/home/test/.claude/*",
            Platform::Linux,
            true
        ));
        // `.*` names hidden children only. A class glob stays with its guard.
        assert!(!directory_glob_selects_child(
            settings,
            "/home/test/.claude/.*",
            Platform::Linux,
            true
        ));
        assert!(directory_glob_selects_child(
            "/usr/bin/nah",
            "/usr/bin/*",
            Platform::Linux,
            true
        ));
        assert!(!directory_glob_selects_child(
            "/usr/bin/nah",
            "/usr/bin/[a-z]*",
            Platform::Linux,
            true
        ));
        assert!(!directory_glob_selects_child(
            settings,
            "/**",
            Platform::Linux,
            true
        ));
        assert!(directory_glob_selects_child(
            r"C:\Users\test\.claude\settings.json",
            r"C:\Users\test\.claude\**",
            Platform::Windows,
            true
        ));
    }
}
