//! Classifies Nah state protection tiers; it does not emit policy verdicts.

use super::lexical_path::{
    PathIdentity, fold_path_spelling, installed_binary_paths, join_lexical_path,
    lexically_contains, lexically_normalized, same_path,
};
use super::system_tree::SYSTEM_TREES;
use super::{is_terminal_information_word, selects_known_path};
use crate::action::FilesystemOperation;
use crate::ctx::{AbsolutePath, Platform};
use crate::observation::Root;
use crate::runtime::HOOK_RUNTIME_NAMES;
use serde::{Deserialize, Serialize};

/// The self-protection tier of a Nah state mutation or control command.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NahProtectionTier {
    Critical,
    Permanent,
}

/// Token classification for one argument word of a `nah` control command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NahWord {
    InfoFlag,
    DoubleDash,
    BareOption,
    EqOption,
    Nap,
    Tui,
    GuardOrRule,
    Guards,
    TamperEvidence,
    Hook,
    On,
    Off,
    Advice,
    SetOrClear,
    StrictOrReset,
    HookRuntime,
    InstallOrUninstall,
    Other,
}

impl NahWord {
    fn classify(word: &str) -> Self {
        if is_terminal_information_word(word) {
            Self::InfoFlag
        } else if word == "--" {
            Self::DoubleDash
        } else if word.starts_with('-') {
            if word.contains('=') {
                Self::EqOption
            } else {
                Self::BareOption
            }
        } else if word == "nap" {
            Self::Nap
        } else if word == "tui" {
            Self::Tui
        } else if matches!(word, "guard" | "rule") {
            Self::GuardOrRule
        } else if word == "guards" {
            Self::Guards
        } else if word == "tamper-evidence" {
            Self::TamperEvidence
        } else if word == "hook" {
            Self::Hook
        } else if word == "on" {
            Self::On
        } else if word == "off" {
            Self::Off
        } else if word == "advice" {
            Self::Advice
        } else if matches!(word, "set" | "clear") {
            Self::SetOrClear
        } else if matches!(word, "strict" | "reset") {
            Self::StrictOrReset
        } else if HOOK_RUNTIME_NAMES.contains(&word) {
            Self::HookRuntime
        } else if matches!(word, "install" | "uninstall") {
            Self::InstallOrUninstall
        } else {
            Self::Other
        }
    }

    const fn is_option(self) -> bool {
        matches!(
            self,
            Self::InfoFlag | Self::DoubleDash | Self::BareOption | Self::EqOption
        )
    }
}

/// Combines two candidate protection tiers from ambiguous flag parsing:
/// `Permanent` always dominates `Critical` and `None`.
const fn combine_tier(
    alone: Option<NahProtectionTier>,
    valued: Option<NahProtectionTier>,
) -> Option<NahProtectionTier> {
    match (alone, valued) {
        (Some(NahProtectionTier::Permanent), _) | (_, Some(NahProtectionTier::Permanent)) => {
            Some(NahProtectionTier::Permanent)
        }
        (Some(tier), _) | (_, Some(tier)) => Some(tier),
        (None, None) => None,
    }
}

fn tokens_have_terminal_info(tokens: &[NahWord]) -> bool {
    let mut i = 0;
    while i < tokens.len() {
        match tokens[i] {
            NahWord::DoubleDash => return false,
            NahWord::InfoFlag => return true,
            _ => i += 1,
        }
    }
    false
}

fn match_nah_subcommand(tokens: &[NahWord]) -> Option<NahProtectionTier> {
    match tokens {
        [NahWord::Nap, ..] => Some(NahProtectionTier::Permanent),
        [NahWord::Tui, ..] => Some(NahProtectionTier::Critical),
        [NahWord::GuardOrRule, NahWord::On | NahWord::Off, ..] => Some(NahProtectionTier::Critical),
        [
            NahWord::GuardOrRule,
            NahWord::Advice,
            NahWord::SetOrClear,
            ..,
        ] => Some(NahProtectionTier::Critical),
        [NahWord::Guards, NahWord::StrictOrReset, ..] => Some(NahProtectionTier::Critical),
        [NahWord::TamperEvidence, NahWord::Off, ..] => Some(NahProtectionTier::Critical),
        [
            NahWord::Hook,
            NahWord::HookRuntime,
            NahWord::InstallOrUninstall,
            ..,
        ] => Some(NahProtectionTier::Critical),
        _ => None,
    }
}

/// Pure token-level parser for `nah` control command tiers.
fn nah_command_tier_tokens(mut tokens: &[NahWord]) -> Option<NahProtectionTier> {
    if tokens_have_terminal_info(tokens) {
        return None;
    }
    // Nah has no global options: an unknown one before the command stands
    // alone or takes the next word, and a control command either reading
    // selects counts.
    let mut best = None;
    while let [option, rest @ ..] = tokens
        && matches!(option, NahWord::BareOption | NahWord::EqOption)
    {
        if matches!(option, NahWord::BareOption)
            && let [value, tail @ ..] = rest
            && !value.is_option()
        {
            best = combine_tier(best, match_nah_subcommand(rest));
            tokens = tail;
        } else {
            tokens = rest;
        }
    }
    combine_tier(best, match_nah_subcommand(tokens))
}

/// Pure token-level prefix classifier matching [`nah_prefix_protection_tier`].
fn nah_prefix_protection_tier_tokens(
    prefix: &[NahWord],
    known: &[NahWord],
) -> Option<NahProtectionTier> {
    let tier = nah_command_tier_tokens(prefix)?;
    (nah_command_tier_tokens(known) == Some(tier)).then_some(tier)
}

/// Classifies terminal input that runs `nah` with arguments only partly
/// literal; an unknown argument is `None`. An unknown argument cannot fill in
/// the command it would select, so only the literal prefix establishes the
/// operation. The literal arguments after it can still veto that operation
/// (`--help`), but never change it.
pub fn nah_prefix_protection_tier(words: &[Option<String>]) -> Option<NahProtectionTier> {
    let prefix = words
        .iter()
        .map_while(|word| word.as_deref().map(NahWord::classify))
        .collect::<Vec<_>>();
    let known = words
        .iter()
        .flatten()
        .map(|word| NahWord::classify(word))
        .collect::<Vec<_>>();
    nah_prefix_protection_tier_tokens(&prefix, &known)
}

/// Classifies the Nah protection tier a filesystem mutation of `resolved` or
/// `target` reaches; reads are never protected. Whole-container evidence means
/// removal/replacement, recursive writes, or recursive metadata mutation.
/// A recursive write reaches protected direct children; it does not prove
/// replacement of a protected file further below an ancestor directory. Nah's
/// installed program is the exception: see [`installed_nah_in_written_folder`].
#[allow(clippy::too_many_arguments)]
pub fn nah_protection_tier(
    operation: FilesystemOperation,
    resolved: &AbsolutePath,
    target: &AbsolutePath,
    roots: &[Root],
    home: &AbsolutePath,
    critical_paths: &[AbsolutePath],
    identity: impl Into<PathIdentity>,
    pattern: bool,
    whole_container: bool,
) -> Option<NahProtectionTier> {
    let identity = identity.into();
    nah_narrowed_protection_tier(
        operation,
        resolved,
        target,
        roots,
        home,
        critical_paths,
        &[],
        identity,
        pattern,
        whole_container,
        &effinterp_proto::FsNarrowing::default(),
    )
}

/// [`nah_protection_tier`] for a selection its producer narrowed: a pattern or
/// a whole container that leaves out entry kinds or names. The nap state is
/// regular files, so such a selection reaches it only where it can hold a
/// regular file of a nap file's name: `find ~/.nah -type d` and
/// `find ~/.nah ! -name 'nap.*'` do not. Every other tier reads the selection
/// as if it were not narrowed.
#[allow(clippy::too_many_arguments)]
pub fn nah_narrowed_protection_tier(
    operation: FilesystemOperation,
    resolved: &AbsolutePath,
    target: &AbsolutePath,
    roots: &[Root],
    home: &AbsolutePath,
    critical_paths: &[AbsolutePath],
    installed_executables: &[AbsolutePath],
    identity: impl Into<PathIdentity>,
    pattern: bool,
    whole_container: bool,
    narrowing: &effinterp_proto::FsNarrowing,
) -> Option<NahProtectionTier> {
    let identity = identity.into();
    if operation == FilesystemOperation::Read {
        return None;
    }

    let resolved = lexically_normalized(resolved.as_str(), identity.platform());
    let target = lexically_normalized(target.as_str(), identity.platform());
    let paths = [resolved.as_str(), target.as_str()];
    // A pattern reaches a nap file when the file is one of its expansions,
    // so `~/.nah/*` takes the nap state while `~/.nah/*/**` does not.
    let expands_to = |selection: &str, file: &str| {
        super::pattern::protected_glob_match(selection, file, identity, false) == Ok(true)
    };
    let nap_files = ["nap.json", "nap.key", "nap.lock"];
    // A narrowed selection holds a nap file only if it admits a regular file
    // of that name.
    let admitted = |name: &str| narrowing.admits(effinterp_proto::FsEntryKind::File, name);
    let nah = join_lexical_path(home.as_str(), ".nah", identity.platform());
    if paths.iter().any(|path| {
        (!pattern
            && whole_container
            && same_path(&nah, path, identity)
            && nap_files.iter().any(|name| admitted(name)))
            || nap_files.iter().any(|name| {
                let file = join_lexical_path(&nah, name, identity.platform());
                same_path(&file, path, identity)
                    || pattern && expands_to(path, &file) && admitted(name)
            })
    }) {
        return Some(NahProtectionTier::Permanent);
    }
    let owned_home_paths = [".nah"];
    for path in paths {
        if operation == FilesystemOperation::Delete && same_path(home.as_str(), path, identity) {
            continue;
        }
        let critical = owned_home_paths.iter().any(|entry| {
            protects_owned_path(
                &join_lexical_path(home.as_str(), entry, identity.platform()),
                path,
                identity,
                operation,
                pattern,
                false,
            )
        }) || installed_binary_paths(home.as_str(), identity.platform())
            .iter()
            .map(String::as_str)
            .chain(installed_executables.iter().map(AbsolutePath::as_str))
            .any(|entry| {
                // A write of the folder that holds Nah's program names a set
                // of entries, not the program: an archive extracted there, a
                // copy into it or a glob of its children. Whether that set
                // holds the program's name is the writer's to show
                // (`installed_nah_in_written_folder`).
                if operation == FilesystemOperation::Write {
                    selects_known_path(entry, path, identity, pattern)
                } else {
                    protects_owned_path(entry, path, identity, operation, pattern, whole_container)
                }
            })
            || critical_paths.iter().any(|entry| {
                protects_owned_path(
                    entry.as_str(),
                    path,
                    identity,
                    operation,
                    pattern,
                    whole_container,
                )
            })
            || (executable_bin_path(path, identity)
                && !roots
                    .iter()
                    .any(|root| lexically_contains(root.path().as_str(), path, identity)));
        if critical {
            return Some(NahProtectionTier::Critical);
        }
    }
    None
}

/// The installed Nah program a write of its folder may put an entry over:
/// one whose folder `path` names, as the destination of a copy, move or
/// extraction, or as a glob of its direct children (`DIR/*`, `DIR/**`).
/// [`nah_protection_tier`] does not take such a write as writing the
/// program; the caller judges whether the entries it writes can carry the
/// program's name, and, where they cannot be known, whether the program is
/// installed there.
pub fn installed_nah_in_written_folder(
    path: &str,
    home: &AbsolutePath,
    identity: impl Into<PathIdentity>,
    pattern: bool,
) -> Option<String> {
    let identity = identity.into();
    let path = lexically_normalized(path, identity.platform());
    installed_binary_paths(home.as_str(), identity.platform())
        .into_iter()
        .find(|entry| {
            super::directory_glob_selects_child(entry, &path, identity, pattern)
                || !pattern
                    && lexically_normalized(entry, identity.platform())
                        .rsplit_once('/')
                        .is_some_and(|(parent, _)| same_path(parent, &path, identity))
        })
}

/// The state and runtime paths an unlisted extraction can reach below its
/// destination. Archive members can land at any depth, including hidden
/// paths. The installed executable has a separate check for its presence.
pub fn unlisted_archive_protection_tier(
    directory: &str,
    home: &AbsolutePath,
    critical_paths: &[AbsolutePath],
    identity: impl Into<PathIdentity>,
) -> Option<NahProtectionTier> {
    let identity = identity.into();
    let state = join_lexical_path(home.as_str(), ".nah", identity.platform());
    if lexically_contains(directory, &state, identity) {
        return Some(NahProtectionTier::Permanent);
    }
    (lexically_contains(&state, directory, identity)
        || critical_paths.iter().any(|path| {
            lexically_contains(directory, path.as_str(), identity)
                || lexically_contains(path.as_str(), directory, identity)
        }))
    .then_some(NahProtectionTier::Critical)
}

/// Reports whether an executed program's resolved path is one of nah's
/// installed binaries: the deciding executable's own paths first, then the
/// standard install locations. The path is the process identity, never the
/// spelling that launched it: a `nah` elsewhere is not nah's binary, and a
/// differently named alias resolved to an installed binary is.
pub fn is_installed_nah(
    path: &str,
    installed_executables: &[AbsolutePath],
    home: &AbsolutePath,
    identity: impl Into<PathIdentity>,
) -> bool {
    let identity = identity.into();
    let path = lexically_normalized(path, identity.platform());
    installed_executables
        .iter()
        .any(|candidate| same_path(candidate.as_str(), &path, identity))
        || installed_binary_paths(home.as_str(), identity.platform())
            .iter()
            .any(|candidate| same_path(candidate, &path, identity))
}

/// Whether the last two components of `path`, split as
/// [`normalized_components`] splits them, are a `bin` or `scripts` folder
/// and a program named `nah`. Read from the end without folding the rest:
/// every path a delete names is asked.
fn executable_bin_path(path: &str, identity: PathIdentity) -> bool {
    let mut components = path
        .rsplit(['/', '\\'])
        .filter(|component| !component.is_empty());
    let named = |component: &str, names: [&str; 2]| {
        names.iter().any(|name| identity.same_name(component, name))
    };
    matches!(
        (components.next(), components.next()),
        (Some(binary), Some(directory))
            if named(directory, ["bin", "scripts"]) && named(binary, ["nah", "nah.exe"])
    )
}

fn protects_owned_path(
    owned: &str,
    path: &str,
    identity: PathIdentity,
    operation: FilesystemOperation,
    pattern: bool,
    whole_container: bool,
) -> bool {
    selects_known_path(owned, path, identity, pattern)
        || super::directory_glob_selects_child(owned, path, identity, pattern)
        // A recursive copy names a directory, but writes its direct children.
        || operation == FilesystemOperation::Write
            && whole_container
            && !pattern
            && lexically_normalized(owned, identity.platform())
                .rsplit_once('/')
                .is_some_and(|(parent, _)| same_path(parent, path, identity))
        || operation == FilesystemOperation::Delete
            && lexically_contains(path, owned, identity)
            && !catastrophic_tree(path, identity)
}

fn catastrophic_tree(path: &str, identity: PathIdentity) -> bool {
    let components = normalized_components(path, identity);
    components.is_empty()
        || identity.platform() == Platform::Windows
            && matches!(components.as_slice(), [drive] if drive.ends_with(':'))
        || identity.platform() != Platform::Windows
            && SYSTEM_TREES
                .iter()
                .any(|tree| same_path(tree, path, identity))
}

/// Splits on `\` on every identity, unlike `lexical_path`, so a POSIX name
/// containing a backslash is conservatively read as separate components.
fn normalized_components(path: &str, identity: PathIdentity) -> Vec<String> {
    path.split(['/', '\\'])
        .filter(|component| !component.is_empty())
        .map(|component| fold_path_spelling(component, identity))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The reading `executable_bin_path` replaced: every component folded,
    /// then the last two compared.
    fn folded_components_reading(path: &str, identity: PathIdentity) -> bool {
        matches!(
            normalized_components(path, identity).as_slice(),
            [.., directory, binary]
                if matches!(directory.as_str(), "bin" | "scripts")
                    && matches!(binary.as_str(), "nah" | "nah.exe")
        )
    }

    #[test]
    fn executable_bin_path_answers_as_folded_components() {
        let paths = [
            "/opt/tools/bin/nah",
            "/opt/tools/BIN/Nah",
            "/opt/tools/bin/nah/",
            "/opt/tools/bin//nah.exe",
            r"C:\Tools\Scripts\NAH.EXE",
            r"/home/test/.cargo\bin/nah",
            "bin/nah",
            "nah",
            "/bin",
            "/opt/tools/sbin/nah",
            "/opt/tools/bin/nahx",
            "",
            "/",
        ];
        for platform in [Platform::Linux, Platform::Macos, Platform::Windows] {
            for folds_case in [false, true] {
                let identity = PathIdentity::new(platform, Some(folds_case));
                for path in paths {
                    assert_eq!(
                        executable_bin_path(path, identity),
                        folded_components_reading(path, identity),
                        "{path} on {platform:?}, folds case {folds_case}"
                    );
                }
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs;
