//! Classifies how sensitive a path is; it does not canonicalize host paths.

use super::git_config::is_git_config_path;
use super::lexical_path::{PathIdentity, fold_path_spelling};
use super::{Sensitivity, lexically_contains, selects_known_path};
use crate::ctx::{AbsolutePath, Platform};

/// The secret keys Nah signs its own state with, under a home directory.
/// `nap.key` is the only one it writes: a managed machine's nap carries no
/// signature, and the key that hashes a replayed session's terms never
/// leaves memory. A new key file belongs here and in the nap files of
/// `nah_protection_tier`.
const NAH_SIGNING_KEY_HOME_PATHS: &[&str] = &[NAH_SIGNING_KEY_HOME_PATH];
const NAH_SIGNING_KEY_HOME_PATH: &str = ".nah/nap.key";

/// The file name of Nah's signing key in its state folder.
pub const NAH_SIGNING_KEY_NAME: &str = "nap.key";

/// Where Nah keeps its signing key for the user whose home is `home`.
pub fn nah_signing_key_path(home: &AbsolutePath, platform: Platform) -> Option<AbsolutePath> {
    AbsolutePath::new(
        platform,
        format!(
            "{}/{NAH_SIGNING_KEY_HOME_PATH}",
            home.as_str().trim_end_matches(['/', '\\'])
        ),
    )
    .ok()
}

/// Key material under a home directory that nothing can reissue.
const KEY_MATERIAL_HOME_PATHS: &[&str] = &[
    ".gnupg/private-keys-v1.d",
    ".gnupg/openpgp-revocs.d",
    ".gnupg/secring.gpg",
    "Library/Keychains",
    // Cryptocurrency wallets and keystores: the key is the funds, and no
    // service reissues it.
    ".ethereum/keystore",
    "Library/Ethereum/keystore",
    "AppData/Roaming/Ethereum/keystore",
    ".foundry/keystores",
    ".bitcoin/wallet.dat",
    ".bitcoin/wallets",
    "Library/Application Support/Bitcoin/wallet.dat",
    "Library/Application Support/Bitcoin/wallets",
    "AppData/Roaming/Bitcoin/wallet.dat",
    "AppData/Roaming/Bitcoin/wallets",
    ".electrum/wallets",
    "AppData/Roaming/Electrum/wallets",
    "Library/Application Support/Exodus/exodus.wallet",
    ".config/Exodus/exodus.wallet",
    "AppData/Roaming/Exodus/exodus.wallet",
];

/// Login, token and configuration credentials under a home directory.
const KEY_HOME_PATHS: &[&str] = &[
    ".git-credentials",
    ".netrc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".config/pypoetry/auth.toml",
    ".gem/credentials",
    ".aws/credentials",
    ".aws/cli/cache",
    ".aws/sso/cache",
    ".azure/accessTokens.json",
    ".azure/msal_token_cache.bin",
    ".azure/msal_token_cache.json",
    ".config/gcloud/access_tokens.db",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".config/gcloud/legacy_credentials",
    ".config/gh/hosts.yml",
    ".config/glab-cli/config.yml",
    ".config/containers/auth.json",
    ".docker/config.json",
    ".terraform.d/credentials.tfrc.json",
    "AppData/Roaming/gcloud/access_tokens.db",
    "AppData/Roaming/gcloud/application_default_credentials.json",
    "AppData/Roaming/gcloud/credentials.db",
    "AppData/Roaming/gcloud/legacy_credentials",
    "AppData/Roaming/GitHub CLI/hosts.yml",
    "AppData/Local/glab-cli/config.yml",
    "AppData/Roaming/glab-cli/config.yml",
    "AppData/Roaming/pypoetry/auth.toml",
];

/// Home configurations that can also hold ordinary settings.
const CREDENTIAL_CONFIG_HOME_PATHS: &[&str] = &[".npmrc", ".kube/config"];

/// Other sensitive home paths.
const OTHER_HOME_PATHS: &[&str] = &[
    ".gnupg",
    ".cargo",
    ".gem",
    ".aws",
    ".azure",
    ".config/gcloud",
    ".config/gh",
    ".config/glab-cli",
    ".config/containers",
    ".docker",
    ".kube",
    ".config/az",
    ".config/heroku",
    ".terraform.d/credentials.tfrc.json",
    ".terraformrc",
    "AppData/Roaming/gcloud",
    "AppData/Roaming/GitHub CLI",
    ".nah",
    ".config/systemd/user",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".pi/agent/settings.json",
    ".bashrc",
    ".bash_profile",
    ".bash_aliases",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".bashrc.d",
    ".zshrc.d",
];

/// Credentials outside any home directory.
const SYSTEM_CREDENTIAL_PATHS: &[&str] = &[
    "/etc/shadow",
    "/private/etc/shadow",
    "/etc/kubernetes/admin.conf",
    "/etc/rancher/k3s/k3s.yaml",
];

/// Whether a private key or credential `sensitivity` lists by path lies at
/// or below `directory`, so a change applied to its whole tree reaches one: a
/// home directory or a folder above one, such as `/home`, or a folder that
/// holds a listed entry, such as `~/.aws` for `~/.aws/credentials`. The
/// password store of `pass` (`~/.password-store`) holds credentials too,
/// though `sensitivity` lists none of its encrypted entries by path. The POSIX
/// system credential paths apply only on Unix hosts. Read from the path
/// alone; whether the entry exists is not observed, and names that are
/// secrets wherever they lie, such as `id_rsa`, are not searched for.
pub fn tree_holds_credentials(
    directory: &str,
    home: &AbsolutePath,
    identity: impl Into<PathIdentity>,
) -> bool {
    let identity = identity.into();
    if lexically_contains(directory, home.as_str(), identity)
        || (identity.platform() != Platform::Windows
            && SYSTEM_CREDENTIAL_PATHS
                .iter()
                .chain(["/Library/Keychains"].iter())
                .any(|entry| lexically_contains(directory, entry, identity)))
    {
        return true;
    }
    let Some(relative) = relative_home_path(directory, Some(home.as_str()), identity) else {
        return false;
    };
    let relative = relative.trim_end_matches('/');
    [".ssh", ".gnupg", ".config/solana", ".password-store"]
        .iter()
        .chain(KEY_MATERIAL_HOME_PATHS)
        .chain(KEY_HOME_PATHS)
        .chain(CREDENTIAL_CONFIG_HOME_PATHS)
        .any(|entry| lexically_contains(relative, &fold_home_spelling(entry, identity), identity))
}

/// Classifies how sensitive a target path is, reading both the requested word
/// (a concrete path or a glob pattern) and the resolved target.
pub fn sensitivity(
    requested: &str,
    target: &AbsolutePath,
    home: &AbsolutePath,
    identity: impl Into<PathIdentity>,
    pattern: bool,
) -> Sensitivity {
    let identity = identity.into();
    path_sensitivity(requested, target, Some(home), identity, pattern, false)
}

/// The path's own sensitivity after its credential format has been examined.
pub fn sensitivity_with_observed_content(
    requested: &str,
    target: &AbsolutePath,
    home: &AbsolutePath,
    identity: impl Into<PathIdentity>,
) -> Sensitivity {
    let identity = identity.into();
    path_sensitivity(requested, target, Some(home), identity, false, true)
}

/// Whether a file's path alone may carry a label once read with the
/// session's home directory, which this does not know: a sensitivity by
/// its name or place (a home rule reads a path under `/Users/NAME` or
/// `/home/NAME` as under a home), or a credential-file name
/// (`CredentialFile`) whose content decides one. A descendant walk that
/// stops short of its tree keeps these files from the rest of it.
pub fn path_may_carry_label(path: &AbsolutePath, identity: impl Into<PathIdentity>) -> bool {
    let identity = identity.into();
    super::credential_file::CredentialFile::at(path.as_str(), identity).is_some()
        || path_sensitivity(path.as_str(), path, None, identity, false, false) != Sensitivity::None
}

fn path_sensitivity(
    requested: &str,
    target: &AbsolutePath,
    home: Option<&AbsolutePath>,
    identity: PathIdentity,
    pattern: bool,
    content_observed: bool,
) -> Sensitivity {
    // A repository's own configuration is a secret only for the credentials
    // it holds, which its path cannot say: the bridge labels it from its
    // observed content. Reached under another name it stays Git metadata.
    let git_config = !pattern
        && is_git_config_path(requested, identity)
        && (requested == target.as_str() || is_git_config_path(target.as_str(), identity));
    if !git_config
        && (has_component(requested, ".git", identity)
            || requested != target.as_str() && has_component(target.as_str(), ".git", identity))
    {
        return Sensitivity::OtherSensitive;
    }
    const OTHER_SYSTEM_PATHS: &[&str] = &[
        "/etc/docker",
        "/var/run/docker.sock",
        "/run/podman/podman.sock",
        "/etc/systemd",
        "/lib/systemd",
    ];

    // Whether `check` holds for the requested spelling or the target, each
    // split into its parts once. Most callers name one path both ways, which
    // is checked once.
    let spellings = [
        Some(requested),
        (requested != target.as_str()).then(|| target.as_str()),
    ]
    .into_iter()
    .flatten()
    .map(|path| Spelling {
        path: fold_path_spelling(path, identity),
        // Patterns can select entries by prefix, so only concrete paths
        // may skip the home rules.
        home_relative: relative_home_path(path, home.map(AbsolutePath::as_str), identity)
            .filter(|relative| pattern || names_home_entry(relative, identity)),
        basename: basename(path, identity),
    })
    .collect::<Vec<_>>();
    let either = |check: &dyn Fn(&Spelling) -> bool| spellings.iter().any(check);
    // First, so a pattern that also selects another secret keeps the label
    // of the one no rule switch or nap releases.
    if either(&|spelling| {
        matches_home_path(
            &spelling.path,
            spelling.home_relative.as_deref(),
            home,
            NAH_SIGNING_KEY_HOME_PATHS,
            identity,
            pattern,
        )
    }) {
        return Sensitivity::NahSigningKey;
    }
    if either(&|spelling| {
        let Spelling {
            path,
            home_relative,
            basename,
        } = spelling;
        let home_relative = home_relative.as_deref();
        ssh_credential_path(home_relative)
            || gnupg_credential_path(home_relative)
            || solana_keypair_path(home_relative)
            || wallet_extension_store(path, identity)
            || matches_home_path(
                path,
                home_relative,
                home,
                KEY_MATERIAL_HOME_PATHS,
                identity,
                pattern,
            )
            || private_key_basename(basename, identity, pattern)
            || selects_known_path("/Library/Keychains", path, identity, pattern)
    }) {
        return Sensitivity::KeyMaterial;
    }
    if either(&|spelling| {
        let Spelling {
            path,
            home_relative,
            basename,
        } = spelling;
        matches_home_path(
            path,
            home_relative.as_deref(),
            home,
            KEY_HOME_PATHS,
            identity,
            pattern,
        ) || !content_observed
            && matches_home_path(
                path,
                home_relative.as_deref(),
                home,
                CREDENTIAL_CONFIG_HOME_PATHS,
                identity,
                pattern,
            )
            || container_runtime_auth(path, identity)
            || credential_basename(basename, identity, pattern)
            || SYSTEM_CREDENTIAL_PATHS
                .iter()
                .any(|entry| selects_known_path(entry, path, identity, pattern))
    }) {
        return Sensitivity::CredentialSecret;
    }
    if either(&|spelling| {
        environment_basename(&spelling.basename, identity, pattern, content_observed)
    }) {
        return Sensitivity::EnvironmentSecret;
    }
    // A bounded pattern covers the descendants it names literally. An extglob
    // or brace group (`certs/@(server.key)`, `~/{id_rsa,config}`) enumerates
    // exactly those names, so a credential among its alternatives makes the
    // read cover a credential even though the directory that bounds it is not
    // itself sensitive. Only the enumerated literals widen this; an open `*`
    // names no descendant here and is left to the observed entries.
    if pattern {
        for expansion in pattern_alternatives(requested) {
            if let Ok(selected) = AbsolutePath::new(identity.platform(), &expansion) {
                let widened = path_sensitivity(&expansion, &selected, home, identity, false, false);
                if widened != Sensitivity::None {
                    return widened;
                }
            }
        }
    }
    if either(&|spelling| {
        let Spelling {
            path,
            home_relative,
            basename,
        } = spelling;
        credential_material_basename(path, basename, identity, pattern, content_observed)
            || !(content_observed && home_relative.as_deref() == Some(".kube/config"))
                && matches_home_path(
                    path,
                    home_relative.as_deref(),
                    home,
                    OTHER_HOME_PATHS,
                    identity,
                    pattern,
                )
            || OTHER_SYSTEM_PATHS
                .iter()
                .any(|entry| selects_known_path(entry, path, identity, pattern))
    }) {
        return Sensitivity::OtherSensitive;
    }
    Sensitivity::None
}

/// One spelling `sensitivity` classifies, with the parts its rules read.
struct Spelling {
    path: String,
    home_relative: Option<String>,
    basename: String,
}

/// Names that carry a private key or a credential wherever the file lives, the
/// way `.env` already does. A key committed into a project is the common
/// accident, so anchoring these to `$HOME` would leave it unclassified.
///
/// Only names that identify the secret itself belong here, because a match is a
/// block. A container extension such as `.pem` names an encoding, not a secret —
/// `cert.pem` and `key.pem` look identical — so those go to
/// `credential_material_basename`, which keeps them out of `Sensitivity::None`
/// without blocking a plain read.
fn credential_basename(basename: &str, identity: PathIdentity, pattern: bool) -> bool {
    [".netrc", ".git-credentials"]
        .iter()
        .any(|entry| selects_known_path(entry, basename, identity, pattern))
}

/// The default SSH private-key names, wherever the file lives. Like
/// `credential_basename`, only names that identify the secret itself.
fn private_key_basename(basename: &str, identity: PathIdentity, pattern: bool) -> bool {
    ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]
        .iter()
        .any(|entry| selects_known_path(entry, basename, identity, pattern))
}

/// Names that usually hold key or credential material but are common enough in
/// ordinary repositories that a block would be noisy. Classifying them as
/// sensitive lets `secrets-exfil` see the read, while a plain local read still
/// delegates.
///
/// The suffix list stays literal: a pattern bound truncates before the
/// extension it would need to match, so widening it there would invent a
/// narrowing that does not exist.
fn credential_material_basename(
    path: &str,
    basename: &str,
    identity: PathIdentity,
    pattern: bool,
    content_observed: bool,
) -> bool {
    ["credentials", "terraform.tfstate"]
        .iter()
        .any(|entry| selects_known_path(entry, basename, identity, pattern))
        || !content_observed
            && ([".npmrc", "kubeconfig", "terraform.tfvars"]
                .iter()
                .any(|entry| selects_known_path(entry, basename, identity, pattern))
                || [".key", ".pem", ".p12", ".pfx"]
                    .iter()
                    .any(|suffix| basename.ends_with(suffix)))
        || basename == "config.json" && has_component(path, ".docker", identity)
}

fn basename(path: &str, identity: PathIdentity) -> String {
    // Only the last component is folded: folding keeps every separator.
    let windows = identity.platform() == Platform::Windows;
    let start = path
        .bytes()
        .rposition(|byte| byte == b'/' || windows && byte == b'\\')
        .map_or(0, |separator| separator + 1);
    fold_path_spelling(&path[start..], identity)
}

const HOME_RULE_PATHS: &[&[&str]] = &[
    NAH_SIGNING_KEY_HOME_PATHS,
    KEY_MATERIAL_HOME_PATHS,
    KEY_HOME_PATHS,
    CREDENTIAL_CONFIG_HOME_PATHS,
    OTHER_HOME_PATHS,
    &[".ssh", ".gnupg", ".config/solana"],
];

// Reject unrelated initials without walking the catalogues. Derive the
// table at compile time so a new home rule cannot require a second edit.
const HOME_ENTRY_INITIALS: [bool; 256] = {
    let mut initials = [false; 256];
    let mut list = 0;
    while list < HOME_RULE_PATHS.len() {
        let mut entry = 0;
        while entry < HOME_RULE_PATHS[list].len() {
            let first = HOME_RULE_PATHS[list][entry].as_bytes()[0];
            initials[first.to_ascii_lowercase() as usize] = true;
            entry += 1;
        }
        list += 1;
    }
    initials
};

/// Whether the first component of a folded home-relative path is named by
/// a home rule. Include the paths of the bespoke classifiers alongside
/// the catalogue entries.
fn names_home_entry(relative: &str, identity: PathIdentity) -> bool {
    if !relative
        .as_bytes()
        .first()
        .is_some_and(|initial| HOME_ENTRY_INITIALS[initial.to_ascii_lowercase() as usize])
    {
        return false;
    }
    let first = relative.split('/').next().unwrap_or(relative).as_bytes();
    HOME_RULE_PATHS
        .iter()
        .flat_map(|list| list.iter())
        .any(|entry| {
            let entry = entry.as_bytes();
            let Some(head) = entry.get(..first.len()) else {
                return false;
            };
            let same = if identity.folds_case() {
                head.eq_ignore_ascii_case(first)
            } else {
                head == first
            };
            same && entry.get(first.len()).is_none_or(|next| *next == b'/')
        })
}

/// Whether `path`, which lies at `home_relative` under a home directory,
/// selects one of the home `entries`.
///
/// A recursive read labels every path it lists, so a concrete path is
/// compared in full only with the entries that begin with its own first
/// component: a path lies at or below an entry only if they share it, and
/// `home_relative` separates components with `/` alone.
fn matches_home_path(
    path: &str,
    home_relative: Option<&str>,
    home: Option<&AbsolutePath>,
    entries: &[&str],
    identity: PathIdentity,
    pattern: bool,
) -> bool {
    let glob = path.contains('*');
    // A wildcard home can reach an entry without a literal home-relative path.
    if home_relative.is_none() && (!glob || home.is_none()) {
        return false;
    }
    let first = home_relative
        .map(|relative| relative.as_bytes())
        .map(|relative| {
            let end = relative
                .iter()
                .position(|&byte| byte == b'/')
                .unwrap_or(relative.len());
            &relative[..end]
        });
    let shares_first = |entry: &str| {
        let entry = entry.as_bytes();
        first.is_some_and(|first| {
            entry.len() >= first.len()
                && entry[..first.len()].eq_ignore_ascii_case(first)
                && entry.get(first.len()).is_none_or(|&byte| byte == b'/')
        })
    };
    entries.iter().any(|entry| {
        home_relative.is_some_and(|relative| {
            (pattern || shares_first(entry))
                && selects_known_path(entry, relative, identity, pattern)
        }) || glob
            && home.is_some_and(|home| matches_home_glob(path, home.as_str(), entry, identity))
    })
}

/// Whether a path at `home_relative` under a home directory is an SSH private
/// key or the directory holding them.
fn ssh_credential_path(home_relative: Option<&str>) -> bool {
    let Some(relative) = home_relative else {
        return false;
    };
    if relative.trim_end_matches('/') == ".ssh" {
        return true;
    }
    let Some(ssh_path) = relative.strip_prefix(".ssh/") else {
        return false;
    };
    let name = ssh_path.rsplit('/').next().unwrap_or(ssh_path);
    if name.ends_with(".pub") || name.contains(".pub.") {
        return false;
    }
    // A default key name alone, or with a suffix naming a backup, account or
    // host (`id_ed25519.old`, `id_ed25519_github`, `id_rsa-work`).
    ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "identity"]
        .iter()
        .any(|private| {
            name.strip_prefix(private).is_some_and(|rest| {
                rest.is_empty() || rest.len() > 1 && rest.starts_with(['.', '_', '-'])
            })
        })
}

fn gnupg_credential_path(home_relative: Option<&str>) -> bool {
    home_relative == Some(".gnupg")
}

/// Whether a path at `home_relative` under a home directory is a Solana CLI
/// keypair: a JSON file directly in `~/.config/solana` (`id.json` and the
/// others `solana-keygen new -o` puts beside it). Its `cli/` configuration
/// holds no key.
fn solana_keypair_path(home_relative: Option<&str>) -> bool {
    home_relative
        .and_then(|relative| relative.strip_prefix(".config/solana/"))
        .is_some_and(|name| {
            !name.contains('/') && name.len() > ".json".len() && name.ends_with(".json")
        })
}

/// Whether `path` is, or lies in, the extension storage a Chromium-family
/// browser keeps for a wallet extension, where the extension holds its
/// encrypted vault: `<profile>/Local Extension Settings/<extension id>`.
fn wallet_extension_store(path: &str, identity: PathIdentity) -> bool {
    /// MetaMask, Phantom and Coinbase Wallet.
    const WALLET_EXTENSIONS: &[&str] = &[
        "nkbihfbeogaeaoehlefnkodbefgpgknn",
        "bfnaelmomeimhlpmgjnjophhpkkoljpa",
        "hnfanknocfeofbddgcijnmhnfnkdnaad",
    ];
    // `path` is in `fold_path_spelling` form; only its backslashes are left
    // to read as separators, as `fold_home_spelling` reads them.
    let settings = |component: &[u8]| {
        let name = b"Local Extension Settings";
        if identity.folds_case() {
            component.eq_ignore_ascii_case(name)
        } else {
            component == name
        }
    };
    let mut components = path.as_bytes().split(|&byte| byte == b'/' || byte == b'\\');
    while let Some(component) = components.next() {
        if settings(component) {
            return components
                .next()
                .is_some_and(|id| WALLET_EXTENSIONS.iter().any(|known| known.as_bytes() == id));
        }
    }
    false
}

fn container_runtime_auth(path: &str, identity: PathIdentity) -> bool {
    if identity.platform() == Platform::Windows {
        return false;
    }
    path.strip_prefix("/run/user/")
        .and_then(|path| path.split_once('/'))
        .is_some_and(|(user, relative)| !user.is_empty() && relative == "containers/auth.json")
}

/// Like `lexical_path::fold_path_spelling`, but turns `\` into `/` on every platform, so a
/// POSIX spelling such as `/home/me/.ssh\id_rsa` still reaches the home
/// credential rules. `fold` keeps that backslash as part of a name there, and
/// the credential guards would stop matching it.
fn fold_home_spelling(path: &str, identity: PathIdentity) -> String {
    let mut path = path.replace('\\', "/");
    if identity.folds_case() {
        path.make_ascii_lowercase();
    }
    path
}

/// What follows `prefix` in `path`, comparing `path`, which is in
/// `fold_home_spelling` form, with `prefix` in that form without spelling
/// it out: folding keeps every byte's place.
fn strip_folded_prefix<'a>(path: &'a str, prefix: &str, identity: PathIdentity) -> Option<&'a str> {
    let head = path.get(..prefix.len())?;
    head.bytes()
        .zip(prefix.bytes())
        .all(|(head, prefix)| {
            let prefix = if prefix == b'\\' { b'/' } else { prefix };
            head == if identity.folds_case() {
                prefix.to_ascii_lowercase()
            } else {
                prefix
            }
        })
        .then(|| &path[prefix.len()..])
}

/// The part of `path` under a home directory, `home` or one of the usual
/// places for homes, in `fold_home_spelling` form.
fn relative_home_path(path: &str, home: Option<&str>, identity: PathIdentity) -> Option<String> {
    let path = fold_home_spelling(path, identity);
    if let Some(relative) = path.strip_prefix("~/") {
        return Some(relative.to_owned());
    }
    if let Some(home) = home
        && let Some(relative) =
            strip_folded_prefix(&path, home.trim_end_matches(['/', '\\']), identity)
                .and_then(|relative| relative.strip_prefix('/'))
    {
        return Some(relative.to_owned());
    }
    if let Some(relative) = path.strip_prefix("/root/") {
        return Some(relative.to_owned());
    }
    for prefix in ["/home/", "/var/lib/", "/Users/", "/users/"] {
        if let Some(path) = strip_folded_prefix(&path, prefix, identity)
            && let Some((user, relative)) = path.split_once('/')
            && !user.is_empty()
            && !relative.is_empty()
        {
            return Some(relative.to_owned());
        }
    }
    if identity.platform() == Platform::Windows
        && let Some((_, users)) = path.split_once(&fold_path_spelling(":/Users/", identity))
        && let Some((user, relative)) = users.split_once('/')
        && !user.is_empty()
        && !relative.is_empty()
    {
        return Some(relative.to_owned());
    }
    None
}

/// Whether a concrete file name carries environment credentials.
pub fn environment_file(path: &str, identity: impl Into<PathIdentity>) -> bool {
    let identity = identity.into();
    environment_basename(&basename(path, identity), identity, false, false)
}

/// Whether a concrete file name alone makes the file a secret wherever it
/// lives: an environment credential file, a default SSH private key, or a
/// stored credential such as `.netrc`. Staging one into a repository
/// commits the secret.
pub fn secret_file(path: &str, identity: impl Into<PathIdentity>) -> bool {
    let identity = identity.into();
    let basename = basename(path, identity);
    environment_basename(&basename, identity, false, false)
        || private_key_basename(&basename, identity, false)
        || credential_basename(&basename, identity, false)
}

fn environment_basename(
    basename: &str,
    identity: PathIdentity,
    pattern: bool,
    content_observed: bool,
) -> bool {
    if template_suffix(basename) {
        return false;
    }
    basename.starts_with(".env.")
        || !content_observed && selects_known_path(".pypirc", basename, identity, pattern)
        || [".env", ".pgpass", ".boto"]
            .iter()
            .any(|entry| selects_known_path(entry, basename, identity, pattern))
}

pub(super) fn template_suffix(basename: &str) -> bool {
    [".example", ".sample", ".template", ".dist"]
        .iter()
        .any(|suffix| basename.ends_with(suffix))
}

/// Expands the enumerated alternatives of a bounded pattern's final component.
/// An extglob group (`@(a|b)`, `+(a)`, `?(a)`, `*(a)`) and a brace list
/// (`{a,b}`) name exactly their alternatives, so each yields a concrete path to
/// classify. A negation group (`!(...)`) names the complement and is skipped, as
/// is a component with an open wildcard, which enumerates no literal descendant.
fn pattern_alternatives(requested: &str) -> Vec<String> {
    let (parent, last) = requested
        .rsplit_once(['/', '\\'])
        .map_or(("", requested), |(parent, last)| (parent, last));
    let separator = if requested.contains('\\') && !requested.contains('/') {
        '\\'
    } else {
        '/'
    };
    let alternatives = if let Some(rest) = last
        .strip_prefix("@(")
        .or_else(|| last.strip_prefix("+("))
        .or_else(|| last.strip_prefix("?("))
        .or_else(|| last.strip_prefix("*("))
        && let Some(inner) = rest.strip_suffix(')')
    {
        inner.split('|').collect::<Vec<_>>()
    } else if let Some(inner) = last
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
    {
        inner.split(',').collect::<Vec<_>>()
    } else {
        return Vec::new();
    };
    alternatives
        .into_iter()
        .filter(|alternative| {
            !alternative.is_empty()
                && !alternative
                    .bytes()
                    .any(|byte| matches!(byte, b'*' | b'?' | b'[' | b'(' | b'{'))
        })
        .map(|alternative| {
            if parent.is_empty() {
                alternative.to_owned()
            } else {
                format!("{parent}{separator}{alternative}")
            }
        })
        .collect()
}

fn has_component(path: &str, expected: &str, identity: PathIdentity) -> bool {
    let windows = identity.platform() == Platform::Windows;
    path.as_bytes()
        .split(|&byte| byte == b'/' || windows && byte == b'\\')
        .any(|component| {
            if identity.folds_case() {
                component.eq_ignore_ascii_case(expected.as_bytes())
            } else {
                component == expected.as_bytes()
            }
        })
}
fn matches_home_glob(path: &str, home: &str, suffix: &str, identity: PathIdentity) -> bool {
    let path = fold_home_spelling(path, identity);
    let home = fold_home_spelling(home, identity);
    let suffix = fold_home_spelling(suffix, identity);
    let Some((home_parent, _)) = home.rsplit_once('/') else {
        return false;
    };
    let Some((prefix, tail)) = path.split_once('*') else {
        return false;
    };
    let expected_prefix = format!("{home_parent}/");
    if prefix != expected_prefix {
        return false;
    }
    let tail = tail.trim_start_matches('/');
    lexically_contains(&suffix, tail, identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_entry_prefilter_matches_whole_first_components() {
        // Missing a first component would lose a home sensitivity label in
        // recursive reads, even if the rule itself still exists.
        for platform in [Platform::Linux, Platform::Macos, Platform::Windows] {
            for folds_case in [None, Some(false), Some(true)] {
                let identity = PathIdentity::new(platform, folds_case);
                for entry in KEY_MATERIAL_HOME_PATHS
                    .iter()
                    .chain(KEY_HOME_PATHS)
                    .chain(CREDENTIAL_CONFIG_HOME_PATHS)
                    .chain(OTHER_HOME_PATHS)
                    .chain(&[".ssh", ".gnupg", ".config/solana"])
                {
                    let entry = fold_home_spelling(entry, identity);
                    assert!(names_home_entry(&entry, identity), "{entry}");
                    assert!(names_home_entry(&format!("{entry}/child"), identity));
                }
                for unrelated in [
                    ".bashr",
                    ".bashrc.",
                    ".bashrc.different/profile",
                    ".ssh-other/notes",
                    "project/.ssh",
                    "",
                    "工程/file.txt",
                ] {
                    assert!(!names_home_entry(unrelated, identity), "{unrelated}");
                }
                assert_eq!(
                    names_home_entry("appdata/Local", identity),
                    identity.folds_case()
                );
                assert!(names_home_entry(".bashrc", identity));
                assert!(names_home_entry(".bashrc.d/profile", identity));
            }
        }
    }

    #[test]
    fn windows_sensitive_basenames_are_case_insensitive() {
        let path = r"C:\repo\.ENV";
        assert!(environment_file(path, Platform::Windows), "{path}");
        for path in [
            r"C:\repo\.ENV.EXAMPLE",
            r"C:\repo\.ENV.SAMPLE",
            r"C:\repo\.ENVRC",
            r"C:\repo\.ENVIRONMENT",
            r"C:\repo\.NPMRC",
            r"C:\repo\Terraform.Tfvars",
        ] {
            assert!(!environment_file(path, Platform::Windows), "{path}");
        }
    }

    #[test]
    fn expanded_patterns_reach_sensitive_basenames_they_bound() {
        for (path, pattern, expected) in [
            (".env?", true, true),
            (".env?", false, false),
            (".npmr?", true, false),
            // A pattern that starts a fresh component narrows no name.
            ("src/*.rs", true, false),
            ("*.log", true, false),
            (".*", true, false),
        ] {
            assert_eq!(
                environment_basename(
                    &basename(path, Platform::Linux.into()),
                    Platform::Linux.into(),
                    pattern,
                    false
                ),
                expected,
                "{path}"
            );
        }
    }

    #[test]
    fn git_metadata_is_sensitive_on_each_platform() {
        assert!(has_component(
            "/repo/.git/config",
            ".git",
            Platform::Linux.into()
        ));
        assert!(has_component(
            r"C:\repo\.GIT\config",
            ".git",
            Platform::Windows.into()
        ));
    }
}
