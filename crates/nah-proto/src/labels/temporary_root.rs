//! The temporary and cache roots, where recursive deletion is routine cleanup.

use super::lexical_path::{
    comparison_key, fold_path_spelling, join_lexical_path, lexically_contains, same_path,
};
use super::pattern::pattern_reaches;
use super::sensitivity::tree_holds_credentials;
use crate::ctx::{AbsolutePath, Platform};

/// The Unix temporary roots. macOS links /tmp and /var/tmp into /private and
/// keeps each user's `$TMPDIR` under /var/folders; the rule sees the canonical
/// target, or the spelling when the path was not observed.
const UNIX_TEMPORARY_ROOTS: [&str; 6] = [
    "/tmp",
    "/private/tmp",
    "/var/tmp",
    "/private/var/tmp",
    "/var/folders",
    "/private/var/folders",
];

/// A cache folder: what lies below it is downloaded again or rebuilt by the
/// tool that owns it. `whole` says the folder itself may be deleted too: one
/// tool owns it and recreates it, so clearing it whole is routine cleanup.
struct Cache {
    path: &'static str,
    whole: bool,
}

/// The user, package-manager, build and toolchain caches under home.
const HOME_CACHES: [Cache; 32] = [
    // The XDG base directory specification's user cache: non-essential
    // data, and a program that finds the folder missing creates it.
    Cache {
        path: ".cache",
        whole: true,
    },
    // macOS's user cache holds many apps' caches, and no app recreates the
    // folder itself, so only what lies below it is cleanup.
    Cache {
        path: "Library/Caches",
        whole: false,
    },
    // npm's cache folder (`cache`, `~/.npm` by default): its package cache
    // `_cacache`, the packages npx installs and its debug logs. npm fetches
    // the packages again and recreates the folder.
    Cache {
        path: ".npm",
        whole: true,
    },
    // Cargo's downloaded crate archives, sources and registry index; Cargo
    // fetches them again. Deleting the registry folder itself stays a
    // reviewed block: only what lies below it is cleanup.
    Cache {
        path: ".cargo/registry",
        whole: false,
    },
    // Cargo's bare clones and checkouts of git dependencies; Cargo clones
    // them again. Like the registry, only what lies below it is cleanup.
    Cache {
        path: ".cargo/git",
        whole: false,
    },
    // Gradle's dependency, transform and build caches; Gradle downloads and
    // rebuilds them.
    Cache {
        path: ".gradle/caches",
        whole: true,
    },
    // The Gradle distributions the wrapper downloads; it downloads them again.
    Cache {
        path: ".gradle/wrapper/dists",
        whole: true,
    },
    // Maven's local repository: dependencies Maven downloads again, and
    // artifacts `mvn install` put there, which their projects build again.
    Cache {
        path: ".m2/repository",
        whole: true,
    },
    // Go's module cache (`go clean -modcache` clears it); Go downloads the
    // modules again. Only what lies below it is cleanup.
    Cache {
        path: "go/pkg/mod",
        whole: false,
    },
    // Xcode's build products, indexes and logs; Xcode rebuilds them.
    Cache {
        path: "Library/Developer/Xcode/DerivedData",
        whole: true,
    },
    // Yarn's package archive caches, classic and Berry's global one; Yarn
    // fetches the archives again.
    Cache {
        path: ".yarn/cache",
        whole: true,
    },
    Cache {
        path: ".yarn/berry/cache",
        whole: true,
    },
    // pnpm's content-addressable package store, at each place pnpm puts it
    // by default; pnpm fetches packages again, and projects keep the files
    // they already link.
    Cache {
        path: ".pnpm-store",
        whole: true,
    },
    Cache {
        path: ".local/share/pnpm/store",
        whole: true,
    },
    Cache {
        path: "Library/pnpm/store",
        whole: true,
    },
    // NuGet's global packages folder (`dotnet nuget locals global-packages
    // --clear`), Ivy's resolution cache, Composer's cache (`composer
    // clear-cache`), Bundler's gem cache, and the hosted and Git packages in
    // Dart's pub cache; each tool downloads the packages again. The rest of
    // the pub cache is not: `global_packages` records which packages the
    // user activated, at which versions and from which paths, and `bin`
    // holds their launchers. conda's package folder is not listed either:
    // environments that link into it break without it, which is why `conda
    // clean --all` leaves it.
    Cache {
        path: ".nuget/packages",
        whole: true,
    },
    Cache {
        path: ".ivy2/cache",
        whole: true,
    },
    Cache {
        path: ".composer/cache",
        whole: true,
    },
    Cache {
        path: ".bundle/cache",
        whole: true,
    },
    Cache {
        path: ".pub-cache/hosted",
        whole: true,
    },
    Cache {
        path: ".pub-cache/git",
        whole: true,
    },
    // The Node archives nvm downloads (`nvm cache clear`).
    Cache {
        path: ".nvm/.cache",
        whole: true,
    },
    // Bun's package cache; Bun fetches packages again.
    Cache {
        path: ".bun/install/cache",
        whole: true,
    },
    // A local Buildx build cache kept beside Buildx's state (`--cache-to
    // type=local,dest=...`); the builder rebuilds the layers.
    Cache {
        path: ".docker/buildx/cache",
        whole: true,
    },
    // Packages `npm install` put in home's own `node_modules`; npm installs
    // them again from the manifest.
    Cache {
        path: "node_modules",
        whole: true,
    },
    // Terraform's provider plugin cache, at the location its CLI
    // configuration documents (`plugin_cache_dir`); `terraform init`
    // downloads the providers again.
    Cache {
        path: ".terraform.d/plugin-cache",
        whole: true,
    },
    // The installs of a toolchain or version manager, one entry per
    // version, each removed by the manager's own uninstall and installed
    // again by it: nvm's Node versions (`nvm uninstall`), pyenv's Python
    // versions (`pyenv uninstall`), rustup's toolchains (`rustup toolchain
    // uninstall`) and VS Code's extensions, locally and on a remote host,
    // which it installs again from its marketplace. The folders holding them
    // are the manager's, so only what lies below them is cleanup.
    Cache {
        path: ".nvm/versions/node",
        whole: false,
    },
    Cache {
        path: ".pyenv/versions",
        whole: false,
    },
    Cache {
        path: ".rustup/toolchains",
        whole: false,
    },
    Cache {
        path: ".vscode/extensions",
        whole: false,
    },
    Cache {
        path: ".vscode-server/extensions",
        whole: false,
    },
    // macOS's per-user app logs, which apps write as they run; the folder
    // itself stays.
    Cache {
        path: "Library/Logs",
        whole: false,
    },
];

/// The system package caches. The Filesystem Hierarchy Standard asks that
/// what lies in `/var/cache` be regenerable, but debconf keeps its answers
/// database there, so only the package managers' own caches are listed.
const SYSTEM_CACHES: [Cache; 5] = [
    // APT's package archives (`apt-get clean` empties them) and the binary
    // caches it builds from its lists; APT downloads and builds them again.
    Cache {
        path: "/var/cache/apt",
        whole: false,
    },
    // APT's package lists, which `apt-get update` downloads again from the
    // configured sources, recreating the folder.
    Cache {
        path: "/var/lib/apt/lists",
        whole: true,
    },
    // YUM's and DNF's repository metadata and packages (`yum clean all`);
    // each downloads them again and recreates the folder.
    Cache {
        path: "/var/cache/yum",
        whole: true,
    },
    Cache {
        path: "/var/cache/dnf",
        whole: true,
    },
    // apk's package index and packages; apk downloads them again.
    Cache {
        path: "/var/cache/apk",
        whole: false,
    },
];

/// The folders in which an app built on Electron or Chromium keeps its disk,
/// code and GPU caches, inside the app's own data folder (Electron's
/// `userData`: one folder per app in the platform's application data
/// folder). The browser engine writes them again as the app runs, so each
/// may be deleted whole.
const APP_CACHE_FOLDERS: [&str; 3] = ["Cache", "Code Cache", "GPUCache"];

/// Whether `target` is one of [`APP_CACHE_FOLDERS`] of an app's data folder
/// or lies below it. Electron's `appData` is `~/Library/Application Support`
/// on macOS, `%APPDATA%` on Windows and `~/.config` elsewhere. The app's
/// folder may be a pattern that stays within one folder, as `*` does.
fn lies_in_app_cache(target: &str, home: &str, platform: Platform) -> bool {
    let application_data = match platform {
        Platform::Macos => "Library/Application Support",
        Platform::Windows => "AppData/Roaming",
        _ => ".config",
    };
    let base = join_lexical_path(home, application_data, platform);
    let base = comparison_key(&base, platform);
    let path = comparison_key(target, platform);
    let Some(rest) = path
        .strip_prefix(&*base)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    let mut components = rest.split('/');
    let (Some(app), Some(cache)) = (components.next(), components.next()) else {
        return false;
    };
    !matches!(app, "" | "." | "..")
        && !app.contains("**")
        && !app.contains(['{', '('])
        && APP_CACHE_FOLDERS
            .iter()
            .any(|folder| fold_path_spelling(folder, platform) == cache)
        && components.all(|component| component != "..")
}

/// The scratch folders a tool keeps directly inside its own hidden folder in
/// home, such as `~/.sdkman/tmp`: the tool downloads and unpacks into them,
/// and what lies there it fetches or writes again.
const TOOL_SCRATCH_FOLDERS: [&str; 3] = ["tmp", "temp", "cache"];

/// Hidden folders in home that are not one tool's own: the macOS Trash holds
/// the user's deleted files, and the XDG `.config` and `.local` folders are
/// shared by many programs, so a `tmp` there may be anyone's.
const SHARED_HIDDEN_HOME_FOLDERS: [&str; 3] = [".Trash", ".config", ".local"];

/// Whether `target` lies below a tool's scratch folder: one of
/// [`TOOL_SCRATCH_FOLDERS`] directly inside a hidden folder directly in home
/// (`~/.sdkman/tmp/sdkman-*`, `~/.gradle/temp/x`). Only what lies below the
/// scratch folder counts: the folder itself and the tool folder holding it
/// stay guarded, since nothing says the tool recreates them. Not a tool's
/// scratch folder: one in a visible folder (`~/Documents/tmp`, `~/tmp`), one
/// deeper in the tool folder (`~/.foo/bar/tmp`), one in a
/// [`SHARED_HIDDEN_HOME_FOLDERS`] entry, one in a tool folder that holds
/// credentials or key material (`~/.ssh`, `~/.gnupg`, `~/.aws`,
/// `~/.password-store`, wallets, as
/// `sensitivity::tree_holds_credentials` lists them), or one whose tool
/// folder is a pattern, which may select any of those.
fn lies_in_tool_scratch(target: &str, home: &str, platform: Platform) -> bool {
    let Ok(home_path) = AbsolutePath::new(platform, home) else {
        return false;
    };
    let base = comparison_key(home, platform);
    let path = comparison_key(target, platform);
    let Some(rest) = path
        .strip_prefix(&*base)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    let mut components = rest.split('/');
    let (Some(tool), Some(scratch), Some(entry)) =
        (components.next(), components.next(), components.next())
    else {
        return false;
    };
    tool.starts_with('.')
        && !matches!(tool, "." | "..")
        && !tool.contains(['*', '?', '[', '{', '('])
        && !SHARED_HIDDEN_HOME_FOLDERS
            .iter()
            .any(|folder| fold_path_spelling(folder, platform) == tool)
        && TOOL_SCRATCH_FOLDERS
            .iter()
            .any(|folder| fold_path_spelling(folder, platform) == scratch)
        && !matches!(entry, "" | "." | "..")
        && components.all(|component| component != "..")
        && !tree_holds_credentials(
            &join_lexical_path(home, tool, platform),
            &home_path,
            platform,
        )
}

/// The profile temporary directory, matched below any Windows folder.
const WINDOWS_PROFILE_TEMP: [&str; 3] = ["appdata", "local", "temp"];

/// Whether `target` lies below a temporary or cache root: a Unix temporary
/// root, a Windows drive's `Windows\Temp`, a profile's `AppData\Local\Temp`,
/// a cache under `home`, an app's cache folder (which may be deleted whole),
/// a tool's scratch folder in home, a system package cache, or the observed
/// temporary directory (`$TMPDIR`, or `%TEMP%` on Windows). A target is compared by its
/// canonical path, so `observed_roots` adds the other spellings the host
/// observed: the temporary directory as the environment spells it, and the
/// canonical path of it and of each [`named_temporary_roots`] entry, which a
/// link above the root makes differ from its name. A root itself and every
/// ancestor of one are not below it, so deleting `/tmp`, `/var/cache/apt` or
/// `~/.cargo` is not cleanup; a cache its tool recreates whole is the
/// exception, so `~/.gradle/caches` itself is cleanup. Roots
/// nest, as `$TMPDIR` does below `/tmp` or macOS's `/private/var/folders`, so
/// a path that holds any other listed root is never below another one.
pub fn lies_under_temporary_root(
    target: &str,
    home: &str,
    observed_roots: &[&str],
    platform: Platform,
) -> bool {
    !holds_root(target, home, observed_roots, platform, true)
        && (listed_roots(home, observed_roots, platform)
            .any(|root| lexically_contains(&root, target, platform))
            || lies_in_app_cache(target, home, platform)
            || lies_in_tool_scratch(target, home, platform)
            || windows_components(target, |components| {
                components.starts_with(&["windows", "temp"])
                    || components
                        .windows(WINDOWS_PROFILE_TEMP.len())
                        .any(|window| window == WINDOWS_PROFILE_TEMP)
            }))
}

/// Whether `path` is a temporary or cache root or an ancestor of one, as
/// [`lies_under_temporary_root`] lists them.
pub fn holds_temporary_root(
    path: &str,
    home: &str,
    observed_roots: &[&str],
    platform: Platform,
) -> bool {
    holds_root(path, home, observed_roots, platform, false)
}

/// [`holds_temporary_root`], where `cache_itself` leaves out a cache that
/// may be deleted whole when the path names it itself.
fn holds_root(
    path: &str,
    home: &str,
    observed_roots: &[&str],
    platform: Platform,
    cache_itself: bool,
) -> bool {
    let tool_cache = cache_itself
        && cache_paths(home, platform, true).any(|cache| same_path(&cache, path, platform));
    listed_roots(home, observed_roots, platform).any(|root| {
        lexically_contains(path, &root, platform)
            && !(tool_cache && same_path(&root, path, platform))
    }) || windows_components(path, |components| {
        ["windows", "temp"].starts_with(components)
            || (1..=WINDOWS_PROFILE_TEMP.len())
                .any(|count| components.ends_with(&WINDOWS_PROFILE_TEMP[..count]))
    })
}

/// Whether a recursive delete of the expanded `pattern` can select a
/// temporary or cache root, or a folder above one, as
/// [`lies_under_temporary_root`] lists them: the pattern matches the root or
/// one of its ancestors component by component, so `/tmp/*` selects a
/// `$TMPDIR` at `/tmp/session/T` through `session`. Where that reading is not
/// exact (`**`, braces, extglobs, Windows), every root that starts with the
/// pattern's literal prefix counts.
pub fn pattern_reaches_temporary_root(
    pattern: &str,
    home: &str,
    observed_roots: &[&str],
    platform: Platform,
) -> bool {
    let bound = fold_path_spelling(crate::action::pattern_bound(pattern), platform);
    listed_roots(home, observed_roots, platform).any(|root| {
        pattern_reaches(pattern, &root, false, platform)
            .unwrap_or_else(|| fold_path_spelling(&root, platform).starts_with(&bound))
    })
}

/// The temporary and cache roots that are named paths: the Unix temporary
/// roots, home's caches and the system package caches.
pub fn named_temporary_roots(home: &str, platform: Platform) -> impl Iterator<Item = String> + '_ {
    UNIX_TEMPORARY_ROOTS
        .iter()
        .map(|root| (*root).to_owned())
        .chain(cache_paths(home, platform, false))
}

/// The cache folders as paths, or with `whole` only those that may be
/// deleted themselves. macOS links /var into /private, so there a system
/// cache has both spellings.
fn cache_paths(home: &str, platform: Platform, whole: bool) -> impl Iterator<Item = String> + '_ {
    let private = (platform == Platform::Macos).then_some("/private");
    HOME_CACHES
        .iter()
        .filter(move |cache| !whole || cache.whole)
        .map(move |cache| join_lexical_path(home, cache.path, platform))
        .chain(
            SYSTEM_CACHES
                .iter()
                .filter(move |cache| !whole || cache.whole)
                .flat_map(move |cache| {
                    std::iter::once(cache.path.to_owned())
                        .chain(private.map(|private| format!("{private}{}", cache.path)))
                }),
        )
}

/// The roots that are paths: the named roots and each observed spelling. An
/// observed spelling that is home or holds it names no disposable tree and
/// is left out.
fn listed_roots<'a>(
    home: &'a str,
    observed_roots: &'a [&'a str],
    platform: Platform,
) -> impl Iterator<Item = String> + 'a {
    named_temporary_roots(home, platform).chain(
        observed_roots
            .iter()
            .filter(move |directory| {
                AbsolutePath::new(platform, **directory).is_ok()
                    && !lexically_contains(directory, home, platform)
            })
            .map(|directory| (*directory).to_owned()),
    )
}

/// Applies `test` to the folded components below a Windows drive root; false
/// for any other path. The Windows roots are read in the Windows spelling on
/// every host.
fn windows_components(path: &str, test: impl FnOnce(&[&str]) -> bool) -> bool {
    let path = fold_path_spelling(path, Platform::Windows);
    let bytes = path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'/' {
        return false;
    }
    let components = path[3..]
        .split('/')
        .filter(|component| !component.is_empty())
        .collect::<Vec<_>>();
    test(&components)
}
