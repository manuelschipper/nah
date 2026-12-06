//! Classifies selections of home and its standard personal folders.

use super::lexical_path::{
    PathIdentity, join_lexical_path, lexically_contains, same_path, slash_path_spelling,
};
use super::pattern;
use crate::ctx::Platform;

/// Reports whether a requested word reaches the HOME root itself.
pub fn selects_home(
    requested: &str,
    home: &str,
    identity: impl Into<PathIdentity>,
    pattern: bool,
) -> bool {
    let identity = identity.into();
    // A Windows glob arrives spelled with forward slashes while the home root
    // keeps its backslashes, so normalize both to one separator before
    // comparing; otherwise `C:/Users/test/*` never matches home `C:\Users\test`.
    let (requested, home, separator) = (
        slash_path_spelling(requested, identity.platform()),
        slash_path_spelling(home, identity.platform()),
        '/',
    );
    if lexically_contains(&requested, &home, identity) {
        return true;
    }
    if !pattern {
        return false;
    }
    // Below home's own entries, a pattern's last component selects only
    // entries whose name it matches (`~/**/.cache`), so it reaches home only
    // where home's name matches.
    if let Some((directory, name)) = requested.rsplit_once(separator)
        && !same_path(directory, &home, identity)
        && !matches!(name, "" | "." | ".." | "**")
        && !name.contains('{')
        && pattern::protected_glob_match(
            name,
            home.rsplit(separator).next().unwrap_or(&home),
            identity,
            false,
        ) == Ok(false)
    {
        return false;
    }
    // An expanded pattern reaches whatever its literal prefix leaves open. That
    // is home itself when the prefix stops short of home, and every entry of
    // home when the pattern names home's own children (`~/*`, `~/.*`).
    let bound = crate::action::pattern_bound(&requested);
    if identity.strip_prefix(&home, bound).is_some() {
        return true;
    }
    // A home child that names a literal (`~/*.log`) selects only the entries
    // it matches.
    bound
        .rsplit_once(separator)
        .is_some_and(|(directory, name)| {
            same_path(directory, &home, identity) && matches!(name, "" | ".")
        })
        && requested
            .rsplit_once(separator)
            .is_none_or(|(directory, name)| {
                !same_path(directory, &home, identity) || pattern::selects_every_entry(name)
            })
}

const ALL_PLATFORMS: &[Platform] = &[Platform::Macos, Platform::Linux, Platform::Windows];

/// Protected personal folder names, tagged with the platforms on which they
/// are conventionally present. Protection itself uses the union on every
/// platform. Routine folders such as Downloads are not protected.
const HOME_FOLDERS: &[(&str, &[Platform])] = &[
    ("Desktop", ALL_PLATFORMS),
    ("Documents", ALL_PLATFORMS),
    ("Movies", &[Platform::Macos]),
    ("Music", ALL_PLATFORMS),
    ("Pictures", ALL_PLATFORMS),
    ("Videos", &[Platform::Linux, Platform::Windows]),
];

/// Conventional home folder names for a stand-in home on this platform,
/// including routine folders not covered by personal-folder protection.
pub fn conventional_home_folders(platform: Platform) -> impl Iterator<Item = &'static str> {
    let routine: &[&str] = match platform {
        Platform::Macos => &["Library", "Public"],
        Platform::Linux => &["Public", "Templates"],
        Platform::Windows => &[
            "AppData",
            "Contacts",
            "Favorites",
            "Links",
            "Saved Games",
            "Searches",
        ],
    };
    HOME_FOLDERS
        .iter()
        .filter_map(move |(name, platforms)| platforms.contains(&platform).then_some(*name))
        .chain(std::iter::once("Downloads"))
        .chain(routine.iter().copied())
}

/// Reports whether a requested word reaches a standard personal folder itself,
/// or every entry of one, by the rules [`selects_home`] applies to home. A
/// pattern that names only entries below a folder reaches it only through a
/// link, so it is left to [`home_folders_reached_through_links`].
pub fn selects_home_folder(
    requested: &str,
    home: &str,
    identity: impl Into<PathIdentity>,
    pattern: bool,
) -> bool {
    let identity = identity.into();
    HOME_FOLDERS.iter().any(|(folder, _)| {
        let folder = join_lexical_path(home, folder, identity.platform());
        selects_home(requested, &folder, identity, pattern)
            && !selects_named_descendants(requested, &folder, identity, pattern)
    })
}

/// The standard personal folders that a pattern reaches by the rules of
/// [`selects_home`] while, as spelled, it selects only entries below them that
/// its last component names: `~/Documents/*/Documents` and
/// `~/Documents/**/Documents` select Documents folders inside `~/Documents`,
/// and `~/D*/Documents` those inside `~/Desktop` and `~/Documents`.
/// Such a pattern still reaches the folder through a directory link below its
/// bound that leads back to the folder or above it (`~/Documents/jump -> ..`
/// makes `~/Documents/jump/Documents` the folder itself), which only an
/// observed listing can rule out.
pub fn home_folders_reached_through_links(
    requested: &str,
    home: &str,
    identity: impl Into<PathIdentity>,
) -> Vec<String> {
    let identity = identity.into();
    HOME_FOLDERS
        .iter()
        .map(|(folder, _)| join_lexical_path(home, folder, identity.platform()))
        .filter(|folder| {
            selects_home(requested, folder, identity, true)
                && selects_named_descendants(requested, folder, identity, true)
        })
        .collect()
}

/// Whether a pattern, read without links, selects only entries below `folder`
/// that its last component names: never the folder, a folder above it, or
/// every entry of a directory (`~/Documents/*/*` stays a whole selection).
fn selects_named_descendants(
    requested: &str,
    folder: &str,
    identity: PathIdentity,
    pattern: bool,
) -> bool {
    if !pattern {
        return false;
    }
    let requested = slash_path_spelling(requested, identity.platform());
    let requested = requested.trim_end_matches('/');
    // Every spelling a brace reading gives the pattern must name only
    // descendants; one past the bound may spell anything.
    let Some(readings) = pattern::brace_readings(requested, 256) else {
        return false;
    };
    // The folder and each folder above it, up to the root.
    let folder = slash_path_spelling(folder, identity.platform());
    let folder = folder.trim_end_matches('/');
    let enclosing = std::iter::once(folder)
        .chain(
            folder
                .match_indices('/')
                .map(|(index, _)| if index == 0 { "/" } else { &folder[..index] }),
        )
        .collect::<Vec<_>>();
    let depth = |path: &str| {
        path.split('/')
            .filter(|component| !component.is_empty())
            .count()
    };
    let deeper = |reading: &str| {
        !reading.split('/').any(|component| component == "**") && depth(reading) > depth(folder)
    };
    readings.iter().all(|reading| {
        let components = reading.split('/').collect::<Vec<_>>();
        let name = components.last().copied().unwrap_or_default();
        // A component is read as the shell expands it: one whose parentheses
        // form an extglob group is read by its alternatives; any other is
        // literal text, as a brace left in a reading is, and
        // `selects_every_entry` would read either as a group.
        let extglob = components
            .iter()
            .map(|component| pattern::extglob_component_may_be_dots(component))
            .collect::<Vec<_>>();
        let extglob_reading = extglob.iter().any(Option::is_some);
        // An escaped dot is still a dot, so `\.\.` climbs as `..` does.
        !components
            .iter()
            .any(|component| matches!(component.replace('\\', "").as_str(), "." | ".."))
            && !matches!(name, "" | "**")
            && !extglob.contains(&Some(true))
            // A group in the last component may take every entry (`!(x)`).
            && extglob.last().is_some_and(Option::is_none)
            && !pattern::selects_every_entry(&name.replace(['{', '}', '(', ')'], "-"))
            && enclosing.iter().all(|enclosing| {
                pattern::protected_glob_match(reading, enclosing, identity, false) == Ok(false)
                    // A repetition's miss is not certain, but a pattern with
                    // more components than the folder and no `**` cannot
                    // match the folder or a folder above it.
                    && (!extglob_reading
                        || deeper(reading)
                        || pattern::extglob_selects(reading, enclosing, identity.platform()) == Some(false))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctx::Platform;

    #[test]
    fn patterns_select_home_only_where_they_can_reach_it() {
        for (requested, pattern, expected) in [
            ("/home/test", false, true),
            ("/home", false, true),
            ("/home/test/*", true, true),
            ("/home/test/.*", true, true),
            ("/home/test/{*,.*}", true, true),
            ("/home/test/{,.ssh}", true, true),
            ("/home/test/?*", true, true),
            // A home child that names a literal selects only matching entries.
            ("/home/test/*.log", true, false),
            ("/home/test/.*.swp", true, false),
            ("/home/tes?", true, true),
            ("/home/*", true, true),
            // `.*` cannot expand to `test`, and a named prefix under home picks
            // entries rather than home itself.
            ("/home/.*", true, false),
            ("/home/test/.na?", true, false),
            ("/home/test/**/.cache", true, false),
            ("/home/test/*/**/.gnup[g]", true, false),
            ("/home/**/test", true, true),
            ("/home/**/t*", true, true),
            ("/workspace/project/*", true, false),
            // Quoted patterns name one file and keep the literal rules.
            ("/home/test/*", false, false),
        ] {
            assert_eq!(
                selects_home(requested, "/home/test", Platform::Linux, pattern),
                expected,
                "{requested}"
            );
        }
        assert!(selects_home(
            r"C:\Users\Test\*",
            r"C:\Users\Test",
            Platform::Windows,
            true
        ));
        // The engine spells a glob with forward slashes; the home root keeps
        // its backslashes. Both must still resolve to the same home.
        assert!(selects_home(
            "C:/Users/test/*",
            r"C:\Users\test",
            Platform::Windows,
            true
        ));
    }

    #[test]
    fn home_folders_are_selected_only_whole_and_directly_under_home() {
        for (requested, pattern, expected) in [
            ("/home/test/D*", true, true),
            ("/home/test/D*/*", true, true),
            // Only the folder directly under home, and a glob reaches it only
            // where it can expand to the folder's name or every entry in it.
            ("/home/test/work/Documents", false, false),
            ("/home/test/Documents/*.pdf", true, false),
            ("/home/test/.*", true, false),
            // A pattern that names entries below the folder reaches it only
            // through a link; one that can expand to the folder, a folder
            // above it, or every entry of a directory reaches it whole.
            ("/home/test/Documents/*/Documents", true, false),
            ("/home/test/D*/Documents", true, false),
            ("/home/test/Documents/**/Documents", true, false),
            ("/home/test/**/Documents", true, true),
            ("/home/test/*/../Documents", true, true),
            ("/home/test/Documents/*/*", true, true),
            ("/home/test/Documents/*/{a,b}", true, false),
            ("/home/test/Documents/*/{*,.*}", true, true),
            // Braces are read every way a producer may read them: as written,
            // as Bash expands them, and as alternation.
            ("/home/test/Documents/*/Documents{archive}", true, false),
            (
                "/home/test/Documents/*/Documents{archive..old}",
                true,
                false,
            ),
            ("/home/test/Documents/*/Documents{{archive}}", true, false),
            ("/home/test/Documents/*/Documents{archive", true, false),
            ("/home/test/Documents/*/Documents[{]archive", true, false),
            // A literal parenthesis is a character; an extglob group is read
            // by its alternatives.
            ("/home/test/Documents/proj(1)/*/Documents", true, false),
            ("/home/test/Documents/*(1)/Documents", true, false),
            // Parentheses that form no closed extglob group are text.
            ("/home/test/Documents/*(1/Documents", true, false),
            ("/home/test/Documents/*((1))/Documents", true, false),
            ("/home/test/Documents/x)(/*/Documents", true, false),
            ("/home/test/Documents/*/\\.\\./Documents", true, true),
            ("/home/test/Documents/@(a|b)/Documents", true, false),
            ("/home/test/Documents/.@(|.)/Documents", true, true),
            ("/home/test/Documents/*/{a..c}", true, false),
            ("/home/test/{Documents}", true, true),
            ("/home/test/Document{r..t}", true, true),
            ("/home/test/Documents/*/{*}", true, true),
            ("/home/test/Documents/*/{..}", true, true),
        ] {
            assert_eq!(
                selects_home_folder(requested, "/home/test", Platform::Linux, pattern),
                expected,
                "{requested}"
            );
        }
        for (requested, expected) in [
            ("/home/test/Documents/*/Documents", true),
            ("/home/test/D*/Documents", true),
            ("/home/test/Documents/**/Documents", true),
            ("/home/test/Documents/*/Documents{archive}", true),
            ("/home/test/**/Documents", false),
            ("/home/test/Documents/*", false),
            ("/home/test/Documents/*.pdf", false),
        ] {
            assert_eq!(
                home_folders_reached_through_links(requested, "/home/test", Platform::Linux)
                    == ["/home/test/Documents"],
                expected,
                "{requested}"
            );
        }
    }
}
