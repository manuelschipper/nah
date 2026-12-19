use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::effinterp_proto::{ListedEntry, ObservationRefusal, PathKind};
use std::fs;

use crate::observe_listing;

/// A copy lands exactly what the listing names, so a link beneath the
/// directory is one entry, never what it leads to, and an empty directory is
/// an entry too. A file is not a directory to list.
#[test]
fn a_listing_names_every_entry_and_does_not_follow_links_beneath() {
    let temp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    fs::create_dir_all(root.join("outside")).unwrap();
    fs::write(root.join("outside/secret"), "secret").unwrap();
    fs::create_dir_all(root.join("src/nested")).unwrap();
    fs::create_dir(root.join("src/empty")).unwrap();
    fs::write(root.join("src/nested/a.txt"), "a").unwrap();
    std::os::unix::fs::symlink(root.join("outside"), root.join("src/link")).unwrap();
    std::os::unix::fs::symlink(root.join("src"), root.join("alias")).unwrap();
    let cwd = AbsolutePath::new(Platform::Linux, root.to_str().unwrap()).unwrap();

    let listing = observe_listing(&cwd, "alias", None, &Default::default()).unwrap();
    assert_eq!(listing.directory, root.join("src").to_str().unwrap());
    let entry = |path: &str, kind| ListedEntry {
        path: path.into(),
        kind,
    };
    assert_eq!(
        listing.entries,
        [
            entry("empty", PathKind::Directory),
            entry("link", PathKind::Symlink),
            entry("nested", PathKind::Directory),
            entry("nested/a.txt", PathKind::File),
        ]
    );
    assert_eq!(
        observe_listing(&cwd, "src/nested/a.txt", None, &Default::default()),
        Err(ObservationRefusal::Unsupported)
    );
    assert_eq!(
        observe_listing(&cwd, "missing", None, &Default::default()),
        Err(ObservationRefusal::Unsupported)
    );
    // A tree past the depth limit is refused, never cut short, unless the
    // listing asks for less depth than that.
    let deep = root.join("deep").join(["d"; 65].join("/"));
    fs::create_dir_all(&deep).unwrap();
    assert_eq!(
        observe_listing(&cwd, "deep", None, &Default::default()),
        Err(ObservationRefusal::Limit {
            limit: "max_listing_depth".into()
        })
    );
    assert_eq!(
        observe_listing(&cwd, "deep", Some(1), &Default::default())
            .unwrap()
            .entries,
        [entry("d", PathKind::Directory)]
    );
}

/// Another process may remove an entry between the walk's read of its
/// directory and the walk's next look, as a concurrent `nah test` removes its
/// scratch folder from a shared temporary directory. Such an entry is absent,
/// never a refusal of the listing: a file gone before its type is read, and a
/// directory gone before it is read, with nothing below it listed. Whichever
/// of `a` and `b` the walk reads first removes the other once it has been
/// listed and examined, so one directory of the two always vanishes on the
/// way, in either read order.
#[test]
fn a_listing_leaves_out_entries_removed_while_it_walks() {
    use crate::directory_entries::removals::remove_after_read;

    let temp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(temp.path()).unwrap();
    for directory in ["a", "b"] {
        fs::create_dir(root.join(directory)).unwrap();
        fs::write(root.join(directory).join("f.swp"), "swap").unwrap();
    }
    fs::write(root.join("lock"), "").unwrap();
    remove_after_read(&root, &root.join("lock"));
    remove_after_read(&root.join("a"), &root.join("b"));
    remove_after_read(&root.join("b"), &root.join("a"));
    let cwd = AbsolutePath::new(Platform::Linux, root.to_str().unwrap()).unwrap();

    let listing = observe_listing(&cwd, ".", None, &Default::default()).unwrap();
    assert_ne!(
        root.join("a").exists(),
        root.join("b").exists(),
        "one of the two directories vanished"
    );
    let kept = if root.join("a").exists() { "a" } else { "b" };
    assert_eq!(
        listing.entries,
        [
            ListedEntry {
                path: kept.into(),
                kind: PathKind::Directory,
            },
            ListedEntry {
                path: format!("{kept}/f.swp"),
                kind: PathKind::File,
            },
        ]
    );
}
