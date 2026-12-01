use super::support::{canonical, init_repo, request, value};
use crate::fulfill_observation_request;
#[cfg(windows)]
use nah_proto::ctx::{AbsolutePath, Platform};
use nah_proto::observation::ObservationFailure;
use nah_proto::observation::{ObservationValue, Observed, PathKind};
use std::fs;
use std::path::Path;

#[cfg(target_os = "macos")]
#[test]
fn directory_case_observation_agrees_with_name_lookup() {
    let temp = tempfile::tempdir().expect("tempdir");
    fs::write(temp.path().join("note"), "example").expect("write note");
    let observation = fulfill_observation_request(&request(temp.path(), &[("folder", ".")]))
        .expect("observation");
    let ObservationValue::Path {
        observed: Observed::Ok { value: folder },
    } = value(&observation, "folder")
    else {
        panic!("expected directory fact");
    };
    assert_eq!(
        folder.folds_case() == Some(true),
        temp.path().join("NOTE").try_exists().expect("look up note")
    );
}

#[test]
fn multiply_linked_files_keep_entry_identity_and_kind() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    fs::hard_link(repo.join("tracked"), repo.join("alias")).expect("hardlink");

    #[cfg(unix)]
    std::os::unix::fs::symlink(repo.join("alias"), repo.join("linked-alias"))
        .expect("symlink to hardlink");

    let requested: &[(&str, PathKind, Option<PathKind>)] = if cfg!(unix) {
        &[
            ("alias", PathKind::File, None),
            ("linked-alias", PathKind::Symlink, Some(PathKind::File)),
        ]
    } else {
        &[("alias", PathKind::File, None)]
    };
    for (requested, kind, target_kind) in requested {
        let observation = fulfill_observation_request(&request(&repo, &[("path", requested)]))
            .expect("observation");
        let ObservationValue::Path {
            observed: Observed::Ok { value: path },
        } = value(&observation, "path")
        else {
            panic!("expected path fact");
        };
        assert_eq!(
            path.resolved().as_str(),
            Path::new(&canonical(&repo))
                .join(requested)
                .to_str()
                .unwrap()
        );
        assert_eq!(path.kind(), *kind);
        assert_eq!(path.realpath(), None);
        assert_eq!(path.target_kind(), *target_kind);
    }
}

#[test]
fn an_unobservable_path_does_not_discard_other_path_facts() {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);

    let observation = fulfill_observation_request(&request(
        &repo,
        &[("tracked", "tracked"), ("control", "line\n")],
    ))
    .expect("observation");
    assert!(matches!(
        value(&observation, "tracked"),
        ObservationValue::Path {
            observed: Observed::Ok { .. }
        }
    ));
    assert_eq!(
        value(&observation, "control"),
        &ObservationValue::Path {
            observed: Observed::Error {
                error: ObservationFailure::Unavailable,
            },
        }
    );
}

#[cfg(unix)]
#[test]
fn an_absent_leaf_under_a_dataless_directory_is_unavailable() {
    let temp = tempfile::tempdir().expect("tempdir");
    let tree = temp.path().canonicalize().expect("scratch path");
    let cloud = tree.join("cloud");
    fs::create_dir(&cloud).expect("create directory");
    crate::io_paths::simulated::make_dataless(&cloud);

    let observation = fulfill_observation_request(&request(&tree, &[("leaf", "cloud/leaf")]))
        .expect("observation");
    assert!(matches!(
        value(&observation, "leaf"),
        ObservationValue::Path {
            observed: Observed::Error {
                error: ObservationFailure::Unavailable
            },
        }
    ));
}

#[cfg(unix)]
#[test]
fn missing_path_realpath_resolves_existing_symlink_parent_and_kind_uses_lstat() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    let outside = temp.path().join("outside");
    init_repo(&repo);
    fs::create_dir(&outside).expect("outside");
    let canonical_repo = repo.canonicalize().expect("canonical repo");
    let canonical_outside = outside.canonicalize().expect("canonical outside");
    symlink(&outside, repo.join("link")).expect("parent symlink");
    symlink(repo.join("tracked"), repo.join("final-link")).expect("final symlink");
    symlink(outside.join("new-target"), repo.join("dangling-link"))
        .expect("dangling final symlink");
    symlink(outside.join("missing-dir"), repo.join("dangling-parent"))
        .expect("dangling absolute parent symlink");
    symlink(
        "../outside/missing-relative",
        repo.join("relative-dangling-parent"),
    )
    .expect("dangling relative parent symlink");

    let observation = fulfill_observation_request(&request(
        &repo,
        &[
            ("missing", "link/new/file"),
            ("symlink", "final-link"),
            ("dangling", "dangling-link"),
            ("dangling-child", "dangling-parent/file"),
            ("relative-dangling-child", "relative-dangling-parent/file"),
        ],
    ))
    .expect("observation");

    let ObservationValue::Path {
        observed: Observed::Ok { value: missing },
    } = value(&observation, "missing")
    else {
        panic!("expected path");
    };
    assert_eq!(missing.kind(), PathKind::Missing);
    assert_eq!(
        missing.resolved().as_str(),
        canonical_outside.join("new/file").to_str().unwrap()
    );
    assert_eq!(
        missing.realpath().unwrap().as_str(),
        canonical_outside.join("new/file").to_str().unwrap()
    );

    let ObservationValue::Path {
        observed: Observed::Ok { value: link },
    } = value(&observation, "symlink")
    else {
        panic!("expected symlink path");
    };
    assert_eq!(link.kind(), PathKind::Symlink);
    assert_eq!(
        link.realpath().unwrap().as_str(),
        canonical_repo.join("tracked").to_str().unwrap()
    );

    let ObservationValue::Path {
        observed: Observed::Ok { value: dangling },
    } = value(&observation, "dangling")
    else {
        panic!("expected dangling symlink path");
    };
    assert_eq!(dangling.kind(), PathKind::Symlink);
    assert_eq!(dangling.target_kind(), Some(PathKind::Missing));
    assert_eq!(
        dangling.realpath().unwrap().as_str(),
        canonical_outside.join("new-target").to_str().unwrap()
    );

    for (key, target) in [
        ("dangling-child", canonical_outside.join("missing-dir/file")),
        (
            "relative-dangling-child",
            canonical_outside.join("missing-relative/file"),
        ),
    ] {
        let ObservationValue::Path {
            observed: Observed::Ok { value: child },
        } = value(&observation, key)
        else {
            panic!("expected dangling parent child path");
        };
        assert_eq!(child.kind(), PathKind::Missing);
        assert_eq!(child.resolved().as_str(), target.to_str().unwrap());
        assert_eq!(child.realpath().unwrap().as_str(), target.to_str().unwrap());
    }
}

#[cfg(unix)]
#[test]
fn symlink_to_fifo_records_the_followed_target_kind() {
    use std::os::unix::fs::{FileTypeExt, symlink};

    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    init_repo(&repo);
    let fifo = repo.join("relay");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    assert!(status.success());
    assert!(fs::metadata(&fifo).unwrap().file_type().is_fifo());
    symlink("relay", repo.join("link")).expect("fifo symlink");

    let observation =
        fulfill_observation_request(&request(&repo, &[("fifo", "relay"), ("link", "link")]))
            .expect("observation");
    let ObservationValue::Path {
        observed: Observed::Ok { value: fifo },
    } = value(&observation, "fifo")
    else {
        panic!("expected fifo path");
    };
    assert_eq!(fifo.kind(), PathKind::Fifo);
    assert_eq!(fifo.target_kind(), None);

    let ObservationValue::Path {
        observed: Observed::Ok { value: link },
    } = value(&observation, "link")
    else {
        panic!("expected symlink path");
    };
    assert_eq!(link.kind(), PathKind::Symlink);
    assert_eq!(link.target_kind(), Some(PathKind::Fifo));
}

// A command search runs only a file this user may execute: an execute bit
// granted to the group or to others alone does not make the owner's file
// runnable, and a shell's search passes over it.
#[cfg(unix)]
#[test]
fn only_a_file_this_user_may_execute_is_executable() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("tempdir");
    for (mode, executable) in [
        (0o755, true),
        (0o744, true),
        (0o654, false),
        (0o645, false),
        (0o644, false),
    ] {
        let path = temp.path().join(format!("program-{mode:o}"));
        fs::write(&path, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        // The superuser may execute any file with some execute bit.
        let expected = executable || (unsafe { libc::geteuid() } == 0 && mode & 0o111 != 0);
        assert_eq!(
            crate::observe_executable(path.to_str().unwrap()),
            Some(expected),
            "{mode:o}"
        );
    }
    assert_eq!(
        crate::observe_executable(temp.path().to_str().unwrap()),
        Some(false)
    );
}

#[cfg(windows)]
#[test]
fn junction_ancestors_are_unavailable() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().join("root");
    let target = temporary.path().join("target");
    let junction = root.join("junction");
    fs::create_dir(&root).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(target.join("protected-state"), "state").unwrap();
    assert!(
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .status()
            .unwrap()
            .success()
    );

    let cwd = AbsolutePath::new(Platform::Windows, root.to_str().unwrap()).unwrap();
    assert!(matches!(
        crate::path_facts::observe_path(&cwd, r"junction\protected-state"),
        Observed::Error {
            error: ObservationFailure::Unavailable,
        }
    ));
}
