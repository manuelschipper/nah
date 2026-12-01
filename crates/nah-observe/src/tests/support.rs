use nah_proto::ctx::{AbsolutePath, SchemaVersion};
use nah_proto::observation::{
    Observation, ObservationQuery, ObservationRequest, ObservationValue, SymlinkTraversal,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
#[path = "../../../test-support/executable.rs"]
mod executable;
#[cfg(unix)]
pub(crate) use executable::write_test_executable;

/// The path as Nah's observer reports a host path, which reduces the `\\?\`
/// form `fs::canonicalize` returns on Windows to the drive path it names.
pub(super) fn absolute(path: &Path) -> AbsolutePath {
    crate::io_paths::absolute_from_path(path).expect("absolute test path")
}

pub(super) fn canonical(path: &Path) -> String {
    crate::io_paths::canonical_absolute(path)
        .expect("canonical test path")
        .as_str()
        .to_owned()
}

pub(super) fn request(cwd: &Path, paths: &[(&str, &str)]) -> ObservationRequest {
    let mut queries = vec![
        ObservationQuery::Cwd {
            key: "cwd".into(),
            requested: absolute(cwd),
        },
        ObservationQuery::Roots {
            key: "roots".into(),
            cwd_key: "cwd".into(),
        },
    ];
    queries.extend(paths.iter().map(|(key, requested)| ObservationQuery::Path {
        key: (*key).into(),
        requested: (*requested).into(),
        cwd_key: "cwd".into(),
        inspect_descendants: false,
        symlink_traversal: SymlinkTraversal::None,
        skip_ignored: false,
    }));
    ObservationRequest::new(SchemaVersion::V1, "request", queries).expect("request")
}

pub(crate) fn git_config_home() -> PathBuf {
    std::thread_local! {
        static HOME: tempfile::TempDir = tempfile::tempdir().expect("test Git config home");
    }
    HOME.with(|home| home.path().to_owned())
}

pub(crate) fn isolate_git(command: &mut Command) {
    command
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("XDG_CONFIG_HOME", git_config_home())
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_SYSTEM");
}

pub(super) fn git_command() -> Command {
    let mut command = Command::new("git");
    isolate_git(&mut command);
    command.args([
        "-c",
        "user.name=Nah Test",
        "-c",
        "user.email=nah@example.invalid",
    ]);
    command
}

pub(super) fn init_repo(path: &Path) {
    fs::create_dir_all(path).expect("repo directory");
    run(git_command().args(["init", "-q"]).current_dir(path));
    fs::write(path.join("tracked"), "one\n").expect("tracked file");
    run(git_command().args(["add", "tracked"]).current_dir(path));
    run(git_command()
        .args(["commit", "-qm", "initial"])
        .current_dir(path));
}

pub(super) fn run(command: &mut Command) {
    let output = command.output().expect("run command");
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

pub(super) fn value<'a>(observation: &'a Observation, key: &str) -> &'a ObservationValue {
    observation
        .facts()
        .iter()
        .find(|fact| fact.query().key() == key)
        .expect("fact")
        .value()
}
