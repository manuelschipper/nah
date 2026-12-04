use nah_cli::{decide_replay, supplied_state::ObservationFixture};
use nah_policy::EnforcementMode;
use nah_proto::ctx::{AbsolutePath, Ctx, GuardSettings, Platform, SchemaVersion};
use nah_proto::decision::Verdict;
use nah_proto::tool::ToolCallInput;
use serde_json::json;

#[test]
fn machine_wide_folder_loss_blocks_whole_selections_and_delegates_child_deletes() {
    let cases: &[(Platform, &str, &str, &[&str])] = &[
        (
            Platform::Macos,
            "/Users/test",
            "/workspace/project",
            &[
                "/Applications",
                "/System/Volumes",
                "/System/Volumes/Data",
                "/System/Volumes/Data/Applications",
                "/System/Volumes/Data/Library",
                "/System/Volumes/Data/Users",
                "/System/Volumes/Data/Users/Shared",
                "/System/Volumes/Data/opt",
                "/System/Volumes/Data/opt/homebrew",
                "/System/Volumes/Data/opt/homebrew/Cellar",
                "/System/Volumes/Data/private/etc",
                "/System/Volumes/Data/private/tmp",
                "/System/Volumes/Data/private/var",
                "/System/Volumes/Data/private/var/db",
                "/System/Volumes/Data/private/var/lib",
                "/System/Volumes/Data/private/var/log",
                "/System/Volumes/Data/private/var/spool",
                "/System/Volumes/Data/usr/local",
                "/System/Volumes/Data/usr/local/Cellar",
                "/System/Volumes/Preboot",
                "/System/Volumes/Recovery",
                "/Users",
                "/Users/Shared",
                "/Volumes",
                "/Volumes/Archive",
                "/opt/homebrew",
                "/opt/homebrew/Cellar",
                "/private/var/db",
                "/private/var/log",
                "/private/var/spool",
                "/usr/local/Cellar",
                "/var/db",
            ],
        ),
        (
            Platform::Linux,
            "/home/test",
            "/workspace/project",
            &[
                "/home",
                "/libx32",
                "/media",
                "/mnt",
                "/mnt/Archive",
                "/nix",
                "/run/media",
                "/snap",
                "/usr/lib",
                "/usr/lib32",
                "/usr/lib64",
                "/usr/libx32",
                "/usr/libexec",
                "/usr/local",
                "/usr/share",
                "/var/log",
                "/var/spool",
            ],
        ),
        (
            Platform::Windows,
            "C:/Users/test",
            "C:/workspace/project",
            &[
                "C:/Program Files/Common Files",
                "C:/Program Files (x86)/Common Files",
                "C:/Program Files/WindowsApps",
                "C:/System Volume Information",
                "C:/Users",
                "C:/Users/Default",
                "C:/Users/Public",
                "C:/Users/Other/AppData",
            ],
        ),
    ];

    for &(platform, home, cwd, folders) in cases {
        let ctx = Ctx::new(
            platform,
            AbsolutePath::new(platform, home).unwrap(),
            GuardSettings::default(),
        )
        .unwrap();
        for &folder in folders {
            let child = format!("{folder}/old-build");
            let file = if matches!(folder, "/Volumes" | "/mnt") {
                // A plain file alongside the disks is not a mounted directory.
                child.clone()
            } else {
                format!("{child}/artifact")
            };
            let dir = |path: &str| {
                json!({
                    "kind": "directory", "exists": true,
                    "requested": path, "resolved": path, "realpath": path
                })
            };
            let mut root = dir(folder);
            root["descendants"] = json!([file]);
            let mut paths = vec![dir(cwd), dir(&format!("{cwd}/source")), root];
            if file != child {
                paths.push(dir(&child));
            }
            paths.push(json!({
                "kind": "file", "exists": true,
                "requested": file, "resolved": file, "realpath": file
            }));
            let state: ObservationFixture = serde_json::from_value(json!({
                "platform": platform, "cwd": cwd, "env": { "HOME": home },
                "roots": [{ "kind": "project", "path": cwd }], "paths": paths
            }))
            .unwrap();
            // Relative operands keep Windows Bash globs and rsync destinations
            // local to the fixture's drive.
            let local_folder = folder
                .strip_prefix("C:/")
                .map_or_else(|| folder.to_owned(), |path| format!("../../{path}"));
            let bash_path = |path: &str| {
                path.replace(' ', "\\ ")
                    .replace('(', "\\(")
                    .replace(')', "\\)")
            };
            let local_folder = bash_path(&local_folder);
            let shell_folder = bash_path(folder);
            let shell_child = bash_path(&child);
            let wildcard_delete = if platform == Platform::Windows {
                format!(r#"pwsh -Command "Remove-Item -Recurse -Path '{folder}/*'""#)
            } else {
                format!("rm -rf {folder}/*")
            };
            let expire_logs = (folder == "/var/log").then(|| {
                (
                    format!("find {folder} -mtime +30 -type f -print0 | xargs -0 rm -f"),
                    false,
                )
            });
            let file_replaced_by_directory = matches!(folder, "/Volumes" | "/mnt").then(|| {
                (
                    format!("rm -f {child}; mkdir -p {child}; mv {child} old"),
                    true,
                )
            });
            assert_machine_wide_folder_decisions(
                &ctx,
                &state,
                [
                    (format!("rm -rf {shell_folder}"), true),
                    (wildcard_delete, true),
                    (format!("rm -rf {local_folder}/*/"), true),
                    (format!("rm -rf {local_folder}/{{*,.*}}"), true),
                    (format!("rm -rf {shell_folder}/"), true),
                    (format!("find {shell_folder} -delete"), true),
                    (format!("rsync -a --delete source/ {local_folder}/"), true),
                    (format!("mv {shell_folder} old"), true),
                    (format!("rm -rf {shell_child}"), false),
                    (format!("mv {shell_child} old"), false),
                    (
                        format!("rm -rf {local_folder}/old*"),
                        matches!(folder, "/Volumes" | "/mnt"),
                    ),
                ]
                .into_iter()
                .chain(expire_logs)
                .chain(file_replaced_by_directory),
            );
        }
    }
}

#[test]
fn mount_root_projects_keep_child_changes_in_the_project() {
    for (platform, home, root) in [
        (Platform::Linux, "/home/test", "/mnt"),
        (Platform::Macos, "/Users/test", "/Volumes"),
    ] {
        let ctx = Ctx::new(
            platform,
            AbsolutePath::new(platform, home).unwrap(),
            GuardSettings::default(),
        )
        .unwrap();
        let dirs = [
            root.to_owned(),
            format!("{root}/_build"),
            format!("{root}/data"),
            format!("{root}/data/tmp"),
        ];
        let paths = dirs
            .iter()
            .map(|path| {
                json!({
                    "kind": "directory", "exists": true,
                    "requested": path, "resolved": path, "realpath": path
                })
            })
            .chain([json!({
                "kind": "file", "exists": true,
                "requested": format!("{root}/results.json"),
                "resolved": format!("{root}/results.json"),
                "realpath": format!("{root}/results.json")
            })])
            .collect::<Vec<_>>();
        let state: ObservationFixture = serde_json::from_value(json!({
            "platform": platform, "cwd": root, "env": { "HOME": home },
            "roots": [{ "kind": "project", "path": root }], "paths": paths
        }))
        .unwrap();
        assert_machine_wide_folder_decisions(
            &ctx,
            &state,
            [
                ("rm -rf _build".to_owned(), false),
                (format!("rm -rf {root}/_build"), false),
                ("mv _build old-build".to_owned(), false),
                ("mv results.json results-old.json".to_owned(), false),
                ("rm -rf _build data/tmp && mkdir _build".to_owned(), false),
                (format!("rm -rf {root}"), true),
                ("rm -rf *".to_owned(), true),
            ],
        );
    }
}

fn assert_machine_wide_folder_decisions(
    ctx: &Ctx,
    state: &ObservationFixture,
    cases: impl IntoIterator<Item = (String, bool)>,
) {
    let sources = state.sources(ctx.home()).unwrap();
    for (command, block) in cases {
        let input = ToolCallInput::new(
            SchemaVersion::V1,
            "Bash",
            json!({ "command": command }),
            &state.cwd,
            None,
        )
        .unwrap();
        let decision = decide_replay(
            &input,
            ctx,
            EnforcementMode::Normal,
            &sources,
            state.observations(),
            |request| state.observation(request),
        );
        let core = decision.core();
        assert_eq!(
            core.verdict(),
            if block {
                Verdict::Block
            } else {
                Verdict::Delegate
            },
            "{:?} {command}: {core:?}",
            ctx.platform()
        );
        assert_eq!(
            core.policy_attributions()
                .iter()
                .any(|guard| guard.name() == "machine/system-files-modify"),
            block,
            "{:?} {command}: {core:?}",
            ctx.platform()
        );
    }
}
