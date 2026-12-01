use serde_json::{Value, json};

use super::{WORK, bash, entry, file, session, state};

#[test]
fn find_requires_an_executable_identity_to_establish_rejection() {
    for (platform, program, option, path, rejects) in [
        ("macos", "find", "-printf '%p'", None, false),
        ("macos", "find", "-printf '%p'", Some("/usr/bin:/bin"), true),
        (
            "macos",
            "find",
            "-printf '%p'",
            Some("/unobserved:/usr/bin"),
            false,
        ),
        ("macos", "/usr/bin/find", "-printf '%p'", None, true),
        (
            "macos",
            "PATH=/usr/bin:/bin find",
            "-printf '%p'",
            None,
            true,
        ),
        ("macos", "/usr/bin/find", "-print", None, false),
        ("linux", "find", "-printf '%p'", None, false),
    ] {
        let mut supplied = state(vec![entry("out", "directory"), file("out/local.tmp", "x")]);
        supplied["platform"] = json!(platform);
        supplied["paths"].as_array_mut().unwrap().push(json!({
            "requested": "/usr/bin/find", "resolved": "/usr/bin/find", "realpath": "/usr/bin/find",
            "kind": "file", "exists": true, "executable": true,
        }));
        supplied["env"]["SHELL"] = json!("/bin/zsh");
        match path {
            Some(path) => supplied["env"]["PATH"] = json!(path),
            None => {
                supplied["env"].as_object_mut().unwrap().remove("PATH");
            }
        }
        let command = format!("{program} out -name '*.tmp' {option} -delete");
        let mut replay_input: Value = serde_json::from_str(&session(
            json!("factory-defaults"),
            vec![bash("find", &command, supplied)],
        ))
        .unwrap();
        replay_input["context"]["platform"] = json!(platform);
        let printed = crate::session_replay::replay(&replay_input.to_string()).unwrap();
        let export: Value = serde_json::from_str(&printed).unwrap();
        let effects = export["events"][0]["facts"]["plan"]["effects"]
            .as_array()
            .unwrap();
        let rejection = effects.iter().find(|effect| {
            effect["condition"].is_null() && effect["attributes"]["find_arguments"] == "rejected"
        });
        assert_eq!(
            rejection.is_some(),
            rejects,
            "{platform}: {command} with {path:?}"
        );
        if let Some(rejection) = rejection {
            assert_eq!(rejection["operation"], "process.exec");
            assert_eq!(rejection["resource"]["identity"]["path"], "/usr/bin/find");
        }
        assert!(
            effects
                .iter()
                .any(|effect| effect["operation"] == "filesystem.delete"),
            "{platform}: {command} with {path:?}"
        );
    }
    for (platform, root) in [("macos", "/private/etc"), ("linux", "/etc")] {
        for (path, conditional) in [
            (None, true),
            (Some(None), true),
            (Some(Some("/unobserved:/usr/bin")), true),
            (Some(Some("/usr/bin")), false),
        ] {
            let filename = format!("{root}/passwd");
            let mut supplied = state(vec![]);
            supplied["platform"] = json!(platform);
            supplied["paths"].as_array_mut().unwrap().extend([
                json!({"requested": root, "resolved": root, "realpath": root, "kind": "directory", "exists": true}),
                json!({"requested": filename, "resolved": filename, "realpath": filename, "kind": "file", "exists": true}),
                json!({"requested": "/usr/bin/find", "resolved": "/usr/bin/find", "realpath": "/usr/bin/find", "kind": "file", "exists": true, "executable": true}),
            ]);
            if let Some(path) = path {
                supplied["env"]["PATH"] = json!(path);
            } else {
                supplied["env"].as_object_mut().unwrap().remove("PATH");
            }
            let command = format!("find {root} -name passwd -mtime bad -delete");
            let command = match path {
                Some(Some(path)) => format!("PATH={path} {command}"),
                _ => command,
            };
            let mut input: Value = serde_json::from_str(&session(
                json!("factory-defaults"),
                vec![bash("find", &command, supplied)],
            ))
            .unwrap();
            input["context"]["platform"] = json!(platform);
            let output: Value =
                serde_json::from_str(&crate::session_replay::replay(&input.to_string()).unwrap())
                    .unwrap();
            let facts = &output["events"][0]["facts"];
            let effects = facts["plan"]["effects"].as_array().unwrap();
            let rejection = effects
                .iter()
                .find(|effect| effect["attributes"]["find_arguments"] == "rejected")
                .unwrap();
            assert_eq!(rejection["operation"], "process.exec");
            assert_eq!(
                rejection["condition"].is_object(),
                conditional,
                "{platform} {path:?}"
            );
            assert!(!effects.iter().any(|effect| {
                effect["operation"] == "environment.read"
                    && effect["resource"]["identity"]["name"] == "PATH"
            }));
            assert!(
                effects
                    .iter()
                    .any(|effect| effect["operation"] == "filesystem.delete"),
                "{platform} {path:?}"
            );
            assert_eq!(facts["decision"]["verdict"], "block", "{platform} {path:?}");
        }
    }
}

#[test]
fn find_rejection_preserves_ambient_path_decisions() {
    for (command, script, selected_script) in [
        (
            "/usr/bin/true; find /tmp -printf x",
            "#!/bin/bash\n/bin/rm /private/etc/passwd\n",
            true,
        ),
        (
            "find /private/etc -name passwd -mtime bad -delete",
            "#!/bin/bash\nprintf '%s\\n' benign\n",
            false,
        ),
    ] {
        let mut local = file("find", script);
        local["executable"] = json!(true);
        let mut supplied = state(vec![local]);
        supplied["platform"] = json!("macos");
        supplied["env"]["PATH"] = json!(format!("{WORK}:/usr/bin"));
        supplied["env"]["SHELL"] = json!("/bin/bash");
        supplied["paths"].as_array_mut().unwrap().extend([
            json!({"requested": "/usr/bin/find", "resolved": "/usr/bin/find", "realpath": "/usr/bin/find", "kind": "file", "exists": true, "executable": true}),
            json!({"requested": "/bin/bash", "resolved": "/bin/bash", "realpath": "/bin/bash", "kind": "file", "exists": true, "executable": true}),
            json!({"requested": "/private/etc", "resolved": "/private/etc", "realpath": "/private/etc", "kind": "directory", "exists": true}),
            json!({"requested": "/private/etc/passwd", "resolved": "/private/etc/passwd", "realpath": "/private/etc/passwd", "kind": "file", "exists": true}),
        ]);
        let mut input: Value = serde_json::from_str(&session(
            json!("factory-defaults"),
            vec![bash("find", command, supplied)],
        ))
        .unwrap();
        input["context"]["platform"] = json!("macos");
        let output: Value =
            serde_json::from_str(&crate::session_replay::replay(&input.to_string()).unwrap())
                .unwrap();
        let facts = &output["events"][0]["facts"];
        let effects = facts["plan"]["effects"].as_array().unwrap();
        assert_eq!(facts["decision"]["verdict"], "block", "{command}");
        assert!(effects.iter().any(|effect| {
            effect["operation"] == "filesystem.delete"
                && effect["resource"]["identity"]["path"] == "/private/etc/passwd"
        }));
        assert_eq!(
            effects.iter().any(|effect| {
                effect["operation"] == "process.exec"
                    && effect["resource"]["identity"]["path"] == format!("{WORK}/find")
            }),
            selected_script,
            "{command}"
        );
        assert_eq!(
            effects.iter().any(|effect| {
                effect["condition"].is_object()
                    && effect["attributes"]["find_arguments"] == "rejected"
            }),
            !selected_script,
            "{command}"
        );
    }
}
