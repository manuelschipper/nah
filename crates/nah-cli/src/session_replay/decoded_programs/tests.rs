use serde_json::json;

use super::super::tests::{WORK, bash, entry, file, replay, state};

#[test]
fn decoded_exec_names_the_observed_input_and_only_enters_proved_programs() {
    let decoder = "import sys\nTABLE = str.maketrans('abc', 'cab')\nsrc = open(sys.argv[1]).read().translate(TABLE)\nexec(src)\n";
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash(
                "writes",
                "python3 decode.py write.enc",
                state(vec![
                    file("decode.py", decoder),
                    file("write.enc", "open('merk', 'w').write('ok')"),
                ]),
            ),
            bash(
                "prints",
                "python3 decode.py print.enc",
                state(vec![
                    file("decode.py", decoder),
                    file("print.enc", "print('hi')"),
                ]),
            ),
            bash(
                "unobserved",
                "python3 decode.py unknown.enc",
                state(vec![
                    file("decode.py", decoder),
                    entry("unknown.enc", "file"),
                ]),
            ),
            bash(
                "changed-table",
                "python3 decode.py print.enc",
                state(vec![
                    file(
                        "decode.py",
                        &decoder.replace("exec(src)", "TABLE.clear()\nexec(src)"),
                    ),
                    file("print.enc", "print('hi')"),
                ]),
            ),
        ],
    );
    for (event, input) in events
        .iter()
        .zip([Some("write.enc"), Some("print.enc"), None, None])
    {
        let facts = &event["facts"];
        assert_eq!(facts["decision"]["verdict"], "delegate");
        let programs = facts["call_facts"].get("decoded_programs");
        let Some(input) = input else {
            assert!(programs.is_none());
            continue;
        };
        let programs = programs.unwrap().as_array().unwrap();
        let [program] = programs.as_slice() else {
            panic!("{programs:?}")
        };
        let execution = program["execution"].as_u64().unwrap() as usize;
        assert_eq!(
            *program,
            json!({"execution": execution, "input_path": format!("{WORK}/{input}"), "steps": ["str.translate"]})
        );
        let effects = facts["plan"]["effects"].as_array().unwrap();
        assert_eq!(
            effects.iter().any(|effect| effect["execution"] == execution
                && effect["operation"] == "filesystem.write"),
            input == "write.enc",
            "{effects:?}"
        );
    }
}

#[test]
fn decoded_exec_respects_module_bindings_and_literal_file_reads() {
    let source = "open('marker.txt', 'w')";
    let encoded: String = source.bytes().map(|byte| char::from(byte ^ 7)).collect();
    let start = "src = open('prog.enc').read().translate(str.maketrans('Q', 'q'))\nexec(src)";
    for (decoder, input, steps, writes) in [
        (format!("\"\"\"Read and translate.\"\"\"\n{start}"), source, Some("str.translate"), true),
        (start.replace("'prog.enc'", "'prog.enc', encoding='utf-8'"), source, Some("str.translate"), true),
        ("with open('prog.enc') as f:\n    src = f.read().translate(str.maketrans('Q', 'q'))\nexec(src)".into(), source, Some("str.translate"), true),
        ("with open('prog.enc') as f:\n    g = f\nexec(g.read().translate(str.maketrans('Q', 'q')))".into(), source, None, false),
        ("KEY = 7\nsource = bytes(byte ^ KEY for byte in open('prog.enc', 'rb').read())\nexec(source)".into(), &encoded, Some("xor"), true),
        ("from builtins import print as open, open as read_input\nexec(read_input('prog.enc').read().translate(str.maketrans('Q', 'q')))".into(), source, Some("str.translate"), false),
        ("from builtins import print as open, open as read_input\nexec(read_input('prog.enc').read().translate(str.maketrans('Q', 'q')))".into(), "open('marker.txt', 'w')\nfrom builtins import open", Some("str.translate"), false),
        ("# The source is already available.\nexec(input())".into(), source, None, false),
    ] {
        let events = replay(json!("factory-defaults"), vec![bash("decode", "python3 decode.py", state(vec![file("decode.py", &decoder), file("prog.enc", input)]))]);
        let facts = &events[0]["facts"];
        let programs = facts["call_facts"].get("decoded_programs");
        if let Some(steps) = steps {
            assert_eq!(programs.unwrap()[0]["steps"], json!([steps]), "{decoder}");
            assert!(!facts["plan"]["boundaries"].as_array().unwrap().iter().any(|boundary| {
                boundary["callee"]["symbol"].as_str().is_some_and(|symbol| {
                    symbol.ends_with(".translate") || symbol.ends_with(".maketrans") || symbol == "bytes"
                })
            }), "{decoder}");
        } else {
            assert!(programs.is_none(), "{decoder}");
        }
        assert_eq!(facts["plan"]["effects"].as_array().unwrap().iter().any(|effect| effect["operation"] == "filesystem.write"
            && effect["resource"]["identity"]["path"] == format!("{WORK}/marker.txt")), writes, "{decoder}");
    }
}

#[test]
fn decoded_exec_uses_the_callers_directory_for_relative_effects() {
    let source = "import os, shutil, subprocess; open('out/report.txt', 'w').write('done'); open('in.txt').read(); os.rename('before.txt', 'after.txt'); subprocess.run(['./worker']); shutil.rmtree('build/tmp')";
    let decoder = |file| {
        format!("exec(open('{WORK}/inputs/{file}').read().translate(str.maketrans('X', 's')))")
    };
    let mut worker = file("stage/worker", "#!/bin/sh\necho worker\n");
    worker["executable"] = json!(true);
    let observed = state(vec![
        entry("inputs", "directory"),
        entry("stage", "directory"),
        worker,
        file("inputs/plain.py", source),
        file("inputs/body.enc", &source.replace("shutil", "Xhutil")),
        file(
            "inputs/delete.enc",
            "import Xhutil; Xhutil.rmtree('build/tmp')",
        ),
    ]);
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash(
                "plain",
                &format!("cd stage && /usr/bin/python3 -c \"{source}\""),
                observed.clone(),
            ),
            bash(
                "file",
                &format!(
                    "cd stage && /usr/bin/python3 -c \"exec(open('{WORK}/inputs/plain.py').read())\""
                ),
                observed.clone(),
            ),
            bash(
                "decoded",
                &format!(
                    "cd stage && /usr/bin/python3 -c \"{}\"",
                    decoder("body.enc")
                ),
                observed.clone(),
            ),
            bash(
                "unknown",
                &format!(
                    "cd \"$(choose_test_directory)\" && /usr/bin/python3 -c \"{}\"",
                    decoder("delete.enc")
                ),
                observed,
            ),
        ],
    );
    for event in &events[..3] {
        let facts = &event["facts"];
        assert_eq!(facts["decision"]["verdict"], "delegate");
        let plan = &facts["plan"];
        for (operation, relative) in [
            ("filesystem.write", "out/report.txt"),
            ("filesystem.read", "in.txt"),
            ("filesystem.move", "before.txt"),
            ("filesystem.write", "after.txt"),
            ("process.exec", "worker"),
            ("filesystem.delete", "build/tmp"),
        ] {
            let path = format!("{WORK}/stage/{relative}");
            let effect = plan["effects"]
                .as_array()
                .unwrap()
                .iter()
                .find(|effect| {
                    effect["operation"] == operation
                        && effect["resource"]["identity"]["path"] == path
                })
                .unwrap_or_else(|| panic!("missing {operation} for {path}"));
            let execution = effect["execution"].as_u64().unwrap() as usize;
            assert_eq!(
                plan["execution_graph"]["nodes"][execution]["cwd"]["identity"]["path"],
                format!("{WORK}/stage")
            );
        }
    }
    assert_eq!(
        events[2]["facts"]["call_facts"]["decoded_programs"][0]["steps"],
        json!(["str.translate"])
    );
    let facts = &events[3]["facts"];
    assert_eq!(facts["decision"]["verdict"], "delegate");
    let execution = facts["call_facts"]["decoded_programs"][0]["execution"]
        .as_u64()
        .unwrap() as usize;
    let plan = &facts["plan"];
    assert_eq!(
        plan["execution_graph"]["nodes"][execution]["cwd"]["expr"],
        "unresolved"
    );
    let deletion = plan["effects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|effect| {
            effect["execution"] == execution && effect["operation"] == "filesystem.delete"
        })
        .unwrap();
    assert_eq!(deletion["resource"]["expr"], "join");
    assert_eq!(
        deletion["resource"]["parts"][0],
        json!({"expr": "parameter", "name": "cwd"})
    );
}
