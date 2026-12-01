use serde_json::{Value, json};

use super::super::tests::{WORK, bash, file, ran, replay, state};

#[test]
fn python_data_dumps_record_values_and_a_later_lookup_uses_the_rewrite() {
    let json_read = "os.unlink(json.load(open('run.json'))['out'])";
    let yaml_read = "os.unlink(yaml.safe_load(open('run.yaml'))['out'])";
    let python = |code| format!("python3 -c \"{code}\"");
    let old = || file("run.json", r#"{"out":"./old","keep":[2.75,-2,true]}"#);
    let mut yaml_state = state(vec![file("run.yaml", "out: ./old\n")]);
    yaml_state["paths"][0]["descendants"] = json!([format!("{WORK}/run.yaml")]);
    let cases = [
        (
            python(format!(
                "import os,json; c=json.load(open('run.json')); c['out']='./new'; json.dump(c,open('run.json','w')); {json_read}"
            )),
            state(vec![old()]),
            Some(("json", json!({"out":"./new","keep":[2.75,-2,true]}))),
            Some("./new"),
        ),
        (
            python(format!(
                "import os,json\ndata={{'out':'./new','keep':[-1,+2,-2.75]}}\nwith open('run.json','w') as f:\n json.dump(data,f)\n{json_read}"
            )),
            state(vec![old()]),
            Some(("json", json!({"out":"./new","keep":[-1,2,-2.75]}))),
            Some("./new"),
        ),
        (
            python(format!(
                "import os,json\ndata={{'out':'./new'}}\nwith open('run.json','w') as data:\n json.dump(data,data)\n{json_read}"
            )),
            state(vec![old()]),
            None,
            None,
        ),
        (
            python(format!(
                "import os,json; c=json.load(open('run.json')); c['out']='./new'; json.dump(c,open('run.json','w')); {json_read}"
            )),
            state(vec![file(
                "run.json",
                r#"{"out":"./old","large":18446744073709551616}"#,
            )]),
            None,
            None,
        ),
        (
            python(format!(
                "import os,json; json.dump(c,open('run.json','w')); {json_read}"
            )),
            state(vec![old()]),
            None,
            None,
        ),
        (
            python(format!(
                "import os,yaml; yaml.dump({{'out':'./new'}},open('run.yaml','w')); {yaml_read}"
            )),
            yaml_state.clone(),
            Some(("yaml", json!({"out":"./new"}))),
            Some("./new"),
        ),
        (
            python(format!("import os,json; {json_read}")),
            state(vec![old()]),
            None,
            Some("./old"),
        ),
        (
            python(format!("import os,yaml; {yaml_read}")),
            yaml_state.clone(),
            None,
            Some("./old"),
        ),
        (
            python(format!("import os,yaml; {yaml_read}")),
            state(vec![file("run.yaml", "out: ./old\n")]),
            None,
            None,
        ),
        (
            python(format!("import os,yaml; {yaml_read}")),
            {
                yaml_state["paths"][0]["descendants_incomplete"] = json!(true);
                yaml_state
            },
            None,
            None,
        ),
    ];
    for (command, supplied, expected, selected) in cases {
        let events = replay(
            json!("factory-defaults"),
            vec![bash("dump", &command, supplied)],
        );
        let effects = events[0]["facts"]["plan"]["effects"].as_array().unwrap();
        let dump = effects
            .iter()
            .find(|effect| effect["attributes"].get("written_data_document").is_some());
        if let Some((format, document)) = expected {
            let write = dump.unwrap_or_else(|| panic!("{command}: {effects:?}"));
            assert_eq!(write["operation"], "filesystem.write");
            assert_eq!(write["attributes"]["python_dump_format"], format);
            assert_eq!(
                serde_json::from_str::<Value>(
                    write["attributes"]["written_data_document"]
                        .as_str()
                        .unwrap()
                )
                .unwrap(),
                document
            );
        } else {
            assert!(dump.is_none(), "{command}");
        }
        let delete = effects
            .iter()
            .find(|effect| effect["operation"] == "filesystem.delete")
            .unwrap();
        let target = selected.map(|path| format!("{WORK}/{}", path.trim_start_matches("./")));
        assert_eq!(
            delete["resource"]["identity"]["path"].as_str(),
            target.as_deref(),
            "{command}"
        );
    }

    let events = replay(json!("factory-defaults"), vec![
        bash("dump",
            &python("import json; c=json.load(open('run.json')); c['out']='./new'; json.dump(c,open('run.json','w'))".into()),
            state(vec![old()])),
        ran("dump", state(vec![file("run.json", r#"{"keep":[2.75,-2,true],"out":"./new"}"#)])),
        bash("read", &python(format!("import os,json; {json_read}")), state(vec![])),
    ]);
    let effects = events[2]["facts"]["plan"]["effects"].as_array().unwrap();
    assert!(
        effects.iter().any(|effect| {
            effect["operation"] == "filesystem.delete"
                && effect["resource"]["identity"]["path"] == format!("{WORK}/new")
        }),
        "{effects:?}"
    );
}
