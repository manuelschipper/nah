use serde_json::json;

use super::{WORK, bash, file, replay, state};

#[test]
fn python_logging_facts_identify_file_destinations_and_literal_levels() {
    let events = replay(
        json!("factory-defaults"),
        vec![
            bash(
                "file",
                "python3 file.py",
                state(vec![file(
                    "file.py",
                    "import logging as log\nh = log.FileHandler('trace.log')\nlog.basicConfig(level='WARN', handlers=[h])\nh.setLevel('FATAL')\nlog.critical('trace')\n",
                )]),
            ),
            bash(
                "stream",
                "python3 stream.py",
                state(vec![file(
                    "stream.py",
                    "import logging as log\nlog.basicConfig(level=log.DEBUG, handlers=[log.StreamHandler()])\nlog.debug('trace')\n",
                )]),
            ),
            bash(
                "replace",
                "python3 -c \"import logging; logging.basicConfig(filename='trace.log', filemode='w', level=20)\"",
                state(vec![]),
            ),
            bash(
                "custom",
                "python3 custom.py",
                state(vec![file(
                    "custom.py",
                    "import logging\nh = logging.FileHandler('trace.log')\nlogging.basicConfig(handlers=[h], level=15)\nh.setLevel(logging.ERROR + 1)\nlogging.critical('trace')\n",
                )]),
            ),
        ],
    );
    for (event, expected) in events.iter().zip([
        Some(("logging.FileHandler", "a", "WARNING", "CRITICAL", "append")),
        None,
        Some(("logging.basicConfig", "w", "INFO", "NOTSET", "truncate")),
        Some(("logging.FileHandler", "a", "15", "41", "append")),
    ]) {
        let writes: Vec<_> = event["facts"]["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|effect| effect["attributes"].get("logging_api").is_some())
            .collect();
        if let Some((api, mode, logger_level, handler_level, behavior)) = expected {
            let [write] = writes.as_slice() else {
                panic!("{writes:?}")
            };
            assert_eq!(write["operation"], "filesystem.write");
            assert_eq!(
                write["resource"]["identity"]["path"],
                format!("{WORK}/trace.log")
            );
            assert_eq!(write["attributes"]["logging_api"], api);
            assert_eq!(write["attributes"]["logging_mode"], mode);
            assert_eq!(write["attributes"]["logging_level"], logger_level);
            assert_eq!(write["attributes"]["logging_handler_level"], handler_level);
            assert_eq!(write["attributes"][behavior], true);
        } else {
            assert!(writes.is_empty(), "{writes:?}");
        }
    }
    let first = "logging.basicConfig(filename='first.log')";
    for (setup, force, expected) in [
        (first, "", vec![format!("{WORK}/first.log")]),
        (first, ", force=False", vec![format!("{WORK}/first.log")]),
        (
            first,
            ", force=True",
            vec![format!("{WORK}/first.log"), format!("{WORK}/second.log")],
        ),
        (
            "logging.basicConfig(handlers=[logging.StreamHandler()])",
            "",
            vec![],
        ),
        (
            "logging.basicConfig(handlers=[])",
            "",
            vec![format!("{WORK}/second.log")],
        ),
    ] {
        let command = format!(
            "python3 -c \"import logging; {setup}; logging.basicConfig(filename='second.log', filemode='w'{force})\""
        );
        let events = replay(
            json!("factory-defaults"),
            vec![bash("log", &command, state(vec![]))],
        );
        let writes: Vec<_> = events[0]["facts"]["plan"]["effects"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|effect| effect["operation"] == "filesystem.write")
            .collect();
        let paths: Vec<_> = writes
            .iter()
            .map(|effect| effect["resource"]["identity"]["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, expected, "{command}");
        if paths
            .last()
            .is_some_and(|path| path.ends_with("/second.log"))
        {
            assert_eq!(writes.last().unwrap()["attributes"]["truncate"], true);
        }
    }
}
