use serde_json::json;

use super::super::tests::{WORK, entry, replay, state};
use super::SuppliedWorld;
use crate::session_memory::world::World;

/// A new file's recorded identity through its parent's links is the
/// one the call writes, and an identity the file leaves out is listed
/// as unobserved.
#[test]
fn a_missing_paths_identity_is_the_recorded_one_or_unobserved() {
    let write = |path: &str, followed: Option<&str>| {
        let mut missing = entry(path, "missing");
        match followed {
            Some(followed) => missing["followed"] = json!(format!("{WORK}/{followed}")),
            None => {
                missing.as_object_mut().unwrap().remove("followed");
            }
        }
        let call = json!({
            "type": "tool_call", "id": "write", "tool": "Write",
            "input": {"file_path": format!("{WORK}/{path}"), "content": "hello\n"},
            "state": state(vec![missing, entry("real", "directory")]),
        });
        replay(json!("factory-defaults"), vec![call]).remove(0)["facts"].clone()
    };
    let through_link = write("alias/hello.txt", Some("real/hello.txt"));
    assert_eq!(
        through_link["call_facts"]["write_effects"][0][1],
        format!("{WORK}/real/hello.txt")
    );
    let unrecorded = write("hello.txt", None);
    assert!(
        unrecorded["unobserved"]
            .as_array()
            .unwrap()
            .contains(&json!({
                "question": "followed", "subject": format!("{WORK}/hello.txt"), "by": "decision"
            })),
        "{}",
        unrecorded["unobserved"]
    );
    let recorded = write("hello.txt", Some("hello.txt"));
    assert!(
        !recorded["unobserved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["question"] == "followed"),
        "{}",
        recorded["unobserved"]
    );

    // If only an ancestor was declared, the tentative identity still uses
    // the fixture's Linux separators, including when replayed on Windows.
    let mut alias = entry("alias", "directory");
    alias["realpath"] = json!(format!("{WORK}/real"));
    let fixture = serde_json::from_value(state(vec![alias])).unwrap();
    let world = SuppliedWorld {
        state: Some(&fixture),
        log: &Default::default(),
    };
    assert_eq!(
        world.canonical(&format!("{WORK}/alias/hello.txt")),
        format!("{WORK}/real/hello.txt")
    );
}
