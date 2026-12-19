//! Session memory links an extraction to a fetched archive however the
//! extraction names or receives it: through a pipe from the stage that reads
//! the archive, or by a glob that a fetched file or pattern may match.

use serde_json::{Value, json};

use super::{bash, entry, file, ran, replay, state};

fn fetched_earlier_on() -> Value {
    json!({"rules": {"untrusted-code/remote-script-run-fetched-earlier": "on"}})
}

/// The session rule that decided the last call of a three-call session:
/// fetch, extract into `out`, run `out/usr/bin/tool`.
fn last_call_rule(fetch: &str, fetched: Vec<Value>, extract: &str) -> Value {
    let unpacked = || {
        let mut paths = fetched.clone();
        paths.extend([
            entry("out", "directory"),
            file("out/usr/bin/tool", "#!/bin/sh\necho tool\n"),
        ]);
        paths
    };
    let events = replay(
        fetched_earlier_on(),
        vec![
            bash("fetch", fetch, state(vec![entry("out", "missing")])),
            ran("fetch", state(fetched.clone())),
            bash("extract", extract, state(fetched.clone())),
            ran("extract", state(unpacked())),
            bash("run", "./out/usr/bin/tool", state(unpacked())),
        ],
    );
    events[4]["facts"]["session_rule"].clone()
}

#[test]
fn a_piped_extraction_takes_its_archive_from_the_stage_that_reads_it() {
    for (archive, extract) in [
        ("pkg.deb", "dpkg-deb --fsys-tarfile pkg.deb | tar -x -C out"),
        ("pkg.deb", "ar p pkg.deb data.tar | tar -x -C out"),
        ("pkg.tar.gz", "gunzip -c pkg.tar.gz | tar -x -C out"),
    ] {
        let rule = last_call_rule(
            &format!("curl -fsSL -o {archive} https://example.invalid/{archive}"),
            vec![file(archive, "stand-in archive\n")],
            extract,
        );
        assert_eq!(rule, "fetched-code-run", "{extract}");
    }
}

#[test]
fn a_glob_extraction_source_links_to_the_files_a_download_may_have_stored() {
    // The download's file name is a pattern (`apt-get download`) or a path
    // (`curl -O`); the extraction names its archive by a glob.
    for (fetch, fetched, extract, rule) in [
        (
            "apt-get download tool",
            "tool_1.0_amd64.deb",
            "dpkg-deb -x tool_*.deb out",
            json!("fetched-code-run"),
        ),
        (
            "curl -fsSL -O https://example.invalid/tool-1.0.zip",
            "tool-1.0.zip",
            "unzip tool*.zip -d out",
            json!("fetched-code-run"),
        ),
        (
            "apt-get download tool",
            "tool_1.0_amd64.deb",
            "dpkg-deb -x other_*.deb out",
            Value::Null,
        ),
    ] {
        assert_eq!(
            last_call_rule(fetch, vec![file(fetched, "stand-in archive\n")], extract),
            rule,
            "{fetch}; {extract}"
        );
    }
}

#[test]
fn a_file_copied_in_the_patterned_download_call_stays_fetched() {
    let fetched = vec![
        file("tool_1.0_amd64.deb", "stand-in archive\n"),
        file("copy.deb", "stand-in archive\n"),
    ];
    assert_eq!(
        last_call_rule(
            "apt-get download tool && cp tool_1.0_amd64.deb copy.deb",
            fetched,
            "dpkg-deb -x copy.deb out",
        ),
        "fetched-code-run"
    );
}
