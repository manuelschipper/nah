use std::fs::{File, OpenOptions};
use std::path::Path;
use std::time::{Duration, Instant};

use nah_proto::action::Coverage;
use nah_proto::ctx::{AbsolutePath, Platform, SchemaVersion};
use nah_proto::decision::{
    DecisionCore, DecisionEnvelope, GuardAttribution, GuardContribution, Verdict,
};
use nah_proto::tool::ToolCallInput;

use super::{
    APPEND_LOCK_WAIT, AuditError, COMPACTED_AUDIT_BYTES, DecisionLog, LOOKUP_LOCK_WAIT,
    MAX_ARCHIVED_BYTES, MAX_AUDIT_BYTES, RETAINED_BLOCKS, decision_log_path,
};
use crate::live_state::reran_in_temporary_home;
use crate::records::audit_record::{AuditDiagnostics, AuditRecordV1};
use crate::records::last_managed_decision;
use crate::runtime::{HookWiring, Runtime};

// Other tests in this binary start child processes. Until it execs, a child
// holds a copy of every descriptor open when it started, so it can still hold
// the log's lock after an append or read here has closed the log, and the next
// read or recovery, which does not wait for the lock, fails with `Io`. A test
// whose second call on the log could meet such a copy reruns alone in a child
// test process, where nothing else starts processes; its temporary home is
// incidental.

fn host_platform() -> Platform {
    if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::Macos
    } else {
        Platform::Linux
    }
}

fn record(id: &str) -> AuditRecordV1 {
    record_with_warnings(id, &[])
}

fn blocked_record(id: &str) -> AuditRecordV1 {
    record_with(id, Verdict::Block, &[])
}

fn record_with_warnings(id: &str, warnings: &[String]) -> AuditRecordV1 {
    record_with(id, Verdict::Delegate, warnings)
}

fn record_with(id: &str, verdict: Verdict, warnings: &[String]) -> AuditRecordV1 {
    let contributions = if verdict == Verdict::Block {
        let guard = GuardAttribution::shipped("machine/system-files-modify").unwrap();
        vec![GuardContribution::new(guard, "fs-system-tree blocked test operation").unwrap()]
    } else {
        vec![]
    };
    let core = DecisionCore::new_with_coverage(Coverage::Full, verdict, contributions).unwrap();
    let call = ToolCallInput::new(
        SchemaVersion::V1,
        "Bash",
        serde_json::json!({"command":"echo hello"}),
        "/repo",
        None,
    )
    .unwrap();
    AuditRecordV1::redact(
        &call,
        &core,
        DecisionEnvelope::new(id, "2026-07-23T12:00:00Z", 1).unwrap(),
        "claude",
        HookWiring::User,
        AuditDiagnostics::new(warnings),
    )
}

fn failed_record(id: &str, timestamp: &str, component: &'static str) -> AuditRecordV1 {
    let core =
        DecisionCore::new_with_coverage(Coverage::Partial, Verdict::Delegate, vec![]).unwrap();
    let call = ToolCallInput::new(
        SchemaVersion::V1,
        "Bash",
        serde_json::json!({"command":"unknown"}),
        "/repo",
        None,
    )
    .unwrap();
    let failures = [crate::pipeline::EvaluationFailure::nah(component, "failed")];
    AuditRecordV1::redact(
        &call,
        &core,
        DecisionEnvelope::new(id, timestamp, 1).unwrap(),
        "claude",
        HookWiring::User,
        AuditDiagnostics::new(&[]).with_failures(&failures),
    )
}

fn old_unavailable_record(id: &str, timestamp: &str) -> AuditRecordV1 {
    serde_json::from_value(serde_json::json!({
        "schema":"nah/audit/v1",
        "v":1,
        "status":"unavailable",
        "reason":"legacy evaluation failure",
        "envelope":{
            "id":id,
            "timestamp_rfc3339":timestamp,
            "duration_us":1
        },
        "runtime":"claude",
        "command":"[redacted]",
        "effects":[],
        "diagnostics":[],
        "consultations":[]
    }))
    .unwrap()
}

#[test]
fn log_round_trips_and_finds_records() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let platform = host_platform();
    let home = AbsolutePath::new(platform, temp.path().to_str().unwrap()).unwrap();
    let path = decision_log_path(&home, platform);
    let log = DecisionLog::new(path.clone());
    let core = DecisionCore::new_with_coverage(Coverage::Full, Verdict::Delegate, vec![]).unwrap();
    let call = ToolCallInput::new(
        SchemaVersion::V1,
        "Bash",
        serde_json::json!({"command":"echo hello"}),
        "/repo",
        None,
    )
    .unwrap();
    for id in ["decision-1", "decision-2"] {
        log.append(&AuditRecordV1::redact(
            &call,
            &core,
            DecisionEnvelope::new(id, "2026-07-23T12:00:00Z", 1).unwrap(),
            "claude",
            HookWiring::User,
            AuditDiagnostics::new(&[]),
        ))
        .unwrap();
    }

    assert_eq!(log.tail(20).unwrap().len(), 2);
    assert_eq!(log.tail(1).unwrap()[0].id(), "decision-2");
    assert_eq!(log.tail(usize::MAX).unwrap().len(), 2);
    assert_eq!(
        log.last_matching(|record| record.id() == "decision-2")
            .unwrap()
            .unwrap()
            .id(),
        "decision-2"
    );
    assert!(
        log.last_matching(|record| record.id() == "missing")
            .unwrap()
            .is_none()
    );
    // Status's last managed decision is the newest record of the runtime's
    // managed wiring: never a user-wired record, nor another runtime's.
    assert_eq!(
        last_managed_decision(&home, platform, Runtime::Claude),
        Ok(None)
    );
    for (id, timestamp, runtime, wiring) in [
        (
            "decision-3",
            "2026-07-23T12:01:00Z",
            "claude",
            HookWiring::Managed,
        ),
        (
            "decision-4",
            "2026-07-23T12:02:00Z",
            "claude",
            HookWiring::Managed,
        ),
        (
            "decision-5",
            "2026-07-23T12:03:00Z",
            "claude",
            HookWiring::User,
        ),
        (
            "decision-6",
            "2026-07-23T12:04:00Z",
            "codex",
            HookWiring::User,
        ),
    ] {
        log.append(&AuditRecordV1::redact(
            &call,
            &core,
            DecisionEnvelope::new(id, timestamp, 1).unwrap(),
            runtime,
            wiring,
            AuditDiagnostics::new(&[]),
        ))
        .unwrap();
    }
    assert_eq!(
        last_managed_decision(&home, platform, Runtime::Claude),
        Ok(Some("2026-07-23T12:02:00Z".to_owned()))
    );
    assert_eq!(
        last_managed_decision(&home, platform, Runtime::Codex),
        Ok(None)
    );
    assert!(Path::new(&path).is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn readers_archive_an_unreadable_log_and_keep_readable_records() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let first = record("decision-first");
    let latest = blocked_record("decision-latest");
    let mut incompatible = serde_json::to_value(record("decision-incompatible")).unwrap();
    incompatible["schema"] = serde_json::json!("nah/audit/v2");
    let mut original = serde_json::to_vec(&first).unwrap();
    original.push(b'\n');
    original.extend(serde_json::to_vec(&incompatible).unwrap());
    original.push(b'\n');
    original.extend(serde_json::to_vec(&latest).unwrap());
    original.push(b'\n');
    std::fs::write(&path, &original).unwrap();

    // A lookup reads past the invalid record and leaves the log as it was.
    assert_eq!(
        log.find_decision("decision-latest").unwrap(),
        Some(latest.clone())
    );
    assert_eq!(std::fs::read(&path).unwrap(), original);

    let view = log.tail_with_summary(10).unwrap();
    assert_eq!(view.records, [first.clone(), latest.clone()]);
    let backup = view.recovered_from.unwrap();
    assert_eq!(backup.parent().unwrap().file_name().unwrap(), "old_logs");
    assert_eq!(std::fs::read(&backup).unwrap(), original);
    let active = std::fs::read(&path).unwrap();
    assert_eq!(
        active
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(serde_json::from_slice::<AuditRecordV1>)
            .collect::<Result<Vec<_>, _>>()
            .unwrap(),
        [first, latest]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(backup).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn retained_failure_summary_scans_beyond_the_tail_window() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let log = DecisionLog::new(temp.path().join("audit.jsonl"));
    log.append(&old_unavailable_record(
        "decision-old",
        "2026-07-23T11:59:00Z",
    ))
    .unwrap();
    log.append(&failed_record(
        "decision-1",
        "2026-07-23T12:00:00Z",
        "observation",
    ))
    .unwrap();
    log.append(&record("decision-2")).unwrap();
    log.append(&failed_record(
        "decision-3",
        "2026-07-23T12:02:00Z",
        "shipped-policy",
    ))
    .unwrap();
    log.append(&blocked_record("decision-4")).unwrap();
    log.append(&record("decision-5")).unwrap();

    let view = log.tail_with_summary(1).unwrap();
    assert_eq!(view.records.len(), 1);
    let failures = view.failures.unwrap();
    assert_eq!(failures.calls, 3);
    // The unavailable call's record says nothing of what became of it.
    assert_eq!((failures.let_run, failures.blocked), (2, 0));
    assert_eq!(failures.latest_timestamp, "2026-07-23T12:02:00Z");
    assert_eq!(failures.latest_component, "shipped-policy");
    // The whole log is tallied, each call in one row, past the tail window
    // too: the failed calls count only as failures.
    let summary = view.summary;
    assert_eq!(summary.calls, 6);
    assert_eq!((summary.ran, summary.blocked), (2, 1));
    assert_eq!(
        summary.ran + summary.blocked + failures.calls,
        summary.calls
    );
    assert_eq!(summary.blocking_guards.get("machine"), Some(&1));

    let empty = log.tail_with_summary(0).unwrap();
    assert!(empty.records.is_empty());
    assert!(empty.failures.is_none());
}

#[test]
fn recent_and_blocked_tails_are_independent() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let log = DecisionLog::new(temp.path().join("audit.jsonl"));
    log.append(&blocked_record("decision-block-old")).unwrap();
    for index in 0..500 {
        log.append(&record(&format!("decision-delegate-{index}")))
            .unwrap();
    }
    log.append(&blocked_record("decision-block-new")).unwrap();
    log.append(&record("decision-latest")).unwrap();

    let view = log.tail_views_with_summary(2, 2).unwrap();
    assert_eq!(
        view.records
            .iter()
            .map(AuditRecordV1::id)
            .collect::<Vec<_>>(),
        ["decision-block-new", "decision-latest"]
    );
    assert_eq!(
        view.blocked_records
            .iter()
            .map(AuditRecordV1::id)
            .collect::<Vec<_>>(),
        ["decision-block-old", "decision-block-new"]
    );
}

#[test]
fn append_compacts_to_a_low_water_mark_and_then_grows_without_recompacting() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let platform = host_platform();
    let home = AbsolutePath::new(platform, temp.path().to_str().unwrap()).unwrap();
    let path = decision_log_path(&home, platform);
    let log = DecisionLog::new(path.clone());
    let new = record("decision-new");
    let old = record("decision-old");

    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut old_line = serde_json::to_vec(&old).unwrap();
    old_line.push(b'\n');
    let initial = old_line.repeat(usize::try_from(MAX_AUDIT_BYTES).unwrap() / old_line.len());
    std::fs::write(&path, initial).unwrap();
    log.append(&new).unwrap();

    let compacted = std::fs::metadata(&path).unwrap().len();
    assert!(compacted <= COMPACTED_AUDIT_BYTES);
    assert!(compacted >= COMPACTED_AUDIT_BYTES - 2 * old_line.len() as u64);
    assert_eq!(log.tail(3).unwrap(), [old.clone(), old, new.clone()]);

    let mut new_line = serde_json::to_vec(&new).unwrap();
    new_line.push(b'\n');
    for _ in 0..32 {
        log.append(&new).unwrap();
    }
    assert_eq!(
        std::fs::metadata(&path).unwrap().len(),
        compacted + 32 * new_line.len() as u64
    );
}

#[test]
fn compaction_preserves_blocks_older_than_the_recent_byte_window() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let blocked = blocked_record("decision-block-old");
    let delegated = record("decision-delegate");
    let incoming = record("decision-new");
    let mut blocked_line = serde_json::to_vec(&blocked).unwrap();
    blocked_line.push(b'\n');
    let mut delegated_line = serde_json::to_vec(&delegated).unwrap();
    delegated_line.push(b'\n');
    let mut initial = blocked_line;
    let repeats =
        (usize::try_from(MAX_AUDIT_BYTES).unwrap() - initial.len()) / delegated_line.len();
    initial.extend(delegated_line.repeat(repeats));
    std::fs::write(&path, initial).unwrap();

    log.append(&incoming).unwrap();

    assert_eq!(
        log.tail_views_with_summary(0, 1).unwrap().blocked_records,
        [blocked]
    );
    assert!(
        log.last_matching(|record| record.id() == "decision-new")
            .unwrap()
            .is_some()
    );
    assert!(std::fs::metadata(path).unwrap().len() <= MAX_AUDIT_BYTES);
}

#[test]
fn compaction_preserves_the_latest_two_hundred_blocks() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let blocks = (0..=RETAINED_BLOCKS)
        .map(|index| blocked_record(&format!("decision-block-{index}")))
        .collect::<Vec<_>>();
    let mut initial = Vec::new();
    for block in &blocks {
        initial.extend(serde_json::to_vec(block).unwrap());
        initial.push(b'\n');
    }
    let delegated = record("decision-delegate");
    let mut delegated_line = serde_json::to_vec(&delegated).unwrap();
    delegated_line.push(b'\n');
    let repeats =
        (usize::try_from(MAX_AUDIT_BYTES).unwrap() - initial.len()) / delegated_line.len();
    initial.extend(delegated_line.repeat(repeats));
    std::fs::write(&path, initial).unwrap();
    let warnings = vec!["x".repeat(delegated_line.len())];

    log.append(&record_with_warnings("decision-new", &warnings))
        .unwrap();

    let retained = log
        .tail_views_with_summary(0, usize::MAX)
        .unwrap()
        .blocked_records;
    for index in 1..=RETAINED_BLOCKS {
        assert!(
            retained
                .iter()
                .any(|record| record.id() == format!("decision-block-{index}"))
        );
    }
}

#[test]
fn append_repairs_an_incomplete_tail_without_losing_complete_records() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let old = record("decision-old");
    let new = record("decision-new");
    let mut bytes = serde_json::to_vec(&old).unwrap();
    bytes.extend_from_slice(b"\n{\"partial\":\"torn\"");
    std::fs::write(&path, bytes).unwrap();

    log.append(&new).unwrap();

    assert_eq!(log.tail(10).unwrap(), [old, new]);
    let bytes = std::fs::read(path).unwrap();
    assert!(bytes.ends_with(b"\n"));
    assert!(
        !bytes
            .windows(b"\"partial\"".len())
            .any(|window| window == b"\"partial\"")
    );
}

/// Concurrent hooks append one record each, so an append waits out a short
/// hold of the log instead of losing its decision.
#[test]
fn short_contention_loses_no_decision() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let old = record("decision-old");
    let new = record("decision-new");
    log.append(&old).unwrap();
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    File::lock(&held).unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        File::unlock(&held).unwrap();
    });

    log.append(&new).unwrap();
    release.join().unwrap();
    assert_eq!(log.tail(10).unwrap(), [old, new]);
}

/// A log held past the wait still returns within it, as contention; tail
/// readers do not wait at all, and a lookup waits out a hold of its own
/// bound.
#[test]
fn held_lock_bounds_appends_and_lookups() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let old = record("decision-old");
    log.append(&old).unwrap();
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    File::lock(&held).unwrap();

    let started = Instant::now();
    assert_eq!(
        log.append(&record("decision-new")),
        Err(AuditError::Contended)
    );
    assert!(started.elapsed() < APPEND_LOCK_WAIT + Duration::from_secs(1));
    assert_eq!(log.tail(1), Err(AuditError::Io));
    let started = Instant::now();
    assert_eq!(
        log.last_matching(|record| record.id() == "decision-old"),
        Err(AuditError::Contended)
    );
    assert!(started.elapsed() < LOOKUP_LOCK_WAIT + Duration::from_secs(1));

    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        File::unlock(&held).unwrap();
    });
    assert_eq!(
        log.find_decision("decision-old").unwrap(),
        Some(old.clone())
    );
    release.join().unwrap();
    assert_eq!(log.tail(1).unwrap(), [old]);
}

/// Compaction moves the records it evicts to an archive, where a lookup
/// still finds them, and removes the oldest archives beyond the bound.
#[test]
fn compaction_archives_evicted_records_within_the_archive_bound() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let old_logs = temp.path().join("old_logs");
    std::fs::create_dir(&old_logs).unwrap();
    let now = std::time::SystemTime::now();
    let plant = |name: &str, contents: &[u8], size: u64, age_hours: u64| {
        let archive = old_logs.join(name);
        let file = File::create(&archive).unwrap();
        std::io::Write::write_all(&mut &file, contents).unwrap();
        file.set_len(size.max(contents.len() as u64)).unwrap();
        file.set_modified(now - Duration::from_secs(age_hours * 3600))
            .unwrap();
        archive
    };
    let half = MAX_ARCHIVED_BYTES / 2 - 1024;
    let oldest = plant("audit-oldest.jsonl", b"", half, 3);
    let older = plant("audit-older.jsonl", b"", half, 2);
    let mut archived_line = serde_json::to_vec(&record("decision-archived")).unwrap();
    archived_line.push(b'\n');
    plant("audit-archived.jsonl", &archived_line, 0, 1);

    let log = DecisionLog::new(path.clone());
    let mut initial = Vec::new();
    for index in 0.. {
        let mut line = serde_json::to_vec(&record(&format!("decision-{index}"))).unwrap();
        line.push(b'\n');
        if (initial.len() + line.len()) as u64 > MAX_AUDIT_BYTES {
            break;
        }
        initial.extend(line);
    }
    let initial_bytes = initial.len() as u64;
    std::fs::write(&path, initial).unwrap();
    let new = record("decision-new");
    log.append(&new).unwrap();

    // A finished compaction leaves each earlier record in one place: the
    // live log or the new archive, which no longer holds the retained ones.
    let new_bytes = serde_json::to_vec(&new).unwrap().len() as u64 + 1;
    let new_archive = std::fs::read_dir(&old_logs)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|archive| {
            ![&oldest, &older].contains(&archive) && !archive.ends_with("audit-archived.jsonl")
        })
        .unwrap();
    assert_eq!(
        std::fs::metadata(new_archive).unwrap().len() + std::fs::metadata(&path).unwrap().len(),
        initial_bytes + new_bytes
    );
    assert_eq!(
        log.last_matching(|record| record.id() == "decision-0"),
        Ok(None)
    );
    for id in ["decision-0", "decision-new", "decision-archived"] {
        assert_eq!(log.find_decision(id).unwrap().unwrap().id(), id);
    }
    assert!(!oldest.exists());
    assert!(older.exists());
    let archived = std::fs::read_dir(&old_logs)
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .sum::<u64>();
    assert!(archived <= MAX_ARCHIVED_BYTES);
}

#[test]
fn readers_archive_an_oversized_unreadable_log() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let original = vec![b'x'; usize::try_from(MAX_AUDIT_BYTES).unwrap() + 1];
    std::fs::write(&path, &original).unwrap();

    let view = log.tail_with_summary(1).unwrap();
    assert!(view.records.is_empty());
    assert_eq!(
        std::fs::read(view.recovered_from.unwrap()).unwrap(),
        original
    );
    assert!(std::fs::read(path).unwrap().is_empty());
}

/// Recovery of a log larger than the archive bound, which only a file Nah
/// did not write can be, keeps its newest whole lines within the bound.
#[test]
fn recovery_archives_no_more_than_the_archive_bound() {
    if reran_in_temporary_home() {
        return;
    }
    use std::io::{Seek, SeekFrom, Write};

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let mut first = serde_json::to_vec(&record("decision-first")).unwrap();
    first.push(b'\n');
    let mut last = serde_json::to_vec(&record("decision-last")).unwrap();
    last.push(b'\n');
    let mut file = File::create(&path).unwrap();
    file.write_all(&first).unwrap();
    file.set_len(MAX_ARCHIVED_BYTES + 1024).unwrap();
    file.seek(SeekFrom::End(0)).unwrap();
    file.write_all(b"\n").unwrap();
    file.write_all(&last).unwrap();
    drop(file);

    let view = log.tail_with_summary(1).unwrap();
    let archive = view.recovered_from.unwrap();
    assert!(std::fs::metadata(&archive).unwrap().len() <= MAX_ARCHIVED_BYTES);
    assert_eq!(std::fs::read(&archive).unwrap(), last);
    assert_eq!(
        log.find_decision("decision-last").unwrap().unwrap().id(),
        "decision-last"
    );
}

/// On Windows an append's handle shares nothing, so a lookup meets it as a
/// failed open, which it waits out as it would a held lock.
#[cfg(windows)]
#[test]
fn a_lookup_waits_out_an_append_handle_that_shares_nothing() {
    use std::os::windows::fs::OpenOptionsExt;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let old = record("decision-old");
    log.append(&old).unwrap();
    let held = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    let release = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        drop(held);
    });
    assert_eq!(log.find_decision("decision-old").unwrap(), Some(old));
    release.join().unwrap();
}

#[test]
fn an_incoming_record_over_the_low_water_mark_replaces_old_history() {
    if reran_in_temporary_home() {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    let old = record("decision-old");
    let mut old_line = serde_json::to_vec(&old).unwrap();
    old_line.push(b'\n');
    std::fs::write(
        &path,
        old_line.repeat(usize::try_from(MAX_AUDIT_BYTES).unwrap() / old_line.len()),
    )
    .unwrap();
    let warnings = vec!["x".repeat(usize::try_from(COMPACTED_AUDIT_BYTES).unwrap() + 1024)];
    let large = record_with_warnings("decision-large", &warnings);

    log.append(&large).unwrap();

    assert_eq!(log.tail(2).unwrap(), [large]);
    let size = std::fs::metadata(path).unwrap().len();
    assert!(size > COMPACTED_AUDIT_BYTES);
    assert!(size <= MAX_AUDIT_BYTES);
}

#[test]
fn oversized_append_rejection_preserves_the_existing_log() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let log = DecisionLog::new(path.clone());
    log.append(&record("decision-old")).unwrap();
    let original = std::fs::read(&path).unwrap();
    let warnings = vec!["x".repeat(usize::try_from(MAX_AUDIT_BYTES).unwrap() + 1)];
    let oversized = record_with_warnings("decision-oversized", &warnings);

    assert_eq!(log.append(&oversized), Err(AuditError::InvalidRecord));
    assert_eq!(std::fs::read(path).unwrap(), original);
}

#[cfg(unix)]
#[test]
fn non_regular_audit_path_fails_without_blocking() {
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("audit.jsonl");
    let _socket = UnixListener::bind(&path).unwrap();
    let log = DecisionLog::new(path);

    // A blocking regression hangs rather than runs slow; failing with `Io` is
    // the contract.
    assert_eq!(log.append(&record("decision-new")), Err(AuditError::Io));
    assert_eq!(log.tail(1), Err(AuditError::Io));
    assert_eq!(
        log.last_matching(|record| record.id() == "decision-new"),
        Err(AuditError::Io)
    );
}
