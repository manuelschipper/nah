//! The audit record shape nah 1.8.0 reads, copied from its source as a test
//! fixture: `crates/nah-cli/src/records/redaction.rs` (`AuditRecordWire` and
//! the types it holds) and the `nah-proto` types those name
//! (`DecisionEnvelope` with `is_rfc3339`, `SchemaVersion`, `Verdict`,
//! `Coverage`, `GuardAttribution`). nah 1.8.0 archives the whole log when one
//! record fails this parse, so every record 2.0 writes must pass it.
//!
//! nah 1.6.0 through 1.8.0 read the same keys with the same
//! `deny_unknown_fields`, so 1.8.0 stands for them; which older releases keep
//! a 2.0 log is stated at `DecidingHook`. Only the extension variant of
//! `GuardAttribution` is left out: 2.0 writes none, so the copy is at most
//! stricter than 1.8.0.

use serde::Deserialize;
use serde::de::Error as _;

/// Parses one audit log line as nah 1.8.0 does.
pub(super) fn parse_as_nah_1_8_0(line: &str) -> serde_json::Result<()> {
    let wire: AuditRecordWire = serde_json::from_str(line)?;
    if wire.schema != "nah/audit/v1" || wire.v != 1 {
        return Err(serde_json::Error::custom("unsupported-audit-schema"));
    }
    match (wire.status, wire.core.is_some(), wire.reason.is_some()) {
        (AuditStatus::Decision | AuditStatus::Refused, true, false)
        | (AuditStatus::Unavailable, false, true) => Ok(()),
        _ => Err(serde_json::Error::custom("invalid audit outcome")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditRecordWire {
    schema: String,
    v: u32,
    status: AuditStatus,
    core: Option<AuditCore>,
    reason: Option<String>,
    envelope: DecisionEnvelope,
    runtime: String,
    #[serde(default)]
    producer: Option<String>,
    command: String,
    effects: Vec<AuditEffect>,
    diagnostics: Vec<String>,
    consultations: Vec<AuditConsultation>,
    #[serde(default)]
    failures: Vec<AuditFailure>,
    #[serde(default)]
    effinterp: Option<AuditEffinterp>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum AuditStatus {
    Decision,
    Refused,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditCore {
    verdict: Verdict,
    reason: String,
    policy_attributions: Vec<GuardAttribution>,
    coverage: Coverage,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Verdict {
    Block,
    Delegate,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Coverage {
    Full,
    Partial,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[allow(dead_code)]
enum GuardAttribution {
    Shipped { name: NonEmpty },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditEffect {
    id: String,
    description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditConsultation {
    policy: GuardAttribution,
    outcome: String,
    stderr: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditFailure {
    source: String,
    component: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditEffinterp {
    engine_time_us: u64,
    gap: bool,
    effects: Vec<AuditEffinterpEffect>,
    annotations: Vec<AuditEffinterpAnnotation>,
    boundary_count: usize,
    coverage: Vec<AuditEffinterpCoverage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditEffinterpEffect {
    operation: String,
    resource: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditEffinterpAnnotation {
    scope: Option<String>,
    sensitivity: Option<String>,
    protection: Option<String>,
    host_integrity: Option<String>,
    selects_root: Option<bool>,
    selects_home: Option<bool>,
    runtime_cli: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct AuditEffinterpCoverage {
    domain: String,
    level: String,
}

/// 1.8.0's `text`: any string but the empty one.
struct NonEmpty;

impl<'de> Deserialize<'de> for NonEmpty {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        if value.is_empty() {
            return Err(D::Error::custom("empty text"));
        }
        Ok(Self)
    }
}

struct DecisionEnvelope;

impl<'de> Deserialize<'de> for DecisionEnvelope {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        #[allow(dead_code)]
        struct Wire {
            id: NonEmpty,
            timestamp_rfc3339: String,
            duration_us: u64,
        }
        let wire = Wire::deserialize(deserializer)?;
        if !is_rfc3339(&wire.timestamp_rfc3339) {
            return Err(D::Error::custom("invalid timestamp"));
        }
        Ok(Self)
    }
}

fn is_rfc3339(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return false;
    }
    let number = |range: std::ops::Range<usize>| {
        value
            .get(range)
            .filter(|part| part.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|part| part.parse::<u32>().ok())
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0..4),
        number(5..7),
        number(8..10),
        number(11..13),
        number(14..16),
        number(17..19),
    ) else {
        return false;
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    if year == 0 || day == 0 || day > max_day || hour > 23 || minute > 59 || second > 60 {
        return false;
    }
    let mut offset = 19;
    if bytes.get(offset) == Some(&b'.') {
        offset += 1;
        let start = offset;
        while bytes.get(offset).is_some_and(u8::is_ascii_digit) {
            offset += 1;
        }
        if offset == start {
            return false;
        }
    }
    match bytes.get(offset..) {
        Some(b"Z") => true,
        Some(zone)
            if zone.len() == 6
                && matches!(zone[0], b'+' | b'-')
                && zone[3] == b':'
                && zone[1..3].iter().all(u8::is_ascii_digit)
                && zone[4..6].iter().all(u8::is_ascii_digit) =>
        {
            let hours = u32::from(zone[1] - b'0') * 10 + u32::from(zone[2] - b'0');
            let minutes = u32::from(zone[4] - b'0') * 10 + u32::from(zone[5] - b'0');
            hours <= 23 && minutes <= 59
        }
        _ => false,
    }
}
