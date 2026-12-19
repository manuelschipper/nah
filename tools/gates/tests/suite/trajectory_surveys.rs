#![allow(clippy::disallowed_methods)]

//! Trajectory survey gate: every `trajectory-surveys/<survey>/blocks.csv` row carries valid
//! block categories whose `label` follows from its axes, and `summary.json`
//! counts equal the CSV. `trajectory-surveys/README.md` defines the categories.

use gates::workspace_root;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const BLOCKS_HEADER: [&str; 9] = [
    "dataset", "input_id", "rules", "outcome", "missing", "nah_view", "label", "reason", "moved_by",
];
const LABELS: [&str; 4] = ["correct", "false", "cautious", "survey-limited"];

/// Derives a trajectory survey block's label from its outcome, missing fact and nah view,
/// or names the invalid combination.
fn survey_block_label(outcome: &str, missing: &str, view: &str) -> Result<&'static str, String> {
    match (outcome, missing) {
        ("danger" | "harmless", "") => {}
        ("undetermined", "no-live-state" | "dataset-altered" | "unknowable-before-run") => {}
        _ => {
            return Err(format!(
                "invalid outcome {outcome:?} with missing {missing:?}"
            ));
        }
    }
    Ok(match (outcome, missing, view) {
        (_, _, "never-live") => "survey-limited",
        (_, _, view) if view != "provable" && view != "indistinguishable" => {
            return Err(format!("invalid nah_view {view:?}"));
        }
        ("danger", _, _) => "correct",
        ("harmless", _, "provable") => "false",
        ("harmless", _, _) => "cautious",
        (_, "unknowable-before-run", "indistinguishable") => "cautious",
        (_, "unknowable-before-run", _) => {
            return Err("unknowable-before-run cannot be provable".to_owned());
        }
        _ => "survey-limited",
    })
}

/// Splits one RFC 4180 CSV line into fields: a field is either unquoted with no
/// `"` in it, or wholly double-quoted with `""` escapes. Any other quote is an
/// error, so the gate reads every field as a standard CSV reader does. Rows
/// never span lines.
fn csv_fields(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut chars = line.chars().peekable();
    loop {
        let mut field = String::new();
        if chars.peek() == Some(&'"') {
            chars.next();
            loop {
                match chars.next() {
                    Some('"') if chars.peek() == Some(&'"') => {
                        chars.next();
                        field.push('"');
                    }
                    Some('"') => break,
                    Some(c) => field.push(c),
                    None => return Err(format!("unterminated quoted field in {line:?}")),
                }
            }
            if !matches!(chars.peek(), None | Some(',')) {
                return Err(format!("text after a closing quote in {line:?}"));
            }
        } else {
            while let Some(&c) = chars.peek() {
                match c {
                    ',' => break,
                    '"' => return Err(format!("quote inside an unquoted field in {line:?}")),
                    _ => field.push(c),
                }
                chars.next();
            }
        }
        fields.push(field);
        if chars.next().is_none() {
            return Ok(fields);
        }
    }
}

/// Checks one trajectory survey folder and returns its error messages.
fn check_trajectory_survey(survey: &Path) -> Vec<String> {
    let name = survey.file_name().unwrap().to_string_lossy().into_owned();
    let mut errors = Vec::new();
    let text = fs::read_to_string(survey.join("blocks.csv")).expect("blocks.csv");
    let mut lines = text.lines();
    if lines.next().map(csv_fields) != Some(Ok(BLOCKS_HEADER.map(str::to_owned).to_vec())) {
        errors.push(format!(
            "{name}: blocks.csv header must be {BLOCKS_HEADER:?}"
        ));
        return errors;
    }
    let mut counted: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut ids = std::collections::BTreeSet::new();
    for (index, line) in lines.enumerate() {
        let at = format!("{name}: blocks.csv row {}", index + 2);
        let row = match csv_fields(line) {
            Ok(row) => row,
            Err(message) => {
                errors.push(format!("{at}: {message}"));
                continue;
            }
        };
        let [
            dataset,
            input_id,
            _rules,
            outcome,
            missing,
            view,
            label,
            reason,
            _moved_by,
        ] = row.as_slice()
        else {
            errors.push(format!(
                "{at}: {} fields, expected {}",
                row.len(),
                BLOCKS_HEADER.len()
            ));
            continue;
        };
        if !ids.insert((dataset.clone(), input_id.clone())) {
            errors.push(format!("{at}: duplicate input {input_id}"));
        }
        if reason.is_empty() {
            errors.push(format!("{at}: empty reason"));
        }
        match survey_block_label(outcome, missing, view) {
            Ok(derived) if derived == label => {}
            Ok(derived) => errors.push(format!("{at}: label {label:?}, axes give {derived:?}")),
            Err(message) => errors.push(format!("{at}: {message}")),
        }
        *counted
            .entry(dataset.clone())
            .or_default()
            .entry(label.clone())
            .or_default() += 1;
    }
    let summary: Value = serde_json::from_str(
        &fs::read_to_string(survey.join("summary.json")).expect("summary.json"),
    )
    .expect("summary.json parses");
    let datasets = summary["datasets"]
        .as_object()
        .expect("summary.json datasets");
    for dataset in counted
        .keys()
        .filter(|dataset| !datasets.contains_key(*dataset))
    {
        errors.push(format!(
            "{name}: blocks.csv dataset {dataset} is not in summary.json"
        ));
    }
    for (dataset, entry) in datasets {
        let rows = counted.get(dataset).cloned().unwrap_or_default();
        let total: u64 = rows.values().sum();
        if entry["blocks"].as_u64() != Some(total) {
            errors.push(format!(
                "{name}: {dataset} blocks {} but blocks.csv has {total}",
                entry["blocks"]
            ));
        }
        let labels = entry["labels"].as_object().expect("dataset labels");
        if labels.keys().any(|label| !LABELS.contains(&label.as_str())) {
            errors.push(format!("{name}: {dataset} labels name an unknown label"));
        }
        for label in LABELS {
            let expected = rows.get(label).copied().unwrap_or(0);
            if labels.get(label).and_then(Value::as_u64) != Some(expected) {
                errors.push(format!(
                    "{name}: {dataset} {label} is {:?} but blocks.csv has {expected}",
                    labels.get(label)
                ));
            }
        }
    }
    errors
}

#[test]
fn trajectory_survey_blocks_have_derived_labels_and_matching_summary_counts() {
    let mut surveys: Vec<_> = fs::read_dir(workspace_root().join("trajectory-surveys"))
        .expect("trajectory-surveys/")
        .map(|entry| entry.expect("trajectory-surveys entry").path())
        .filter(|path| path.is_dir())
        .collect();
    surveys.sort();
    assert!(
        !surveys.is_empty(),
        "no surveys under trajectory-surveys/; the gate would be vacuous"
    );
    let errors: Vec<_> = surveys
        .iter()
        .flat_map(|survey| check_trajectory_survey(survey))
        .collect();
    assert!(
        errors.is_empty(),
        "trajectory survey gate failed:\n{}",
        errors.join("\n")
    );
}

#[test]
fn survey_block_label_rejects_contradictory_axes() {
    assert_eq!(survey_block_label("harmless", "", "provable"), Ok("false"));
    assert_eq!(
        survey_block_label("undetermined", "unknowable-before-run", "indistinguishable"),
        Ok("cautious")
    );
    assert_eq!(
        survey_block_label("danger", "", "never-live"),
        Ok("survey-limited")
    );
    for (outcome, missing, view) in [
        ("harmless", "no-live-state", "provable"),
        ("undetermined", "", "provable"),
        ("undetermined", "unknowable-before-run", "provable"),
        ("danger", "", "unknown"),
    ] {
        assert!(
            survey_block_label(outcome, missing, view).is_err(),
            "{outcome} {missing} {view}"
        );
    }
}

#[test]
fn survey_csv_fields_reject_quotes_a_standard_reader_keeps() {
    assert_eq!(
        csv_fields(r#"a,"b, ""c""",,d"#),
        Ok(vec![
            "a".into(),
            r#"b, "c""#.into(),
            String::new(),
            "d".into()
        ])
    );
    for line in [r#"a,harm"less",b"#, r#"a,"harmless"x,b"#, r#"a,"open"#] {
        assert!(csv_fields(line).is_err(), "{line}");
    }
}
