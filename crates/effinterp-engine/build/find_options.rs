use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use super::rows;

#[derive(Default)]
struct PrimaryRow {
    bsd: Option<String>,
    gnu: Option<String>,
    operator: Option<String>,
    always_true: bool,
    prints_entry: bool,
}

/// Generate find's leading and expression lookups from its dialect rows.
pub(crate) fn generate_find(out_dir: &Path, source: &str) {
    let mut leading_bsd = BTreeMap::new();
    let mut leading_gnu = BTreeMap::new();
    let mut primaries = BTreeMap::<String, PrimaryRow>::new();
    let mut punctuation = BTreeMap::new();
    let mut generated = String::new();
    let mut delimiter = None;
    let mut newer_stem = None;
    for row in rows("find_option_catalogue.jsonl", source) {
        let spelling = row["spelling"].as_str().unwrap();
        let (bsd, gnu) = match row["dialect"].as_str().unwrap() {
            "macOS" => (true, false),
            "GNU findutils manual" => (false, true),
            dialect => panic!("{spelling}: unknown find dialect {dialect}"),
        };
        let parser = &row["parser"];
        if let Some(leading) = parser["leading"].as_str() {
            match leading {
                "Root" => {
                    let letter = spelling.strip_prefix('-').unwrap().parse::<char>().unwrap();
                    writeln!(generated, "const BSD_ROOT_OPTION: char = {letter:?};").unwrap();
                }
                "Optimization" => writeln!(
                    generated,
                    "const GNU_OPTIMIZATION_OPTION: &str = {spelling:?};"
                )
                .unwrap(),
                "Delimiter" => {
                    assert!(delimiter.as_deref().is_none_or(|known| known == spelling));
                    delimiter = Some(spelling.to_owned());
                }
                _ => {
                    if bsd {
                        let [letter] = spelling.strip_prefix('-').unwrap().as_bytes() else {
                            panic!("{spelling}: expected an Apple find option letter");
                        };
                        assert!(leading_bsd.insert(*letter, leading.to_owned()).is_none());
                    }
                    if gnu {
                        assert!(
                            leading_gnu
                                .insert(spelling.to_owned(), leading.to_owned())
                                .is_none()
                        );
                    }
                }
            }
            continue;
        }

        let kind = parser["primary"].as_str().unwrap();
        if let Some(alias) = parser["punctuation_alias"].as_str() {
            assert!(
                gnu && punctuation
                    .insert(alias.to_owned(), spelling.to_owned())
                    .is_none()
            );
        }
        let mut spellings = Vec::new();
        if let Some(selectors) = parser["selectors"].as_array() {
            let stem = spelling.strip_suffix("XY").unwrap();
            assert!(newer_stem.as_deref().is_none_or(|known| known == stem));
            newer_stem = Some(stem.to_owned());
            for first in selectors[0].as_str().unwrap().chars() {
                for second in selectors[1].as_str().unwrap().chars() {
                    let kind = if second == 't' { kind } else { "ReferenceFile" };
                    spellings.push((format!("{stem}{first}{second}"), kind));
                }
            }
        } else {
            spellings.push((spelling.to_owned(), kind));
        }
        for (spelling, kind) in spellings {
            let entry = primaries.entry(spelling.clone()).or_default();
            let primary = match kind {
                "Integer" | "Depth" | "Size" | "Time" => {
                    format!("Primary::Number(NumericOperand::{kind})")
                }
                "Exec" | "ExecDir" | "ConfirmExec" | "ConfirmExecDir" => {
                    let confirm = kind.starts_with("Confirm");
                    let local = kind.ends_with("Dir");
                    format!("Primary::Exec {{ confirm: {confirm}, local: {local} }}")
                }
                "OutputFile" | "FormattedOutputFile" => {
                    let format = kind == "FormattedOutputFile";
                    format!("Primary::OutputFile {{ format: {format} }}")
                }
                _ => format!("Primary::{kind}"),
            };
            if bsd {
                assert!(
                    entry.bsd.replace(primary.clone()).is_none(),
                    "{spelling}: duplicate BSD primary"
                );
            }
            if gnu {
                assert!(
                    entry.gnu.replace(primary).is_none(),
                    "{spelling}: duplicate GNU primary"
                );
            }
            if let Some(operator) = parser["operator"].as_str() {
                assert!(
                    entry
                        .operator
                        .as_deref()
                        .is_none_or(|known| known == operator)
                );
                entry.operator = Some(operator.to_owned());
            }
            entry.always_true |= parser["always_true"] == true;
            entry.prints_entry |= parser["prints_entry"] == true;
        }
    }

    let delimiter = delimiter.expect("find's catalogue includes the option delimiter");
    writeln!(
        generated,
        "pub(super) const FIND_DELIMITER: &str = {delimiter:?};"
    )
    .unwrap();
    let newer_stem = newer_stem.expect("find's catalogue includes the newer selector family");
    writeln!(generated, "const FIND_NEWER_STEM: &str = {newer_stem:?};").unwrap();
    generated
        .push_str("fn find_bsd_leading(letter: u8) -> Option<Leading> { Some(match letter {\n");
    for (letter, kind) in leading_bsd {
        writeln!(generated, "{letter} => Leading::{kind},").unwrap();
    }
    generated.push_str("_ => return None,\n}) }\n");
    generated.push_str("fn find_gnu_leading(word: &str) -> Option<Leading> { Some(match word {\n");
    for (word, kind) in leading_gnu {
        writeln!(generated, "{word:?} => Leading::{kind},").unwrap();
    }
    generated.push_str("_ if word.starts_with(GNU_OPTIMIZATION_OPTION) => Leading::Optimization,\n_ => return None,\n}) }\n");
    generated.push_str("pub(super) fn find_punctuation(word: &str) -> &str { match word {\n");
    for (alias, word) in punctuation {
        writeln!(generated, "{alias:?} => {word:?},").unwrap();
    }
    generated.push_str("_ => word,\n} }\n");

    generated.push_str("fn find_primary(word: &str) -> Option<FindPrimary> { Some(match word {\n");
    let optional =
        |value: Option<String>| value.map_or("None".to_owned(), |v| format!("Some({v})"));
    for (word, row) in primaries {
        let operator = optional(row.operator.map(|name| format!("FindOperator::{name}")));
        let bsd = optional(row.bsd);
        let gnu = optional(row.gnu);
        let always_true = row.always_true;
        let prints_entry = row.prints_entry;
        writeln!(
            generated,
            "{word:?} => FindPrimary {{ bsd: {bsd}, gnu: {gnu}, operator: {operator}, always_true: {always_true}, prints_entry: {prints_entry} }},"
        )
        .unwrap();
    }
    generated.push_str("_ => return None,\n}) }\n");
    std::fs::write(out_dir.join("find_options.rs"), generated).unwrap();
}
