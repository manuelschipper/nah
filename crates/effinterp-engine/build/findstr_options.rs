use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use super::rows;

/// Generate findstr's switch lookup from its documented switch rows. The
/// lookup takes a lowercased switch name without any `:value` and whether a
/// value was attached, and answers the switch's class.
pub(crate) fn generate_findstr(out_dir: &Path, source: &str) {
    let mut switches = BTreeMap::new();
    for row in rows("findstr_option_catalogue.jsonl", source) {
        let spelling = row["spelling"].as_str().unwrap();
        assert!(
            spelling.starts_with('/') && !spelling.contains(':'),
            "{spelling}: findstr switches are spelled `/name`"
        );
        assert_eq!(
            spelling,
            spelling.to_ascii_lowercase(),
            "{spelling}: findstr reads switches case-insensitively, so rows are lowercase"
        );
        let attached = match row["arity"].as_str().unwrap() {
            "flag" => false,
            "required value, colon-attached" => true,
            arity => panic!("{spelling}: invalid findstr switch arity {arity}"),
        };
        let class = row["parser"]["class"].as_str().unwrap();
        assert!(
            switches
                .insert(spelling.to_owned(), (attached, class.to_owned()))
                .is_none(),
            "{spelling}: duplicate findstr switch"
        );
    }

    let mut generated = String::from(
        "fn findstr_switch(name: &str, attached_value: bool) -> Option<FindstrSwitch> {\nSome(match (name, attached_value) {\n",
    );
    for (spelling, (attached, class)) in switches {
        writeln!(
            generated,
            "({spelling:?}, {attached}) => FindstrSwitch::{class},"
        )
        .unwrap();
    }
    generated.push_str("_ => return None,\n})\n}\n");
    std::fs::write(out_dir.join("findstr_options.rs"), generated).unwrap();
}
