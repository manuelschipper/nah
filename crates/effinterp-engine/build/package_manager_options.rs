use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;

use super::rows;

/// Compile the catalogue into the flag scanner inputs and semantic lookups.
pub(crate) fn generate_package_manager_options(out_dir: &Path, source: &str) {
    let mut spellings = BTreeSet::new();
    let mut flag_specs = BTreeMap::<&str, (Vec<&str>, Vec<&str>)>::new();
    let mut groups = BTreeMap::<(&str, &str), Vec<&str>>::new();
    let mut prefix_actions = BTreeMap::<(&str, &str), Vec<&str>>::new();
    let mut pnpm_booleans = BTreeMap::<&str, Vec<&str>>::new();
    // Own the rows for as long as the generated lookup tables borrow them.
    let catalogue = rows("package_manager_option_catalogue.jsonl", source).collect::<Vec<_>>();
    for row in &catalogue {
        let manager = row["manager"].as_str().unwrap();
        let spelling = row["spelling"].as_str().unwrap();
        let class = row["class"].as_str().unwrap();
        let source = row["source"].as_str().unwrap();
        let parser = &row["parser"];
        assert!(
            source.starts_with("https://"),
            "{manager} {spelling}: missing upstream source"
        );
        let aliases = row.get("aliases").into_iter().flat_map(|value| {
            value
                .as_array()
                .unwrap()
                .iter()
                .map(|alias| alias.as_str().unwrap())
        });
        for flag in std::iter::once(spelling).chain(aliases) {
            assert!(
                spellings.insert((manager, flag)),
                "{manager} {flag}: duplicate spelling"
            );
            match parser["scan"].as_str() {
                Some("value") => flag_specs.entry(manager).or_default().0.push(flag),
                Some("switch") => flag_specs.entry(manager).or_default().1.push(flag),
                None if parser.get("scan").is_none() => {}
                scan => panic!("{manager} {flag}: invalid scanner entry {scan:?}"),
            }
            match class {
                "ordinary" => {}
                "global" | "global_prefix" | "ignore_scripts" | "non_removing"
                | "removal_commands" | "source" => {
                    groups.entry((manager, class)).or_default().push(flag);
                }
                _ => panic!("{manager} {flag}: invalid class {class:?}"),
            }
            if let Some(action) = parser["prefix"].as_str() {
                assert!(
                    matches!(action, "Display" | "Keep" | "Drop" | "Value" | "Runtime"),
                    "{manager} {flag}: invalid prefix action {action:?}"
                );
                prefix_actions
                    .entry((manager, action))
                    .or_default()
                    .push(flag);
            }
            if let Some(key) = parser["nopt"].as_str() {
                assert_eq!(manager, "pnpm", "{flag}: nopt key belongs to pnpm");
                pnpm_booleans.entry(key).or_default().push(flag);
            }
        }
    }

    let mut generated = String::new();
    for (manager, (values, switches)) in flag_specs {
        let name = manager.to_ascii_uppercase();
        let scan = if manager == "chocolatey" {
            "FLAGS"
        } else {
            "REMOVAL_FLAGS"
        };
        let abbreviates = manager == "pip";
        writeln!(
            generated,
            "pub(super) const {name}_{scan}: FlagSpec<'static> = FlagSpec {{ allow_abbreviation: {abbreviates}, value_flags: &{values:?}, known_flags: &{switches:?} }};"
        )
        .unwrap();
    }
    for ((manager, class), flags) in groups {
        let name = format!("{manager}_{class}").to_ascii_uppercase();
        writeln!(generated, "pub(super) const {name}: &[&str] = &{flags:?};").unwrap();
    }
    generated.push_str("fn package_manager_prefix_action(manager: &str, flag: &str) -> Option<PackageManagerPrefixAction> { Some(match (manager, flag) {\n");
    for ((manager, action), flags) in prefix_actions {
        let pattern = spelling_pattern(flags);
        writeln!(
            generated,
            "({manager:?}, {pattern}) => PackageManagerPrefixAction::{action},"
        )
        .unwrap();
    }
    generated.push_str("_ => return None,\n}) }\n");
    generated.push_str(
        "/// The nopt setting of an exact pnpm flag spelling.\npub(super) fn pnpm_boolean_key(flag: &str) -> Option<&'static str> { Some(match flag {\n",
    );
    for (key, flags) in pnpm_booleans {
        let pattern = spelling_pattern(flags);
        writeln!(generated, "{pattern} => {key:?},").unwrap();
    }
    generated.push_str("_ => return None,\n}) }\n");
    std::fs::write(out_dir.join("package_manager_options.rs"), generated).unwrap();
}

fn spelling_pattern(flags: Vec<&str>) -> String {
    flags
        .iter()
        .map(|flag| format!("{flag:?}"))
        .collect::<Vec<_>>()
        .join(" | ")
}
