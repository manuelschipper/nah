use std::fmt::Write;
use std::path::Path;

use effinterp_model_schema::{AttributeDeclaration, CommandDeclaration};

use super::rows;

fn information_flags(command: &CommandDeclaration) -> &[String] {
    &command
        .modes
        .iter()
        .find(|mode| mode.name == "information")
        .unwrap()
        .when
        .flag_present
}

/// Read rm's spellings and effect roles from the bundled command declaration.
pub(crate) fn generate_rm(out_dir: &Path, command: &CommandDeclaration, source: &str) {
    let information = information_flags(command);
    let mut find_flags: Vec<_> = command
        .behavior
        .flags
        .iter()
        .flat_map(|flag| {
            assert!(!flag.takes_value, "find's rm scan only reads switches");
            &flag.names
        })
        .filter(|name| !information.contains(name))
        .cloned()
        .collect();
    let mut linux_exclusions = Vec::new();
    for row in rows("rm_option_dialects.jsonl", source) {
        let spelling = row["spelling"].as_str().unwrap();
        assert_eq!(row["dialect"], "macOS", "{spelling}: unknown rm dialect");
        assert!(find_flags.iter().any(|name| name == spelling));
        linux_exclusions.push(spelling.to_owned());
        if row["parser"]["find"] == false {
            find_flags.retain(|name| name != spelling);
        }
    }
    let Some(AttributeDeclaration::FlagPresent { flags: recursive }) = command
        .behavior
        .effects
        .iter()
        .flat_map(|rule| &rule.emit)
        .find_map(|effect| effect.attributes.get("recursive"))
    else {
        panic!("rm's recursive effect attribute must name its option spellings");
    };
    let mut generated = String::new();
    for (name, flags) in [
        ("LINUX_EXCLUSIONS", linux_exclusions.as_slice()),
        ("FIND_FLAGS", find_flags.as_slice()),
        ("RECURSIVE_FLAGS", recursive.as_slice()),
        ("INFORMATION_FLAGS", information),
    ] {
        writeln!(generated, "pub(super) const {name}: &[&str] = &{flags:?};").unwrap();
    }
    std::fs::write(out_dir.join("rm_options.rs"), generated).unwrap();
}

/// Generate cat's dialect exclusions and informational spellings.
pub(crate) fn generate_cat(out_dir: &Path, command: &CommandDeclaration, source: &str) {
    let mut linux_exclusions = Vec::new();
    let mut apple_exclusions = Vec::new();
    for row in rows("cat_option_dialects.jsonl", source) {
        let spelling = row["spelling"].as_str().unwrap();
        assert!(
            command
                .behavior
                .flags
                .iter()
                .any(|flag| flag.names.iter().any(|name| name == spelling))
        );
        let excluded = match row["dialect"].as_str().unwrap() {
            "macOS" => &mut linux_exclusions,
            "GNU coreutils" => &mut apple_exclusions,
            dialect => panic!("{spelling}: unknown cat dialect {dialect}"),
        };
        excluded.push(spelling.to_owned());
    }
    let mut generated = String::new();
    for (name, flags) in [
        ("LINUX_EXCLUSIONS", linux_exclusions.as_slice()),
        ("APPLE_EXCLUSIONS", apple_exclusions.as_slice()),
        ("INFORMATION_FLAGS", information_flags(command)),
    ] {
        writeln!(generated, "pub(super) const {name}: &[&str] = &{flags:?};").unwrap();
    }
    std::fs::write(out_dir.join("cat_options.rs"), generated).unwrap();
}
