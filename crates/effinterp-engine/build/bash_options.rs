use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use super::rows;

pub(crate) fn generate_bash(out_dir: &Path, source: &str) {
    let mut long = BTreeMap::new();
    let mut short = BTreeMap::new();
    let mut set = BTreeMap::new();
    let mut shopt = BTreeMap::new();

    for row in rows("bash_option_catalogue.jsonl", source) {
        let spelling = row["spelling"].as_str().unwrap();
        let scope = row["scope"].as_str().unwrap();
        let arity = row["arity"].as_str().unwrap();
        let class = row["parser"]["class"].as_str();
        let boundary = row["effect"] == "boundary";
        let (table, key, value) = match scope {
            "delimiter" => continue,
            "global" | "long alias" if spelling.starts_with("--") || scope == "long alias" => {
                let action = match arity {
                    "flag" => {
                        let class = class.unwrap_or(if boundary { "Boundary" } else { "Silent" });
                        format!("LongOption::{class}")
                    }
                    "required value, separate" => {
                        assert_eq!(
                            class,
                            Some("RcFile"),
                            "{spelling}: invalid value-taking Bash long option class"
                        );
                        let canonical = format!("--{}", spelling.trim_start_matches('-'));
                        format!("LongOption::RcFile({canonical:?})")
                    }
                    _ => panic!("{spelling}: invalid Bash long option arity"),
                };
                (&mut long, format!("{spelling:?}"), action)
            }
            "global" | "plus form" => {
                // Both signs use the same letter registration. The parser applies the sign.
                let letter = spelling
                    .strip_prefix(['-', '+'])
                    .unwrap()
                    .parse::<char>()
                    .unwrap();
                let action = match arity {
                    "flag" => {
                        let class = class.unwrap_or(if boundary { "Boundary" } else { "Plain" });
                        format!("ShortOption::{class}")
                    }
                    "optional value, separate" => {
                        let class = class.unwrap();
                        format!("ShortOption::Named(NamedList::{class})")
                    }
                    _ => panic!("{spelling}: invalid Bash short option arity"),
                };
                (&mut short, format!("{letter:?}"), action)
            }
            "set -o" => {
                assert_eq!(arity, "flag", "{spelling}");
                let name = spelling.strip_prefix("-o ").unwrap();
                let action = if let Some(letter) = row["parser"]["letter"].as_str() {
                    let letter = letter.parse::<char>().unwrap();
                    format!("NamedOption::SetLetter({letter:?})")
                } else {
                    let class = class.unwrap_or(if boundary { "Boundary" } else { "Silent" });
                    format!("NamedOption::{class}")
                };
                (&mut set, format!("{name:?}"), action)
            }
            "shopt -O" => {
                assert_eq!(arity, "flag", "{spelling}");
                let name = spelling.strip_prefix("-O ").unwrap();
                let class = class.unwrap_or(if boundary { "Boundary" } else { "Modeled" });
                let action = format!("NamedOption::Shopt({name:?}, ShoptMode::{class})");
                (&mut shopt, format!("{name:?}"), action)
            }
            _ => panic!("{spelling}: invalid Bash option scope {scope}"),
        };
        let dialect = match row["dialect"].as_str().unwrap() {
            "Bash 3.2" => 0,
            "Bash 5.3" => 1,
            dialect => panic!("{spelling}: invalid Bash dialect {dialect}"),
        };
        let entries: &mut [Option<String>; 2] = table.entry(key).or_default();
        if let Some(previous) = entries[dialect].replace(value.clone()) {
            assert_eq!(
                previous, value,
                "{spelling}: inconsistent Bash parser registration"
            );
        }
    }

    let mut generated = String::new();
    for (signature, table) in [
        (
            "pub(super) fn long_option(word: &str, bash32: bool) -> Option<LongOption>",
            long,
        ),
        (
            "pub(super) fn short_option(word: char, bash32: bool) -> Option<ShortOption>",
            short,
        ),
        (
            "fn named_set_option(word: &str, bash32: bool) -> Option<NamedOption>",
            set,
        ),
        (
            "fn named_shopt_option(word: &str, bash32: bool) -> Option<NamedOption>",
            shopt,
        ),
    ] {
        writeln!(generated, "{signature} {{\nSome(match (word, bash32) {{").unwrap();
        for (pattern, [legacy, current]) in table {
            match (legacy, current) {
                (Some(legacy), Some(current)) if legacy == current => {
                    writeln!(generated, "({pattern}, _) => {legacy},").unwrap();
                }
                (legacy, current) => {
                    for (value, bash32) in [(legacy, true), (current, false)] {
                        if let Some(value) = value {
                            writeln!(generated, "({pattern}, {bash32}) => {value},").unwrap();
                        }
                    }
                }
            }
        }
        generated.push_str("_ => return None,\n})\n}\n");
    }
    std::fs::write(out_dir.join("bash_options.rs"), generated).unwrap();
}
