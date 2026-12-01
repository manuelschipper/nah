use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use super::rows;

pub(crate) fn generate_python(out_dir: &Path, source: &str) {
    let mut initial = BTreeMap::new();
    let mut long = BTreeMap::new();
    let mut short = BTreeMap::new();
    let mut xoptions = BTreeMap::new();

    // A parser registration is listed once, on the earliest pinned row
    // carrying it. The other releases still document their upstream options.
    for row in rows("python_option_catalogue.jsonl", source) {
        let Some(parser) = row.get("parser") else {
            continue;
        };
        let class = parser["class"].as_str().unwrap();
        let spelling = row["spelling"].as_str().unwrap();
        let arity = row["arity"].as_str().unwrap();
        let scope = row["scope"].as_str().unwrap();
        let available = parser["since_minor"]
            .as_u64()
            .map_or_else(String::new, |since| {
                format!(" if minor.is_none_or(|minor| minor >= {since})")
            });
        let entry = |value: String| (available.clone(), value);
        let previous = match scope {
            "X names" => xoptions.insert(
                format!("{:?}", spelling.strip_prefix("-X ").unwrap()),
                entry(format!("XOption::{class}")),
            ),
            "global" if parser["in_cluster"] == true => {
                let mode = match arity {
                    "flag" => "Help",
                    "required value, separate" => "HashBasedPycs",
                    _ => panic!("{spelling}: invalid long option arity"),
                };
                assert_eq!(class, mode, "{spelling}: inconsistent long option class");
                long.insert(
                    format!("{:?}", spelling.strip_prefix("--").unwrap()),
                    entry(format!("ClusterLong::{mode}")),
                )
            }
            "global" if !spelling.starts_with("--") => {
                let letter = spelling.strip_prefix('-').unwrap().parse::<char>().unwrap();
                let action = match arity {
                    "flag" => format!("ShortOption::Simple(ShortFlag::{class})"),
                    "required value, separate or attached" => {
                        format!("ShortOption::Argument(ShortArgument::{class})")
                    }
                    _ => panic!("{spelling}: invalid short option arity"),
                };
                short.insert(format!("{letter:?}"), entry(action))
            }
            "global" | "delimiter" | "windows" => {
                assert_eq!(arity, "flag", "{spelling}");
                let platform = if scope == "windows" {
                    " if os == OsDialect::Windows"
                } else {
                    ""
                };
                initial.insert(
                    format!("{spelling:?}"),
                    (platform.into(), format!("InitialOption::{class}")),
                )
            }
            _ => panic!("{spelling}: invalid Python option scope {scope}"),
        };
        assert!(
            previous.is_none(),
            "{spelling}: duplicate Python parser registration"
        );
    }

    let mut generated = String::new();
    for (signature, entries) in [
        (
            "initial_option(option: &str, os: OsDialect) -> Option<InitialOption>",
            initial,
        ),
        (
            "cluster_long_option(option: &str, minor: Option<u8>) -> Option<ClusterLong>",
            long,
        ),
        (
            "short_option(option: char, minor: Option<u8>) -> Option<ShortOption>",
            short,
        ),
        (
            "xoption_class(option: &str, minor: Option<u8>) -> Option<XOption>",
            xoptions,
        ),
    ] {
        writeln!(generated, "fn {signature} {{\nSome(match option {{").unwrap();
        for (pattern, (available, value)) in entries {
            writeln!(generated, "{pattern}{available} => {value},").unwrap();
        }
        generated.push_str("_ => return None,\n})\n}\n");
    }
    std::fs::write(out_dir.join("python_options.rs"), generated).unwrap();
}
