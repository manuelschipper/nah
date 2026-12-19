use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::Path;

use serde_json::Value;

#[path = "bash_options.rs"]
mod bash_options;
#[path = "coreutils_options.rs"]
mod coreutils_options;
#[path = "find_options.rs"]
mod find_options;
#[path = "findstr_options.rs"]
mod findstr_options;
#[path = "gh_options.rs"]
mod gh_options;
#[path = "package_manager_options.rs"]
mod package_manager_options;
#[path = "python_options.rs"]
mod python_options;
pub(super) use bash_options::generate_bash;
pub(super) use coreutils_options::{generate_cat, generate_rm};
pub(super) use find_options::generate_find;
pub(super) use findstr_options::generate_findstr;
pub(super) use gh_options::generate_gh_options;
pub(super) use package_manager_options::generate_package_manager_options;
pub(super) use python_options::generate_python;

pub(super) fn generate_git(out_dir: &Path, source: &str) {
    let mut generated = String::new();
    let mut scopes = BTreeMap::<String, Vec<(u64, String)>>::new();

    for row in rows("git_option_catalogue.jsonl", source) {
        let scope = row["scope"].as_str().unwrap();
        // A scope with no registered options still has a parser.
        let entries = scopes.entry(scope.into()).or_default();
        let Some(parser) = row.get("parser") else {
            continue;
        };
        let spelling = row["spelling"].as_str().unwrap();
        let (short, long) = if spelling.starts_with("--") {
            (text(parser, "short", ""), spelling)
        } else {
            (spelling, "")
        };
        let arity = parser["arity"].as_str().unwrap();
        let negative = text(parser, "negative", "");
        let alias = text(parser, "alias", "");
        let boundary = row["effect"] == "boundary";
        let attached = parser.get("attached").is_some_and(|v| v.as_bool().unwrap());
        let reach = text(parser, "discard_reach", "Unknown");
        entries.push((
            parser["order"].as_u64().unwrap(),
            format!(
                "OptionSpec {{ short: {short:?}, long: {long:?}, arity: Arity::{arity}, negative: {negative:?}, alias: {alias:?}, boundary: {boundary}, attached: {attached}, discard_reach: DiscardReach::{reach} }},"
            ),
        ));
        for (class, field, name) in [
            ("preserves_discard_for", "keys", "DISCARD_CONFIG_KEYS"),
            (
                "preserves_discard_for",
                "sections",
                "DISCARD_CONFIG_SECTIONS",
            ),
            (
                "preserves_content_selection_for",
                "keys",
                "CONTENT_SELECTION_CONFIG_KEYS",
            ),
            (
                "preserves_content_selection_for",
                "non_history_keys",
                "NON_HISTORY_CONTENT_SELECTION_CONFIG_KEYS",
            ),
        ] {
            if let Some(settings) = parser.get(class) {
                let values: Vec<_> = settings[field]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .collect();
                writeln!(generated, "pub(super) const {name}: &[&str] = &{values:?};").unwrap();
            }
        }
    }

    generated.push_str(
        "pub(super) fn options(scope: &str) -> Option<&'static [OptionSpec]> {\nSome(match scope {\n",
    );
    for (scope, mut entries) in scopes {
        entries.sort_unstable_by_key(|(order, _)| *order);
        writeln!(generated, "{scope:?} => &[").unwrap();
        for (order, (expected, entry)) in entries.into_iter().enumerate() {
            assert_eq!(expected, order as u64, "{scope}: invalid option order");
            writeln!(generated, "{entry}").unwrap();
        }
        generated.push_str("],\n");
    }
    generated.push_str("_ => return None,\n})\n}\n");
    std::fs::write(out_dir.join("git_options.rs"), generated).unwrap();
}

fn rows<'a>(name: &'a str, source: &'a str) -> impl Iterator<Item = Value> + 'a {
    source.lines().enumerate().map(move |(line, text)| {
        serde_json::from_str(text).unwrap_or_else(|err| panic!("{name}:{}: {err}", line + 1))
    })
}

fn text<'a>(row: &'a Value, key: &str, default: &'a str) -> &'a str {
    row.get(key)
        .map_or(default, |value| value.as_str().unwrap())
}
