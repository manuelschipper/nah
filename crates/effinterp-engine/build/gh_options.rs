use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::path::Path;

use serde_json::Value;

use super::rows;

/// Generate GitHub CLI command and option tables with inherited flags resolved.
pub(crate) fn generate_gh_options(out_dir: &Path, sources: &str, options: &str) {
    let sources: Value = serde_json::from_str(sources).expect("pinned gh command paths");
    let root = serde_json::json!({
        "path": "", "aliases": [], "project_repo": false, "declared": false
    });
    let commands: BTreeMap<_, _> = sources["commands"]
        .as_array()
        .unwrap()
        .iter()
        .chain([&root])
        .map(|command| (command["path"].as_str().unwrap(), command))
        .collect();
    let rows: Vec<_> = rows("gh_options.jsonl", options).collect();
    let mut scopes = BTreeMap::<&str, Vec<_>>::new();
    let mut known = BTreeSet::new();
    let mut generated = String::from("static OPTIONS: &[GhOption] = &[\n");

    for (index, row) in rows.iter().enumerate() {
        let path = row["path"].as_str().unwrap();
        assert!(
            commands.contains_key(path),
            "unknown gh command path: {path}"
        );
        let spelling = row["spelling"].as_str().unwrap();
        let short = row["short"].as_str();
        known.extend(std::iter::once(spelling).chain(short));
        let kind = match row["kind"].as_str().unwrap() {
            kind if kind.starts_with("Bool") => "Bool",
            "NilBoolFlag" => "NilBool",
            "ShortHelp" => "ShortHelp",
            kind if kind.starts_with("StringSlice") || kind.starts_with("StringArray") => {
                "Repeated"
            }
            "DurationVar" => "Duration",
            kind if kind.starts_with("Int") => "Int",
            "Uint16Var" => "Uint16",
            kind if kind.starts_with("Uint") => "Uint",
            _ => "Scalar",
        };
        let switch = matches!(kind, "Bool" | "NilBool" | "ShortHelp");
        let inherited = row["inherited"].as_bool().unwrap_or(false);
        scopes
            .entry(path)
            .or_default()
            .push((spelling, short, index, switch, inherited));
        let canonical = row["canonical"].as_str().unwrap();
        let action = row["action"]
            .as_str()
            .unwrap()
            .split('_')
            .map(|word| {
                let (first, rest) = word.split_at(1);
                first.to_ascii_uppercase() + rest
            })
            .collect::<String>();
        let values = row.get("values").map(strings).unwrap_or_default();
        writeln!(
            generated,
            "GhOption {{ canonical: {canonical:?}, kind: GhOptionKind::{kind}, action: Action::{action}, values: &{values:?} }},"
        )
        .unwrap();
    }
    let known: Vec<_> = known.into_iter().collect();
    writeln!(generated, "];\nstatic KNOWN_OPTIONS: &[&str] = &{known:?};").unwrap();
    generated.push_str("static COMMANDS: &[GhCommand] = &[\n");
    for (path, command) in commands {
        let aliases = strings(&command["aliases"]);
        let project_repo = command["project_repo"].as_bool().unwrap();
        let declared = command["declared"].as_bool().unwrap();
        let mut options = BTreeMap::new();
        // Ancestors are sorted first. Local spellings shadow inherited ones,
        // and within each scope the last registration of a spelling wins.
        for (&owner, rows) in &scopes {
            let local = owner == path;
            if local
                || owner.is_empty()
                || path
                    .strip_prefix(owner)
                    .is_some_and(|tail| tail.starts_with(' '))
            {
                for &(spelling, short, index, switch, inherited) in rows {
                    if local || inherited {
                        for name in std::iter::once(spelling).chain(short) {
                            options.insert(name, (index, switch));
                        }
                    }
                }
            }
        }
        let entries: Vec<_> = options
            .iter()
            .map(|(&name, &(index, _))| (name, index))
            .collect();
        let (switches, values): (Vec<_>, Vec<_>) =
            options.keys().copied().partition(|name| options[name].1);
        writeln!(
            generated,
            "GhCommand {{ path: {path:?}, aliases: &{aliases:?}, project_repo: {project_repo}, declared: {declared}, options: &{entries:?}, spec: FlagSpec {{ allow_abbreviation: false, known_flags: &{switches:?}, value_flags: &{values:?} }} }},"
        )
        .unwrap();
    }
    generated.push_str("];\n");
    std::fs::write(out_dir.join("gh_options.rs"), generated).unwrap();
}

fn strings(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_str().unwrap())
        .collect()
}
