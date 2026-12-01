//! The top-level settings of a `pnpm-workspace.yaml`.
//!
//! pnpm 10.34.9 reads the file with `read-yaml-file` 2.1 through
//! `@zkochan/js-yaml` 0.0.11, a js-yaml 4 fork, and applies every top-level
//! key but `packages` and the catalogs as a setting, its text values passed
//! through `envReplace` (`readWorkspaceManifest` in
//! workspace/read-manifest/src/index.ts and `getOptionsFromPnpmSettings` in
//! config/config/src/getOptionsFromRootManifest.ts,
//! https://github.com/pnpm/pnpm/tree/v10.34.9). The file is parsed here with
//! the engine's YAML parser, which follows the same YAML 1.2 core schema
//! but rejects text the fork only warns about, such as deficient
//! indentation; that text is unknown here. A merge key (`<<`), which the
//! fork expands and this parser does not, is unknown as well.

use yaml_rust2::{Yaml, YamlLoader};

/// One top-level value of the manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum WorkspaceSetting {
    /// Text that `envReplace` leaves as it is.
    Text(String),
    /// Any other value.
    Other,
}

/// The manifest's top-level keys, `None` unless the parser reads the file
/// as one mapping (or nothing) without merge keys.
pub(super) fn parse_workspace_manifest(text: &str) -> Option<Vec<(String, WorkspaceSetting)>> {
    let documents = YamlLoader::load_from_str(text).ok()?;
    let mapping = match documents.as_slice() {
        [] | [Yaml::Null] => return Some(Vec::new()),
        [Yaml::Hash(mapping)] => mapping,
        _ => return None,
    };
    let mut settings = Vec::new();
    for (key, value) in mapping {
        // A key of another type cannot spell a setting name.
        let Yaml::String(key) = key else {
            continue;
        };
        if key == "<<" {
            return None;
        }
        let value = match value {
            Yaml::String(text) if !text.contains("${") => WorkspaceSetting::Text(text.clone()),
            _ => WorkspaceSetting::Other,
        };
        settings.push((key.clone(), value));
    }
    Some(settings)
}

#[cfg(test)]
mod tests {
    use super::{WorkspaceSetting, parse_workspace_manifest};

    #[test]
    fn workspace_manifest_values_read_as_the_yaml_parser_reads_them() {
        let text = "# settings\npackages:\n  - 'packages/*'\nstoreDir: /s/a # note\nlockfile: true\ncacheDir: '~/c'\nvirtualStoreDir: \"${X}/v\"\n";
        assert_eq!(
            parse_workspace_manifest(text),
            Some(vec![
                ("packages".into(), WorkspaceSetting::Other),
                ("storeDir".into(), WorkspaceSetting::Text("/s/a".into())),
                ("lockfile".into(), WorkspaceSetting::Other),
                ("cacheDir".into(), WorkspaceSetting::Text("~/c".into())),
                ("virtualStoreDir".into(), WorkspaceSetting::Other),
            ])
        );
        // A quoted scalar or flow collection that spans lines holds what
        // looks like a key at column 0: it is no setting, or, where the
        // parser rejects the indentation js-yaml only warns about, unknown.
        for spanning in [
            "x: \"\nstoreDir: /s\ny: z\"\n",
            "x: '\nstoreDir: /s\n'\n",
            "x: [\nstoreDir: /s\n]\n",
        ] {
            assert!(
                parse_workspace_manifest(spanning)
                    .is_none_or(|settings| settings.iter().all(|(key, _)| key != "storeDir")),
                "{spanning:?}"
            );
        }
        for uncertain in [
            "base: &b {storeDir: /a}\n<<: *b\n",
            "- /a\n",
            "a: b\n---\nc: d\n",
        ] {
            assert_eq!(parse_workspace_manifest(uncertain), None, "{uncertain:?}");
        }
        assert_eq!(parse_workspace_manifest(""), Some(Vec::new()));
    }
}
