//! How pnpm 10 reads one layer of its npm-style configuration: an `.npmrc`
//! file, or the `npm_config_*` environment.
//!
//! The files are read by `@pnpm/npm-conf` 3.0.3 through `config-chain`,
//! which parses them with `ini` 1.3.8 (`decode` and `unsafe`), then gives
//! every key and value to `Conf.add` (`parseKey`, `parseField` in
//! `lib/util.js`, https://github.com/pnpm/npm-conf/tree/v3.0.3/lib).
//! Only what those readings make certain is read here: a value in quotes,
//! one that expands `${...}`, and a key that is not plain text stay unknown,
//! and a file with a `[section]` is unknown as a whole.

/// One setting of a layer as pnpm reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum NpmrcValue {
    /// Text whose reading is certain.
    Text(String),
    /// A flag, a null, a list, or text whose reading is not certain.
    Other,
}

/// The settings of one `.npmrc`, `None` unless every key's reading is
/// certain. A later line for a key replaces the earlier value.
pub(super) fn parse_npmrc(text: &str) -> Option<Vec<(String, NpmrcValue)>> {
    let mut settings: Vec<(String, NpmrcValue)> = Vec::new();
    // `ini` splits on every run of line breaks.
    for line in text.split(['\r', '\n']) {
        if line.is_empty() || line.trim_start().starts_with([';', '#']) {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            return None;
        }
        // `^([^=]+)(=(.*))?$`: a line that starts with `=` names no key.
        let (key, value) = match line.split_once('=') {
            Some(("", _)) => continue,
            Some((key, value)) => (key, Some(value)),
            None => (line, None),
        };
        let key = ini_unquoted(key)?;
        // A `[]` key is a list; `${...}` in a key may name any setting.
        if key.contains("${") || key == "__proto__" {
            return None;
        }
        let value = match value.map(ini_unquoted) {
            // `ini` reads `true`, `false` and `null` as those values, as
            // `npm_field` does.
            Some(Some(text)) => npm_field(&text),
            _ => NpmrcValue::Other,
        };
        let (key, value) = match key.strip_suffix("[]") {
            Some(list) if key.len() > 2 => (list.to_owned(), NpmrcValue::Other),
            _ => (key, value),
        };
        match settings.iter_mut().find(|(known, _)| *known == key) {
            Some((_, known)) => *known = value,
            None => settings.push((key, value)),
        }
    }
    Some(settings)
}

/// `ini`'s `unsafe` for text outside quotes: trimmed, cut at the first
/// unescaped `;` or `#`, with `\\`, `\;` and `\#` unescaped. `None` for
/// quoted text, which `ini` reads as JSON.
fn ini_unquoted(text: &str) -> Option<String> {
    let text = text.trim();
    let quoted = |quote: char| text.len() > 1 && text.starts_with(quote) && text.ends_with(quote);
    if quoted('"') || quoted('\'') {
        return None;
    }
    let mut unescaped = String::new();
    let mut escaped = false;
    for character in text.chars() {
        if escaped {
            if !matches!(character, '\\' | ';' | '#') {
                unescaped.push('\\');
            }
            unescaped.push(character);
            escaped = false;
        } else if matches!(character, ';' | '#') {
            break;
        } else if character == '\\' {
            escaped = true;
        } else {
            unescaped.push(character);
        }
    }
    if escaped {
        unescaped.push('\\');
    }
    Some(unescaped.trim().to_owned())
}

/// `parseField` for a text setting: trimmed, a value in double quotes read
/// as JSON, the words `true`, `false`, `null` and `undefined` read as those
/// values, and `${...}` expanded from the environment.
pub(super) fn npm_field(text: &str) -> NpmrcValue {
    let text = text.trim();
    if (text.len() > 1 && text.starts_with('"') && text.ends_with('"'))
        || matches!(text, "true" | "false" | "null" | "undefined")
        || text.contains("${")
    {
        return NpmrcValue::Other;
    }
    NpmrcValue::Text(text.to_owned())
}

/// The setting an `npm_config_*` variable sets (`envKeyToSetting`): the
/// rest of its name lowercased, every `_` after the first character read
/// as `-`. Variables are matched without regard to case.
pub(super) fn npm_environment_key(name: &str) -> Option<String> {
    let prefix = name.get(..11)?;
    if !prefix.eq_ignore_ascii_case("npm_config_") {
        return None;
    }
    let rest = name[11..].to_ascii_lowercase();
    let mut key = String::with_capacity(rest.len());
    for (index, character) in rest.chars().enumerate() {
        key.push(if index > 0 && character == '_' {
            '-'
        } else {
            character
        });
    }
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::{NpmrcValue, npm_environment_key, parse_npmrc};

    #[test]
    fn npmrc_lines_read_only_where_the_ini_reading_is_certain() {
        let text = "; comment\r\n# comment\n\nregistry=https://registry.npmjs.org/\nstore-dir = /s/a ; note\nstore-dir=/s/b\\#c\nauto-install-peers\n=ignored\nlist[]=a\n";
        assert_eq!(
            parse_npmrc(text),
            Some(vec![
                (
                    "registry".into(),
                    NpmrcValue::Text("https://registry.npmjs.org/".into())
                ),
                ("store-dir".into(), NpmrcValue::Text("/s/b#c".into())),
                ("auto-install-peers".into(), NpmrcValue::Other),
                ("list".into(), NpmrcValue::Other),
            ])
        );
        for other in [
            "store-dir=\"/s\"\n",
            "store-dir='/s'\n",
            "store-dir=${HOME}/s\n",
            "store-dir=true\n",
            "store-dir=undefined\n",
        ] {
            assert_eq!(
                parse_npmrc(other),
                Some(vec![("store-dir".into(), NpmrcValue::Other)]),
                "{other:?}"
            );
        }
        for uncertain in [
            "[pnpm]\nstore-dir=/s\n",
            "${KEY}=/s\n",
            "\"store-dir\"=/s\n",
        ] {
            assert_eq!(parse_npmrc(uncertain), None, "{uncertain:?}");
        }
        assert_eq!(
            npm_environment_key("NPM_CONFIG_STORE_DIR").as_deref(),
            Some("store-dir")
        );
        assert_eq!(npm_environment_key("npm_config__x").as_deref(), Some("_x"));
        assert_eq!(npm_environment_key("npm_confi"), None);
    }
}
