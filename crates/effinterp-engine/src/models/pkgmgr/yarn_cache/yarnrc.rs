//! How Yarn Classic reads a `.yarnrc` file, and the rc files its launcher
//! merges before it runs a command (src/rc.js and src/util/rc.js of the
//! 1.22 releases, https://github.com/yarnpkg/yarn/tree/v1.22.22/src).
//!
//! A `.yarnrc` is read with Yarn's lockfile parser
//! (src/lockfile/parse.js), which falls back to YAML when its own grammar
//! fails. Only the lines whose lockfile reading is certain are read here:
//! comments, blank lines, and one unindented `key value` pair per line. A
//! file with anything else, and every `.yarnrc.yml` file, is unknown.

/// One value of a `.yarnrc` line, as the lockfile tokenizer types it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum YarnrcValue {
    Text(String),
    Flag(bool),
    Number,
}

/// The pairs of a `.yarnrc` in the order their keys first appear, `None`
/// unless every line has a certain lockfile reading. A later pair for a key
/// replaces the value of an earlier one.
pub(super) fn parse_yarnrc(text: &str) -> Option<Vec<(String, YarnrcValue)>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // A merge conflict is read as two variants, and a lone carriage return
    // changes which spaces indent; neither is read here.
    if text.contains("<<<<<<<") || text.replace("\r\n", "\n").contains('\r') {
        return None;
    }
    let mut pairs: Vec<(String, YarnrcValue)> = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let mut tokens = Vec::new();
        let mut rest = line;
        loop {
            let after_spaces = rest.trim_start_matches(' ');
            // A leading space is an indent: at the top level it ends the
            // parse early, or fails it when odd.
            if after_spaces.len() != rest.len() && tokens.is_empty() {
                return None;
            }
            rest = after_spaces;
            if rest.is_empty() {
                break;
            }
            if let Some(comment) = rest.strip_prefix('#') {
                if lockfile_version_too_new(comment) {
                    return None;
                }
                break;
            }
            let (token, remainder) = next_token(rest)?;
            tokens.push(token);
            rest = remainder;
        }
        match <[YarnrcValue; 2]>::try_from(tokens) {
            // A repeated key keeps its first place, as a JavaScript object does.
            Ok([YarnrcValue::Text(key), value]) => {
                match pairs.iter_mut().find(|(known, _)| *known == key) {
                    Some((_, known)) => *known = value,
                    None => pairs.push((key, value)),
                }
            }
            Err(tokens) if tokens.is_empty() => {}
            _ => return None,
        }
    }
    Some(pairs)
}

/// A `# yarn lockfile vN` comment past version 1 fails the lockfile parse.
fn lockfile_version_too_new(comment: &str) -> bool {
    comment
        .trim()
        .strip_prefix("yarn lockfile v")
        .is_some_and(|version| {
            !version.is_empty()
                && version.bytes().all(|byte| byte.is_ascii_digit())
                && version != "1"
        })
}

/// One token as Yarn's tokenizer reads it, followed by a space or the end of
/// the line; any other token, or a token running into another, is `None`.
fn next_token(input: &str) -> Option<(YarnrcValue, &str)> {
    let (token, rest) = if input.starts_with('"') {
        // The tokenizer ends a string at the first quote whose preceding
        // backslash is not itself escaped, then decodes it as JSON.
        let bytes = input.as_bytes();
        let end = (1..bytes.len()).find(|&index| {
            bytes[index] == b'"'
                && !(bytes[index - 1] == b'\\' && bytes.get(index.wrapping_sub(2)) != Some(&b'\\'))
        })? + 1;
        let text = serde_json::from_str::<String>(&input[..end]).ok()?;
        (YarnrcValue::Text(text), &input[end..])
    } else {
        let end = input.find([' ', ':', ',']).unwrap_or(input.len());
        let word = &input[..end];
        let token = if word.bytes().all(|byte| byte.is_ascii_digit()) {
            YarnrcValue::Number
        } else if word == "true" || word == "false" {
            YarnrcValue::Flag(word == "true")
        } else if word.starts_with("true")
            || word.starts_with("false")
            || word.contains('\t')
            || !word.bytes().next().is_some_and(|byte| {
                byte.is_ascii_alphabetic() || matches!(byte, b'/' | b'.' | b'-')
            })
        {
            return None;
        } else {
            YarnrcValue::Text(word.to_owned())
        };
        (token, &input[end..])
    };
    (rest.is_empty() || rest.starts_with(' ')).then_some((token, rest))
}

/// Keys whose value `src/rc.js` resolves against the rc file's folder once
/// their `--` and `<command>.` prefixes are removed. A value that is not
/// text makes that resolution throw.
const RC_PATH_KEYS: [&str; 6] = [
    "yarn-path",
    "cache-folder",
    "global-folder",
    "modules-folder",
    "cwd",
    "offline-cache-folder",
];

/// The setting a key names once `src/rc.js` strips `--` and every
/// `<segment>.` prefix from it.
fn rc_setting_name(key: &str) -> &str {
    let mut name = key.strip_prefix("--").unwrap_or(key);
    while let Some(index) = name.find('.').filter(|index| *index > 0) {
        name = &name[index + 1..];
    }
    name
}

/// A `.yarnrc` value, resolved as `src/rc.js` resolves a path key, or
/// `None` where that resolution throws.
pub(super) fn resolve_rc_value(file: &str, key: &str, value: YarnrcValue) -> Option<YarnrcValue> {
    if !RC_PATH_KEYS.contains(&rc_setting_name(key)) {
        return Some(value);
    }
    let YarnrcValue::Text(text) = value else {
        return None;
    };
    let folder = file.rsplit_once('/').map_or("/", |(folder, _)| folder);
    let folder = if folder.is_empty() { "/" } else { folder };
    Some(YarnrcValue::Text(crate::paths::join_file(
        Some(folder),
        &text,
    )?))
}

#[cfg(test)]
mod tests {
    use super::{YarnrcValue, parse_yarnrc};

    #[test]
    fn yarnrc_lines_read_only_where_the_lockfile_reading_is_certain() {
        let text = "# THIS IS AN AUTOGENERATED FILE.\n# yarn lockfile v1\n\n\nlastUpdateCheck 1700000000000\n\"--cache-folder\" \"/c d\"\ncache-folder ./x # note\n";
        assert_eq!(
            parse_yarnrc(text),
            Some(vec![
                ("lastUpdateCheck".into(), YarnrcValue::Number),
                ("--cache-folder".into(), YarnrcValue::Text("/c d".into())),
                ("cache-folder".into(), YarnrcValue::Text("./x".into())),
            ])
        );
        for uncertain in [
            "  cache-folder /x\n",
            "cache-folder: /x\n",
            "cache-folder /a:b\n",
            "cache-folder\n",
            "a b c d\n",
            "cache-folder trueish\n",
            "cache-folder 1x\n",
            "cache-folder ~/x\n",
            "env:\n  A b\n",
            "cache-folder \"/x\n",
            "# yarn lockfile v2\n",
            "a b\rc d\n",
        ] {
            assert_eq!(parse_yarnrc(uncertain), None, "{uncertain:?}");
        }
    }
}
