//! Curl's URL glob expansion for filenames, not shell pathname expansion.

use effinterp_proto::AttrValue;

use crate::paths::escape_fs_glob_path;
use crate::word::Word;

use super::url_basename;

// Bound the finite name evidence. An expansion beyond the bound is unknown,
// not a partial list of the files curl could write.
const MAX_EXPANSIONS: usize = 256;

/// Names selected by a literal URL's brace lists and character/numeric
/// ranges, optionally substituted into the -o filename template.
pub(super) fn filename_globs(
    url: &Word,
    template: Option<&str>,
    no_clobber: bool,
) -> Option<AttrValue> {
    let mut remaining = url.as_literal()?;
    if remaining.contains('\\') {
        return None;
    }
    let mut expansions = vec![(String::new(), Vec::<String>::new())];
    while let Some(start) = remaining.find(['{', '[']) {
        let open = remaining.as_bytes()[start];
        let close = if open == b'{' { '}' } else { ']' };
        let end = start + 1 + remaining[start + 1..].find(close)?;
        let body = &remaining[start + 1..end];
        if open == b'[' && body.contains(':') && !body.contains('-') {
            // Bracketed IPv6 literals are not curl URL globs.
            for (url, _) in &mut expansions {
                url.push_str(&remaining[..=end]);
            }
        } else {
            let values = if open == b'{' {
                body.split(',').map(str::to_owned).collect::<Vec<_>>()
            } else {
                range_values(body)?
            };
            if values.len().checked_mul(expansions.len())? > MAX_EXPANSIONS
                || values
                    .iter()
                    .any(|value| value.contains(['{', '}', '[', ']']))
            {
                return None;
            }
            expansions = expansions
                .into_iter()
                .flat_map(|(prefix, captures)| {
                    values.iter().map(move |value| {
                        let mut url = prefix.clone();
                        url.push_str(&remaining[..start]);
                        url.push_str(value);
                        let mut captures = captures.clone();
                        captures.push(value.clone());
                        (url, captures)
                    })
                })
                .collect();
        }
        remaining = &remaining[end + 1..];
    }
    let mut names = Vec::new();
    for (mut url, captures) in expansions {
        url.push_str(remaining);
        let name = match template {
            Some(template) => substitute(template, &captures)?,
            None => url_basename(&Word::literal(url))?,
        };
        let name = name.rsplit('/').next()?;
        if name.is_empty() {
            return None;
        }
        let literal = escape_fs_glob_path(name);
        if no_clobber {
            names.push(AttrValue::String(format!("{literal}.*")));
        }
        names.push(AttrValue::String(literal));
    }
    Some(AttrValue::List(names))
}

fn range_values(body: &str) -> Option<Vec<String>> {
    let (range, step) = match body.split_once(':') {
        Some((range, step)) => (range, step.parse::<usize>().ok()?),
        None => (body, 1),
    };
    if step == 0 {
        return None;
    }
    let (first, last) = range.split_once('-')?;
    let values = if first.len() == 1
        && last.len() == 1
        && first.as_bytes()[0].is_ascii_alphabetic()
        && last.as_bytes()[0].is_ascii_alphabetic()
    {
        let first = first.as_bytes()[0];
        let last = last.as_bytes()[0];
        if first > last || first.is_ascii_lowercase() != last.is_ascii_lowercase() {
            return None;
        }
        (first..=last)
            .step_by(step)
            .map(|letter| char::from(letter).to_string())
            .collect()
    } else {
        let width = if first.starts_with('0') {
            first.len()
        } else {
            0
        };
        let first = first.parse::<u64>().ok()?;
        let last = last.parse::<u64>().ok()?;
        if first > last || (last - first) / step as u64 >= MAX_EXPANSIONS as u64 {
            return None;
        }
        (first..=last)
            .step_by(step)
            .map(|number| format!("{number:0width$}"))
            .collect()
    };
    Some(values)
}

fn substitute(template: &str, captures: &[String]) -> Option<String> {
    let mut name = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('#') {
        name.push_str(&rest[..start]);
        rest = &rest[start + 1..];
        let end = rest.bytes().take_while(u8::is_ascii_digit).count();
        if rest.starts_with('<') {
            return None;
        }
        if end == 0 {
            name.push('#');
            continue;
        }
        let index = rest[..end].parse::<usize>().ok()?.checked_sub(1)?;
        name.push_str(captures.get(index)?);
        rest = &rest[end..];
    }
    name.push_str(rest);
    Some(name)
}
