//! A gcloud format must print the selected field or its containing object to establish disclosure.

/// Full JSON and YAML output preserves every field. Other printers require a supported projection.
pub(super) fn gcloud_format_selects(format: &str, selects: impl Fn(&str) -> bool) -> bool {
    let name_end = format
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .unwrap_or(format.len());
    let (printer, mut rest) = format.split_at(name_end);
    if let Some(attributes) = rest.strip_prefix('[') {
        let Some((_, after)) = attributes.split_once(']') else {
            return false;
        };
        rest = after;
    }
    if rest.is_empty() {
        return matches!(printer, "json" | "yaml");
    }
    let Some(projection) = rest
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
    else {
        return false;
    };
    // Quoted label text could hide separators, so it is not interpreted.
    if projection.contains(['"', '\'']) {
        return false;
    }
    let mut keys = Vec::new();
    let (mut depth, mut start) = (0, 0);
    for (index, c) in projection.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth == 0 => {
                keys.push(&projection[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    keys.push(&projection[start..]);
    matches!(
        printer,
        "json" | "yaml" | "value" | "get" | "csv" | "table" | "list" | "flattened" | "text"
    ) && keys.into_iter().any(|key| {
        let key = key.split_once(':').map_or(key, |(key, _)| key).trim();
        selects(key)
    })
}
