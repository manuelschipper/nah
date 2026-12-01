//! The configuration git(1) reads from the `GIT_CONFIG_COUNT`,
//! `GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>` variables, which some
//! runtimes set in every command they start.

/// More pairs than this are not enumerated, which bounds the
/// variables a reader asks after.
const GIT_CONFIG_PAIR_LIMIT: u64 = 16;

/// `GIT_CONFIG_COUNT` as git reads it with `strtoul`: leading whitespace, an
/// optional sign, decimal digits, and nothing after them; `None` for a value
/// git refuses, including one above `INT_MAX`.
pub fn git_config_count(text: &str) -> Option<u64> {
    let trimmed = text.trim_start_matches([' ', '\t', '\n', '\u{b}', '\u{c}', '\r']);
    let (negative, digits) = match trimmed.as_bytes().first() {
        Some(b'-') => (true, &trimmed[1..]),
        Some(b'+') => (false, &trimmed[1..]),
        _ => (false, trimmed),
    };
    if digits.is_empty() {
        // No digits: strtoul consumes nothing, which only an empty value
        // leaves with nothing after it.
        return text.is_empty().then_some(0);
    }
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value = digits
        .trim_start_matches('0')
        .parse::<u64>()
        .ok()
        .or_else(|| digits.bytes().all(|byte| byte == b'0').then_some(0))?;
    // A negated nonzero count wraps to a huge unsigned value.
    let value = if negative && value != 0 {
        u64::MAX
    } else {
        value
    };
    (value <= i32::MAX as u64).then_some(value)
}

/// The `GIT_CONFIG_KEY_<n>` and `GIT_CONFIG_VALUE_<n>` names git reads for
/// the count `count`, the `GIT_CONFIG_COUNT` value; none for a count git
/// refuses or one past `GIT_CONFIG_PAIR_LIMIT`.
pub fn git_config_pair_names(count: &str) -> Vec<String> {
    let count = git_config_count(count).filter(|count| *count <= GIT_CONFIG_PAIR_LIMIT);
    (0..count.unwrap_or(0))
        .flat_map(|index| {
            [
                format!("GIT_CONFIG_KEY_{index}"),
                format!("GIT_CONFIG_VALUE_{index}"),
            ]
        })
        .collect()
}

/// Whether a `GIT_CONFIG_KEY_<n>` or `GIT_CONFIG_VALUE_<n>` name: git reads
/// one only as a pair `GIT_CONFIG_COUNT` counts.
pub fn is_git_config_pair_name(name: &str) -> bool {
    ["GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"]
        .iter()
        .any(|prefix| {
            name.strip_prefix(prefix)
                .is_some_and(|index| !index.is_empty())
        })
}

/// A git boolean config or option value Nah classifies: `true`,
/// `yes`, `on`, `false`, `no`, `off` or empty in any case, or a plain
/// decimal integer that every supported release accepts (within `i32`,
/// above its minimum, no leading zero), nonzero meaning true. git also
/// reads unit suffixes, hex and leading-zero octal (rejecting `08`) within
/// its own checks; those, and everything else, are `None`: a value the
/// reader does not classify.
pub fn git_config_bool(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "false" | "no" | "off" | "" => Some(false),
        number => {
            let digits = number.strip_prefix(['+', '-']).unwrap_or(number);
            (!digits.is_empty()
                && (digits == "0" || !digits.starts_with('0'))
                && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| number.parse::<i32>().ok())
            .flatten()
            // 2.39 refuses `i32::MIN`, which 2.55 accepts.
            .filter(|number| *number != i32::MIN)
            .map(|number| number != 0)
        }
    }
}

/// Decode the bounded `GIT_CONFIG_COUNT` pairs. The reader's outer option
/// says whether a variable is supplied; its inner option is its known text.
/// A missing variable, unknown key/count or invalid or excessive count
/// has no complete decoding. A supplied, unknown value retains its key.
/// Callers classify the settings; decoding never makes them safe to run.
pub fn git_config_environment_pairs(
    value: impl Fn(&str) -> Option<Option<String>>,
) -> Option<Vec<(String, Option<String>)>> {
    let count = value("GIT_CONFIG_COUNT")??;
    if git_config_count(&count).is_none_or(|count| count > GIT_CONFIG_PAIR_LIMIT) {
        return None;
    }
    git_config_pair_names(&count)
        .chunks_exact(2)
        .map(|pair| {
            let key = value(&pair[0])??;
            let value = value(&pair[1])?;
            (!key.is_empty()).then_some((key, value))
        })
        .collect()
}
