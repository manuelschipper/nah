//! Declared literal shapes and the audited grammars that prove them.

use effinterp_model_schema::LiteralShapeDeclaration;

use super::super::jq_environment_read::jq_environment_read;
use super::super::literals::{
    audited_github_issue_url, audited_go_duration, audited_go_integer, audited_http_header_field,
    audited_repository_selector, proven_go_template_subset, proven_permission_mode,
};

/// Literal shapes test an already literal argument against the declared grammar.
pub(super) fn literal_has_shape(value: &str, shape: &LiteralShapeDeclaration) -> bool {
    match shape {
        LiteralShapeDeclaration::Nonempty => !value.is_empty(),
        LiteralShapeDeclaration::OneOf { values } => values.iter().any(|allowed| allowed == value),
        LiteralShapeDeclaration::NonemptyAssignment => value
            .split_once('=')
            .is_some_and(|(name, value)| !name.is_empty() && !value.is_empty()),
        LiteralShapeDeclaration::HttpHeaderField => audited_http_header_field(value),
        LiteralShapeDeclaration::RepositorySelector => audited_repository_selector(value),
        LiteralShapeDeclaration::GithubIssueUrl => audited_github_issue_url(value),
        LiteralShapeDeclaration::DnsHostname => {
            idna::domain_to_ascii_strict(value.strip_suffix('.').unwrap_or(value)).is_ok()
        }
        LiteralShapeDeclaration::GoTemplateSubset { allowed_functions } => {
            proven_go_template_subset(value, allowed_functions)
        }
        LiteralShapeDeclaration::GoDuration => audited_go_duration(value),
        LiteralShapeDeclaration::GitRef => {
            !value.is_empty()
                && value != "@"
                && !value.ends_with('.')
                && !value.contains("..")
                && !value.contains("@{")
                && !value
                    .bytes()
                    .any(|byte| byte <= b' ' || byte == 127 || b"~^:?*[\\".contains(&byte))
                && value.split('/').all(|part| {
                    !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock")
                })
        }
        LiteralShapeDeclaration::Integer { min, canonical } => {
            value.parse::<i64>().is_ok_and(|number| {
                min.is_none_or(|min| number >= min) && (!canonical || number.to_string() == value)
            })
        }
        LiteralShapeDeclaration::GoInteger { min } => {
            audited_go_integer(value).is_some_and(|number| min.is_none_or(|min| number >= min))
        }
        LiteralShapeDeclaration::AsciiWord { max_bytes } => {
            !value.is_empty()
                && max_bytes.is_none_or(|max| value.len() <= max)
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        }
        LiteralShapeDeclaration::PermissionMode { grant } => proven_permission_mode(value, *grant),
        LiteralShapeDeclaration::SlashPath {
            min_components,
            max_components,
        } => {
            let mut components = value.split('/');
            let valid = components.all(|part| {
                !part.is_empty()
                    && !matches!(part, "." | "..")
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            });
            valid
                && min_components.is_none_or(|min| value.split('/').count() >= min)
                && max_components.is_none_or(|max| value.split('/').count() <= max)
        }
        LiteralShapeDeclaration::JqEnvironmentRead { read } => {
            jq_environment_read(value) == Some(*read)
        }
        LiteralShapeDeclaration::Suffix { value: suffix } => value.ends_with(suffix),
        LiteralShapeDeclaration::Prefix { value: prefix } => value.starts_with(prefix),
        LiteralShapeDeclaration::QuotedProgram { program, arguments } => value
            .strip_suffix(arguments.as_str())
            .and_then(|word| word.strip_prefix('\'')?.strip_suffix('\''))
            .is_some_and(|quoted| {
                // Requoting rejects anything but one quoted word, such as
                // `'/bin/echo' '/nah'`.
                let path = quoted.replace("'\"'\"'", "'");
                path.replace('\'', "'\"'\"'") == quoted
                    && path.starts_with('/')
                    && path.rsplit('/').next() == Some(program.as_str())
            }),
    }
}

#[cfg(test)]
mod tests {
    use effinterp_model_schema::LiteralShapeDeclaration;

    use super::literal_has_shape;

    #[test]
    fn go_integer_shape_matches_base_zero_parse_int() {
        let shape = LiteralShapeDeclaration::GoInteger { min: None };
        for value in [
            "0",
            "10",
            "+5",
            "-0",
            "1_000",
            "0b101",
            "0B101",
            "0o17",
            "077",
            "0_7",
            "0x10",
            "0x_10",
            "9223372036854775807",
            "-9223372036854775808",
        ] {
            assert!(literal_has_shape(value, &shape), "{value}");
        }
        for value in [
            "",
            "+",
            "-",
            "08",
            "_1",
            "1_",
            "0x__1",
            "0x",
            "9223372036854775808",
            "-9223372036854775809",
        ] {
            assert!(!literal_has_shape(value, &shape), "{value}");
        }

        let positive = LiteralShapeDeclaration::GoInteger { min: Some(1) };
        assert!(literal_has_shape("0x1", &positive));
        assert!(!literal_has_shape("0", &positive));
        assert!(!literal_has_shape("-0", &positive));
    }
}
