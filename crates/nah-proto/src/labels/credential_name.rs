//! Classifies credential names and search indicators.

pub const CREDENTIAL_NAMES: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AZURE_CLIENT_SECRET",
    "DATABASE_URL",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "NPM_TOKEN",
    "OPENAI_API_KEY",
    "PGPASSWORD",
    "TWINE_PASSWORD",
    "VAULT_TOKEN",
];

/// Nah's credential variable catalog; producers retain names without classifying sensitivity.
pub fn is_credential_name(name: &str) -> bool {
    CREDENTIAL_NAMES.contains(&name)
}

/// Prefixes under which a frontend framework embeds a variable in the client
/// bundle it ships, so the value is public by design (`VITE_MAPS_API_KEY`).
const CLIENT_PUBLIC_PREFIXES: &[&str] = &[
    "NEXT_PUBLIC_",
    "VITE_",
    "REACT_APP_",
    "EXPO_PUBLIC_",
    "NUXT_PUBLIC_",
    "PUBLIC_",
    "GATSBY_",
    "VUE_APP_",
    "STORYBOOK_",
];

/// Whether an environment variable's name says it holds a credential: a
/// catalogued name, or one whose last words name a secret
/// (`STRIPE_SECRET_KEY`, `SLACK_BOT_TOKEN`, `REDIS_PASSWORD`). A name under a
/// client-public prefix, or with a word saying it is public
/// (`STRIPE_PUBLISHABLE_KEY`), is not: the value ships to browsers. A token of
/// a known format in such a variable is still caught by its format. An access
/// key alone (`MINIO_ACCESS_KEY`) is an identifier, not a secret, and a
/// `_FILE` name holds a path.
pub fn is_credential_shaped_name(name: &str) -> bool {
    if is_credential_name(name) {
        return true;
    }
    let name = name.to_ascii_uppercase();
    let words = name.split('_').collect::<Vec<_>>();
    if CLIENT_PUBLIC_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || words
            .iter()
            .any(|word| matches!(*word, "PUBLIC" | "PUBLISHABLE"))
    {
        return false;
    }
    match words.as_slice() {
        [.., "API" | "SECRET" | "PRIVATE", "KEY"] => true,
        [.., last] => matches!(
            *last,
            "TOKEN" | "SECRET" | "PASSWORD" | "PASSWD" | "PASSPHRASE" | "APIKEY"
        ),
        [] => false,
    }
}

/// Recognizes credential indicators in a search query, including explicit case folding.
pub fn is_credential_search(query: &str) -> bool {
    const INDICATORS: &[&str] = &[
        "AKIA",
        "ASIA",
        "ghp_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
    ];
    if let Some(query) = query.strip_prefix("(?i)") {
        INDICATORS.iter().any(|indicator| {
            query
                .to_ascii_lowercase()
                .contains(&indicator.to_ascii_lowercase())
        })
    } else {
        INDICATORS.iter().any(|indicator| query.contains(indicator))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_shaped_names_end_in_a_secret_word() {
        for (name, expected) in [
            ("PGPASSWORD", true),
            ("STRIPE_SECRET_KEY", true),
            ("SLACK_BOT_TOKEN", true),
            ("redis_password", true),
            ("HF_TOKEN", true),
            ("NEXT_PUBLIC_MAPS_API_KEY", false),
            ("VITE_MAPS_API_KEY", false),
            ("react_app_maps_api_key", false),
            ("STORYBOOK_CHROMATIC_TOKEN", false),
            ("STRIPE_PUBLISHABLE_KEY", false),
            ("MINIO_ACCESS_KEY", false),
            ("AWS_ACCESS_KEY_ID", false),
            ("DB_PASSWORD_FILE", false),
            ("TOKENIZERS_PARALLELISM", false),
            ("SSH_AUTH_SOCK", false),
        ] {
            assert_eq!(is_credential_shaped_name(name), expected, "{name}");
        }
    }
}
