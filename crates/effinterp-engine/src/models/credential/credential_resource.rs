//! Credential store identities are concrete only when every supplied component is a nonempty literal.

use crate::value::unresolved_resource;
use crate::word::{Word, WordPart};
use effinterp_proto::{ResourceExpr, ResourceIdentity};

/// Omitted components may denote a whole store. A symbolic component yields an unresolved resource.
pub(super) fn credential_resource(
    provider: &str,
    store: Option<&Word>,
    path: Option<&Word>,
) -> ResourceExpr {
    if store
        .into_iter()
        .chain(path)
        .any(|word| word.as_literal().is_none_or(str::is_empty))
    {
        return unresolved_resource("credential");
    }
    ResourceExpr::Concrete {
        identity: ResourceIdentity::CredentialStore {
            provider: provider.into(),
            store: store.and_then(Word::as_literal).map(str::to_owned),
            path: path.and_then(Word::as_literal).map(str::to_owned),
        },
    }
}
pub(super) fn named_credential_resource(
    provider: &str,
    store: Option<&Word>,
    path: Option<&Word>,
) -> ResourceExpr {
    path.map_or_else(
        || unresolved_resource("credential"),
        |path| credential_resource(provider, store, Some(path)),
    )
}
pub(super) fn credential_store_resource(provider: &str, store: Option<&Word>) -> ResourceExpr {
    store.map_or_else(
        || unresolved_resource("credential"),
        |store| credential_resource(provider, Some(store), None),
    )
}
pub(super) fn join_credential_path(first: Option<&Word>, second: Option<&Word>) -> Option<Word> {
    let words: Vec<_> = first.into_iter().chain(second).collect();
    if words.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for word in words {
        if !parts.is_empty() {
            parts.push(WordPart::Literal("/".into()));
        }
        parts.extend(word.parts.clone());
    }
    Some(Word::new(parts))
}

pub(super) fn named_secret_targets(
    provider: &str,
    store: Option<&Word>,
    names: &[Word],
    assignments: bool,
    store_read: bool,
) -> Vec<ResourceExpr> {
    if names.is_empty() {
        return vec![if store_read {
            credential_resource(provider, store, None)
        } else {
            unresolved_resource("credential")
        }];
    }
    names
        .iter()
        .map(|name| {
            let key = if assignments {
                // Only the key identifies the secret; a symbolic value is still a known write.
                match name.parts.first() {
                    Some(WordPart::Literal(text)) if text.contains('=') => {
                        Word::literal(text.split_once('=').unwrap().0)
                    }
                    _ => name.clone(),
                }
            } else {
                name.clone()
            };
            named_credential_resource(provider, store, Some(&key))
        })
        .collect()
}

/// The item a read selects, or its whole store when part of the selector is
/// symbolic: whichever item such a selector names, it is one of that store's.
pub(super) fn selected_item_or_store(
    provider: &str,
    store: Option<&Word>,
    item: &Word,
) -> ResourceExpr {
    let store = store.filter(|word| word.as_literal().is_some_and(|text| !text.is_empty()));
    let item = Some(item).filter(|word| word.as_literal().is_some_and(|text| !text.is_empty()));
    credential_resource(provider, store, item)
}
