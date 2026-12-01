//! Exception handlers match language-local builtin identities.

use serde::{Deserialize, Serialize};

use super::MAX_EXN_NAMES;

/// Language of a builtin exception symbol. Bindings are language-local and
/// never consult this table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LangTag {
    Python,
    Ruby,
    Php,
    Java,
}

/// A resolved exception identity: a builtin table entry, or a same-scope binding.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Symbol {
    Builtin { lang: LangTag, name: String },
    Binding { name: String },
}

impl Symbol {
    pub fn py(name: &str) -> Self {
        Self::Builtin {
            lang: LangTag::Python,
            name: name.to_string(),
        }
    }

    pub fn rb(name: &str) -> Self {
        Self::Builtin {
            lang: LangTag::Ruby,
            name: name.to_string(),
        }
    }

    pub fn php(name: &str) -> Self {
        Self::Builtin {
            lang: LangTag::Php,
            name: name.to_string(),
        }
    }

    pub fn java(name: &str) -> Self {
        Self::Builtin {
            lang: LangTag::Java,
            name: name.to_string(),
        }
    }

    pub fn binding(name: &str) -> Self {
        Self::Binding {
            name: name.to_string(),
        }
    }
}

/// What a path throws. `Unknown` is not a mismatch: it is unproved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[derive(Default)]
pub enum Exn {
    #[default]
    Unknown,
    Named {
        names: Vec<Symbol>,
    },
}

impl Exn {
    pub fn is_unknown(&self) -> bool {
        match self {
            Self::Unknown => true,
            Self::Named { names } => names.is_empty(),
        }
    }

    pub fn named(symbol: Symbol) -> Self {
        Self::Named {
            names: vec![symbol],
        }
    }

    pub fn names(mut names: Vec<Symbol>) -> Self {
        names.sort();
        names.dedup();
        if names.is_empty() || names.len() > MAX_EXN_NAMES {
            Self::Unknown
        } else {
            Self::Named { names }
        }
    }

    /// Union of two throw labels. `Unknown` absorbs; too many names widen.
    pub fn join(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            (Self::Named { names: mut left }, Self::Named { names: right }) => {
                left.extend(right);
                Self::names(left)
            }
        }
    }
}

/// What a handler claims to catch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Catch {
    Any,
    Unknown,
    Named { names: Vec<Symbol> },
}

impl Catch {
    pub(crate) fn named(symbol: Symbol) -> Self {
        Self::Named {
            names: vec![symbol],
        }
    }

    pub(crate) fn names(mut names: Vec<Symbol>) -> Self {
        names.sort();
        names.dedup();
        if names.is_empty() || names.len() > MAX_EXN_NAMES {
            Self::Unknown
        } else {
            Self::Named { names }
        }
    }
}

/// How a throw relates to a handler. `Maybe` is unknown control: it intersects
/// success but cannot witness that a normal completion exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExceptionMatch {
    Yes,
    No,
    Maybe,
}

fn builtin_parent(lang: LangTag, name: &str) -> Option<&'static str> {
    match (lang, name) {
        (
            LangTag::Python,
            "RuntimeError" | "ValueError" | "TypeError" | "AttributeError" | "IndexError"
            | "KeyError" | "AssertionError" | "ZeroDivisionError" | "NameError" | "StopIteration"
            | "OSError",
        ) => Some("Exception"),
        (LangTag::Python, "Exception") => Some("BaseException"),
        (LangTag::Python, "SystemExit") => Some("BaseException"),
        (LangTag::Ruby, "RuntimeError" | "ArgumentError") => Some("StandardError"),
        (LangTag::Ruby, "StandardError") => Some("Exception"),
        (LangTag::Php, "ValueError" | "TypeError") => Some("Error"),
        (LangTag::Php, "Error" | "Exception") => Some("Throwable"),
        (LangTag::Java, "NullPointerException") => Some("RuntimeException"),
        (LangTag::Java, "RuntimeException") => Some("Exception"),
        (LangTag::Java, "Exception" | "Error") => Some("Throwable"),
        _ => None,
    }
}

fn is_subtype(lang: LangTag, child: &str, parent: &str) -> bool {
    if child == parent {
        return true;
    }
    let mut cur = child;
    for _ in 0..8 {
        match builtin_parent(lang, cur) {
            Some(next) if next == parent => return true,
            Some(next) if next == cur => return false,
            Some(next) => cur = next,
            None => return false,
        }
    }
    false
}

fn catches_one(thrown: &Symbol, handler: &Symbol) -> ExceptionMatch {
    match (thrown, handler) {
        (
            Symbol::Builtin {
                lang: thrown_lang,
                name: child,
            },
            Symbol::Builtin {
                lang: handler_lang,
                name: parent,
            },
        ) if thrown_lang == handler_lang => {
            if is_subtype(*thrown_lang, child, parent) {
                ExceptionMatch::Yes
            } else {
                ExceptionMatch::No
            }
        }
        _ => ExceptionMatch::Maybe,
    }
}

fn catches(exn: &Exn, catch: &Catch) -> ExceptionMatch {
    match (exn, catch) {
        (_, Catch::Any) => ExceptionMatch::Yes,
        (Exn::Unknown, _) => ExceptionMatch::Maybe,
        (_, Catch::Unknown) => ExceptionMatch::Maybe,
        (Exn::Named { names: thrown }, Catch::Named { names: handlers }) => {
            if thrown.is_empty() || handlers.is_empty() {
                return ExceptionMatch::Maybe;
            }
            let mut all_yes = true;
            let mut all_no = true;
            for thrown in thrown {
                let mut any_yes = false;
                let mut all_handlers_no = true;
                for handler in handlers {
                    match catches_one(thrown, handler) {
                        ExceptionMatch::Yes => {
                            any_yes = true;
                            all_handlers_no = false;
                        }
                        ExceptionMatch::No => {}
                        ExceptionMatch::Maybe => all_handlers_no = false,
                    }
                }
                match (any_yes, all_handlers_no) {
                    (true, _) => all_no = false,
                    (false, true) => all_yes = false,
                    (false, false) => {
                        all_yes = false;
                        all_no = false;
                    }
                }
            }
            if all_yes {
                ExceptionMatch::Yes
            } else if all_no {
                ExceptionMatch::No
            } else {
                ExceptionMatch::Maybe
            }
        }
    }
}

/// Keep concrete exception labels when an additional label is unknown.
pub(super) fn stamp_exn(slot: &mut Exn, exn: Exn) {
    if slot.is_unknown() {
        *slot = exn;
    } else if !exn.is_unknown() {
        *slot = slot.clone().join(exn);
    }
}

/// An exhausted budget leaves the exception handler match unproved.
pub(super) fn match_exception_handler(
    exn: &Exn,
    catch: &Catch,
    charge: &mut dyn FnMut(u64, u64) -> bool,
) -> ExceptionMatch {
    let names = match (exn, catch) {
        (Exn::Named { names }, Catch::Named { names: handlers }) => names.len() + handlers.len(),
        _ => 1,
    };
    if !charge(names as u64, 0) {
        return ExceptionMatch::Maybe;
    }
    catches(exn, catch)
}

#[cfg(test)]
mod tests {
    use super::{Catch, ExceptionMatch, Exn, Symbol, catches};

    #[test]
    fn builtin_handlers_distinguish_match_mismatch_and_unknown() {
        assert_eq!(
            catches(
                &Exn::named(Symbol::py("RuntimeError")),
                &Catch::named(Symbol::py("Exception"))
            ),
            ExceptionMatch::Yes
        );
        assert_eq!(
            catches(
                &Exn::named(Symbol::py("RuntimeError")),
                &Catch::named(Symbol::py("ValueError"))
            ),
            ExceptionMatch::No
        );
        assert_eq!(
            catches(
                &Exn::named(Symbol::py("SystemExit")),
                &Catch::named(Symbol::py("Exception"))
            ),
            ExceptionMatch::No
        );
        assert_eq!(
            catches(&Exn::Unknown, &Catch::named(Symbol::py("ValueError"))),
            ExceptionMatch::Maybe
        );
        assert_eq!(
            catches(&Exn::named(Symbol::py("RuntimeError")), &Catch::Any),
            ExceptionMatch::Yes
        );
        assert_eq!(
            catches(
                &Exn::named(Symbol::binding("E")),
                &Catch::named(Symbol::binding("E"))
            ),
            ExceptionMatch::Maybe
        );
        assert_eq!(
            catches(
                &Exn::named(Symbol::binding("RuntimeError")),
                &Catch::named(Symbol::py("Exception"))
            ),
            ExceptionMatch::Maybe
        );
    }
}
