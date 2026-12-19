//! Which paths a `find` whose output something reads may print. The model
//! states its tests on the read of each start path, so that a reader Nah
//! resolves no operand of can still be tied to the names it was handed.

use effinterp_proto::{AttrValue, Effect};

use super::FindDepths;
use super::find_arguments::find_may_print_entry;
use super::find_expression::{FindPrimaryReach, find_expression};
use crate::models::InvocationCtx;
use crate::models::common::Attrs;
use crate::word::{Word, WordPart};

const ATTRIBUTE: &str = "find_printed_paths";

/// The expression of a `find` as it applies to the entries of one start path.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindPrintedPaths {
    /// The start path as the command spells it, which `-path` tests read;
    /// `None` for one the engine did not resolve.
    start: Option<String>,
    /// The expression's words; `None` for one the engine did not resolve.
    tests: Vec<Option<String>>,
    min_depth: usize,
    max_depth: Option<usize>,
    /// `-depth` or `-delete` visits a directory last, so `-prune` skips
    /// nothing.
    prunes: bool,
}

impl FindPrintedPaths {
    pub(super) fn new(
        ctx: &InvocationCtx,
        start: &Word,
        tests: &[Word],
        depths: FindDepths,
    ) -> Self {
        Self {
            start: start.as_literal().map(str::to_owned),
            tests: tests
                .iter()
                .map(|test| test.as_literal().map(str::to_owned))
                .collect(),
            min_depth: depths.min,
            max_depth: depths.max,
            prunes: !ctx
                .argv
                .iter()
                .any(|word| matches!(word.as_literal(), Some("-depth" | "-d" | "-delete"))),
        }
    }

    pub(super) fn add_to(&self, attributes: &mut Attrs) {
        attributes.insert(
            ATTRIBUTE.into(),
            AttrValue::String(serde_json::to_string(self).expect("find tests serialize")),
        );
    }

    /// Recover the tests a `find` states on its read of a start path.
    pub fn from_effect(effect: &Effect) -> Option<Self> {
        let AttrValue::String(tests) = effect.attributes.get(ATTRIBUTE)? else {
            return None;
        };
        serde_json::from_str(tests).ok()
    }

    /// Whether some test spells `name` as its value or as the last component
    /// of it, as `-name NAME` does.
    pub fn tests_spell(&self, name: &str) -> bool {
        self.tests
            .iter()
            .flatten()
            .any(|test| test.rsplit('/').next() == Some(name))
    }

    /// Whether find may print the regular file `relative` names below the
    /// start path (empty for the start path itself). Only tests the model
    /// applies leave it out.
    pub fn may_print_file(&self, relative: &str) -> bool {
        let depth = relative.split('/').filter(|name| !name.is_empty()).count();
        if depth < self.min_depth || self.max_depth.is_some_and(|max| depth > max) {
            return false;
        }
        let Some(start) = &self.start else {
            return true;
        };
        let tests = self
            .tests
            .iter()
            .map(|test| {
                test.as_deref()
                    .map_or_else(|| Word::new(vec![WordPart::Unknown]), Word::literal)
            })
            .collect::<Vec<_>>();
        let spelled = |below: &str| match below {
            "" => start.clone(),
            _ if start.ends_with('/') => format!("{start}{below}"),
            _ => format!("{start}/{below}"),
        };
        // Every action that prints the entry itself, or hands it to a command
        // that may, runs where the tests before it pass; with none, find
        // prints what the whole expression passes.
        let mut actions = tests
            .iter()
            .enumerate()
            .filter(|(_, word)| word.as_literal().is_some_and(find_may_print_entry))
            .map(|(at, _)| at)
            .collect::<Vec<_>>();
        if actions.is_empty() {
            actions.push(tests.len());
        }
        actions.into_iter().any(|at| {
            let Some(expression) = find_expression(&tests[..at]) else {
                return true;
            };
            let visit = |below: &str, kind| {
                let (mut action, mut prune) = (FindPrimaryReach::No, FindPrimaryReach::No);
                expression.evaluate_find_expression(
                    &spelled(below),
                    Some(kind),
                    true,
                    &mut action,
                    &mut prune,
                );
                (action, prune)
            };
            // A directory above the entry that find prunes hides it.
            let above = std::iter::once("")
                .filter(|_| !relative.is_empty())
                .chain(relative.match_indices('/').map(|(end, _)| &relative[..end]));
            !(self.prunes
                && above
                    .enumerate()
                    .filter(|(depth, _)| *depth >= self.min_depth)
                    .any(|(_, directory)| visit(directory, 'd').1 == FindPrimaryReach::Yes))
                && visit(relative, 'f').0 != FindPrimaryReach::No
        })
    }
}
