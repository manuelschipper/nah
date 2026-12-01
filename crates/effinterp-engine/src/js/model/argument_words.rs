//! Words recovered from JavaScript expressions and subprocess argv arrays.

use effinterp_proto::{ResourceExpr, ResourceIdentity};
use oxc_ast::ast::{ArrayExpressionElement, Expression};

use super::TRACKED_ARGV_INDEX_LIMIT;
use crate::js::aggregate_source_string_members::{SOURCE_SPREAD_TAIL, source_wildcard_key};
use crate::js::expression_values::{cooked_template_string, unparen};
use crate::js::walker::JsWalker;
use crate::word::{Word, WordPart};

/// Recover a string literal or a cooked template with no substitutions.
pub(super) fn js_literal_string(expr: &Expression<'_>) -> Option<String> {
    match unparen(expr) {
        Expression::StringLiteral(value) => Some(value.value.as_str().to_string()),
        Expression::TemplateLiteral(value) if value.expressions.is_empty() => {
            cooked_template_string(value)
        }
        _ => None,
    }
}

fn resource_to_word(expr: &ResourceExpr) -> Word {
    match expr {
        ResourceExpr::Literal { value } => Word::literal(value.clone()),
        ResourceExpr::Concrete {
            identity: ResourceIdentity::FsPath { path },
        } => Word::literal(path.clone()),
        _ => Word::new(vec![WordPart::Unknown]),
    }
}

impl<'a> JsWalker<'_, 'a> {
    /// Recover subprocess argv in array order, keeping an unknown word for holes.
    pub(super) fn argv_words_from_array_elements(
        &self,
        elements: &[ArrayExpressionElement<'a>],
    ) -> Vec<Word> {
        let mut words = Vec::new();
        for element in elements {
            match element {
                ArrayExpressionElement::SpreadElement(spread) => {
                    words.extend(self.argv_words_from_spread(&spread.argument));
                }
                ArrayExpressionElement::Elision(_) => {
                    words.push(Word::new(vec![WordPart::Unknown]));
                }
                element => {
                    if let Some(expr) = element.as_expression() {
                        words.push(self.js_expression_word(expr));
                    } else {
                        words.push(Word::new(vec![WordPart::Unknown]));
                    }
                }
            }
        }
        words
    }

    fn argv_words_from_spread(&self, expr: &Expression<'a>) -> Vec<Word> {
        match unparen(expr) {
            Expression::ArrayExpression(arr) => self.argv_words_from_array_elements(&arr.elements),
            expr => self
                .tracked_argv_words(expr)
                .unwrap_or_else(|| vec![Word::new(vec![WordPart::Unknown])]),
        }
    }

    fn consecutive_argv_words(&self, prefix: &str) -> Vec<Word> {
        let mut words = Vec::new();
        for index in 0..TRACKED_ARGV_INDEX_LIMIT {
            let key = format!("{prefix}{index}");
            match self.source_env.get(&key) {
                Some(resource) => words.push(resource_to_word(resource)),
                None if self.unbounded_source_env.contains(&key) => {
                    words.push(Word::new(vec![WordPart::Unknown]));
                }
                None => break,
            }
        }
        // A recovered-but-oversized argv must not drop the tail silently:
        // one Unknown word lets the command model degrade its own domains.
        if words.len() == TRACKED_ARGV_INDEX_LIMIT {
            let overflow = format!("{prefix}{TRACKED_ARGV_INDEX_LIMIT}");
            if self.source_env.contains_key(&overflow)
                || self.unbounded_source_env.contains(&overflow)
            {
                words.push(Word::new(vec![WordPart::Unknown]));
            }
        }
        words
    }

    /// Recover a named argv array from tracked indexed bindings, keeping unknown spreads visible.
    pub(super) fn tracked_argv_words(&self, expr: &Expression<'a>) -> Option<Vec<Word>> {
        let Expression::Identifier(id) = unparen(expr) else {
            return None;
        };
        let name = id.name.as_str();
        let mut words = self.consecutive_argv_words(&format!("{name}."));
        let tail = self.consecutive_argv_words(&format!("{name}.{SOURCE_SPREAD_TAIL}."));
        let wildcard = source_wildcard_key(name);
        let unknown_spread = self.unbounded_source_env.contains(&wildcard)
            || self.source_env.contains_key(&wildcard)
            || !tail.is_empty();
        if unknown_spread {
            // Keep a visible hole for the unknown-length spread, then any
            // literals that followed it, so neither side is dropped silently.
            words.push(Word::new(vec![WordPart::Unknown]));
            words.extend(tail);
        }
        if words.is_empty() { None } else { Some(words) }
    }

    /// Lower an argument word using source-string evidence before positional bindings.
    pub(in crate::js) fn js_expression_word(&self, expr: &Expression<'a>) -> Word {
        if let Some(mut resource) = crate::js::source_string::source_string_resource(
            expr,
            &self.source_env,
            &self.unbounded_source_env,
            self.process_runtime,
            &self.evaluated_source_strings,
        ) {
            // Lower home-directory markers before forming launch arguments;
            // unresolved environment values remain symbolic for the bridge.
            self.substitute_host_literals(&mut resource);
            return crate::nest::argument_word(&resource);
        }
        match unparen(expr) {
            Expression::StringLiteral(s) => Word::literal(s.value.as_str()),
            Expression::TemplateLiteral(t) if t.expressions.is_empty() => cooked_template_string(t)
                .map(Word::literal)
                .unwrap_or_else(|| Word::new(vec![WordPart::Unknown])),
            Expression::Identifier(id) => {
                if let Some(resource) = crate::js::source_string::source_string_resource(
                    expr,
                    &self.source_env,
                    &self.unbounded_source_env,
                    self.process_runtime,
                    &self.evaluated_source_strings,
                ) {
                    return resource_to_word(&resource);
                }
                match self.param_env.get(id.name.as_str()) {
                    Some(resource) => resource_to_word(resource),
                    None => Word::new(vec![WordPart::Unknown]),
                }
            }
            _ => Word::new(vec![WordPart::Unknown]),
        }
    }
}
