//! The shell's own comparisons read its variables, including unexported
//! assignments, whereas launched utilities receive its exported environment.

use super::{
    Shell,
    lex::{Seg, ShellSpan, WordTok},
    shell_env::ShellEnv,
};
use crate::builder::PlanBuilder;
use crate::locale_match::{
    LocaleCategory, LocaleValue, bracket_locale_categories, observes_host_environment,
    record_locale_match, select_locale,
};

impl Shell<'_> {
    pub(super) fn record_shell_locale_match(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        span: ShellSpan,
        kind: &str,
        category: LocaleCategory,
    ) {
        let node = self.span_node(builder, span);
        let selection = select_locale(category, |name| {
            if env.unset.contains(name) {
                return (LocaleValue::Unset, false);
            }
            if let Some(entry) = env.vars.get(name) {
                if !entry.script_set && self.nest.injected_environment_node_for(name).is_some() {
                    return (LocaleValue::Unknown, false);
                }
                return (
                    entry
                        .literal_in_condition(builder, &env.chain_held)
                        .map_or(LocaleValue::Unknown, |value| {
                            LocaleValue::Literal(value.to_owned())
                        }),
                    !entry.script_set && observes_host_environment(builder, self.nest, name),
                );
            }
            if self.nest.injected_environment_node_for(name).is_some() {
                return (LocaleValue::Unknown, false);
            }
            let value = if self.nest.environment_is_closed()
                || self
                    .nest
                    .host_environment_context()
                    .is_some_and(|host| host.env_unset.contains(name))
            {
                LocaleValue::Unset
            } else {
                LocaleValue::Unobserved
            };
            (value, observes_host_environment(builder, self.nest, name))
        });
        record_locale_match(builder, kind, &selection, &[node]);
    }

    pub(super) fn record_shell_pattern_locale(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        span: ShellSpan,
        pattern: &str,
        regex: bool,
    ) {
        for category in bracket_locale_categories(pattern) {
            if !regex && category == LocaleCategory::Collation && env.glob_ascii_ranges {
                continue;
            }
            self.record_shell_locale_match(
                builder,
                env,
                span,
                category.bracket_match_kind(),
                category,
            );
        }
    }

    /// Read glob words before their case folding or listing expansion removes
    /// the pattern. Finite alternatives can each carry a glob.
    pub(super) fn record_pathname_locales(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        span: ShellSpan,
        word: &crate::word::Word,
    ) {
        fn glob_categories(
            word: &crate::word::Word,
            glob: &mut bool,
            categories: &mut Vec<LocaleCategory>,
        ) {
            use crate::word::WordPart;
            for part in &word.parts {
                match part {
                    WordPart::Glob(pattern) => {
                        *glob = true;
                        for category in bracket_locale_categories(pattern) {
                            if !categories.contains(&category) {
                                categories.push(category);
                            }
                        }
                    }
                    WordPart::Union(words) => {
                        for word in words {
                            glob_categories(word, glob, categories);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut glob = false;
        let mut categories = Vec::new();
        glob_categories(word, &mut glob, &mut categories);
        for category in categories {
            if category != LocaleCategory::Collation || !env.glob_ascii_ranges {
                self.record_shell_locale_match(
                    builder,
                    env,
                    span,
                    category.bracket_match_kind(),
                    category,
                );
            }
        }
        if glob && env.nocaseglob {
            self.record_shell_locale_match(
                builder,
                env,
                span,
                "shell_nocaseglob",
                LocaleCategory::CharacterType,
            );
        }
    }

    pub(super) fn record_case_pattern_locales(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        patterns: &[super::parse::CaseLocalePattern],
    ) {
        for pattern in patterns {
            if env.nocasematch {
                self.record_shell_locale_match(
                    builder,
                    env,
                    pattern.span,
                    "shell_nocasematch",
                    LocaleCategory::CharacterType,
                );
            }
            if self.zsh_case_flag_after(builder, pattern.span.start)
                || pattern
                    .words
                    .iter()
                    .any(|word| self.zsh_case_flag_after(builder, word.span.end))
            {
                self.record_shell_locale_match(
                    builder,
                    env,
                    pattern.span,
                    "zsh_case_flag",
                    LocaleCategory::CharacterType,
                );
            }
            for word in &pattern.words {
                for segment in &word.segs {
                    if let Seg::Literal {
                        text,
                        quoted: false,
                    } = segment
                    {
                        self.record_shell_pattern_locale(builder, env, word.span, text, false);
                    }
                }
            }
        }
    }

    /// Inspect the actual conditional operators, rather than treating the
    /// mere presence of `shopt -s nocasematch` as a comparison.
    pub(super) fn record_conditional_locale_matches(
        &self,
        builder: &mut PlanBuilder,
        env: &ShellEnv,
        words: &[WordTok],
    ) {
        for (index, word) in words.iter().enumerate() {
            let Some(operator) = super::parse::unquoted_literal_text(word) else {
                continue;
            };
            if !matches!(operator.as_str(), "=" | "==" | "!=" | "=~") {
                continue;
            }
            if env.nocasematch {
                self.record_shell_locale_match(
                    builder,
                    env,
                    word.span,
                    "shell_nocasematch",
                    LocaleCategory::CharacterType,
                );
            }
            if self.zsh_case_flag_after(builder, word.span.end)
                || words
                    .get(index + 1)
                    .is_some_and(|pattern| self.zsh_case_flag_after(builder, pattern.span.end))
            {
                self.record_shell_locale_match(
                    builder,
                    env,
                    word.span,
                    "zsh_case_flag",
                    LocaleCategory::CharacterType,
                );
            }
            let Some(pattern) = words.get(index + 1) else {
                continue;
            };
            for segment in &pattern.segs {
                if let Seg::Literal {
                    text,
                    quoted: false,
                } = segment
                {
                    self.record_shell_pattern_locale(
                        builder,
                        env,
                        pattern.span,
                        text,
                        operator == "=~",
                    );
                }
            }
        }
    }
    /// The common shell tokenizer treats the `#` within zsh's unquoted
    /// pattern flag as a comment. Recognize it at the pattern position without
    /// changing how the shell frontend plans the rest of that command.
    pub(super) fn zsh_case_flag_after(&self, builder: &PlanBuilder, offset: u32) -> bool {
        matches!(
            builder.script_interpreter(),
            crate::builder::ScriptInterpreter::Program("zsh")
        ) && self
            .source
            .get(offset as usize..)
            .is_some_and(|text| text.trim_start_matches([' ', '\t']).starts_with("(#i)"))
    }
}
