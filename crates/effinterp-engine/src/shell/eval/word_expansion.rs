//! Shell word expansion: how a lexed word token becomes analysis `Word`s through
//! brace, parameter, variable and glob expansion and IFS field splitting.

use std::borrow::Cow;

use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, Domain, ExecutionNodeRef, Port, ProvenanceRef,
    ResourceExpr, ResourceIdentity,
};

use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::flow::{Descriptor, FlowRef, FlowStage};
use crate::shell::lex::{Seg, ShellSpan, WordTok};
use crate::shell::shell_env::{ArrayValue, ShellEnv};
use crate::shell::{
    CapturedName, Converted, MAX_ARGV_VARIANTS, MAX_BRACE_EXPANSIONS, OPAQUE_DOMAINS,
    PendingAssign, Shell, WordExpansion, brace, converted_bytes, parse,
};
use crate::word::{ShellFile, Word, WordPart};

use super::nested_shell_source::NestedShellMode;
use super::obfuscated_command::{resolved_path_lookup, substitution_hides_name, unmodeled_printer};
use super::redirection::{descriptor_word, names_own_process_entry};
use super::source_and_eval::note_expanded_assignments;

pub(super) mod array_expansion;
pub(in crate::shell) mod field_splitting;
pub(super) mod parameter_expansion;
pub(super) mod pathname_expansion;
mod tilde_expansion;
pub(super) mod variable_expansion;

use field_splitting::{
    effective_ifs, field_split_expansion, ifs_joined_fields, split_substitution_argv_fields,
    splits_substitution_output, unquoted_output_stays_one_word, uses_default_ifs,
};
use pathname_expansion::{
    expand_unquoted_globs, has_pathname_pattern_syntax, leaves_glob_bracket_open,
};
use tilde_expansion::{expands_assignment_tilde, split_assignment_tilde};

/// Most components a `dotglob` pattern may start with a wildcard, each of
/// which doubles the patterns it is read as.
const MAX_DOTGLOB_COMPONENTS: usize = 4;

/// Bound parameter-default recursion by counting `${` markers in the default word.
const MAX_PARAMETER_DEFAULT_MARKERS: usize = 31;

#[derive(Clone, Copy)]
struct WordConversionMode {
    expand_variable_patterns: bool,
    resolve_transforms: bool,
}

/// Parts and provenance accumulated in segment order for one word.
#[derive(Default)]
struct WordConversion {
    pending_assigns: Vec<PendingAssign>,
    parts: Vec<WordPart>,
    unquoted_expansions: Vec<std::ops::Range<usize>>,
    assign_nodes: Vec<ProvenanceRef>,
    alts: Vec<String>,
    unresolved_default_override: bool,
    producers: Vec<FlowRef>,
}

impl Shell<'_> {
    /// Brace failures retain one unknown word and a boundary at the original span.
    pub(in crate::shell) fn brace_words(
        &self,
        builder: &mut PlanBuilder,
        tok: &WordTok,
    ) -> Vec<WordTok> {
        match brace::expand(tok, MAX_BRACE_EXPANSIONS) {
            brace::BraceExpansion::Words(words) => words,
            result => {
                match result {
                    brace::BraceExpansion::Unsupported(span) => self.opaque_boundary(
                        builder,
                        BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                        BoundaryClass::Unsupported,
                        "brace expansion: non-literal sequence endpoint",
                        span,
                    ),
                    brace::BraceExpansion::Overflow { produced } => {
                        let node = self.span_node(builder, tok.span);
                        let raw = &self.source[tok.span.start as usize..tok.span.end as usize];
                        builder.boundary(Boundary {
                            reason: BoundaryReason::LIMIT_SATURATED,
                            class: BoundaryClass::Limit,
                            scope: effinterp_proto::BoundaryScope::Invocation,
                            affected_resource: None,
                            callee: None,
                            domains: OPAQUE_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                            provenance: vec![node],
                            limit: Some("max_brace_expansions".to_string()),
                            detail: Some(format!(
                                "brace expansion of {raw:?} yields {produced} words (cap 256)"
                            )),
                        });
                    }
                    brace::BraceExpansion::Words(_) => unreachable!(),
                }
                vec![WordTok {
                    segs: vec![Seg::Special],
                    span: tok.span,
                }]
            }
        }
    }

    /// Convert command words into candidate argv lists. A word that is
    /// exactly `"$@"` splices the positional parameters; exactly
    /// `"${name[@]}"` splices the array's elements, one candidate argv per
    /// possible value, capped at MAX_ARGV_VARIANTS. An unknown or over-wide
    /// splice stays a single symbolic word. Lists that exceed max_shell_words
    /// retain the known prefix and one symbolic tail.
    pub(in crate::shell) fn expand_words(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        toks: &[WordTok],
        expand_braces: bool,
        command_words: bool,
    ) -> WordExpansion {
        let max_words = usize::try_from(self.nest.limits.max_shell_words).unwrap_or(usize::MAX);
        let capacity = toks.len().min(max_words).saturating_add(1);
        let mut variants: Vec<Vec<Converted>> = vec![Vec::with_capacity(capacity)];
        let mut overflowed = false;
        let mut first_retained_token = None;
        let assignment_tilde = command_words && expands_assignment_tilde(builder, env, toks);
        'tokens: for (token_index, original) in toks.iter().enumerate() {
            // Conditional operands retain literal braces, but still evaluate substitutions.
            let mut words = if expand_braces {
                self.brace_words(builder, original)
            } else {
                vec![original.clone()]
            };
            if assignment_tilde && token_index > 0 {
                for word in &mut words {
                    if let Some(split) = split_assignment_tilde(word) {
                        *word = split;
                    }
                }
            }
            for tok in &words {
                if variants.iter().all(|variant| variant.len() > max_words) {
                    // The tail is no longer retained, but its expansions still run.
                    // Analyze their effects without materializing large splices.
                    if field_split_expansion(tok, command_words && token_index == 0)
                        && !uses_default_ifs(env)
                    {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "field splitting with non-default IFS",
                            tok.span,
                        );
                    }
                    self.parameter_substitution_boundary(builder, tok);
                    for seg in &tok.segs {
                        match seg {
                            Seg::Env { name, .. } | Seg::Param { name, .. } => {
                                self.record_environment_read(builder, env, name, tok.span);
                            }
                            Seg::CommandSub { source, span, .. } => {
                                let start = builder.effects_len() as u32;
                                if let Some(execution) = self.nested_shell_source(
                                    builder,
                                    env,
                                    source,
                                    *span,
                                    NestedShellMode::Capture(None),
                                    None,
                                ) && (start..builder.effects_len() as u32).any(|effect| {
                                    crate::flow::environment_stdout_effect(builder, effect)
                                }) {
                                    builder.redirect_execution_stdout(execution);
                                }
                            }
                            Seg::Arith { span }
                                if self.literal_arithmetic(env, *span).is_none() =>
                            {
                                self.opaque_boundary(
                                    builder,
                                    BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                    BoundaryClass::Unsupported,
                                    "arithmetic expansion",
                                    *span,
                                )
                            }
                            Seg::Arith { .. } => {}
                            Seg::ProcSub { span } => self.opaque_boundary(
                                builder,
                                BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                BoundaryClass::Unsupported,
                                "process substitution",
                                *span,
                            ),
                            _ => {}
                        }
                    }
                    continue;
                }
                let charge_words = |builder: &mut PlanBuilder, appended: &[Converted]| {
                    appended.is_empty()
                        || self.charge(
                            builder,
                            appended.len() as u64,
                            appended.iter().map(converted_bytes).sum(),
                            tok.span,
                        )
                };
                let mut pathname_facts_after_fields = false;
                let definite_args = env.positional.as_ref().and_then(|args| args.definite());
                let mut choices: Vec<Vec<Converted>> = match tok.segs.as_slice() {
                    [] => vec![Vec::new()],
                    [Seg::AllArgs { .. }] if definite_args.is_some() => {
                        vec![definite_args.unwrap().to_vec()]
                    }
                    [Seg::ArrayAll { name, .. }] => self
                        .array_splice_candidates(builder, env, name, variants.len())
                        .unwrap_or_else(|| {
                            vec![vec![self.convert_word_with_pathname_facts(
                                builder,
                                env,
                                tok,
                                true,
                                token_index != 0,
                                expand_braces,
                            )]]
                        }),
                    _ if command_words
                        && token_index == 0
                        && effective_ifs(env)
                            .is_some_and(|ifs| ifs_joined_fields(tok, &ifs).is_some()) =>
                    {
                        let ifs = effective_ifs(env).unwrap();
                        let fields = ifs_joined_fields(tok, &ifs).unwrap_or_default();
                        pathname_facts_after_fields = true;
                        vec![
                            fields
                                .into_iter()
                                .map(|field| Converted {
                                    pending_assigns: Vec::new(),
                                    word: {
                                        let mut parts = vec![WordPart::Literal(field.clone())];
                                        expand_unquoted_globs(
                                            &mut parts,
                                            false,
                                            self.nest.path_platform,
                                        );
                                        Word::new(parts)
                                    },
                                    raw: field,
                                    span: tok.span,
                                    assign_nodes: Vec::new(),
                                    alts: Vec::new(),
                                    unresolved_default_override: false,
                                    producers: Vec::new(),
                                    unquoted_substitution: false,
                                    captured_name: CapturedName::Visible,
                                    quoted_substitution: false,
                                    expanded_writes: None,
                                })
                                .collect(),
                        ]
                    }
                    _ if self.tilde_default_stays_one_field(builder, env, tok) => {
                        vec![vec![self.convert_word_with_pathname_facts(
                            builder,
                            env,
                            tok,
                            true,
                            command_words || token_index != 0,
                            expand_braces,
                        )]]
                    }
                    _ if field_split_expansion(tok, command_words && token_index == 0)
                        && (uses_default_ifs(env)
                            || command_words
                                && token_index == 0
                                && effective_ifs(env).is_some()) =>
                    {
                        let mut converted = self.convert_word_with_pathname_facts(
                            builder,
                            env,
                            tok,
                            false,
                            command_words || token_index != 0,
                            expand_braces,
                        );
                        if let [part @ WordPart::Value(_)] = converted.word.parts.as_mut_slice() {
                            select_unread_shell_scalar(builder, env, part, false);
                        }
                        pathname_facts_after_fields = true;
                        let ifs = effective_ifs(env).unwrap();
                        self.split_unquoted_argv_fields(builder, env, tok, converted, &ifs)
                    }
                    _ if field_split_expansion(tok, command_words && token_index == 0) => {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "field splitting with non-default IFS",
                            tok.span,
                        );
                        vec![vec![self.convert_word_with_pathname_facts(
                            builder,
                            env,
                            tok,
                            true,
                            command_words || token_index != 0,
                            expand_braces,
                        )]]
                    }
                    // Known output of an unquoted command substitution splits
                    // on the IFS, so `git $(printf 'reset --hard')` runs `git
                    // reset --hard`. Conditional operands do not split.
                    _ if expand_braces
                        && effective_ifs(env).is_some()
                        && splits_substitution_output(tok, env) =>
                    {
                        let ifs = effective_ifs(env).unwrap();
                        let default_ifs = uses_default_ifs(env);
                        let converted = self.convert_word_with_pathname_facts(
                            builder,
                            env,
                            tok,
                            false,
                            command_words || token_index != 0,
                            expand_braces,
                        );
                        pathname_facts_after_fields = true;
                        split_substitution_argv_fields(
                            converted,
                            tok,
                            env,
                            &ifs,
                            default_ifs,
                            variants.len(),
                        )
                    }
                    _ => vec![vec![self.convert_word_with_pathname_facts(
                        builder,
                        env,
                        tok,
                        true,
                        command_words || token_index != 0,
                        expand_braces,
                    )]],
                };
                self.glob_fields_under_options(builder, env, &mut choices);
                if matches!(
                    tok.segs.as_slice(),
                    [Seg::AllArgs { quoted: false, .. }] | [Seg::ArrayAll { quoted: false, .. }]
                ) {
                    self.split_unquoted_splice_fields(builder, env, tok.span, &mut choices);
                    pathname_facts_after_fields = true;
                }
                if expand_braces && pathname_facts_after_fields {
                    for choice in choices.iter().flatten() {
                        self.record_pathname_locales(builder, env, tok.span, &choice.word);
                    }
                }
                if tok != original {
                    for converted in choices.iter_mut().flatten() {
                        converted.raw = converted.word.render_raw();
                    }
                }
                if first_retained_token.is_none() && choices.iter().any(|choice| !choice.is_empty())
                {
                    first_retained_token = Some(token_index);
                }
                let unknown_tail = || Converted {
                    pending_assigns: Vec::new(),
                    word: Word::new(vec![WordPart::Unknown]),
                    raw: "?".to_string(),
                    span: tok.span,
                    assign_nodes: Vec::new(),
                    alts: Vec::new(),
                    unresolved_default_override: false,
                    producers: Vec::new(),
                    unquoted_substitution: false,
                    captured_name: CapturedName::Visible,
                    quoted_substitution: false,
                    expanded_writes: None,
                };
                let mut analysis_saturated = false;
                if choices.len() == 1 {
                    let mut choice = choices.pop().unwrap();
                    let choice_len = choice.len();
                    let last_open = variants
                        .iter()
                        .rposition(|variant| variant.len() <= max_words)
                        .unwrap();
                    for variant in &mut variants[..last_open] {
                        if variant.len() > max_words {
                            continue;
                        }
                        let remaining = max_words - variant.len();
                        if choice_len <= remaining {
                            if !charge_words(builder, &choice) {
                                analysis_saturated = true;
                                break;
                            }
                            variant.extend(choice.iter().cloned());
                        } else {
                            if !charge_words(builder, &choice[..remaining]) {
                                analysis_saturated = true;
                                break;
                            }
                            let tail = unknown_tail();
                            if !charge_words(builder, std::slice::from_ref(&tail)) {
                                analysis_saturated = true;
                                break;
                            }
                            variant.extend(choice[..remaining].iter().cloned());
                            variant.push(tail);
                            overflowed = true;
                        }
                    }
                    if !analysis_saturated {
                        let variant = &mut variants[last_open];
                        let remaining = max_words - variant.len();
                        if choice_len <= remaining {
                            if charge_words(builder, &choice) {
                                variant.append(&mut choice);
                            } else {
                                analysis_saturated = true;
                            }
                        } else if charge_words(builder, &choice[..remaining]) {
                            let tail = unknown_tail();
                            if charge_words(builder, std::slice::from_ref(&tail)) {
                                variant.extend(choice.into_iter().take(remaining));
                                variant.push(tail);
                                overflowed = true;
                            } else {
                                analysis_saturated = true;
                            }
                        } else {
                            analysis_saturated = true;
                        }
                    }
                } else {
                    let mut next = Vec::with_capacity(variants.len() * choices.len());
                    for variant in variants {
                        if variant.len() > max_words {
                            next.push(variant);
                            continue;
                        }
                        for choice in &choices {
                            if !charge_words(builder, &variant) {
                                analysis_saturated = true;
                                break;
                            }
                            let mut expanded = variant.clone();
                            let remaining = max_words - expanded.len();
                            if choice.len() <= remaining {
                                if !charge_words(builder, choice) {
                                    analysis_saturated = true;
                                    break;
                                }
                                expanded.extend(choice.iter().cloned());
                            } else {
                                if !charge_words(builder, &choice[..remaining]) {
                                    analysis_saturated = true;
                                    break;
                                }
                                let tail = unknown_tail();
                                if !charge_words(builder, std::slice::from_ref(&tail)) {
                                    analysis_saturated = true;
                                    break;
                                }
                                expanded.extend(choice[..remaining].iter().cloned());
                                expanded.push(tail);
                                overflowed = true;
                            }
                            next.push(expanded);
                        }
                        if analysis_saturated {
                            break;
                        }
                    }
                    variants = next;
                }
                if analysis_saturated {
                    break 'tokens;
                }
            }
        }
        if overflowed {
            builder.note_saturated("max_shell_words");
        }
        self.add_literal_url_readings(builder, env, &mut variants);
        WordExpansion {
            variants,
            overflowed,
            first_retained_token,
        }
    }

    /// A substitution whose body could not be walked can interrupt any causal path.
    pub(in crate::shell) fn unwalked_expansion_boundary(
        &self,
        builder: &mut PlanBuilder,
        span: ShellSpan,
        detail: &str,
    ) {
        let node = self.span_node(builder, span);
        builder.boundary(Boundary {
            reason: BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
            class: BoundaryClass::Unsupported,
            scope: effinterp_proto::BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            // An unwalked command can affect any domain and interrupt causal paths.
            domains: KNOWN_DOMAINS
                .iter()
                .copied()
                .chain(["dataflow"])
                .map(Domain::new)
                .collect(),
            provenance: vec![node],
            limit: None,
            detail: Some(detail.to_string()),
        });
    }

    /// Assignments and stdin text keep substituted values literal. Arguments
    /// enable pathname expansion, after field splitting for a lone variable.
    pub(in crate::shell) fn convert_word(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        tok: &WordTok,
        expand_variable_patterns: bool,
        resolve_transforms: bool,
    ) -> Converted {
        self.convert_word_with_pathname_facts(
            builder,
            env,
            tok,
            expand_variable_patterns,
            resolve_transforms,
            expand_variable_patterns,
        )
    }

    fn convert_word_with_pathname_facts(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        tok: &WordTok,
        expand_variable_patterns: bool,
        resolve_transforms: bool,
        pathname_facts: bool,
    ) -> Converted {
        self.convert_word_recording_capture(
            builder,
            env,
            tok,
            expand_variable_patterns,
            resolve_transforms,
            pathname_facts,
            None,
        )
    }

    /// Read a lone function capture before field splitting, retaining the
    /// capture's execution and stdout producer even if no fields can be bound.
    pub(in crate::shell) fn capture_function_list_word(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        tok: &WordTok,
    ) -> (Converted, Option<ExecutionNodeRef>) {
        let mut execution = None;
        let converted = self.convert_word_recording_capture(
            builder,
            env,
            tok,
            false,
            false,
            false,
            Some(&mut execution),
        );
        (converted, execution)
    }

    #[allow(clippy::too_many_arguments)]
    fn convert_word_recording_capture(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        tok: &WordTok,
        expand_variable_patterns: bool,
        resolve_transforms: bool,
        pathname_facts: bool,
        mut function_list_capture: Option<&mut Option<ExecutionNodeRef>>,
    ) -> Converted {
        let mut opaque_token;
        let tok = if self.nest.resolver.is_none()
            && tok
                .segs
                .iter()
                .any(|seg| matches!(seg, Seg::ScriptSource { .. }))
        {
            opaque_token = tok.clone();
            for seg in &mut opaque_token.segs {
                if let Seg::ScriptSource { quoted, indexed } = seg {
                    *seg = if *indexed {
                        Seg::Special
                    } else {
                        Seg::Env {
                            name: "BASH_SOURCE".into(),
                            quoted: *quoted,
                        }
                    };
                }
            }
            &opaque_token
        } else {
            tok
        };
        if !self.charge(builder, 1, 0, tok.span) {
            return Converted {
                pending_assigns: Vec::new(),
                word: Word::new(vec![WordPart::Unknown]),
                raw: "?".to_string(),
                span: tok.span,
                assign_nodes: Vec::new(),
                alts: Vec::new(),
                unresolved_default_override: false,
                producers: Vec::new(),
                unquoted_substitution: false,
                captured_name: CapturedName::Visible,
                quoted_substitution: false,
                expanded_writes: None,
            };
        }
        self.parameter_substitution_boundary(builder, tok);
        let mut conversion = WordConversion::default();
        let mut observed_file_capture = false;
        let mut fresh_path = None;
        let mut shell_file = None;
        let mode = WordConversionMode {
            expand_variable_patterns,
            resolve_transforms,
        };
        let lone_env = matches!(tok.segs.as_slice(), [Seg::Env { .. }]);
        for (i, seg) in tok.segs.iter().enumerate() {
            let start = conversion.parts.len();
            let rewritten = self.rewrite_parameter_segment(
                builder,
                env,
                seg,
                tok.span,
                resolve_transforms,
                &mut conversion.producers,
            );
            let seg = rewritten.as_ref().unwrap_or(seg);
            let lone_env = lone_env || matches!(seg, Seg::Env { .. }) && tok.segs.len() == 1;
            if names_own_process_entry(tok, i, env) {
                conversion.parts.push(WordPart::Literal("self".into()));
                continue;
            }
            match seg {
                Seg::Literal { text, quoted } => {
                    if !quoted
                        && self.expand_tilde_prefix(builder, env, tok, i, text, &mut conversion)
                    {
                        continue;
                    }
                    if !quoted
                        && (has_pathname_pattern_syntax(text)
                            || text.contains(']') && leaves_glob_bracket_open(&conversion.parts))
                    {
                        conversion.parts.push(WordPart::Glob(text.clone()));
                    } else {
                        conversion.parts.push(WordPart::Literal(text.clone()));
                    }
                }
                Seg::Env { name, quoted } => {
                    let mut expansion =
                        self.expand_variable(builder, env, name, tok.span, lone_env);
                    let mut single_field = false;
                    if let Some((binding, plain)) = expansion.shell_file_binding.take() {
                        single_field = !quoted
                            && plain
                            && i == 0
                            && stays_within_captured_path(&tok.segs[1..])
                            && uses_default_ifs(env);
                        shell_file = Some((
                            start..start + expansion.parts.len(),
                            binding,
                            *quoted,
                            single_field,
                        ));
                    }
                    if expand_variable_patterns
                        && let [part @ WordPart::Value(_)] = expansion.parts.as_mut_slice()
                    {
                        select_unread_shell_scalar(builder, env, part, *quoted);
                    }
                    if expand_variable_patterns && !quoted && !single_field {
                        for part in &mut expansion.parts {
                            if matches!(part, WordPart::Value(value)
                                if value.background_launch().is_some() || value.captured_file_path().is_some())
                                && !field_splitting::pid_stays_one_word(env)
                                // A printed segment stays one field under the
                                // default IFS; printing nothing removes a
                                // lone word.
                                || matches!(part, WordPart::Value(value)
                                    if field_splitting::printed_segment_or_nothing(value)
                                        && (!uses_default_ifs(env)
                                            || lone_env && !value.is_printed_segment()))
                            {
                                *part = WordPart::Unknown;
                            }
                        }
                        if !lone_env
                            && expansion.parts.iter().any(|part| {
                                matches!(part, WordPart::Literal(value)
                                    if value.contains([' ', '\t', '\n']))
                            })
                        {
                            self.opaque_boundary(
                                builder,
                                BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                BoundaryClass::Unsupported,
                                "field splitting in a mixed unquoted expansion",
                                tok.span,
                            );
                        }
                        expand_unquoted_globs(&mut expansion.parts, false, self.nest.path_platform);
                        conversion.unquoted_expansions.push(
                            conversion.parts.len()..conversion.parts.len() + expansion.parts.len(),
                        );
                    }
                    conversion.parts.extend(expansion.parts);
                    conversion.assign_nodes.extend(expansion.assign_nodes);
                    conversion.unresolved_default_override |= expansion.unresolved_default_override;
                    conversion.alts.extend(expansion.alts);
                    conversion.producers.extend(expansion.producers);
                }
                Seg::Param { transform, .. } => {
                    if matches!(
                        transform,
                        Some(crate::shell::lex::ParamTransform::CaseModify { .. })
                    ) {
                        self.record_shell_locale_match(
                            builder,
                            env,
                            tok.span,
                            "shell_case_modify",
                            crate::locale_match::LocaleCategory::CharacterType,
                        );
                    }
                    if env.nocasematch
                        && matches!(
                            transform,
                            Some(crate::shell::lex::ParamTransform::Replace { .. })
                        )
                    {
                        self.record_shell_locale_match(
                            builder,
                            env,
                            tok.span,
                            "shell_nocasematch",
                            crate::locale_match::LocaleCategory::CharacterType,
                        );
                    }
                    self.expand_parameter_segment(builder, env, tok, seg, mode, &mut conversion)
                }
                Seg::ScriptSource { quoted, .. } => {
                    let mut expansion = if let Some(path) = &env.script_source {
                        vec![WordPart::Literal(path.clone())]
                    } else if let Some(argv0) = &env.argv0 {
                        argv0.word.parts.clone()
                    } else {
                        vec![WordPart::Unknown]
                    };
                    if expand_variable_patterns && !quoted {
                        if expansion.iter().any(|part| matches!(part, WordPart::Literal(value) if value.contains([' ', '\t', '\n']))) {
                            self.opaque_boundary(builder, BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                BoundaryClass::Unsupported, "field splitting in an unquoted script source", tok.span);
                            expansion = vec![WordPart::Unknown];
                        }
                        expand_unquoted_globs(&mut expansion, false, self.nest.path_platform);
                        conversion
                            .unquoted_expansions
                            .push(conversion.parts.len()..conversion.parts.len() + expansion.len());
                    }
                    conversion.parts.extend(expansion);
                }
                Seg::Positional { index, quoted } => {
                    let arg = match *index {
                        0 => env.argv0.as_deref().map(|arg| Some(Cow::Borrowed(arg))),
                        i => env
                            .positional
                            .as_ref()
                            .map(|pos| pos.argument(i as usize - 1)),
                    };
                    match arg {
                        Some(Some(arg)) => {
                            conversion.assign_nodes.extend(&arg.assign_nodes);
                            conversion.producers.extend(arg.producers.iter().cloned());
                            if tok.segs.len() == 1 {
                                conversion.alts.extend(arg.alts.iter().cloned());
                                conversion.unresolved_default_override |=
                                    arg.unresolved_default_override;
                            }
                            let mut expansion = arg.word.parts.clone();
                            if expand_variable_patterns && !quoted {
                                if expansion.iter().any(|part| {
                                    matches!(part, WordPart::Literal(value)
                                        if value.contains([' ', '\t', '\n']))
                                }) {
                                    self.opaque_boundary(
                                        builder,
                                        BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                        BoundaryClass::Unsupported,
                                        "field splitting in a mixed unquoted expansion",
                                        tok.span,
                                    );
                                }
                                expand_unquoted_globs(
                                    &mut expansion,
                                    false,
                                    self.nest.path_platform,
                                );
                                conversion.unquoted_expansions.push(
                                    conversion.parts.len()
                                        ..conversion.parts.len() + expansion.len(),
                                );
                            }
                            conversion.parts.extend(expansion);
                        }
                        // An absent positional expands to empty without
                        // supplying a value from the argument list.
                        Some(None) => {
                            let node = self.span_node(builder, tok.span);
                            builder.mark_value_from_absence(node);
                            conversion.assign_nodes.push(node);
                            conversion.parts.push(WordPart::Literal(String::new()));
                        }
                        None if *index == 0 => conversion.parts.push(WordPart::Literal(
                            self.nest
                                .current_script
                                .borrow()
                                .as_ref()
                                .map(|(origin, _)| origin.clone())
                                .unwrap_or_else(|| "$0".into()),
                        )),
                        None => conversion.parts.push(WordPart::Unknown),
                    }
                }
                // Lone splices were expanded before conversion. Mixed words
                // retain one value here and mark multiple elements unsupported below.
                Seg::AllArgs { .. } => {
                    match env.positional.as_ref().and_then(|args| args.definite()) {
                        Some(pos) => {
                            for (i, arg) in pos.iter().enumerate() {
                                if i > 0 {
                                    conversion.parts.push(WordPart::Literal(" ".to_string()));
                                }
                                conversion.assign_nodes.extend(&arg.assign_nodes);
                                conversion.producers.extend(arg.producers.iter().cloned());
                                conversion.parts.extend(arg.word.parts.iter().cloned());
                            }
                        }
                        None => {
                            if env.positional.is_some() {
                                self.opaque_boundary(
                                    builder,
                                    BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                                    BoundaryClass::Unsupported,
                                    "ambiguous positional argument splice",
                                    tok.span,
                                );
                            }
                            conversion.parts.push(WordPart::Unknown);
                        }
                    }
                }
                Seg::ArrayAll { name, .. } => {
                    self.expand_array_elements(builder, env, name, &mut conversion);
                }
                Seg::ArrayIndex {
                    name,
                    subscript,
                    quoted,
                } => {
                    self.expand_array_element(
                        builder,
                        env,
                        name,
                        subscript,
                        *quoted,
                        &mut conversion,
                    );
                }
                // Only reachable outside assignment position, where an array
                // literal is not meaningful.
                Seg::ArrayLit { .. } => conversion.parts.push(WordPart::Unknown),
                Seg::BackgroundPid { quoted } => {
                    let part = env
                        .jobs
                        .last
                        .filter(|_| !env.unread_source)
                        .filter(|_| {
                            *quoted
                                || !expand_variable_patterns
                                || field_splitting::pid_stays_one_word(env)
                        })
                        .map_or(WordPart::Unknown, |launch| {
                            WordPart::Value(ResourceExpr::background_pid(launch))
                        });
                    conversion.parts.push(part);
                }
                Seg::Special | Seg::ShellPid | Seg::UnwalkedParamSub => {
                    conversion.parts.push(WordPart::Unknown)
                }
                Seg::CommandSub {
                    source,
                    span,
                    quoted,
                } => {
                    let structural_saturated = self.structural_saturated(builder, env);
                    let eff_start = builder.effects_len() as u32;
                    let boundary_start = builder.boundaries_len();
                    let outer_captured = env.captured_values.replace(std::rc::Rc::default());
                    let mut captured_pid = None;
                    let execution = self.nested_shell_source(
                        builder,
                        env,
                        source,
                        *span,
                        NestedShellMode::Capture(Some(&mut captured_pid)),
                        None,
                    );
                    // What the substitution's stages passed into the capture
                    // unchanged is part of the captured word's value.
                    if let Some(captured) =
                        std::mem::replace(&mut env.captured_values, outer_captured)
                    {
                        conversion.producers.extend(captured.take());
                    }
                    let eff_end = builder.effects_len() as u32;
                    if let Some(execution) = execution
                        && (eff_start..eff_end)
                            .any(|effect| crate::flow::environment_stdout_effect(builder, effect))
                    {
                        builder.redirect_execution_stdout(execution);
                    }
                    let mut produced = false;
                    if !structural_saturated
                        && let Some(execution) = execution
                        && let Some(stage) = self.substitution_producer(
                            builder, source, *span, execution, eff_start, eff_end,
                        )
                    {
                        conversion.producers.push(FlowRef {
                            stage: stage as u32,
                            port: Port::Stdout,
                        });
                        produced = true;
                    }
                    let default_ifs = uses_default_ifs(env);
                    let mut depends_on_absence = false;
                    let captured = execution
                        .filter(|_| !structural_saturated)
                        .and_then(|execution| {
                            captured_pid.map(ResourceExpr::background_pid).or_else(|| {
                                self.substitution_value(
                                    builder,
                                    env,
                                    source,
                                    execution,
                                    eff_start,
                                    eff_end,
                                    0,
                                    &mut fresh_path,
                                    &mut depends_on_absence,
                                )
                            })
                        })
                        .filter(|value| {
                            !expand_variable_patterns
                                || *quoted
                                || unquoted_output_stays_one_word(value, tok, default_ifs)
                                // A lone listing splits into its entry names
                                // (`split_substitution_argv_fields`).
                                || value.printed_entry_names_hidden().is_some()
                                    && matches!(
                                        tok.segs.as_slice(),
                                        [Seg::CommandSub { quoted: false, .. }]
                                    )
                        });
                    // A list reader may lose fields even when the capture
                    // recovered its output, so keep the exact stdout producer
                    // available to the loop before it decides what it can bind.
                    if let Some(record) = function_list_capture.as_deref_mut() {
                        *record = execution;
                    }
                    if let Some(execution) = execution
                        && !produced
                        && (function_list_capture.is_some()
                            || captured.is_none()
                                && builder.execution_function_output_unestablished(execution))
                    {
                        let node = self.span_node(builder, *span);
                        let stage = builder.pending_flow_stage(FlowStage {
                            execution: Some(execution),
                            effects: (eff_start..eff_end).collect(),
                            bindings: Vec::new(),
                            provenance: vec![node],
                        });
                        conversion.producers.push(FlowRef {
                            stage: stage as u32,
                            port: Port::Stdout,
                        });
                    }
                    if captured.is_some() && depends_on_absence {
                        let node = self.span_node(builder, *span);
                        builder.mark_value_from_absence(node);
                        conversion.assign_nodes.push(node);
                    }
                    // A modeled create can still cover only the first mktemp
                    // operand. An unmodeled operand can add a line to stdout.
                    let boundary_end = builder.boundaries_len();
                    if fresh_path == Some(true)
                        && (boundary_end as u64 >= self.nest.limits.max_boundaries
                            || (boundary_start..boundary_end).any(|index| {
                                builder.boundary_at(index).is_some_and(|boundary| {
                                    boundary.reason == BoundaryReason::UNRECOGNIZED_ARGUMENTS
                                })
                            }))
                    {
                        fresh_path = Some(false);
                    }
                    observed_file_capture |= matches!(captured, Some(ResourceExpr::Literal { .. }))
                        && crate::shell::captured_file::command_substitution_file_path(env, source)
                            .is_some();
                    // A PATH lookup, or a tool that locates the program a name
                    // selects, also supplies a literal executable candidate
                    // when this variable is subsequently used as a command head,
                    // including through `export NAME=$(...)`.
                    if (tok.segs.len() == 1
                        || parse::split_shell_assignment(tok)
                            .is_some_and(|assign| assign.value.segs.len() == 1))
                        && let Some(name) =
                            command_v_target(source).or_else(|| locator_target(source))
                    {
                        conversion.alts.push(name);
                    }
                    conversion.parts.push(
                        captured
                            .map(|value| {
                                WordPart::Value(
                                    crate::value::SemanticValue::from(value)
                                        .canonicalize(self.nest.limits.value_limits())
                                        .lower_resource(),
                                )
                            })
                            .unwrap_or(WordPart::Unknown),
                    );
                }
                Seg::Arith { span } => match self.literal_arithmetic(env, *span) {
                    Some(value) => conversion.parts.push(WordPart::Literal(value.to_string())),
                    None => {
                        // An expansion that assigns stores in this shell: one
                        // assignment over known values stores its value, and
                        // any other leaves the names it spells unknown.
                        let text = self
                            .source
                            .get(span.start as usize..span.end as usize)
                            .unwrap_or_default();
                        let text = text
                            .strip_prefix("$((")
                            .and_then(|text| text.strip_suffix("))"))
                            .unwrap_or(text);
                        if super::arithmetic::may_assign(text) {
                            let single = self
                                .expand_arithmetic(env, text)
                                .and_then(|expanded| {
                                    super::arithmetic::arithmetic_assignments(&expanded)
                                })
                                .filter(|assignments| assignments.len() == 1)
                                .and_then(|mut assignments| assignments.pop())
                                .filter(|(name, _)| {
                                    !env.readonly.contains(name)
                                        && !env.arrays.contains_key(name)
                                        && !env.vars.get(name).is_some_and(|entry| entry.nameref)
                                });
                            match single {
                                Some((name, expression)) => {
                                    conversion.pending_assigns.push(PendingAssign {
                                        word: self
                                            .evaluate_arithmetic(env, &expression)
                                            .map(|value| value.to_string())
                                            .map_or_else(
                                                || Word::new(vec![WordPart::Unknown]),
                                                Word::literal,
                                            ),
                                        name,
                                        span: *span,
                                    })
                                }
                                None => conversion.pending_assigns.extend(
                                    super::arithmetic::arithmetic_counters(text)
                                        .into_iter()
                                        .map(|name| PendingAssign {
                                            name,
                                            word: Word::new(vec![WordPart::Unknown]),
                                            span: *span,
                                        }),
                                ),
                            }
                        }
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "arithmetic expansion",
                            *span,
                        );
                        conversion.parts.push(WordPart::Unknown);
                    }
                },
                Seg::ProcSub { span } => {
                    // A process substitution can replace the shell's $!.
                    env.jobs.last = None;
                    let raw = &self.source[span.start as usize..span.end as usize];
                    let source = &raw[2..raw.len() - 1];
                    if let Some(stage) = self.defer_process(builder, env, source, *span) {
                        let descriptor = Descriptor::Allocated(self.span_node(builder, *span));
                        env.descriptor_values
                            .push((descriptor_word(descriptor), descriptor));
                        env.redirections.push(crate::flow::Redirection {
                            role: crate::flow::RedirRole::Channel {
                                stage,
                                read: raw.starts_with('<'),
                                write: raw.starts_with('>'),
                            },
                            fd: descriptor,
                            dup: None,
                            both: false,
                            read_effect: None,
                            write_effect: None,
                            alternative_reads: (0, 0),
                            alternative_writes: (0, 0),
                        });
                        if raw.starts_with('<')
                            && let Some((content, _)) = self.literal_process_output(env, source)
                        {
                            env.descriptors.insert(descriptor, content);
                        }
                        conversion.producers.push(FlowRef {
                            stage,
                            port: Port::Stdout,
                        });
                        conversion.parts.push(WordPart::Literal("/dev/fd/".into()));
                        conversion.parts.extend(descriptor_word(descriptor).parts);
                    } else {
                        conversion.parts.push(WordPart::Unknown);
                    }
                }
            }
            if expand_variable_patterns && matches!(seg, Seg::AllArgs { .. } | Seg::ArrayAll { .. })
            {
                let count = match seg {
                    Seg::AllArgs { .. } => env
                        .positional
                        .as_ref()
                        .and_then(|args| args.definite())
                        .map(<[_]>::len),
                    Seg::ArrayAll { name, .. } => env
                        .arrays
                        .get(name)
                        .and_then(ArrayValue::definite)
                        .map(Vec::len),
                    _ => unreachable!(),
                };
                if count.is_some_and(|count| count > 1) {
                    self.opaque_boundary(
                        builder,
                        BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                        BoundaryClass::Unsupported,
                        "multiple splice elements in a mixed word",
                        tok.span,
                    );
                }
                if matches!(
                    seg,
                    Seg::AllArgs { quoted: false, .. } | Seg::ArrayAll { quoted: false, .. }
                ) {
                    if !uses_default_ifs(env)
                        || conversion.parts[start..].iter().any(|part| {
                            matches!(part, WordPart::Literal(value)
                                if value.contains([' ', '\t', '\n']))
                        })
                    {
                        self.opaque_boundary(
                            builder,
                            BoundaryReason::UNSUPPORTED_SHELL_SYNTAX,
                            BoundaryClass::Unsupported,
                            "field splitting in a mixed unquoted expansion",
                            tok.span,
                        );
                    }
                    expand_unquoted_globs(
                        &mut conversion.parts[start..],
                        false,
                        self.nest.path_platform,
                    );
                    conversion
                        .unquoted_expansions
                        .push(start..conversion.parts.len());
                }
            }
        }
        if conversion
            .parts
            .iter()
            .any(|part| matches!(part, WordPart::Glob(_)))
        {
            for range in conversion.unquoted_expansions {
                expand_unquoted_globs(&mut conversion.parts[range], true, self.nest.path_platform);
            }
        }
        let WordConversion {
            pending_assigns,
            parts,
            mut assign_nodes,
            alts,
            unresolved_default_override,
            mut producers,
            ..
        } = conversion;
        let shell_file = shell_file.and_then(|(range, binding, quoted, single_field)| {
            let prefix = &parts[..range.start];
            let suffix = &parts[range.end..];
            if !prefix
                .iter()
                .chain(suffix)
                .all(|part| matches!(part, WordPart::Literal(_)))
            {
                return None;
            }
            let selected = select_shell_scalar(
                builder,
                env,
                &ResourceExpr::Parameter { name: binding },
                quoted || single_field,
            )?;
            let selected_parts = prefix
                .iter()
                .cloned()
                .chain(std::iter::once(WordPart::Value(selected)))
                .chain(suffix.iter().cloned())
                .collect();
            Some(Box::new(ShellFile::Expansion {
                parts: Word::new(selected_parts).parts,
                single_field,
            }))
        });
        let mut word = expand_word_unions(
            parts,
            self.nest.limits.value_limits().max_cardinality,
            &mut || self.charge(builder, 1, 0, tok.span),
        )
        .unwrap_or_else(|| Word::new(vec![WordPart::Unknown]));
        if pathname_facts && expand_variable_patterns {
            self.record_pathname_locales(builder, env, tok.span, &word);
        }
        self.glob_under_options(builder, env, tok.span, &mut word);
        word.shell_file = shell_file;
        if let Some(single_field) = fresh_path
            && !expand_variable_patterns
            && matches!(tok.segs.as_slice(), [Seg::CommandSub { .. }])
            && matches!(word.parts.as_slice(), [WordPart::Value(_)])
        {
            word.shell_file = Some(Box::new(ShellFile::Binding {
                name: builder.shell_scalar_binding(),
                single_field,
            }));
        }
        // Fully literal words present their expanded text as argv;
        // symbolic words keep their recoverable source text.
        let raw = word.as_literal().map(str::to_string).unwrap_or_else(|| {
            self.source[tok.span.start as usize..tok.span.end as usize].to_string()
        });
        producers.extend(
            self.nest
                .source_value_producers_in_range(tok.span.start as usize..tok.span.end as usize)
                .into_iter()
                .map(|value| value.producer),
        );
        producers.sort();
        producers.dedup();
        // The value classified for concealment is the whole word, or the
        // right-hand side when this word is a `NAME=` assignment (`export
        // X=$(rev <<< mr)` reaches `convert_word` as the whole word, `X=...` scalar
        // assignment as the split value).
        let value_word = parse::split_shell_assignment(tok).map(|assign| assign.value);
        let value_segs = value_word
            .as_ref()
            .map_or(tok.segs.as_slice(), |value| value.segs.as_slice());
        // A captured value can later be used unquoted (`X=$(...); $X`), so it
        // is classified as if the consuming head expanded it.
        let captured_name_hidden = matches!(
            value_segs,
            [Seg::CommandSub { source, .. }] if substitution_hides_name(source, false)
                && unmodeled_printer(self, builder, env, source).is_none()
        );
        let transformed_name = matches!(
            value_segs,
            [Seg::Param {
                transform: Some(_),
                ..
            }]
        ) && word.as_literal().is_some();
        let resolved_lookup = match value_segs {
            [Seg::CommandSub { source, .. }] if captured_name_hidden => match &value_word {
                Some(_) => word.split_assignment().is_some_and(|(_, value)| {
                    resolved_path_lookup(self, builder, source, env, &value)
                }),
                None => resolved_path_lookup(self, builder, source, env, &word),
            },
            _ => false,
        };
        let captured_name = if resolved_lookup {
            CapturedName::ObservedPathLookup
        } else if observed_file_capture && matches!(value_segs, [Seg::CommandSub { .. }]) {
            CapturedName::ObservedFile
        } else if captured_name_hidden {
            CapturedName::Hidden
        } else {
            CapturedName::Visible
        };
        let computed_capture = !resolved_lookup
            && matches!(value_segs, [Seg::CommandSub { source, quoted, .. }]
                if substitution_hides_name(source, *quoted)
                    && unmodeled_printer(self, builder, env, source).is_none());
        if computed_capture || transformed_name {
            let node = self.span_node(builder, tok.span);
            if builder.mark_request_computation(node) {
                assign_nodes.push(node);
            }
        }
        // Inside the sourced file itself a value moves only into another of
        // the variables that file sets.
        if env.sourced_assignments.is_none() {
            note_expanded_assignments(builder, &producers);
        }
        Converted {
            pending_assigns,
            word,
            raw,
            span: tok.span,
            assign_nodes,
            alts,
            unresolved_default_override,
            producers,
            unquoted_substitution: matches!(
                tok.segs.as_slice(),
                [Seg::CommandSub { quoted: false, .. }]
            ),
            captured_name,
            quoted_substitution: matches!(
                tok.segs.as_slice(),
                [Seg::CommandSub { quoted: true, .. }]
            ),
            expanded_writes: Some(builder.source_write_count()),
        }
    }
}

/// Keep the selected word distinct when binding, shell invocation or
/// field-splitting options differ between two uses.
fn select_unread_shell_scalar(
    builder: &PlanBuilder,
    env: &ShellEnv,
    part: &mut WordPart,
    quoted: bool,
) {
    let WordPart::Value(ResourceExpr::Property { base, name }) = part else {
        return;
    };
    if name != "shell.scalar" {
        return;
    }
    *part =
        select_shell_scalar(builder, env, base, quoted).map_or(WordPart::Unknown, WordPart::Value);
}

fn select_shell_scalar(
    builder: &PlanBuilder,
    env: &ShellEnv,
    base: &ResourceExpr,
    quoted: bool,
) -> Option<ResourceExpr> {
    let globignore = (!quoted).then(|| env.vars.get("GLOBIGNORE")).flatten();
    if globignore.is_some_and(|entry| entry.value.is_none()) {
        return None;
    }
    let ifs = if quoted {
        Some(String::new())
    } else {
        effective_ifs(env)
    };
    ifs.map(|ifs| ResourceExpr::Property {
        base: Box::new(ResourceExpr::Parameter {
            name: effinterp_proto::stable_hash(
                "effinterp/shell-expansion/v1",
                &(
                    base,
                    builder.current_execution(),
                    builder.condition_call(),
                    quoted,
                    ifs,
                    env.nullglob,
                    env.failglob,
                    env.nocaseglob,
                    env.dotglob,
                    globignore.and_then(|entry| entry.value.as_deref()),
                    env.zsh_word_split,
                    env.zsh_glob_subst,
                ),
            ),
        }),
        name: "shell.expansion".into(),
    })
}

/// Distribute complete-word alternatives through surrounding shell word
/// segments before resource lowering sees the result. An expansion wider than
/// `max_cardinality` returns `None` so the caller can widen the word.
fn expand_word_unions(
    mut parts: Vec<WordPart>,
    max_cardinality: usize,
    charge_alternative: &mut impl FnMut() -> bool,
) -> Option<Word> {
    // An empty capture is still a value the shell can bind. Only split it
    // into words when adjacent text can turn the empty alternative into a
    // separate operand spelling.
    if parts.len() > 1 {
        for part in &mut parts {
            if let WordPart::Value(ResourceExpr::Union { alternatives }) = part
                && alternatives.iter().any(is_empty_output)
            {
                *part = WordPart::Union(
                    alternatives
                        .iter()
                        .map(|value| match value {
                            ResourceExpr::Literal { value } if value.is_empty() => {
                                Word::literal("")
                            }
                            value => Word::new(vec![WordPart::Value(value.clone())]),
                        })
                        .collect(),
                );
            }
        }
    }
    let Some((index, alternatives)) = parts.iter().enumerate().find_map(|(index, part)| {
        let WordPart::Union(alternatives) = part else {
            return None;
        };
        Some((index, alternatives))
    }) else {
        // A captured path is text like a literal: `"$(pwd)"/*` is one pattern.
        if parts.iter().any(|part| matches!(part, WordPart::Glob(_)))
            && parts.iter().all(|part| {
                matches!(
                    part,
                    WordPart::Literal(_)
                        | WordPart::Glob(_)
                        | WordPart::Value(
                            ResourceExpr::Literal { .. }
                                | ResourceExpr::Concrete {
                                    identity: ResourceIdentity::FsPath { .. }
                                }
                        )
                )
            })
        {
            let pattern = parts
                .iter()
                .map(|part| match part {
                    WordPart::Literal(value)
                    | WordPart::Value(
                        ResourceExpr::Literal { value }
                        | ResourceExpr::Concrete {
                            identity: ResourceIdentity::FsPath { path: value },
                        },
                    ) => crate::paths::escape_fs_glob_path(value),
                    WordPart::Glob(value) => value.clone(),
                    _ => unreachable!(),
                })
                .collect();
            return Some(Word::new(vec![WordPart::Glob(pattern)]));
        }
        return Some(Word::new(parts));
    };

    let mut expanded = Vec::new();
    for alternative in alternatives {
        if !charge_alternative() {
            return None;
        }
        let model_argument_choice = alternative.model_argument_choice;
        let mut alternative_parts = parts[..index].to_vec();
        alternative_parts.extend(alternative.parts.iter().cloned());
        alternative_parts.extend(parts[index + 1..].iter().cloned());
        let alternative =
            expand_word_unions(alternative_parts, max_cardinality, charge_alternative)?;
        let nested = match alternative.parts.as_slice() {
            [WordPart::Union(nested)] => nested.as_slice(),
            _ => std::slice::from_ref(&alternative),
        };
        for mut word in nested.iter().cloned() {
            word.model_argument_choice |= model_argument_choice;
            Word::push_alternative(&mut expanded, word);
        }
        if expanded.len() > max_cardinality {
            return None;
        }
    }
    Some(Word::new(vec![WordPart::Union(expanded)]))
}

fn is_empty_output(value: &ResourceExpr) -> bool {
    matches!(value, ResourceExpr::Literal { value } if value.is_empty())
}

/// Reuse a captured file's identity for the file itself or a path under it.
/// Appended name text can select a sibling, and a parent component can leave it.
fn stays_within_captured_path(suffix: &[Seg]) -> bool {
    let text = match suffix {
        [] => return true,
        [Seg::Literal { text, .. }] => Cow::Borrowed(text.as_str()),
        segments => {
            let Some(text) = segments
                .iter()
                .map(|segment| match segment {
                    Seg::Literal { text, .. } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Option<String>>()
            else {
                return false;
            };
            Cow::Owned(text)
        }
    };
    text.starts_with('/') && !text.split('/').any(|component| component == "..")
}

/// If `source` is a `command -v`/`-V` lookup of a literal name, that name.
fn command_v_target(source: &str) -> Option<String> {
    let mut parts = source.split_whitespace();
    if parts.next()? != "command" {
        return None;
    }
    let mut saw_lookup = false;
    for p in parts {
        match p {
            "-v" | "-V" => saw_lookup = true,
            "-p" | "--" => {}
            p if p.starts_with('-') => return None,
            p if saw_lookup => return Some(p.to_string()),
            _ => return None,
        }
    }
    None
}

/// Read the literal argv of one substitution that leaves stdout and PATH alone.
fn locator_target(source: &str) -> Option<String> {
    use crate::shell::lex;
    use crate::shell::parse::ShellItem;
    let lexed = lex::lex(source);
    if lexed.error.is_some() {
        return None;
    }
    let items = parse::parse_shell_items(&lexed.toks, source.len() as u32);
    let [
        ShellItem::Pipeline {
            cmds,
            short_circuit: None,
            ..
        },
    ] = items.as_slice()
    else {
        return None;
    };
    let [cmd] = cmds.as_slice() else {
        return None;
    };
    if cmd.assignments.iter().any(|assign| assign.name == "PATH")
        || cmd.redirs.iter().any(|redir| redir.fd != Some(2))
    {
        return None;
    }
    let words = cmd
        .words
        .iter()
        .map(parse::command_name_text)
        .collect::<Option<Vec<_>>>()?;
    let (program, arguments) = words.split_first()?;
    let arguments = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    crate::program_roles::locator::located_program(program, &arguments).map(str::to_owned)
}
