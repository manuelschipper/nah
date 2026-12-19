//! Shell variable declarations and the case and integer attributes they leave.

use effinterp_proto::{BoundaryClass, BoundaryReason};

use crate::builder::{PlanBuilder, ScriptInterpreter};
use crate::shell::eval::conditional_shell_state::join_two_bindings;
use crate::shell::lex::{Seg, WordTok};
use crate::shell::saturation_memos::variable_saturation_key;
use crate::shell::shell_env::{
    ArrayValue, CallerBinding, LocalFrame, ReadonlyState, ShellEnv, VarEntry,
};
use crate::shell::{CapturedName, Converted, Shell, WordExpansion, parse};
use crate::word::{Word, WordPart};

use super::array_assignment::bind_array_variable;
use super::bind_scalar_variable;
use super::keyed_array_assignment::{KeyedArrayLiteral, bind_keyed_array_variable};

/// What a name holds in the running call while a `declare -g` binds the
/// global variable a local of the name hides (`expose_global_binding`).
struct HiddenLocal {
    scalar: Option<VarEntry>,
    array: Option<ArrayValue>,
    readonly: ReadonlyState,
}

/// Puts the global binding of `name` that call frame `frame` saved in view,
/// and returns the binding it hides.
fn expose_global_binding(env: &mut ShellEnv, frame: usize, name: &str) -> HiddenLocal {
    let saved = env.local_frames[frame].bindings[name].clone();
    let local = HiddenLocal {
        scalar: env.vars.get(name).cloned(),
        array: env.arrays.get(name).cloned(),
        readonly: env.readonly_state(name),
    };
    match saved.scalar {
        Some(entry) => env.vars.insert(name.to_string(), entry),
        None => env.vars.remove(name),
    };
    match saved.array {
        Some(value) => env.arrays.insert(name.to_string(), value),
        None => env.arrays.remove(name),
    };
    env.set_readonly_state(name, saved.readonly);
    local
}

impl Shell<'_> {
    /// Puts back, as a call returns, what each name it declared local held
    /// in the caller: its scalar, its array and whether it was readonly.
    /// Where the local may not have run, the body may have written the
    /// caller's variable itself, so the name holds either binding.
    pub(in crate::shell::eval) fn restore_caller_bindings(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        frame: LocalFrame,
    ) {
        for (name, binding) in frame.bindings {
            let readonly = binding.readonly;
            env.set_readonly_state(&name, ReadonlyState::Writable);
            if binding.certain {
                match binding.scalar {
                    Some(entry) => env.vars.insert(name.clone(), entry),
                    None => env.vars.remove(&name),
                };
                match binding.array {
                    Some(value) => env.arrays.insert(name.clone(), value),
                    None => env.arrays.remove(&name),
                };
            } else {
                self.join_caller_binding(builder, env, &name, binding);
            }
            env.set_readonly_state(&name, readonly);
        }
    }

    /// Stores what a `declare -g` bound for `name` as the global binding
    /// `frame` saved, and puts the running call's `local` binding back in
    /// view. Where that call's local may not have run, the write may have
    /// reached the name in view as well, so it holds either value.
    fn hide_global_binding(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        frame: usize,
        name: &str,
        local: HiddenLocal,
    ) {
        let readonly = env.readonly_state(name);
        let saved = env.local_frames[frame].bindings.get_mut(name).unwrap();
        saved.scalar = env.vars.get(name).cloned();
        saved.array = env.arrays.get(name).cloned();
        saved.readonly = readonly;
        let written = (!saved.certain).then(|| saved.clone());
        match local.scalar {
            Some(entry) => env.vars.insert(name.to_string(), entry),
            None => env.vars.remove(name),
        };
        match local.array {
            Some(value) => env.arrays.insert(name.to_string(), value),
            None => env.arrays.remove(name),
        };
        env.set_readonly_state(name, local.readonly);
        if let Some(written) = written {
            self.join_caller_binding(builder, env, name, written);
        }
    }

    /// Leaves `name` holding either the caller's `binding` or what it holds
    /// now: the scalars joined, and the caller's array written over the
    /// current one as an assignment that may not run.
    fn join_caller_binding(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        name: &str,
        binding: CallerBinding,
    ) {
        let readonly = env.readonly_state(name);
        env.set_readonly_state(name, ReadonlyState::Writable);
        let joined = join_two_bindings(
            builder,
            env,
            binding.scalar.as_ref(),
            env.vars.get(name),
            self.nest.limits,
        );
        match joined {
            Some(entry) => env.vars.insert(name.to_string(), entry),
            None => env.vars.remove(name),
        };
        match binding.array {
            Some(ArrayValue::Keyed { lists, associative }) => bind_keyed_array_variable(
                builder,
                env,
                name.to_string(),
                KeyedArrayLiteral::Lists { lists, associative },
                false,
                true,
                self.nest.limits.max_shell_words,
            ),
            Some(array) => bind_array_variable(
                builder,
                env,
                name.to_string(),
                array.into_candidates(),
                false,
                true,
                self.nest.limits.max_shell_words,
            ),
            None => {}
        }
        env.set_readonly_state(name, readonly);
    }
}

/// The case `declare -l` or `declare -u` applies to a declared value.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum CaseAttribute {
    #[default]
    None,
    Lower,
    Upper,
}

/// The value attributes a variable keeps after `declare`: every later
/// assignment to it converts case or evaluates arithmetic, and `-A` makes a
/// later array assignment bind keys rather than positions.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::shell) struct DeclaredValueAttributes {
    pub(super) case: CaseAttribute,
    pub(super) integer: bool,
    pub(super) associative: bool,
}

/// The attributes a declaration leaves on a variable that held `base`.
/// `-l` lower-cases and `-u` upper-cases a value on assignment, `-i`
/// evaluates it as arithmetic, `-A` makes it associative, and a `+` form
/// clears its letter (neither shell takes `+A` off an associative array).
/// Holding both case attributes converts nothing.
fn declared_attributes(
    operands: &[Converted],
    base: DeclaredValueAttributes,
) -> DeclaredValueAttributes {
    let mut lower = None;
    let mut upper = None;
    let mut integer = None;
    let mut associative = base.associative;
    for option in declaration_options(operands) {
        let set = option.starts_with('-');
        for letter in option[1..].chars() {
            match letter {
                'l' => lower = Some(set),
                'u' => upper = Some(set),
                'i' => integer = Some(set),
                'A' if set => associative = true,
                _ => {}
            }
        }
    }
    let lower = lower.unwrap_or(base.case == CaseAttribute::Lower);
    let upper = upper.unwrap_or(base.case == CaseAttribute::Upper);
    DeclaredValueAttributes {
        case: match (lower, upper) {
            (true, false) => CaseAttribute::Lower,
            (false, true) => CaseAttribute::Upper,
            _ => CaseAttribute::None,
        },
        integer: integer.unwrap_or(base.integer),
        associative,
    }
}

/// The option words that lead a declaration builtin's operands, `-` and
/// `+` forms alike (`-r`, `+x`), up to the first other word or a `--`.
pub(in crate::shell::eval) fn declaration_options(
    operands: &[Converted],
) -> impl Iterator<Item = &str> + '_ {
    operands
        .iter()
        .map_while(|arg| arg.word.as_literal())
        .take_while(|word| word.len() > 1 && word.starts_with(['-', '+']) && *word != "--")
}

/// Whether a `-` option of the declaration sets `letter` (`-g`, `-rn`).
pub(in crate::shell::eval) fn declaration_sets(operands: &[Converted], letter: char) -> bool {
    declaration_options(operands)
        .any(|option| option.starts_with('-') && option[1..].contains(letter))
}

/// The operands a declaration declares: those after its options and after
/// a `--` that ends them.
pub(in crate::shell::eval) fn declaration_targets(operands: &[Converted]) -> &[Converted] {
    let options = declaration_options(operands).count();
    let rest = &operands[options..];
    match rest.first().and_then(|arg| arg.word.as_literal()) {
        Some("--") => &rest[1..],
        _ => rest,
    }
}

/// How `local` acts outside every function call: bash and POSIX shells
/// refuse it and bind nothing (`local: can only be used in a function`),
/// zsh's is `typeset`, which binds, and a shell that may be either does
/// one or the other.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::shell::eval) enum TopLevelLocal {
    Refused,
    Binds,
    Either,
}

/// What `local` outside a function does in the shell running the script.
pub(in crate::shell::eval) fn top_level_local(builder: &PlanBuilder) -> TopLevelLocal {
    match builder.script_interpreter() {
        ScriptInterpreter::Program("zsh") => TopLevelLocal::Binds,
        ScriptInterpreter::Unresolved => TopLevelLocal::Either,
        _ => TopLevelLocal::Refused,
    }
}

/// bash converts the value character by character, so each literal run of a
/// word converts independently of the parts it cannot see.
pub(super) fn convert_declared_case(word: &mut Word, attribute: CaseAttribute) {
    if attribute == CaseAttribute::None {
        return;
    }
    for part in &mut word.parts {
        if let WordPart::Literal(text) | WordPart::Glob(text) = part {
            *text = match attribute {
                CaseAttribute::Lower => text.to_lowercase(),
                CaseAttribute::Upper => text.to_uppercase(),
                CaseAttribute::None => continue,
            };
        }
    }
}

impl Shell<'_> {
    /// `local`/`declare`/`typeset`/`readonly`: operands shaped like
    /// assignments bind normally. A bare `local NAME`, or `declare`/`typeset`
    /// `NAME` without `-g` inside a function (and zsh's `readonly`, which is
    /// `typeset -r`), starts a fresh empty variable for the call, so later
    /// reads are not environment reads and the caller's value returns with
    /// it; other bare `declare`/`readonly` names leave an existing (possibly
    /// environment) value in place and are not bound. A function-scoped
    /// declaration of a readonly name binds nothing in bash; in zsh it
    /// shadows the readonly variable until the call returns.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::shell::eval) fn declare_builtin(
        &self,
        builder: &mut PlanBuilder,
        env: &mut ShellEnv,
        source_operands: &[WordTok],
        operands: &[Converted],
        local: bool,
        readonly_builtin: bool,
        conditional: bool,
        guarded: bool,
        rejected: bool,
    ) {
        // Whether the scope a declaration opens may not take effect once the
        // running call runs. A call that may not run walks its whole body
        // as `conditional`, yet its unconditional `local` still runs
        // whenever the call does, and its return puts the caller's binding
        // back on every path.
        let scope_may_not_run = rejected || guarded || env.may_skip_in_call(conditional);
        let conditional = conditional || rejected;
        let nameref = declaration_sets(operands, 'n');
        // `declare -f`/`-F` name functions and `-p` prints; neither changes a
        // variable's attributes.
        let lists = declaration_options(operands).any(|word| word[1..].contains(['f', 'F', 'p']));
        let global = declaration_sets(operands, 'g');
        // `local`, and `declare`/`typeset` without `-g` inside a function,
        // start a fresh function-local variable without the caller's
        // attributes, and their value and attributes end with the call.
        // bash's `readonly` binds the global variable; zsh's is `typeset -r`
        // (`typeset -gr` only under POSIX_BUILTINS, which the walk does not
        // assume).
        let zsh = builder.script_interpreter() == ScriptInterpreter::Program("zsh");
        // Outside every call there is no function scope: a `local` the shell
        // accepts there (`top_level_local`) binds as `typeset` does.
        let function_scoped = env.in_function() && (local || (!readonly_builtin || zsh) && !global);
        // A function-scoped declaration of a name this call already made local
        // redeclares that variable: a bare name keeps its value and
        // attributes. Any other starts a fresh one.
        let already_local = |env: &ShellEnv, name: &str| {
            env.local_frames
                .last()
                .is_some_and(|frame| frame.bindings.contains_key(name))
        };
        let fresh = |env: &ShellEnv, name: &str| function_scoped && !already_local(env, name);
        let attributes_of = |env: &ShellEnv, name: &str| {
            let fresh = fresh(env, name);
            let base = if fresh {
                DeclaredValueAttributes::default()
            } else {
                env.value_attributes.get(name).copied().unwrap_or_default()
            };
            let mut attributes = declared_attributes(operands, base);
            // bash refuses to make an array associative unless it already
            // is one; a fresh function-scoped variable holds no array.
            if attributes.associative
                && !base.associative
                && !fresh
                && env.arrays.get(name).is_some_and(|array| {
                    !matches!(
                        array,
                        ArrayValue::Keyed {
                            associative: true,
                            ..
                        }
                    )
                })
            {
                attributes.associative = false;
            }
            attributes
        };
        // bash refuses to make a readonly name local (`local: NAME: readonly
        // variable`), and so does zsh where the name is already local to this
        // call or no call is running; elsewhere zsh's local is a new variable
        // that hides the readonly one.
        let refuses_readonly = |env: &ShellEnv, name: &str| {
            function_scoped
                && env.readonly.contains(name)
                && (!zsh || !env.in_function() || already_local(env, name))
        };
        let mut attributed = Vec::new();
        let mut represented_source = vec![false; source_operands.len()];
        let mut tokens = Vec::new();
        for target in operands {
            let represented_in_source = source_operands.iter().enumerate().find(|(index, tok)| {
                !represented_source[*index]
                    && tok.span == target.span
                    && (parse::split_shell_assignment(tok).is_some()
                        || (function_scoped
                            && !lists
                            && parse::unquoted_literal_text(tok).is_some()))
            });
            if let Some((index, tok)) = represented_in_source {
                represented_source[index] = true;
                tokens.push((tok.clone(), None));
            } else if let Some(text) = target.word.as_literal() {
                tokens.push((
                    WordTok {
                        segs: vec![Seg::Literal {
                            text: text.to_string(),
                            quoted: false,
                        }],
                        span: target.span,
                    },
                    Some(target),
                ));
            }
        }
        for (represented, tok) in represented_source.into_iter().zip(source_operands) {
            if !represented {
                tokens.push((tok.clone(), None));
            }
        }

        enum DeclarationValue {
            Scalar(Converted),
            Array(WordExpansion),
            KeyedArray(KeyedArrayLiteral),
        }
        // A bare name `-A` declares is an empty associative array where the
        // name held nothing the walk could miss: always for a function-scoped
        // declaration, which starts a fresh variable, and otherwise where the shell holds no
        // value of that name and ran no code the walk could not read. An
        // associative array the name already holds keeps its entries.
        let empty_associative = |env: &ShellEnv, name: &str| {
            (fresh(env, name)
                || !env.arrays.contains_key(name)
                    && !env.vars.contains_key(name)
                    && !env.unread_source
                    && !env.startup_may_set.contains(name))
            .then(|| KeyedArrayLiteral::Lists {
                lists: vec![Vec::new()],
                associative: true,
            })
        };
        // Expand every operand before binding any declaration, so references
        // use the command's entry values even when an earlier operand rebinds them.
        let mut declarations = Vec::new();
        for (tok, target) in tokens {
            if let Some(name) = parse::split_shell_assignment(&tok)
                .map(|assign| assign.name)
                .or_else(|| {
                    parse::unquoted_literal_text(&tok).filter(|text| !text.starts_with(['-', '+']))
                })
            {
                let attributes = attributes_of(env, &name);
                attributed.push((name, attributes));
            }
            let attributes = attributed.last().map(|(_, attributes)| *attributes);
            let case_attribute = attributes.map_or(CaseAttribute::None, |a| a.case);
            if let Some(assign) = parse::split_shell_assignment(&tok) {
                if case_attribute != CaseAttribute::None {
                    self.record_shell_locale_match(
                        builder,
                        env,
                        tok.span,
                        "shell_declared_case",
                        crate::locale_match::LocaleCategory::CharacterType,
                    );
                }
                let associative = attributes.is_some_and(|attributes| attributes.associative);
                let keyed = match assign.value.segs.as_slice() {
                    [Seg::ArrayLit { source, span }] => self.expand_keyed_array_literal(
                        builder,
                        env,
                        source,
                        *span,
                        associative,
                        case_attribute,
                    ),
                    _ => None,
                };
                let value = if let Some(literal) = keyed {
                    DeclarationValue::KeyedArray(literal)
                } else if let [Seg::ArrayLit { source, span }] = assign.value.segs.as_slice() {
                    let mut expansion = self.expand_array_literal(builder, env, source, *span);
                    for element in expansion.variants.iter_mut().flatten() {
                        convert_declared_case(&mut element.word, case_attribute);
                    }
                    DeclarationValue::Array(expansion)
                } else {
                    let mut converted = self.convert_word(builder, env, &assign.value, false, true);
                    if let Some(target) = target {
                        converted.assign_nodes.extend(&target.assign_nodes);
                        converted.producers.extend(target.producers.iter().cloned());
                    }
                    let written = converted.word.clone();
                    convert_declared_case(&mut converted.word, case_attribute);
                    // The attribute computes a value the source does not spell,
                    // so using it as a command head hides the program name.
                    if converted.word != written {
                        converted.captured_name = CapturedName::Hidden;
                    }
                    DeclarationValue::Scalar(converted)
                };
                declarations.push((assign, value, attributes.is_some_and(|a| a.integer), false));
            } else if let Some(text) = parse::unquoted_literal_text(&tok)
                && !text.starts_with(['-', '+'])
                && attributes.is_some_and(|attributes| attributes.associative)
            {
                if let Some(literal) = empty_associative(env, &text) {
                    declarations.push((
                        parse::ShellAssignment {
                            name: text,
                            subscript: None,
                            value: WordTok {
                                segs: Vec::new(),
                                span: tok.span,
                            },
                            append: false,
                            span: tok.span,
                        },
                        DeclarationValue::KeyedArray(literal),
                        false,
                        true,
                    ));
                }
            } else if !lists
                && let Some(text) = parse::unquoted_literal_text(&tok)
                && !text.starts_with(['-', '+'])
                && fresh(env, &text)
            {
                let value = WordTok {
                    segs: Vec::new(),
                    span: tok.span,
                };
                let mut converted = self.convert_word(builder, env, &value, false, true);
                if let Some(target) = target {
                    converted.assign_nodes.extend(&target.assign_nodes);
                    converted.producers.extend(target.producers.iter().cloned());
                }
                declarations.push((
                    parse::ShellAssignment {
                        name: text,
                        subscript: None,
                        value,
                        append: false,
                        span: tok.span,
                    },
                    DeclarationValue::Scalar(converted),
                    false,
                    true,
                ));
            }
        }
        // An attribute a declaration may not have set converts no later
        // assignment. A function-scoped variable's attributes hold only for
        // the call: the caller's return when it does.
        if !lists {
            for (name, attributes) in attributed {
                if refuses_readonly(env, &name) {
                    continue;
                }
                let saved = env.value_attributes.get(&name).copied();
                let scoped = match env.attribute_frames.last_mut() {
                    Some(frame) if function_scoped => {
                        frame.entry(name.clone()).or_insert(saved);
                        true
                    }
                    _ => false,
                };
                if function_scoped && !scoped
                    || conditional
                    || guarded
                    || attributes == DeclaredValueAttributes::default()
                {
                    env.value_attributes.remove(&name);
                } else {
                    env.value_attributes.insert(name, attributes);
                }
            }
        }
        for (assign, value, integer, bare) in declarations {
            if refuses_readonly(env, &assign.name) {
                continue;
            }
            let already_local = already_local(env, &assign.name);
            // bash refuses a local of a name a `readonly` that may not have
            // run fixed, so such a declaration may not take effect either.
            let maybe_refused =
                function_scoped && !zsh && env.readonly_unsure.contains(&assign.name);
            // Whether the declaration may not run at all decides whether it
            // spells its value; whether it may not run once its call does
            // decides what the call's return puts back.
            let may_not_run = conditional || guarded || maybe_refused;
            let scope_may_not_run = scope_may_not_run || maybe_refused;
            let scoped = function_scoped && !env.local_frames.is_empty();
            // A local that runs every time the call reaches it replaces the
            // value in the call. The saved caller binding covers skipping the call.
            let certain_local = scoped && !scope_may_not_run;
            let conditional = (conditional || maybe_refused) && !certain_local;
            if scoped {
                let caller_readonly = env.readonly_state(&assign.name);
                // zsh's local hides a readonly name; one that may not run may
                // leave the readonly variable in force.
                if zsh && caller_readonly != ReadonlyState::Writable {
                    env.set_readonly_state(
                        &assign.name,
                        if scope_may_not_run {
                            ReadonlyState::MaybeReadonly
                        } else {
                            ReadonlyState::Writable
                        },
                    );
                }
                let frame = &mut env.local_frames.last_mut().unwrap().bindings;
                match frame.get(&assign.name) {
                    None => {
                        let binding = CallerBinding {
                            scalar: env.vars.get(&assign.name).cloned(),
                            array: env.arrays.get(&assign.name).cloned(),
                            readonly: caller_readonly,
                            certain: !scope_may_not_run,
                        };
                        frame.insert(assign.name.clone(), binding);
                    }
                    // An earlier local of the name may not have run, so until
                    // now the body's writes may have gone to the caller's
                    // variable. From here the name is local, and the caller
                    // holds either binding.
                    Some(binding) if !binding.certain && !scope_may_not_run => {
                        let binding = frame.remove(&assign.name).unwrap();
                        let readonly = binding.readonly;
                        self.join_caller_binding(builder, env, &assign.name, binding);
                        let joined = CallerBinding {
                            scalar: env.vars.get(&assign.name).cloned(),
                            array: env.arrays.get(&assign.name).cloned(),
                            readonly,
                            certain: true,
                        };
                        env.local_frames
                            .last_mut()
                            .unwrap()
                            .bindings
                            .insert(assign.name.clone(), joined);
                    }
                    Some(_) => {}
                }
                // A fresh local hides the caller's array until the call
                // returns, not only its element 0. A declaration that may not
                // run may leave it in view.
                if !already_local && !scope_may_not_run {
                    env.arrays.remove(&assign.name);
                }
            }
            if (local || nameref)
                && !env.readonly.contains(&assign.name)
                && let Some(entry) = env.vars.get_mut(&assign.name)
            {
                entry.nameref = false;
            }
            // `declare -g` in a function writes the global variable even where
            // a local hides it: bind the caller's binding the outermost call
            // saved, then put the local back in view.
            let hidden_local = (global && !function_scoped)
                .then(|| {
                    env.local_frames
                        .iter()
                        .position(|frame| frame.bindings.contains_key(&assign.name))
                })
                .flatten()
                .map(|frame| (frame, expose_global_binding(env, frame, &assign.name)));
            let mut named_reference = false;
            'binding: {
                match value {
                    DeclarationValue::Scalar(mut converted) => {
                        // The builtin evaluates each integer value as it binds it,
                        // after the operands before it have updated the shell.
                        if integer {
                            let written = converted.word.clone();
                            converted.word = self.declared_integer(env, &converted.word);
                            if converted.word != written {
                                converted.captured_name = CapturedName::Hidden;
                            }
                        }
                        if nameref {
                            let target = converted.word.as_literal().filter(|target| {
                                target
                                    .chars()
                                    .next()
                                    .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                                    && target
                                        .chars()
                                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                            });
                            if target.is_none() || conditional {
                                self.opaque_boundary(
                                    builder,
                                    BoundaryReason::UNRESOLVED_SOURCE,
                                    BoundaryClass::Unresolved,
                                    "conditional or non-scalar nameref target",
                                    assign.span,
                                );
                            }
                            bind_scalar_variable(
                                builder,
                                env,
                                assign.name.clone(),
                                target.map(str::to_string),
                                conditional,
                                guarded,
                                assign.span,
                                converted.assign_nodes,
                                converted.producers,
                            );
                            if let Some(entry) = env.vars.get_mut(&assign.name) {
                                entry.nameref = true;
                            }
                            named_reference = true;
                            break 'binding;
                        }
                        if assign.subscript.is_some() {
                            self.bind_array_element(
                                builder,
                                env,
                                &assign,
                                converted,
                                conditional,
                                guarded,
                            );
                        } else {
                            self.bind_scalar_assignment(
                                builder,
                                env,
                                &assign,
                                converted,
                                conditional,
                                guarded,
                                None,
                                rejected,
                            );
                        }
                    }
                    DeclarationValue::KeyedArray(literal) => {
                        bind_keyed_array_variable(
                            builder,
                            env,
                            assign.name.clone(),
                            literal,
                            assign.append,
                            conditional,
                            self.nest.limits.max_shell_words,
                        );
                    }
                    DeclarationValue::Array(expansion) => {
                        bind_array_variable(
                            builder,
                            env,
                            assign.name.clone(),
                            expansion.variants,
                            assign.append,
                            conditional,
                            self.nest.limits.max_shell_words,
                        );
                    }
                }
            }
            if let Some((frame, local)) = hidden_local {
                self.hide_global_binding(builder, env, frame, &assign.name, local);
            }
            if named_reference {
                continue;
            }
            if function_scoped && let Some(entry) = env.vars.get_mut(&assign.name) {
                // A fresh bare local exists in this scope but remains unset.
                // That differs from `local NAME=`, especially for the
                // non-colon parameter-default operators.
                if bare && !already_local && !may_not_run {
                    entry.value = None;
                    entry.may.clear();
                    entry.word = None;
                    entry.may_be_unset = true;
                    entry.script_set = true;
                    entry.saturation_key = variable_saturation_key(
                        None,
                        &entry.may,
                        None,
                        entry.script_may_set,
                        entry.unresolved_default_override,
                    );
                } else {
                    entry.script_set = true;
                }
                // A `local` that may not run leaves the caller's value, and a
                // bare `local NAME` of a name already local keeps its value:
                // neither spells it (`VarEntry::spelled_by_call`).
                if may_not_run || bare && already_local {
                    entry.spelled_by_call = false;
                }
            }
        }
    }
}
