//! Declarative command models and behavior application.
//! Integration tests are in `tests/suite/model_registry.rs`.

mod argv_readings;
mod behavior_application;
mod behavior_selection;
pub(super) mod causal_bindings;
mod declared_transfers;
mod effect_rules;
mod nested_invocations;
mod nested_source;
mod option_scopes;

use std::collections::BTreeSet;
use std::sync::{LazyLock, Mutex};

use effinterp_model_schema::{AttributeDeclaration, CommandDeclaration, EffectSourceDeclaration};
use effinterp_proto::{
    BoundaryClass, BoundaryReason, ByteSpan, Condition, ConditionKind, OsDialect, ProvenanceRef,
};

use crate::builder::PlanBuilder;
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding, PrintedShape};
use crate::word::Word;

use super::compile::{leak_string, leak_strings};
use super::invocation::ParsedInvocation;
use super::validate::{command_behaviors, command_domains};
use argv_readings::argv_reading_ctx;
use option_scopes::OptionDialect;

pub(super) struct ScopedCommandDeclaration {
    declaration: CommandDeclaration,
    option_scopes: Vec<effinterp_model_schema::CommandOptionScope>,
}

impl ScopedCommandDeclaration {
    pub(super) fn new(declaration: CommandDeclaration) -> Self {
        let option_scopes = effinterp_model_schema::command_option_scopes(&declaration)
            .expect("validated option scopes");
        Self {
            declaration,
            option_scopes,
        }
    }
}

pub(super) enum CommandData {
    Builtin(&'static LazyLock<ScopedCommandDeclaration>),
    Loaded(Box<ScopedCommandDeclaration>),
}

impl CommandData {
    pub(super) fn option_scopes(&self) -> &[effinterp_model_schema::CommandOptionScope] {
        match self {
            Self::Builtin(data) => &data.option_scopes,
            Self::Loaded(data) => &data.option_scopes,
        }
    }
}

impl std::ops::Deref for CommandData {
    type Target = CommandDeclaration;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Builtin(data) => &data.declaration,
            Self::Loaded(data) => &data.declaration,
        }
    }
}

pub(super) struct DeclarativeCommandModel {
    pub(super) id: &'static str,
    pub(super) command_names: &'static [&'static str],
    pub(super) domains: &'static [&'static str],
    pub(super) digest: &'static str,
    pub(super) declaration: CommandData,
    pub(super) parsed_cache: Mutex<Option<(OptionDialect, ParsedInvocation)>>,
    pub(super) case_insensitive_flags: bool,
    pub(super) strict_flags: bool,
}

impl DeclarativeCommandModel {
    pub(super) fn new(declaration: CommandDeclaration, digest: String) -> Self {
        let id = leak_string(declaration.id.clone());
        let command_names = leak_strings(declaration.commands.clone());
        let domains = leak_strings(command_domains(&declaration).into_iter().collect());
        let flags = command_behaviors(&declaration)
            .into_iter()
            .flat_map(|behavior| &behavior.flags)
            .flat_map(|flag| flag.names.iter())
            .collect::<Vec<_>>();
        let case_insensitive_flags = flags.iter().any(|name| {
            name.len() > 2
                && !name.starts_with("--")
                && name.as_bytes().get(1).is_some_and(u8::is_ascii_uppercase)
        });
        let strict_flags = !flags.is_empty()
            || command_behaviors(&declaration)
                .into_iter()
                .any(|behavior| behavior.unsupported.is_some() || !behavior.positionals.is_empty());
        Self {
            parsed_cache: Mutex::new(None),
            id,
            command_names,
            domains,
            digest: leak_string(digest),
            declaration: CommandData::Loaded(Box::new(ScopedCommandDeclaration::new(declaration))),
            case_insensitive_flags,
            strict_flags,
        }
    }
}

impl CommandModel for DeclarativeCommandModel {
    fn requires_established_identity(&self, _ctx: &InvocationCtx) -> bool {
        command_behaviors(&self.declaration)
            .into_iter()
            .flat_map(|behavior| &behavior.effects)
            .any(|rule| {
                matches!(rule.source, EffectSourceDeclaration::Argument { index: 0 })
                    && rule.emit.iter().any(|effect| {
                        effect.operation == "process.code_execution"
                            && matches!(
                                effect.attributes.get("source"),
                                Some(AttributeDeclaration::ConstantString { value }) if value == "file"
                            )
                    })
            })
    }

    fn domains(&self) -> &'static [&'static str] {
        self.domains
    }

    fn id(&self) -> &'static str {
        self.id
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.command_names
    }

    fn declaration_digest(&self) -> Option<&str> {
        Some(self.digest)
    }

    fn keeps_unanswered_path_candidate(&self, _ctx: &InvocationCtx) -> bool {
        self.declaration.protected_control
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        let parsed = self.parsed(argv, false);
        self.declaration.subcommands.iter().any(|subcommand| {
            subcommand.names.iter().any(|declared| declared == name)
                && parsed
                    .operands
                    .get(subcommand.index)
                    .is_some_and(|(_, word)| word.as_literal() == Some(name))
        })
    }

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        causal_bindings::declarative_stdout_value_bindings(self, argv)
    }

    fn printed_shape(&self, argv: &[Word]) -> Option<PrintedShape> {
        if self.id != "p18b/devtools/inert/seq@v1"
            || argv.first().and_then(|word| {
                // `printed_shape` sees only argv: a spelled path is judged
                // by the POSIX program directories.
                crate::exec::dispatch_program_name(word, effinterp_proto::OsDialect::Unknown)
            }) != Some("seq")
        {
            return None;
        }
        seq_printed_lines(&argv[1..]).map(PrintedShape::LiteralLines)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        causal_bindings::declarative_causal_bindings(self, argv)
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        let dialect = ctx.os_dialect(builder);
        if dialect == OsDialect::Macos
            && crate::program_roles::wrapper_has_capability(
                &super::super::invoked_utility(ctx.argv, dialect),
                crate::program_roles::ProgramCapability::ArchitectureSelection,
            )
        {
            super::super::subprocess::arch::apply(builder, ctx, model_node);
            return;
        }
        if crate::program_roles::shell_has_capability(
            &super::super::invoked_utility(ctx.argv, dialect),
            crate::program_roles::ProgramCapability::SimpleCommandSource,
        ) && super::super::subprocess::shell_invocation::apply_simple_command_source(
            builder, ctx, model_node,
        ) {
            return;
        }
        // Windows PowerShell defaults to -Command; pwsh defaults to -File.
        if self.command_names.contains(&"powershell")
            && let [_, source] = ctx.argv
            && let Some(source) = source.as_literal()
            && crate::models::clipboard::powershell_clipboard_stdout(
                builder, ctx, model_node, source,
            )
        {
            return;
        }
        if let Some(grammar) = &self.declaration.launcher {
            super::launcher::apply(grammar, builder, ctx, model_node);
            return;
        }
        let first_effect = builder.effects_len();
        let first_boundary = builder.boundaries_len();
        let dialect = self.option_dialect(builder, ctx);
        if self.rm_or_cat() && (dialect.short_only || dialect.platform == OsDialect::Linux) {
            self.apply_argv_reading(builder, ctx, model_node, dialect, &BTreeSet::new());
            return;
        }
        if self.id == "coreutils/mv@v1" {
            // Apple stops at the source operand. GNU can take options
            // after it unless POSIXLY_CORRECT ends its option scan there.
            let posix = ctx.environment_value("POSIXLY_CORRECT").is_some();
            let gnu = OptionDialect {
                platform: OsDialect::Linux,
                short_only: false,
                options_first: false,
            };
            let apple = OptionDialect {
                platform: OsDialect::Macos,
                short_only: true,
                options_first: false,
            };
            let gnu_argv = if !dialect.short_only && posix {
                self.operands_end_options_reading(ctx.argv, gnu)
            } else {
                None
            };
            let apple_argv = if matches!(dialect.platform, OsDialect::Macos | OsDialect::Unknown) {
                self.operands_end_options_reading(ctx.argv, apple)
            } else {
                None
            };
            if !dialect.short_only
                && let Some(apple_argv) = apple_argv.as_deref()
                && Some(apple_argv) != gnu_argv.as_deref()
            {
                // The two parsers can select different destinations for the
                // same source. Keep those transfers in exclusive readings.
                let budget = builder.budget();
                let entry = budget.region_entry_filesystem();
                let selection = "mv parses options after its first operand";
                let invocation = builder.current_execution().0;
                for (arm, (dialect, argv)) in [
                    (gnu, gnu_argv.as_deref().unwrap_or(ctx.argv)),
                    (apple, apple_argv),
                ]
                .into_iter()
                .enumerate()
                {
                    let mut condition = Condition::from_source(
                        selection,
                        ByteSpan {
                            start: 0,
                            end: selection.len() as u32,
                        },
                        ConditionKind::Dispatch,
                        arm as u32,
                        2,
                        true,
                        true,
                    );
                    if let Condition::Atom { atom } = &mut condition {
                        atom.origin.ordinal = invocation;
                    }
                    builder.push_condition(condition);
                    budget.walk_from_region_entry(&entry, || {
                        self.apply_argv_reading(
                            builder,
                            &argv_reading_ctx(ctx, argv),
                            model_node,
                            dialect,
                            &BTreeSet::new(),
                        )
                    });
                    builder.pop_condition();
                }
                return;
            }
            let (dialect, argv) = if dialect.short_only {
                (apple, apple_argv.as_deref())
            } else {
                (gnu, gnu_argv.as_deref())
            };
            let reading = argv.map(|argv| argv_reading_ctx(ctx, argv));
            self.apply_argv_reading(
                builder,
                reading.as_ref().unwrap_or(ctx),
                model_node,
                dialect,
                &BTreeSet::new(),
            );
            return;
        }
        let unlisted_informational =
            self.apply_argv_reading(builder, ctx, model_node, dialect, &BTreeSet::new());
        crate::models::archive::apply_creation_filters(
            self.id,
            builder,
            ctx,
            model_node,
            first_effect,
        );
        // A help request reached by the permuting scan wins where the host
        // uses that order. On BSD and under POSIXLY_CORRECT, a trailing help
        // word can instead name a file, so include the operand reading too.
        if self.declaration.first_operand_ends_options
            && (!unlisted_informational
                || !matches!(dialect.platform, OsDialect::Linux | OsDialect::Windows)
                || ctx.environment_value("POSIXLY_CORRECT").is_some())
        {
            self.join_operands_end_options_reading(
                builder,
                ctx,
                model_node,
                dialect,
                first_effect,
                first_boundary,
            );
        }
        if dialect.platform == OsDialect::Macos
            && !dialect.short_only
            && self.apple_short_options()
            && self
                .parsed_for_dialect(ctx.argv, false, dialect)
                .flags
                .iter()
                .any(|flag| flag.name.starts_with("--"))
        {
            let apple = OptionDialect {
                short_only: true,
                options_first: self.rm_or_cat(),
                ..dialect
            };
            self.apply_argv_reading(builder, ctx, model_node, apple, &BTreeSet::new());
            crate::models::common::boundary(
                builder,
                model_node,
                BoundaryReason::ENVIRONMENT_CONFIGURATION,
                BoundaryClass::Unresolved,
                self.domains(),
                "executable evidence does not distinguish Apple's short options from GNU long options",
            );
        }
        // Whether each unknown option before the operands takes the next word
        // decides which subcommand runs; a protected change any reading
        // selects counts.
        if !self.declaration.protected_control {
            return;
        }
        for argv in self.unknown_option_value_readings(ctx.argv) {
            // These readings recover subcommands hidden by an unknown
            // option's possible value. A reading that reaches no subcommand
            // adds no protected action and must not run the default mode.
            let parsed = self.parsed_for_dialect(&argv, false, dialect);
            if self.subcommand_chain(&parsed).is_empty() {
                continue;
            }
            self.apply_argv_reading(
                builder,
                &argv_reading_ctx(ctx, &argv),
                model_node,
                dialect,
                &BTreeSet::new(),
            );
        }
    }
}

/// Default seq output shared by GNU and BSD for canonical integers whose
/// spelling is unchanged by BSD's six-significant-digit format. The two
/// implementations disagree on the implicit step of a descending range.
fn seq_printed_lines(args: &[Word]) -> Option<String> {
    let numbers = args
        .iter()
        .map(|arg| {
            let text = arg.as_literal()?;
            let number = text.parse::<i64>().ok()?;
            (number.unsigned_abs() < 1_000_000 && number.to_string() == text).then_some(number)
        })
        .collect::<Option<Vec<_>>>()?;
    let (first, step, last) = match numbers.as_slice() {
        [last] => (1, 1, *last),
        [first, last] => (*first, 1, *last),
        [first, step, last] => (*first, *step, *last),
        _ => return None,
    };
    if step == 0 || (first != last && (last - first).signum() != step.signum()) {
        return None;
    }
    let count = (last - first) / step + 1;
    if count > 64 {
        return None;
    }
    Some(
        (0..count)
            .map(|i| format!("{}\n", first + i * step))
            .collect(),
    )
}
