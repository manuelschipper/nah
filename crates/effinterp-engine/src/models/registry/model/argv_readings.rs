//! Alternate argv readings for declarative command models.

use std::collections::BTreeSet;

use effinterp_proto::{Boundary, ProvenanceRef};

use crate::builder::PlanBuilder;
use crate::models::InvocationCtx;
use crate::word::{Word, WordPart};

use super::DeclarativeCommandModel;
use super::option_scopes::OptionDialect;

/// The invocation with another reading of its argv, word for word.
pub(super) fn argv_reading_ctx<'a>(ctx: &InvocationCtx<'a>, argv: &'a [Word]) -> InvocationCtx<'a> {
    InvocationCtx {
        argv,
        stdin: ctx.stdin,
        argv_provenance: ctx.argv_provenance,
        cwd: ctx.cwd,
        cwd_resource: ctx.cwd_resource.clone(),
        runtime_cwd: ctx.runtime_cwd,
        scope: ctx.scope,
        cwd_node: ctx.cwd_node,
        nest: ctx.nest,
        depth: ctx.depth,
        model_stack: ctx.model_stack.clone(),
    }
}

impl DeclarativeCommandModel {
    /// Join the reading that ends options at the first operand to the one
    /// `apply` already applied, whose effects and boundaries begin at
    /// `first_effect` and `first_boundary`.
    pub(super) fn join_operands_end_options_reading(
        &self,
        builder: &mut PlanBuilder,
        ctx: &InvocationCtx,
        model_node: ProvenanceRef,
        dialect: OptionDialect,
        first_effect: usize,
        first_boundary: usize,
    ) {
        let Some(argv) = self.operands_end_options_reading(ctx.argv, dialect) else {
            return;
        };
        // The operands the first reading already acted on keep its
        // effects; the second reading adds the targets it alone names.
        let covered = self
            .parsed_for_dialect(ctx.argv, false, dialect)
            .operands
            .iter()
            .map(|(index, _)| *index)
            .filter(|index| {
                (first_effect..builder.effects_len())
                    .any(|effect| builder.effect_has_argument(effect, *index))
            })
            .collect::<BTreeSet<_>>();
        // A reading whose operands the first already acted on adds nothing.
        if self
            .parsed_for_dialect(&argv, false, dialect)
            .operands
            .iter()
            .all(|(index, _)| covered.contains(index))
        {
            return;
        }
        let joined = builder.effects_len();
        let joined_boundaries = builder.boundaries_len();
        let checkpoint = builder.checkpoint();
        self.apply_argv_reading(
            builder,
            &argv_reading_ctx(ctx, &argv),
            model_node,
            dialect,
            &covered,
        );
        // Keep the reading when it adds an effect or a boundary the plan
        // does not carry yet, such as the undelete `rm -W ./build --help`
        // performs where `--help` is a file name.
        let same = |a: &Boundary, b: &Boundary| {
            a.reason == b.reason
                && a.class == b.class
                && a.domains == b.domains
                && a.detail == b.detail
        };
        let new_boundary = (joined_boundaries..builder.boundaries_len()).any(|added| {
            builder.boundary_at(added).is_some_and(|added| {
                !(first_boundary..joined_boundaries).any(|earlier| {
                    builder
                        .boundary_at(earlier)
                        .is_some_and(|earlier| same(added, earlier))
                })
            })
        });
        if builder.effects_len() == joined && !new_boundary {
            builder.rollback(checkpoint);
            return;
        }
        let earlier = (first_boundary..joined_boundaries)
            .filter_map(|index| builder.boundary_at(index).cloned())
            .collect::<Vec<_>>();
        builder.drop_boundaries_from(joined_boundaries, |added| {
            earlier.iter().any(|earlier| same(added, earlier))
        });
    }

    /// argv as a getopt that stops at the first operand reads it: each later
    /// word whose leading literal text starts with `-`, wholly literal or
    /// not, is spelled `./WORD`, the file it names there, so every word
    /// keeps its position and its symbolic parts. A word whose leading part
    /// is symbolic is an operand in every reading already. None when no
    /// word changes.
    pub(super) fn operands_end_options_reading(
        &self,
        argv: &[Word],
        dialect: OptionDialect,
    ) -> Option<Vec<Word>> {
        let parsed = self.parsed_for_dialect(argv, false, dialect);
        let first = parsed
            .operands
            .iter()
            .chain(parsed.captures.values().flatten())
            .map(|(index, _)| *index as usize)
            .min()?;
        let mut reading = argv.to_vec();
        let mut changed = false;
        for word in &mut reading[first + 1..] {
            if let Some(WordPart::Literal(head)) = word.parts.first()
                && head.starts_with('-')
                && word.as_literal() != Some("-")
            {
                let mut parts = word.parts.clone();
                parts[0] = WordPart::Literal(format!("./{head}"));
                *word = Word::new(parts);
                changed = true;
            }
        }
        changed.then_some(reading)
    }

    /// The readings of argv where, one more at a time, an unknown option
    /// directly before the operands, spelled without a value, takes the
    /// literal word after it: both words become the attached `option=value`,
    /// so every later word keeps its position. Each step is its own reading,
    /// since an earlier option may take a value while a later one stands
    /// alone.
    pub(super) fn unknown_option_value_readings(&self, argv: &[Word]) -> Vec<Vec<Word>> {
        let mut reading = argv.to_vec();
        let mut readings = Vec::new();
        loop {
            let parsed = self.parsed(&reading, false);
            let Some(&(first_operand, _)) = parsed.operands.first() else {
                break;
            };
            let Some(option) = parsed.unknown_flags.iter().find_map(|(index, _)| {
                (index + 1 == first_operand)
                    .then(|| reading[*index as usize].as_literal())
                    .flatten()
                    .filter(|option| option.starts_with('-') && !option.contains('='))
                    .map(|option| (*index as usize, option.to_string()))
            }) else {
                break;
            };
            let Some(value) = reading[option.0 + 1]
                .as_literal()
                .filter(|value| !value.starts_with('-'))
            else {
                break;
            };
            let attached = Word::literal(format!("{}={value}", option.1));
            reading[option.0] = attached.clone();
            reading[option.0 + 1] = attached;
            readings.push(reading.clone());
        }
        readings
    }
}
