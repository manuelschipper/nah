use effinterp_proto::ProvenanceRef;

use crate::builder::PlanBuilder;
use crate::models::args::{FlagSpec, Scanned, scan};
use crate::models::{CommandModel, InvocationCtx, ModelCausalBinding};
use crate::word::Word;

/// Add decode flow to the declarative xxd model for reviewed literal reverse invocations.
pub(crate) fn with_xxd_decode(owner: Box<dyn CommandModel>) -> Box<dyn CommandModel> {
    Box::new(XxdDecode { owner })
}

struct XxdDecode {
    owner: Box<dyn CommandModel>,
}

const XXD_SPEC: FlagSpec<'static> = FlagSpec {
    allow_abbreviation: false,
    value_flags: &["-c", "--cols", "-l", "--len", "-s", "--seek"],
    known_flags: &["-r", "--revert", "-p", "--plain", "-i", "--include"],
};

fn xxd_decode_stream(argv: &[Word]) -> Option<Scanned<'_>> {
    let scanned = scan(argv, &XXD_SPEC);
    (argv.iter().all(|word| word.as_literal().is_some())
        && scanned.unknown_flags.is_empty()
        && scanned.has(&["-r", "--revert"])
        && !scanned.has(&["-i", "--include"])
        && scanned.operands.len() <= 2
        && scanned.flags.iter().all(|flag| {
            !XXD_SPEC.value_flags.contains(&flag.name)
                || flag
                    .value
                    .as_ref()
                    .and_then(Word::as_literal)
                    .is_some_and(|value| !value.is_empty())
        }))
    .then_some(scanned)
}

impl CommandModel for XxdDecode {
    fn id(&self) -> &'static str {
        self.owner.id()
    }

    fn command_names(&self) -> &'static [&'static str] {
        self.owner.command_names()
    }

    fn domains(&self) -> &'static [&'static str] {
        self.owner.domains()
    }

    fn declaration_digest(&self) -> Option<&str> {
        self.owner.declaration_digest()
    }

    fn matches_subcommand(&self, argv: &[Word], name: &str) -> bool {
        self.owner.matches_subcommand(argv, name)
    }

    fn records_process(&self) -> bool {
        self.owner.records_process()
    }

    fn stdout_value_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        self.owner.stdout_value_bindings(argv)
    }

    fn causal_bindings(&self, argv: &[Word]) -> Vec<ModelCausalBinding> {
        use crate::models::ModelBindingEnd;
        use effinterp_model_schema::EffectSelection;
        use effinterp_proto::{CausalAssurance, Port};

        let Some(scanned) = xxd_decode_stream(argv) else {
            return self.owner.causal_bindings(argv);
        };
        let source = if scanned
            .operands
            .first()
            .is_some_and(|(_, input)| input.as_literal() != Some("-"))
        {
            ModelBindingEnd::Effect {
                operation: "filesystem.read".into(),
                selection: EffectSelection::All,
            }
        } else {
            ModelBindingEnd::Port(Port::Stdin)
        };
        let output = if scanned
            .operands
            .get(1)
            .is_some_and(|(_, output)| output.as_literal() != Some("-"))
        {
            ModelBindingEnd::Effect {
                operation: "filesystem.write".into(),
                selection: EffectSelection::All,
            }
        } else {
            ModelBindingEnd::Port(Port::Stdout)
        };
        let transform = ModelBindingEnd::Effect {
            operation: "process.stream_transform".into(),
            selection: EffectSelection::All,
        };
        vec![
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: source.clone(),
                to: output.clone(),
            },
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: source,
                to: transform.clone(),
            },
            ModelCausalBinding {
                assurance: CausalAssurance::Exact,
                from: transform,
                to: output,
            },
        ]
    }

    fn apply(&self, builder: &mut PlanBuilder, ctx: &InvocationCtx, model_node: ProvenanceRef) {
        self.owner.apply(builder, ctx, model_node);
        if xxd_decode_stream(ctx.argv).is_none() {
            return;
        }
        builder.effect(effinterp_proto::Effect {
            request_assurance: effinterp_proto::RequestAssurance::Exact,
            id: Default::default(),
            operation: effinterp_proto::Operation::new("process.stream_transform"),
            resource: crate::models::common::code_execution_resource(ctx),
            attributes: std::collections::BTreeMap::from([(
                "transform".into(),
                effinterp_proto::AttrValue::String("decode".into()),
            )]),
            modality: effinterp_proto::Modality::May,
            realm: effinterp_proto::ExecutionRealm::Host,
            condition: None,
            execution: effinterp_proto::ExecutionNodeRef(0),
            provenance: vec![model_node],
        });
    }
}
