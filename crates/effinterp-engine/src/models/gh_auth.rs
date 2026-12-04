//! GitHub CLI commands that explicitly print the authentication token. Their
//! `-t` means show-token, unlike the template option on other gh commands.

use effinterp_proto::{
    AttrValue, BoundaryClass, BoundaryReason, ProvenanceRef, ResourceExpr, ResourceIdentity,
};

use crate::builder::PlanBuilder;
use crate::models::artifact::github_release_options::GhArguments;
use crate::models::common::{Attrs, arg_node, boundary, known_environment_value};
use crate::models::{InvocationCtx, ModelBindingEnd, ModelCausalBinding};
use crate::word::Word;

// pflag accumulates the first CSV record of each --json value. Status
// permits only `hosts`, so every exported field must be that exact name.
fn status_json_includes_hosts(args: &GhArguments<'_>) -> Option<bool> {
    let mut includes_hosts = false;
    for flag in args.flags.iter().filter(|flag| flag.name == "--json") {
        let value = flag.value.as_ref()?.as_literal()?;
        if value.is_empty() {
            continue;
        }
        let record = value.lines().find(|line| !line.is_empty())?;
        if !record
            .split(',')
            .all(|field| matches!(field, "hosts" | "\"hosts\""))
        {
            return None;
        }
        includes_hosts = true;
    }
    Some(includes_hosts)
}

fn prints_token(args: &GhArguments<'_>, argv: &[Word]) -> bool {
    if args.informational || !args.invalid.is_empty() {
        return false;
    }
    match (args.path, args.operands.as_slice()) {
        ("auth token", []) => true,
        ("auth git-credential", [verb]) => argv[*verb].as_literal() == Some("get"),
        ("auth status", []) if args.enabled("--show-token") => {
            if args.last("--json").is_some() {
                status_json_includes_hosts(args) == Some(true)
            } else {
                args.last("--jq").is_none() && args.last("--template").is_none()
            }
        }
        _ => false,
    }
}

pub(super) fn bindings(args: &GhArguments<'_>, argv: &[Word]) -> Vec<ModelCausalBinding> {
    if !prints_token(args, argv) {
        return Vec::new();
    }
    vec![ModelCausalBinding {
        assurance: effinterp_proto::CausalAssurance::Exact,
        from: ModelBindingEnd::Effect {
            operation: "credential.read_request".into(),
            selection: effinterp_model_schema::EffectSelection::All,
        },
        to: ModelBindingEnd::Port(effinterp_proto::Port::Stdout),
    }]
}

pub(super) fn apply(
    builder: &mut PlanBuilder,
    ctx: &InvocationCtx,
    node: ProvenanceRef,
    args: &GhArguments<'_>,
) -> bool {
    if args.path == "auth status" && status_json_includes_hosts(args).is_none() {
        boundary(
            builder,
            node,
            BoundaryReason::MODEL_COVERAGE,
            BoundaryClass::Unresolved,
            &["credential", "network"],
            "gh --json: status requires the known hosts field before emitting credentials",
        );
        return true;
    }
    if !prints_token(args, ctx.argv) {
        return false;
    }
    let token = args.path == "auth token";
    builder.declare_coverage(
        effinterp_proto::Domain::new("credential"),
        effinterp_proto::CoverageLevel::Full,
    );
    let argument = arg_node(builder, ctx, args.command_indices[1] as u32);
    let hostname = args.last("--hostname").and_then(|flag| flag.value.as_ref());
    // Without a hostname, gh prints the token of GH_HOST or, when that is
    // unset or empty, of its default host, which its hosts file decides.
    let mut default_host = false;
    let store = if token && hostname.is_none_or(|word| word.as_literal() == Some("")) {
        match known_environment_value(builder, ctx, node, "GH_HOST") {
            Some(Some(value)) if !value.is_empty() => Some(value),
            Some(_) => {
                default_host = true;
                None
            }
            None => None,
        }
    } else {
        hostname.and_then(Word::as_literal).map(str::to_owned)
    };
    let mut attributes = Attrs::from([
        ("mode".into(), AttrValue::String("value".into())),
        ("purpose".into(), AttrValue::String("explicit".into())),
        ("output".into(), AttrValue::String("stdout".into())),
    ]);
    if default_host {
        attributes.insert("default_host".into(), AttrValue::Bool(true));
    }
    builder.effect(effinterp_proto::Effect {
        id: Default::default(),
        operation: effinterp_proto::Operation::new("credential.read_request"),
        request_assurance: effinterp_proto::RequestAssurance::Exact,
        resource: ResourceExpr::Concrete {
            identity: ResourceIdentity::CredentialStore {
                provider: "gh".into(),
                store,
                path: args
                    .last("--user")
                    .and_then(|flag| flag.value.as_ref())
                    .and_then(Word::as_literal)
                    .map(str::to_owned),
            },
        },
        attributes,
        modality: effinterp_proto::Modality::MustOnSuccess,
        realm: effinterp_proto::ExecutionRealm::Host,
        execution: effinterp_proto::ExecutionNodeRef(0),
        condition: None,
        provenance: vec![node, argument],
    });
    token
}
