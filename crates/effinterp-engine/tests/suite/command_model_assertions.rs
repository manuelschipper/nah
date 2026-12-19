//! Shared plan assertions for direct command model tests.

use effinterp_engine::Engine;
use effinterp_proto::{
    AttrValue, Effect, Plan, ResourceExpr, ResourceIdentity, Subject, validate_plan,
};

/// Analyze an argv subject with the default engine and validate its plan.
pub(super) fn analyze(argv: &[&str], cwd: Option<&str>) -> Plan {
    analyze_owned(
        &argv
            .iter()
            .map(|argument| argument.to_string())
            .collect::<Vec<_>>(),
        cwd,
    )
}

/// Analyze owned argv with the same default engine and validation as `analyze`.
pub(super) fn analyze_owned(argv: &[String], cwd: Option<&str>) -> Plan {
    let plan = Engine::new()
        .analyze(&Subject::Exec {
            argv: argv.to_vec(),
            cwd: cwd.map(|s| s.to_string()),
            context: Default::default(),
        })
        .unwrap();
    validate_plan(&plan).unwrap_or_else(|e| panic!("invalid plan for {argv:?}: {e:?}"));
    plan
}

/// Compare effects across launching subjects, excluding launch effects and provenance.
pub(super) fn command_effects(plan: &Plan) -> Vec<Effect> {
    plan.effects
        .iter()
        .filter(|effect| {
            !matches!(
                effect.operation.0.as_str(),
                "process.exec" | "process.code_execution"
            )
        })
        .cloned()
        .map(|mut effect| {
            // Compare model semantics across different launching subjects.
            effect.id = Default::default();
            effect.provenance.clear();
            effect
        })
        .collect()
}

/// Pair effect operations with their rendered resources in plan order.
pub(super) fn ops(plan: &Plan) -> Vec<(&str, String)> {
    plan.effects
        .iter()
        .map(|e| (e.operation.0.as_str(), render(&e.resource)))
        .collect()
}

fn render(expr: &ResourceExpr) -> String {
    match expr {
        ResourceExpr::Concrete { identity } => match identity {
            ResourceIdentity::FsPath { path } => path.clone(),
            ResourceIdentity::UserHome { user } => format!("~{user}"),
            ResourceIdentity::EnvironmentVariable { name } => format!("env:{name}"),
            ResourceIdentity::GitRepository { worktree, .. } => worktree
                .as_deref()
                .map(render)
                .unwrap_or_else(|| "git".to_string()),
            ResourceIdentity::Process { executable, .. } => format!("exe:{executable}"),
            ResourceIdentity::NetworkEndpoint {
                host,
                scheme,
                port,
                path,
                ..
            } => format!(
                "net:{}{host}{}{}",
                scheme
                    .as_deref()
                    .map(|s| format!("{s}://"))
                    .unwrap_or_default(),
                port.map(|p| format!(":{p}")).unwrap_or_default(),
                path.clone().unwrap_or_default()
            ),
            ResourceIdentity::Container { name, image, .. } => format!(
                "container:{}",
                name.as_deref().or(image.as_deref()).unwrap_or("?")
            ),
            ResourceIdentity::DatabaseTable { table, .. } => format!("db:{table}"),
            ResourceIdentity::DatabaseSchema { schema, .. } => {
                format!("db:{}", schema.clone().unwrap_or_default())
            }
            ResourceIdentity::ObjectStore { bucket, .. } => format!("obj:{bucket}"),
            ResourceIdentity::CloudResource { id, .. } => {
                format!("cloud:{}", id.as_deref().unwrap_or("?"))
            }
            identity @ ResourceIdentity::Artifact { .. } => {
                effinterp_proto::display_identity(identity)
            }
            ResourceIdentity::MessageTopic { name, .. } => format!("topic:{name}"),
            ResourceIdentity::ServiceUnit { .. }
            | ResourceIdentity::ScheduledJob { .. }
            | ResourceIdentity::StorageVolume { .. }
            | ResourceIdentity::BlockDevice { .. }
            | ResourceIdentity::CredentialStore { .. }
            | ResourceIdentity::HostSystem {}
            | ResourceIdentity::RegistryKey { .. }
            | ResourceIdentity::KubernetesResource { .. }
            | ResourceIdentity::ManagedInfrastructure { .. } => {
                effinterp_proto::display_identity(identity)
            }
        },
        ResourceExpr::Pattern {
            pattern: effinterp_proto::ResourcePattern::FsPath { glob: pattern, .. },
        } => format!("pat:{pattern}"),
        ResourceExpr::Unresolved { family } => format!("?{}", family.0),
        ResourceExpr::Join { .. } => "join".to_string(),
        other => format!("{other:?}"),
    }
}

/// Match the operation and rendered resource exactly.
pub(super) fn has_effect(plan: &Plan, op: &str, resource: &str) -> bool {
    ops(plan).iter().any(|(o, r)| *o == op && r == resource)
}

/// Match a boundary by its protocol reason string.
pub(super) fn has_boundary(plan: &Plan, reason: &str) -> bool {
    plan.boundaries.iter().any(|b| b.reason.as_str() == reason)
}

/// Return the attribute of the first effect with the given operation.
pub(super) fn attr(plan: &Plan, op: &str, key: &str) -> Option<AttrValue> {
    plan.effects
        .iter()
        .find(|e| e.operation.0 == op)
        .and_then(|e| e.attributes.get(key).cloned())
}

/// Whether an effect carries an unestablished program identity: the model
/// ran by name, without the program established, and every excuse that
/// needs the program itself refuses the effect.
pub(super) fn carries_unestablished_identity(plan: &Plan, effect: &Effect) -> bool {
    let mut pending = effect.provenance.clone();
    let mut seen = std::collections::BTreeSet::new();
    while let Some(reference) = pending.pop() {
        if !seen.insert(reference.0) {
            continue;
        }
        let Some(node) = plan.provenance.get(reference.0 as usize) else {
            continue;
        };
        if matches!(&node.kind, effinterp_proto::ProvenanceKind::ModelApplication { model }
            if model == effinterp_engine::UNESTABLISHED_IDENTITY_MODEL)
        {
            return true;
        }
        pending.extend(node.antecedents.iter().copied());
    }
    false
}
