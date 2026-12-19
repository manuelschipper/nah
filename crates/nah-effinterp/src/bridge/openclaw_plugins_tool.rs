//! A call of OpenClaw's own `plugins` tool that switches nah's plugin off
//! (`runtime_protection::openclaw_plugins_call_switches_nah_off`). The OpenClaw
//! adapter lowers the tool to `OpenClawPlugins`. No engine model reads it, so
//! its plan holds only the unsupported-tool boundary; the call itself is the
//! change to the agent's hook wiring, and this pass states it as a control
//! mutation of the root call, as a launch of `openclaw plugins disable nah`
//! is one (`annotate::process_protection`).

use nah_proto::effects::{
    Certainty, ControlAction, EffectFact, EffectGraph, EffectResource, FactId, FactPayload,
    Knowledge::{Known, Unknown},
    Modality, Realm, ResourceId, ResourceIdentity, ResourceKind, Selection,
};
use nah_proto::labels::SelfRule;
use nah_proto::labels::nah_protection_tier::NahProtectionTier;
use nah_proto::tool::ToolCallInput;

/// Adds the control mutation of `root` when it is an `OpenClawPlugins` call
/// that disables, uninstalls or reloads nah's plugin: a Critical change
/// under `self/agent-config-change` whose target is that plugin.
pub(super) fn state_openclaw_plugin_switch_off(root: &ToolCallInput, graph: &mut EffectGraph) {
    let field = |name| root.input().get(name).and_then(|value| value.as_str());
    let (Some(action), Some(plugin_id)) = (field("action"), field("pluginId")) else {
        return;
    };
    if root.tool() != "OpenClawPlugins"
        || !nah_proto::runtime_protection::openclaw_plugins_call_switches_nah_off(action, plugin_id)
    {
        return;
    }
    let Some(call) = graph
        .calls
        .iter()
        .find(|call| call.parent.is_none())
        .map(|call| call.id)
    else {
        return;
    };
    let target = ResourceId(graph.resources.len() as u32);
    graph.resources.push(EffectResource {
        id: target,
        realm: Realm::Host,
        identity: ResourceIdentity {
            kind: ResourceKind::Other,
            provider: Known("openclaw".into()),
            name: Known(plugin_id.into()),
            details: Unknown,
        },
        selection: Selection::Exact,
        labels: None,
    });
    graph.facts.push(EffectFact {
        id: FactId(graph.facts.len() as u32),
        call,
        realm: Realm::Host,
        certainty: Certainty::Exact,
        modality: Modality::MustOnSuccess,
        condition: None,
        occurrences: None,
        payload: FactPayload::ControlMutation {
            target,
            action: ControlAction::Other,
            candidate_identity: Unknown,
            tier: Known(NahProtectionTier::Critical),
            rule: SelfRule::AgentConfigChange,
        },
    });
}
