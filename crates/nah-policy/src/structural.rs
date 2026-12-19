//! Enforces non-disableable structural protection from shared evidence. The
//! `self` rule a query decides, a read of Nah's signing key, is
//! `flow_guards::nah_key_read`.

use nah_proto::effects::{
    ControlTransport, FactPayload, FilesystemOperation, GuardEvidence, Knowledge, Reach, Realm,
    ResourceId,
};
use nah_proto::labels::{SelfRule, nah_protection_tier::NahProtectionTier};

/// What each `self` rule protects and how a change to it is allowed: only
/// from the operator's own terminal, since a nap the agent starts is the
/// change the rule exists to stop. `operator_command` spells the nap the
/// operator runs ([`crate::reduce_policy_decision`]).
pub(crate) fn reason(
    rule: SelfRule,
    tier: NahProtectionTier,
    others_block: bool,
    mode: crate::EnforcementMode,
    rules_paused: bool,
    operator_command: &dyn Fn(&[&str]) -> String,
) -> String {
    let risk = match rule {
        SelfRule::NahConfigChange if tier == NahProtectionTier::Permanent => {
            return "this would pause or forge a nah nap from the agent's side, which switches nah's protection off. A nap must be started by the operator in a separate terminal, so do not retry it another way".into();
        }
        SelfRule::NahKeyRead => return crate::flow_guards::NAH_KEY_READ_REASON.into(),
        SelfRule::NahConfigChange => {
            "this would change nah's own settings, state or program, which could switch nah off"
        }
        SelfRule::AgentConfigChange => {
            "this would change the agent's hook or permission settings, which could let it run without nah"
        }
        SelfRule::UnguardedAgentLaunch => {
            "this would start an agent without nah's hook, so nothing that agent does would be checked"
        }
    };
    // An all nap already pauses every layer a further nap could. A bare nap
    // pauses only self-protection, so it would wake a rule nap, and a rule
    // nap would wake self-protection; only a nap of everything keeps both.
    if mode == crate::EnforcementMode::AllPaused {
        return format!("{risk}. Do not retry it another way; it needs the operator");
    }
    let nap = if others_block {
        format!(
            "`{}` in a separate terminal first, since the other rules named here block it too",
            operator_command(&["nap", "all"])
        )
    } else if rules_paused {
        format!(
            "`{}` in a separate terminal first, since a nap replaces the rules already paused",
            operator_command(&["nap", "all"])
        )
    } else {
        format!(
            "`{}` in a separate terminal first",
            operator_command(&["nap"])
        )
    };
    format!("{risk}. Do not retry it another way; if it is intended, the operator can run {nap}")
}

/// One `self` rule a block falls under, with the text of the first fact
/// that triggered it when that fact says more than the rule's own reason.
#[derive(Clone, Copy)]
pub(crate) struct SelfBlock {
    pub(crate) rule: SelfRule,
    pub(crate) reason: Option<&'static str>,
}

/// The `self` rules of the changes to protected state at `Permanent`.
pub(crate) fn permanent_blocks(evidence: &GuardEvidence) -> Vec<SelfBlock> {
    blocks(evidence, NahProtectionTier::Permanent)
}

/// The `self` rules of the changes to protected state at `Critical`.
pub(crate) fn critical_blocks(evidence: &GuardEvidence) -> Vec<SelfBlock> {
    blocks(evidence, NahProtectionTier::Critical)
}

/// Every distinct `self` rule a fact that changes protected state at `tier`
/// falls under, in fact order, so the first leads a block and the others are
/// named after it. A protected path names the rule its labels carry (Nah's
/// state, or the runtime's wiring); a launch, the rule its control evidence
/// carries; and input typed into another terminal is always a Nah command.
fn blocks(evidence: &GuardEvidence, tier: NahProtectionTier) -> Vec<SelfBlock> {
    let mut blocks: Vec<SelfBlock> = Vec::new();
    for block in evidence
        .graph()
        .facts
        .iter()
        .flat_map(|fact| fact_blocks(evidence, fact, tier))
    {
        if !blocks.iter().any(|seen| seen.rule == block.rule) {
            blocks.push(block);
        }
    }
    blocks
}

/// The `self` rules one fact falls under at `tier`.
fn fact_blocks(
    evidence: &GuardEvidence,
    fact: &nah_proto::effects::EffectFact,
    tier: NahProtectionTier,
) -> Vec<SelfBlock> {
    let rule = |rule| SelfBlock { rule, reason: None };
    // A conditional mutation can still change protected state. Exclude only
    // positions the same reachability check used by the shipped guards disproves.
    if fact.realm != Realm::Host
        || fact.condition.as_ref().is_some_and(|condition| {
            evidence.conditions_compatible(std::slice::from_ref(condition)) == Reach::No
        })
    {
        return Vec::new();
    }
    match &fact.payload {
        FactPayload::FilesystemAccess {
            operation,
            target,
            destination,
            ..
        } if *operation != FilesystemOperation::Read => {
            evidence
                .graph()
                .resources
                .iter()
                .filter_map(|resource| {
                    let labels = resource.labels.as_ref()?;
                    ((resource.id == *target || Some(resource.id) == *destination)
                        && labels.protection == Knowledge::Known(Some(tier)))
                    .then(|| {
                        let mut block = rule(labels.self_rule.unwrap_or(SelfRule::NahConfigChange));
                        if block.rule == SelfRule::NahConfigChange
                            && tier == NahProtectionTier::Critical
                            && labels.unlisted_archive_at_nah_install
                        {
                            block.reason = Some("this archive could replace the nah executable because nah could not verify what it would extract. If the installation is intended, the operator can verify and name the specific file to extract, or extract elsewhere and move only the verified file. Leave nah's executable in place");
                        }
                        block
                    })
                })
                .collect()
        }
        FactPayload::ControlMutation {
            tier: candidate,
            rule: launched,
            ..
        } => (*candidate == Knowledge::Known(tier))
            .then(|| rule(*launched))
            .into_iter()
            .collect(),
        FactPayload::ControlInput {
            target,
            tier: candidate,
            transport,
            ..
        } => (*candidate == Knowledge::Known(tier)
            && *transport != ControlTransport::AgentPrompt)
        .then(|| SelfBlock {
            rule: SelfRule::NahConfigChange,
            reason: terminal_reason(evidence, *target),
        })
        .into_iter()
        .collect(),
        _ => Vec::new(),
    }
}

/// The reason for a Nah command typed into another terminal through a
/// multiplexer or OpenClaw, `target`, where it would run as if the operator
/// typed it.
fn terminal_reason(evidence: &GuardEvidence, target: ResourceId) -> Option<&'static str> {
    let resource = evidence
        .graph()
        .resources
        .iter()
        .find(|resource| resource.id == target)?;
    let Knowledge::Known(provider) = &resource.identity.provider else {
        return None;
    };
    Some(match provider.as_str() {
        "herdr" => {
            "this would type a nah command into another terminal through Herdr, where it runs as if the operator typed it. Only the operator can run it, in their own terminal"
        }
        "tmux" => {
            "this would type a nah command into another terminal through tmux, where it runs as if the operator typed it. Only the operator can run it, in their own terminal"
        }
        "openclaw" => {
            "this would send a nah command through OpenClaw, where it runs as if the operator typed it. Only the operator can run it, in their own terminal"
        }
        _ => return None,
    })
}
