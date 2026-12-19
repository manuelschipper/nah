//! Deterministic decision contracts produced by policy reduction.

use std::error::Error;
use std::fmt;

use crate::action::Coverage;
use serde::{Deserialize, Serialize};

mod output;

pub use output::{
    BlockingRule, CheckFailure, Decision, DecisionEnvelope, DecisionOutput, ExitCode,
};

/// nah either blocks a call or leaves the decision to the agent runtime.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Block,
    Delegate,
}

/// Why a call blocked: what the leading sentence of its reason rests on.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlockCause {
    /// The call matched the rules the block names, shipped or `self`.
    Rules,
    /// Nah could not finish checking the call. The block may name one rule,
    /// which what Nah saw so far resembles but did not establish.
    UnfinishedCheck,
    /// Session memory blocked the call under no rule, as when it could not
    /// read the session's ledger. Only a runtime hook has session memory, so
    /// `nah decide` never reports it.
    SessionMemory,
}

/// What kind of slip a rule guards, which decides the next step its block
/// message gives.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleKind {
    /// Something an agent does by accident while doing its job: the next
    /// step is one short safer way the agent can take itself.
    Mistake,
    /// Something an honest task almost never needs: there is no safer way,
    /// and offering one would teach a hijacked agent to route around the
    /// rule, so the next step is to stop and tell the operator.
    Injection,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum GuardAttribution {
    Shipped { name: String },
}

impl GuardAttribution {
    pub fn shipped(name: &str) -> Result<Self, DecisionError> {
        Ok(Self::Shipped { name: text(name)? })
    }

    /// The name an operator types to change this guard: a shipped rule ID.
    pub fn name(&self) -> &str {
        match self {
            Self::Shipped { name } => name,
        }
    }
}

impl<'de> Deserialize<'de> for GuardAttribution {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
        enum Wire {
            Shipped { name: String },
        }

        match Wire::deserialize(deserializer)? {
            Wire::Shipped { name } => text(&name).map(|name| Self::Shipped { name }),
        }
        .map_err(serde::de::Error::custom)
    }
}

/// Which advice of a rule's record fits what the rule matched.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RuleAdvice {
    /// The record's `next_step`.
    #[default]
    NextStep,
    /// The record's `default_branch_delete_next_step`: the force-push rule
    /// matched the deletion of a remote's default branch.
    DefaultBranchDelete,
}

impl RuleAdvice {
    fn is_next_step(&self) -> bool {
        *self == Self::NextStep
    }
}

/// One rule a block names. Its advice is chosen where the rule matched,
/// because the block's reason describes only the leading rule's match.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedRule {
    /// The rule ID, shipped or `self`.
    pub id: String,
    #[serde(default, skip_serializing_if = "RuleAdvice::is_next_step")]
    pub advice: RuleAdvice,
}

impl NamedRule {
    /// `rule` with the ordinary advice of its record.
    fn with_next_step(rule: &str) -> Self {
        Self {
            id: rule.to_owned(),
            advice: RuleAdvice::NextStep,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardContribution {
    guard: GuardAttribution,
    reason: String,
    finding: Option<String>,
    advice: RuleAdvice,
}

impl GuardContribution {
    pub fn new(guard: GuardAttribution, reason: &str) -> Result<Self, DecisionError> {
        Ok(Self {
            guard,
            reason: text(reason)?,
            finding: None,
            advice: RuleAdvice::NextStep,
        })
    }

    /// The contribution, with the advice its match calls for.
    pub fn with_advice(self, advice: RuleAdvice) -> Self {
        Self { advice, ..self }
    }

    fn named_rule(&self) -> NamedRule {
        NamedRule {
            id: self.guard.name().to_owned(),
            advice: self.advice,
        }
    }

    /// The contribution, with what its rule found that a reader needs even
    /// where another rule leads the block message: a rule that does not
    /// lead is then named with its finding, not by name alone. A leading
    /// rule's reason states it already.
    pub fn with_finding(self, finding: &str) -> Result<Self, DecisionError> {
        Ok(Self {
            finding: Some(text(finding)?),
            ..self
        })
    }

    pub fn shipped_name(&self) -> &str {
        self.guard.name()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DecisionCore {
    verdict: Verdict,
    reason: String,
    /// Set exactly when the verdict is Block.
    cause: Option<BlockCause>,
    /// Every rule the block names, `self` rules included, the one that leads
    /// the reason first.
    rules: Vec<NamedRule>,
    /// The shipped rules that matched, sorted by name.
    policy_attributions: Vec<GuardAttribution>,
    coverage: Coverage,
}

impl DecisionCore {
    /// A block no guard contribution decided: a suspicion after a failed
    /// evaluation, a fail-closed refusal, or session memory without a rule.
    /// `rule` is the rule ID the block falls under, when it has one.
    pub fn structural_block_with_coverage(
        coverage: Coverage,
        cause: BlockCause,
        rule: Option<&str>,
        reason: &str,
    ) -> Result<Self, DecisionError> {
        Ok(Self {
            verdict: Verdict::Block,
            reason: headline(rule, &text(reason)?, &[], &[]),
            cause: Some(cause),
            rules: rule.map(NamedRule::with_next_step).into_iter().collect(),
            policy_attributions: Vec::new(),
            coverage,
        })
    }

    /// A self-protection block under `rules`, the first leading with
    /// `reason`, that also keeps the shipped guards in `contributions`.
    /// The caller supplies the policy's verdict, which must be Block.
    ///
    /// The other self rules and then the guards are named after the lead.
    /// Attributions are the guards, in attribution order.
    pub fn structural_block_keeping(
        coverage: Coverage,
        verdict: Verdict,
        rules: &[&str],
        reason: &str,
        mut contributions: Vec<GuardContribution>,
    ) -> Result<Self, DecisionError> {
        if verdict != Verdict::Block {
            return Err(DecisionError::InconsistentReason);
        }
        contributions.sort_by(|left, right| left.guard.cmp(&right.guard));
        if contributions
            .windows(2)
            .any(|pair| pair[0].guard == pair[1].guard)
        {
            return Err(DecisionError::DuplicateAttribution);
        }
        let named = rules
            .iter()
            .map(|rule| NamedRule::with_next_step(rule))
            .chain(contributions.iter().map(GuardContribution::named_rule))
            .collect::<Vec<_>>();
        let lead = rules.first().ok_or(DecisionError::EmptyText)?;
        let others = named[1..]
            .iter()
            .map(|rule| rule.id.clone())
            .collect::<Vec<_>>();
        Ok(Self {
            verdict,
            reason: headline(
                Some(lead),
                &text(reason)?,
                &others,
                &findings(&contributions, None),
            ),
            cause: Some(BlockCause::Rules),
            rules: named,
            policy_attributions: contributions
                .into_iter()
                .map(|contribution| contribution.guard)
                .collect(),
            coverage,
        })
    }

    pub fn new_with_coverage(
        coverage: Coverage,
        verdict: Verdict,
        mut contributions: Vec<GuardContribution>,
    ) -> Result<Self, DecisionError> {
        contributions.sort_by(|left, right| left.guard.cmp(&right.guard));
        if contributions
            .windows(2)
            .any(|pair| pair[0].guard == pair[1].guard)
        {
            return Err(DecisionError::DuplicateAttribution);
        }
        if verdict == Verdict::Delegate && !contributions.is_empty() {
            return Err(DecisionError::UnexpectedAttribution);
        }

        let reason = match verdict {
            Verdict::Block => lead_headline(&contributions),
            Verdict::Delegate if coverage == Coverage::Partial => "partial coverage".into(),
            Verdict::Delegate => "no guard blocked this call".into(),
        };
        if reason.is_empty() {
            return Err(DecisionError::MissingVerdictContribution);
        }
        let mut rules = contributions
            .iter()
            .map(GuardContribution::named_rule)
            .collect::<Vec<_>>();
        let policy_attributions = contributions
            .into_iter()
            .map(|contribution| contribution.guard)
            .collect::<Vec<_>>();
        if let Some(lead) = lead(&policy_attributions) {
            // A stable sort: the others keep their attribution order.
            rules.sort_by_key(|rule| rule.id != lead.name());
        }

        Ok(Self {
            verdict,
            reason,
            cause: (verdict == Verdict::Block).then_some(BlockCause::Rules),
            rules,
            policy_attributions,
            coverage,
        })
    }

    pub const fn verdict(&self) -> Verdict {
        self.verdict
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Why the call blocked; `None` for a delegate.
    pub const fn cause(&self) -> Option<BlockCause> {
        self.cause
    }

    /// Every rule the block names, `self` rules included, the one that leads
    /// the reason first.
    pub fn rules(&self) -> &[NamedRule] {
        &self.rules
    }

    pub fn policy_attributions(&self) -> &[GuardAttribution] {
        &self.policy_attributions
    }

    /// Names the candidate shell that produced this block while keeping the
    /// leading rule ID and its recovery guidance intact.
    pub fn name_blocking_shell(&mut self, shell: &str) {
        if self.verdict == Verdict::Block {
            use std::fmt::Write;
            write!(self.reason, " Blocked under `{shell}`.").expect("writing to a string succeeds");
        }
    }

    /// Adds an independent blocker discovered after policy reduction while
    /// retaining the original reason, cause and coverage.
    pub fn with_additional_block(&self, guard: GuardAttribution, detail: &str) -> Self {
        assert_eq!(self.verdict, Verdict::Block);
        let mut core = self.clone();
        use std::fmt::Write;
        write!(core.reason, " Also blocked by {} ({detail}).", guard.name())
            .expect("writing to a string succeeds");
        if !core.rules.iter().any(|rule| rule.id == guard.name()) {
            core.rules.push(NamedRule::with_next_step(guard.name()));
        }
        if let Err(index) = core.policy_attributions.binary_search(&guard) {
            core.policy_attributions.insert(index, guard);
        }
        core
    }

    pub const fn coverage(&self) -> Coverage {
        self.coverage
    }
}

impl<'de> Deserialize<'de> for DecisionCore {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            verdict: Verdict,
            reason: String,
            cause: Option<BlockCause>,
            rules: Vec<NamedRule>,
            policy_attributions: Vec<GuardAttribution>,
            coverage: Coverage,
        }
        let wire = Wire::deserialize(deserializer)?;
        let core = Self {
            verdict: wire.verdict,
            reason: wire.reason,
            cause: wire.cause,
            rules: wire.rules,
            policy_attributions: wire.policy_attributions,
            coverage: wire.coverage,
        };
        validate_core_wire(&core).map_err(serde::de::Error::custom)?;
        Ok(core)
    }
}

fn validate_core_wire(wire: &DecisionCore) -> Result<(), DecisionError> {
    text(wire.reason())?;
    ensure_sorted_unique(
        wire.policy_attributions(),
        DecisionError::NonCanonicalOrder,
        DecisionError::DuplicateAttribution,
    )?;
    if wire
        .policy_attributions()
        .windows(2)
        .any(|pair| pair[0] == pair[1])
    {
        return Err(DecisionError::DuplicateAttribution);
    }
    if wire.verdict() == Verdict::Delegate && !wire.policy_attributions().is_empty() {
        return Err(DecisionError::UnexpectedAttribution);
    }
    validate_block_cause(wire.verdict(), wire.cause(), wire.rules().len())?;
    if wire
        .policy_attributions()
        .iter()
        .any(|guard| !wire.rules().iter().any(|rule| rule.id == guard.name()))
    {
        return Err(DecisionError::InconsistentCause);
    }

    if wire.verdict() == Verdict::Delegate {
        let expected = if wire.coverage() == Coverage::Partial {
            "partial coverage"
        } else {
            "no guard blocked this call"
        };
        if wire.reason() != expected {
            return Err(DecisionError::InconsistentReason);
        }
    }
    Ok(())
}

/// A block has a cause, and names a rule when rules caused it; a delegate has
/// neither.
fn validate_block_cause(
    verdict: Verdict,
    cause: Option<BlockCause>,
    rules: usize,
) -> Result<(), DecisionError> {
    let consistent = match (verdict, cause) {
        (Verdict::Delegate, None) => rules == 0,
        (Verdict::Block, Some(BlockCause::Rules)) => rules > 0,
        (Verdict::Block, Some(_)) => true,
        (Verdict::Delegate, Some(_)) | (Verdict::Block, None) => false,
    };
    consistent
        .then_some(())
        .ok_or(DecisionError::InconsistentCause)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecisionError {
    EmptyText,
    DuplicateAttribution,
    MissingVerdictContribution,
    NonCanonicalOrder,
    InconsistentCause,
    InconsistentReason,
    InvalidTimestamp,
    UnexpectedAttribution,
}

impl DecisionError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::EmptyText => "empty-text",
            Self::DuplicateAttribution => "duplicate-attribution",
            Self::MissingVerdictContribution => "missing-verdict-contribution",
            Self::NonCanonicalOrder => "non-canonical-order",
            Self::InconsistentCause => "inconsistent-cause",
            Self::InconsistentReason => "inconsistent-reason",
            Self::InvalidTimestamp => "invalid-timestamp",
            Self::UnexpectedAttribution => "unexpected-attribution",
        }
    }
}

impl fmt::Display for DecisionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for DecisionError {}

fn text(value: &str) -> Result<String, DecisionError> {
    (!value.is_empty())
        .then(|| value.to_owned())
        .ok_or(DecisionError::EmptyText)
}

fn ensure_sorted_unique<T: Ord>(
    values: &[T],
    order_error: DecisionError,
    duplicate_error: DecisionError,
) -> Result<(), DecisionError> {
    for pair in values.windows(2) {
        match pair[0].cmp(&pair[1]) {
            std::cmp::Ordering::Less => {}
            std::cmp::Ordering::Equal => return Err(duplicate_error),
            std::cmp::Ordering::Greater => return Err(order_error),
        }
    }
    Ok(())
}

/// Whether a block's reason is led by a `self` rule: self-protection blocked
/// the call, and any shipped rules it names after the lead matched too.
pub fn led_by_self_rule(reason: &str) -> bool {
    reason.starts_with("self/")
}

/// The first sentences of a block message, `<rule-id>: <risk>. <recovery>.`,
/// for the rule that leads it, then every other blocking rule by name:
/// `Also blocked by A and B.`, then each finding of a rule that does not
/// lead, as `<rule-id>: <finding>.` The caller adds the `nah · ` prefix and
/// the next step.
fn headline(
    lead: Option<&str>,
    reason: &str,
    others: &[String],
    findings: &[(&str, &str)],
) -> String {
    let mut headline = match lead {
        Some(rule) => format!("{rule}: {}", sentence(reason)),
        None => sentence(reason),
    };
    if let Some((last, rest)) = others.split_last() {
        headline.push_str(" Also blocked by ");
        if !rest.is_empty() {
            headline.push_str(&rest.join(", "));
            headline.push_str(" and ");
        }
        headline.push_str(last);
        headline.push('.');
    }
    for (rule, finding) in findings {
        headline.push_str(&format!(" {rule}: {}", sentence(finding)));
    }
    headline
}

/// The findings of `contributions` other than `lead`'s, in attribution order.
fn findings<'a>(
    contributions: &'a [GuardContribution],
    lead: Option<&GuardAttribution>,
) -> Vec<(&'a str, &'a str)> {
    contributions
        .iter()
        .filter(|contribution| Some(&contribution.guard) != lead)
        .filter_map(|contribution| {
            contribution
                .finding
                .as_deref()
                .map(|finding| (contribution.guard.name(), finding))
        })
        .collect()
}

/// `text` closed as a sentence: a reason may already end in one.
fn sentence(text: &str) -> String {
    let text = text.trim_end();
    if text.ends_with(['.', '!', '?']) {
        text.to_owned()
    } else {
        format!("{text}.")
    }
}

/// The headline of a block decided by `contributions`, in attribution
/// order; an empty list has none.
fn lead_headline(contributions: &[GuardContribution]) -> String {
    let guards = contributions
        .iter()
        .map(|contribution| contribution.guard.clone())
        .collect::<Vec<_>>();
    let Some(lead) = lead(&guards) else {
        return String::new();
    };
    let reason = contributions
        .iter()
        .find(|contribution| contribution.guard == *lead)
        .map_or("", |contribution| contribution.reason.as_str());
    headline(
        Some(lead.name()),
        reason,
        &others(&guards, lead),
        &findings(contributions, Some(lead)),
    )
}

/// The guard that leads a block message: the first rule in catalog order,
/// so the broadest loss speaks first.
fn lead(guards: &[GuardAttribution]) -> Option<&GuardAttribution> {
    guards.iter().min_by_key(|guard| {
        crate::ctx::Guard::of_rule(guard.name())
            .and_then(|guard| {
                crate::ctx::Guard::ALL
                    .iter()
                    .position(|each| *each == guard)
            })
            .unwrap_or(usize::MAX)
    })
}

/// The names of `guards` other than `lead`, in attribution order.
fn others(guards: &[GuardAttribution], lead: &GuardAttribution) -> Vec<String> {
    guards
        .iter()
        .filter(|guard| !std::ptr::eq(*guard, lead))
        .map(|guard| guard.name().to_owned())
        .collect()
}
