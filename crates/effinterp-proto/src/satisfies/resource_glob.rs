use super::qualified_identity::realm_match;
use super::relation_budget::RelationBudget;
use super::{
    Bindings, Match, MatchReason, Proof, ProofStep, QualifiedExpr, QualifiedIdentity,
    RelationEvaluator, and, step, unknown, yes,
};
use crate::{ExecutionRealm, PathPlatform, ResourceExpr, ResourceIdentity, ResourcePattern};

/// A prepared glob records identity-independent charges from an empty budget.
/// Each host path pays them in [`satisfies`](super::satisfies) order. A charge
/// fails only when the running total passes a limit, so a recorded total fails
/// exactly when one of its parts would have. A step that fails from an empty
/// budget leaves the whole expression to [`satisfies`](super::satisfies).
pub(super) struct PreparedFsGlob<'a> {
    bindings: &'a Bindings,
    host: bool,
    realm: Match,
    /// The pattern's family domain, which `satisfies` compares first.
    known_family: Option<&'static str>,
    /// The expression's domain, which `resource_member` compares.
    domain: Option<&'static str>,
    /// Serializing the host realm and the expression's realm.
    realms: RelationBudget,
    expr_check: RelationBudget,
    bindings_check: RelationBudget,
    /// `pattern_member` serializing the pattern.
    pattern: RelationBudget,
    glob: Result<PreparedGlobText, MatchReason>,
}
/// The glob as `filesystem_glob` resolves and normalizes it.
struct PreparedGlobText {
    len: usize,
    steps: Vec<ProofStep>,
    charge: RelationBudget,
    parsed: crate::glob::ParsedNamespace,
}
impl<'a> PreparedFsGlob<'a> {
    pub(super) fn new(expr: &QualifiedExpr, bindings: &'a Bindings) -> Option<Self> {
        let ResourceExpr::Pattern {
            pattern: pattern @ ResourcePattern::FsPath { glob, .. },
        } = &expr.expr
        else {
            return None;
        };
        let recorded = |check: &dyn Fn(&mut RelationBudget) -> Result<(), MatchReason>| {
            let mut budget = RelationBudget::default();
            check(&mut budget).ok().map(|()| budget)
        };
        let host = expr.realm.is_host();
        let mut evaluator = RelationEvaluator {
            bindings,
            host,
            local_cwd: None,
            budget: RelationBudget::default(),
        };
        let glob = match evaluator.filesystem_glob(glob) {
            Ok((glob, steps)) => Ok(PreparedGlobText {
                len: glob.len(),
                steps,
                charge: evaluator.budget,
                parsed: crate::glob::ParsedNamespace::new(&glob, Some('/'), true),
            }),
            // Only its one charge can pass the limit, and whether it does
            // depends on what the path spent before it.
            Err(MatchReason::Limit) => return None,
            // Every other failure comes before that charge.
            Err(reason) => Err(reason),
        };
        Some(Self {
            bindings,
            host,
            realm: realm_match(&ExecutionRealm::Host, &expr.realm),
            known_family: pattern.family().domain(),
            domain: crate::resource_domain(&expr.expr),
            realms: recorded(&|budget| {
                budget
                    .serialized(&ExecutionRealm::Host)
                    .and_then(|_| budget.serialized(&expr.realm))
            })?,
            expr_check: recorded(&|budget| budget.expr(&expr.expr, 0))?,
            bindings_check: recorded(&|budget| budget.serialized(bindings))?,
            pattern: recorded(&|budget| budget.serialized(pattern))?,
            glob,
        })
    }
    /// [`satisfies`](super::satisfies) for one host path, step for step; `None` for any other
    /// identity.
    pub(super) fn satisfies_host_path(&self, concrete: &QualifiedIdentity) -> Option<Match> {
        let ResourceIdentity::FsPath { path } = &concrete.identity else {
            return None;
        };
        if concrete.realm != ExecutionRealm::Host {
            return None;
        }
        let mut budget = RelationBudget::default();
        budget.charge(self.realms.work, self.realms.bytes).ok()?;
        if self.realm == Match::NotSatisfied {
            return Some(Match::NotSatisfied);
        }
        let identity_domain =
            crate::ResourceFamily::new(crate::identity_family(&concrete.identity)).domain();
        if self
            .known_family
            .is_some_and(|family| Some(family) != identity_domain)
        {
            return Some(Match::NotSatisfied);
        }
        let check = budget
            .identity(&concrete.identity, 0)
            .and_then(|_| budget.charge(self.expr_check.work, self.expr_check.bytes))
            .and_then(|_| budget.charge(self.bindings_check.work, self.bindings_check.bytes));
        if let Err(reason) = check {
            return Some(unknown(reason));
        }
        let mut evaluator = RelationEvaluator {
            bindings: self.bindings,
            host: self.host,
            local_cwd: None,
            budget,
        };
        Some(and(
            self.realm.clone(),
            evaluator.prepared_glob_member(&concrete.identity, identity_domain, path, self),
        ))
    }
}
impl RelationEvaluator<'_> {
    /// Filesystem joins escape literal fragments and keep pattern fragments active.
    pub(super) fn joined_glob(
        &mut self,
        expr: &ResourceExpr,
    ) -> Result<Option<(String, Vec<ProofStep>)>, MatchReason> {
        fn leaves<'a>(expr: &'a ResourceExpr, parts: &mut Vec<&'a ResourceExpr>) {
            if let ResourceExpr::Join { parts: children } = expr {
                for child in children {
                    leaves(child, parts);
                }
            } else {
                parts.push(expr);
            }
        }
        let mut parts = Vec::new();
        leaves(expr, &mut parts);
        if !parts
            .iter()
            .any(|part| matches!(part, ResourceExpr::Pattern { .. }))
        {
            return Ok(None);
        }
        let mut output = String::new();
        let mut steps = Vec::new();
        let mut previous_segment = false;
        for part in parts {
            self.budget.charge(1, 0)?;
            let is_segment = matches!(
                part,
                ResourceExpr::Concrete {
                    identity: ResourceIdentity::FsPath { .. }
                }
            ) || matches!(part,ResourceExpr::Parameter { name } if name == "cwd");
            let (value, proof, pattern) = match part {
                ResourceExpr::Pattern {
                    pattern: ResourcePattern::FsPath { glob, .. },
                } => (glob.clone(), vec![], true),
                ResourceExpr::Pattern { .. } => return Err(MatchReason::UnsupportedShape),
                _ => {
                    let (value, proof) = self.bound_resource_text(part, true)?;
                    (value, proof, false)
                }
            };
            if !output.is_empty()
                && !output.ends_with('/')
                && !value.starts_with('/')
                && (is_segment || pattern && previous_segment)
            {
                output.push('/');
            }
            self.budget
                .charge(value.len(), value.len().saturating_mul(2))?;
            if pattern {
                output.push_str(&value);
            } else {
                for c in value.chars() {
                    if matches!(c, '*' | '?' | '[' | ']' | '\\') {
                        output.push('\\');
                    }
                    output.push(c);
                }
            }
            steps.extend(proof);
            previous_segment = is_segment;
        }
        Ok(Some((output, steps)))
    }
    /// A relative filesystem glob needs cwd evidence and uses its prefix literally.
    pub(super) fn filesystem_glob(
        &mut self,
        glob: &str,
    ) -> Result<(String, Vec<ProofStep>), MatchReason> {
        let mut steps = Vec::new();
        let mut glob = if crate::is_absolute_path(glob, self.bindings.platform) {
            glob.to_string()
        } else {
            let (cwd, proof) = self.bound_cwd()?;
            let cwd = crate::normalize_path(cwd, self.bindings.platform);
            steps.extend(proof);
            let mut prefix = String::new();
            for c in cwd.trim_end_matches('/').chars() {
                if matches!(c, '*' | '?' | '[' | ']' | '\\') {
                    prefix.push('\\');
                }
                prefix.push(c);
            }
            format!("{prefix}/{glob}")
        };
        if self.bindings.platform == PathPlatform::Windows && glob.as_bytes().get(1) == Some(&b':')
        {
            glob.replace_range(..1, &glob[..1].to_ascii_uppercase());
        }
        self.budget
            .charge(glob.len(), glob.len().saturating_mul(64))?;
        Ok((
            crate::glob::normalize_glob(&glob, self.bindings.platform),
            steps,
        ))
    }
    pub(super) fn match_relation_glob(
        &mut self,
        glob: &str,
        value: &str,
        separator: Option<char>,
    ) -> Match {
        if let Err(reason) = self.glob_charge(glob.len(), value) {
            return unknown(reason);
        }
        let parsed = crate::glob::ParsedNamespace::new(glob, separator, separator == Some('/'));
        self.parsed_glob(&parsed, value, separator == Some('/'))
    }
    fn glob_charge(&mut self, glob_len: usize, value: &str) -> Result<(), MatchReason> {
        self.budget.charge(
            glob_len + value.len(),
            (glob_len + value.len()).saturating_mul(64),
        )
    }
    fn parsed_glob(
        &mut self,
        parsed: &crate::glob::ParsedNamespace,
        value: &str,
        hidden: bool,
    ) -> Match {
        match parsed.matches(value, hidden, &mut self.budget.work) {
            Ok(true) => step(yes(), ProofStep::Pattern),
            Ok(false) => Match::NotSatisfied,
            Err(crate::glob::GlobError::Limit) => unknown(MatchReason::Limit),
            Err(_) => unknown(MatchReason::InvalidInput),
        }
    }
    /// `resource_member` and `pattern_member` of a host path against a prepared
    /// filesystem glob.
    fn prepared_glob_member(
        &mut self,
        identity: &ResourceIdentity,
        identity_domain: Option<&'static str>,
        path: &str,
        prepared: &PreparedFsGlob<'_>,
    ) -> Match {
        if let Err(reason) = self.budget.charge(1, 0) {
            return unknown(reason);
        }
        if prepared
            .domain
            .is_some_and(|domain| identity_domain != Some(domain))
        {
            return Match::NotSatisfied;
        }
        if let Err(reason) = self.budget.serialized(identity).and_then(|_| {
            self.budget
                .charge(prepared.pattern.work, prepared.pattern.bytes)
        }) {
            return unknown(reason);
        }
        let glob = match &prepared.glob {
            Ok(glob) => glob,
            Err(reason) => return unknown(reason.clone()),
        };
        if let Err(reason) = self.budget.charge(glob.charge.work, glob.charge.bytes) {
            return unknown(reason);
        }
        match self.bound_fs_path(path.to_owned(), glob.steps.clone()) {
            Ok((path, steps)) => and(
                match self.glob_charge(glob.len, &path) {
                    Ok(()) => self.parsed_glob(&glob.parsed, &path, true),
                    Err(reason) => unknown(reason),
                },
                Match::Satisfied {
                    proof: Proof { steps },
                },
            ),
            Err(reason) => unknown(reason),
        }
    }
}
