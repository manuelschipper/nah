use effinterp_proto::{
    Boundary, BoundaryClass, BoundaryReason, BoundaryScope, CoverageLevel, Domain, ProvenanceRef,
};

use crate::ScopeKey;
use crate::builder::{KNOWN_DOMAINS, PlanBuilder};
use crate::module_summary::ModuleSummary;
use crate::nest::Nest;
use crate::nesting_budget::{NESTING_BUDGET_STOP, NestingBudget, NestingFrame, NestingGuard};

/// The arguments a printf-style format prints verbatim: for each `%s`
/// conversion without a precision, the index of the argument it consumes,
/// counting from the first argument after the format. A `*` width consumes
/// the argument before the value. A `numeric` conversion prints a number or a
/// character, never the argument's text. `None` when the format uses anything
/// else: a precision, which may cut the text, another conversion, a named
/// reference, or a `*` in a positional conversion.
pub(crate) fn format_text_arguments(format: &str, numeric: &[char]) -> Option<Vec<usize>> {
    let mut characters = format.chars();
    let mut next = 0;
    let mut arguments = Vec::new();
    while let Some(character) = characters.next() {
        if character != '%' {
            continue;
        }
        let mut spec = String::new();
        let conversion = loop {
            match characters.next()? {
                '%' if spec.is_empty() => break '%',
                '<' | '{' => return None,
                // PHP's `'c` names a padding character.
                '\'' => {
                    characters.next()?;
                }
                letter if letter.is_ascii_alphabetic() => break letter,
                other => spec.push(other),
            }
        };
        if conversion == '%' {
            continue;
        }
        let stars = spec.matches('*').count();
        let index = match spec.split_once('$') {
            Some(_) if stars > 0 => return None,
            Some((position, _)) => position.parse::<usize>().ok()?.checked_sub(1)?,
            None => {
                next += stars + 1;
                next - 1
            }
        };
        match conversion {
            's' if !spec.contains('.') => arguments.push(index),
            _ if numeric.contains(&conversion) => {}
            _ => return None,
        }
    }
    Some(arguments)
}

/// Recursive statement nesting stays below the native thread stack limit.
pub(crate) const MAX_WALK_DEPTH: u32 = 256;
pub(crate) const MAX_CALLBACK_VALUES: usize = 16;

pub(crate) struct FrontendInput<'a> {
    pub source: &'a str,
    pub source_cwd: Option<&'a str>,
    pub runtime_cwd: Option<&'a str>,
    pub cwd_node: Option<ProvenanceRef>,
    pub scope: Option<ProvenanceRef>,
    pub depth: u64,
}

/// Parsers may retain a recovered AST alongside a syntax diagnostic.
pub(crate) struct ParseOutcome<A> {
    pub ast: Option<A>,
    pub failure: Option<ParseFailure>,
}

pub(crate) struct ParseFailure {
    pub detail: String,
}

#[derive(Default)]
pub(crate) struct WalkOutcome {
    /// Callables left unentered when execution produced no effects.
    pub declared_callables: Vec<String>,
}

/// How deep a frontend's parser recurses on one source
/// ([`Frontend::parse_nesting`]).
pub(crate) enum ParseNesting {
    /// The parser is iterative, or stays within the stack reserve whatever
    /// the source.
    Bounded,
    /// The source nests past the walk limit, by the JS/TS and Ruby pre-scans
    /// (`lang::depth`): refused with the partial-analysis boundary the
    /// walkers raise at that depth.
    PastWalkLimit,
    /// The parse needs this many units of the nesting budget
    /// (`lang::parse_stack`): admitted as one frame while the parser runs,
    /// or refused with the nesting-limit refusal when the budget has no room.
    Units(u32),
}

pub(crate) trait Frontend {
    const LANGUAGE: &'static str;
    const DOMAINS: &'static [&'static str];
    // Oxc's program borrows both the frontend's arena and the source.
    type Ast<'a>
    where
        Self: 'a;

    fn parse<'a>(&'a self, source: &'a str) -> ParseOutcome<Self::Ast<'a>>;

    fn parse_summary<'a>(&'a self, source: &'a str) -> Option<Self::Ast<'a>> {
        self.parse(source).ast
    }

    /// How deep the parser recurses on `source`, read before it runs.
    /// Frontends whose parser descends recursively override this so [`run`]
    /// and [`summarize`] refuse the source before the parser overflows the
    /// native stack; the default assumes an iterative parser.
    fn parse_nesting(&self, _source: &str) -> ParseNesting {
        ParseNesting::Bounded
    }

    fn parse_failure(
        &self,
        builder: &mut PlanBuilder,
        scope: Option<ProvenanceRef>,
        failure: &ParseFailure,
    ) {
        let domains = match Self::LANGUAGE {
            "go" => Self::DOMAINS,
            "ruby" | "java" | "php" => KNOWN_DOMAINS.as_slice(),
            _ => unreachable!("frontend overrides parse failure coverage"),
        };
        builder.boundary_with_coverage(
            Boundary {
                reason: BoundaryReason::PARSE_ERROR,
                class: BoundaryClass::ParseFailure,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: domains.iter().map(|d| Domain::new(*d)).collect(),
                provenance: scope.as_slice().to_vec(),
                limit: None,
                detail: Some(failure.detail.clone()),
            },
            CoverageLevel::None,
        );
    }

    fn walk<'a>(
        &'a self,
        builder: &mut PlanBuilder,
        nest: &Nest,
        input: &FrontendInput,
        ast: &Self::Ast<'a>,
    ) -> WalkOutcome;

    /// Summarize the module's callables. Recursive summary walks hold
    /// units of `nesting` while on the stack: the analysis's own budget when
    /// an analysis summarizes a dependency on top of its stack.
    fn summarize<'a>(
        &'a self,
        source: &str,
        ast: &Self::Ast<'a>,
        file: &str,
        scope: ScopeKey,
        value_limits: crate::ValueLimits,
        nesting: &NestingBudget,
    ) -> ModuleSummary;
}

/// One prologue for root sources and recursively loaded source files.
pub(crate) fn run<F: Frontend>(
    frontend: &F,
    builder: &mut PlanBuilder,
    nest: &Nest,
    input: FrontendInput<'_>,
) {
    let domains = if F::LANGUAGE == "python" {
        F::DOMAINS
    } else {
        &KNOWN_DOMAINS
    };
    if input.source.len() as u64 > nest.limits.max_source_bytes {
        let detail = match F::LANGUAGE {
            "python" => None,
            "go" => Some("go source too large"),
            "java" => Some("java source too large"),
            "php" => Some("php source too large"),
            "ruby" => Some("ruby source too large"),
            "rust" => Some("rust source too large"),
            "js" => Some("js source too large"),
            _ => unreachable!(),
        };
        builder.boundary(Boundary {
            reason: BoundaryReason::LIMIT_SATURATED,
            class: BoundaryClass::Limit,
            scope: BoundaryScope::Invocation,
            affected_resource: None,
            callee: None,
            domains: domains.iter().map(|d| Domain::new(*d)).collect(),
            provenance: input.scope.as_slice().to_vec(),
            limit: Some("max_source_bytes".to_string()),
            detail: detail.map(str::to_string),
        });
        for domain in domains {
            builder.declare_coverage(Domain::new(*domain), CoverageLevel::None);
        }
        return;
    }
    let Some(_execution_level) = enter_execution_level(builder, nest, domains, input.scope) else {
        return;
    };
    let parse_units = match frontend.parse_nesting(input.source) {
        ParseNesting::Bounded => None,
        ParseNesting::Units(units) => Some(units),
        ParseNesting::PastWalkLimit => {
            past_walk_limit(builder, domains, input.scope, F::LANGUAGE);
            return;
        }
    };
    if nest.budget.timed_out() {
        builder.note_deadline();
        return;
    }
    // The parse frame holds its units only while the parser runs. The AST is
    // dropped at this same height once the walk has given its own units
    // back, so those units cover the drop too.
    let parsed = {
        let _parse_frame = match parse_units {
            None => None,
            Some(units) => match nest.budget.nesting().enter(NestingFrame::Parse { units }) {
                Some(frame) => Some(frame),
                None => {
                    record_unread_nesting_stop(builder, domains, input.scope);
                    return;
                }
            },
        };
        frontend.parse(input.source)
    };
    if nest.budget.timed_out() {
        builder.note_deadline();
        return;
    }
    if let Some(failure) = parsed.failure {
        frontend.parse_failure(builder, input.scope, &failure);
    }
    let Some(ast) = parsed.ast else { return };
    let outcome = frontend.walk(builder, nest, &input, &ast);
    if !(outcome.declared_callables.is_empty()
        || builder.current_execution_is_dependency()
        || (nest.registration.is_some() && builder.execution_depth() == 1))
    {
        builder.no_entry_point(&outcome.declared_callables, F::DOMAINS, input.scope);
    }
}

/// Refuse a source the JS/TS or Ruby pre-scan found nested past the walk
/// limit with the same partial-analysis boundary the walkers raise there: a
/// structural stop, not budget exhaustion, so downstream reads it as partial
/// coverage and the rest of the command still analyzes.
fn past_walk_limit(
    builder: &mut PlanBuilder,
    domains: &[&str],
    scope: Option<ProvenanceRef>,
    language: &str,
) {
    builder.boundary(Boundary {
        reason: BoundaryReason::PARTIAL_ANALYSIS,
        class: BoundaryClass::Unmodeled,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: domains.iter().map(|d| Domain::new(*d)).collect(),
        provenance: scope.as_slice().to_vec(),
        limit: None,
        detail: Some(format!("{language} source nesting exceeds the walk limit")),
    });
    for domain in domains {
        builder.declare_coverage(Domain::new(*domain), CoverageLevel::Partial);
    }
}

/// Admit one program's execution level to the nesting budget shared across
/// levels; the guard holds its units until the program's walk returns. With
/// no room the program is left unread: a nesting-limit refusal and a limit
/// boundary over `domains`, none of which it covers.
pub(crate) fn enter_execution_level<'n>(
    builder: &mut PlanBuilder,
    nest: &'n Nest,
    domains: &[&str],
    scope: Option<ProvenanceRef>,
) -> Option<NestingGuard<'n>> {
    let admitted = nest.budget.nesting().enter(NestingFrame::ExecutionLevel);
    if admitted.is_none() {
        record_unread_nesting_stop(builder, domains, scope);
    }
    admitted
}

/// Record that the nesting budget shared across execution levels had no
/// room to read a program at all (its execution level, or its parse): a
/// nesting-limit refusal and a limit boundary over `domains`, none of which
/// the program covers.
fn record_unread_nesting_stop(
    builder: &mut PlanBuilder,
    domains: &[&str],
    scope: Option<ProvenanceRef>,
) {
    builder.note_nesting_limit();
    builder.boundary(nesting_budget_stop_boundary(domains, scope));
    for domain in domains {
        builder.declare_coverage(Domain::new(*domain), CoverageLevel::None);
    }
}

/// Record that the nesting budget shared across execution levels had no
/// room for one more frame of a walker's own recursion (a Java method body,
/// a PHP body or a Rust expression walk): a nesting-limit refusal, and a
/// limit boundary over `domains`, which the walk now covers only in part.
/// The unread interior is a cut in control flow, as at a depth bound. A
/// walker records it once and returns without recursing.
pub(crate) fn record_walk_nesting_stop(
    builder: &mut PlanBuilder,
    domains: &[&str],
    provenance: Option<ProvenanceRef>,
) {
    builder.control_widen();
    builder.note_nesting_limit();
    builder.boundary_with_coverage(
        nesting_budget_stop_boundary(domains, provenance),
        CoverageLevel::Partial,
    );
}

/// The limit boundary over `domains` a walk records where the nesting budget
/// shared across execution levels had no room for its next frame, in a plan
/// ([`record_walk_nesting_stop`]) or in a summary.
pub(crate) fn nesting_budget_stop_boundary(
    domains: &[&str],
    provenance: Option<ProvenanceRef>,
) -> Boundary {
    Boundary {
        reason: BoundaryReason::PARTIAL_ANALYSIS,
        class: BoundaryClass::Limit,
        scope: BoundaryScope::Invocation,
        affected_resource: None,
        callee: None,
        domains: domains.iter().map(|d| Domain::new(*d)).collect(),
        provenance: provenance.as_slice().to_vec(),
        limit: None,
        detail: Some(NESTING_BUDGET_STOP.to_string()),
    }
}

pub(crate) fn summarize<F: Frontend>(
    frontend: &F,
    source: &str,
    file: &str,
    scope: ScopeKey,
    value_limits: crate::ValueLimits,
    nesting: &NestingBudget,
) -> ModuleSummary {
    let parse_units = match frontend.parse_nesting(source) {
        ParseNesting::Bounded => None,
        ParseNesting::Units(units) => Some(units),
        ParseNesting::PastWalkLimit => {
            let mut summary = ModuleSummary::default();
            summary.module_boundaries.push(Boundary {
                reason: BoundaryReason::PARTIAL_ANALYSIS,
                class: BoundaryClass::Unmodeled,
                scope: BoundaryScope::Invocation,
                affected_resource: None,
                callee: None,
                domains: KNOWN_DOMAINS.iter().map(|d| Domain::new(*d)).collect(),
                provenance: Vec::new(),
                limit: None,
                detail: Some(format!(
                    "{} source nesting exceeds the walk limit",
                    F::LANGUAGE
                )),
            });
            return summary;
        }
    };
    let ast = {
        let _parse_frame = match parse_units {
            None => None,
            Some(units) => match nesting.enter(NestingFrame::Parse { units }) {
                Some(frame) => Some(frame),
                None => {
                    let mut summary = ModuleSummary::default();
                    summary
                        .module_boundaries
                        .push(nesting_budget_stop_boundary(&KNOWN_DOMAINS, None));
                    return summary;
                }
            },
        };
        frontend.parse_summary(source)
    };
    ast.as_ref()
        .map(|ast| frontend.summarize(source, ast, file, scope, value_limits, nesting))
        .unwrap_or_default()
}
