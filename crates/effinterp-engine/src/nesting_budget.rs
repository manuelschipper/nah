//! The nesting budget: one count of the recursion an analysis holds on the
//! stack, shared by every execution level it nests.
//!
//! Each frontend bounds its own nesting (`MAX_WALK_DEPTH`, the shell
//! parser's `NEST_WALK_CAP`), but those caps hold per level, and execution
//! levels nest: a script launches a script, a function calls a function, an
//! `eval` or `$(...)` walks text of its own. Without a shared count the
//! per-level caps multiply by `max_execution_depth`, and a chain of scripts
//! each within its caps overflowed the hook's stack. A stack overflow aborts
//! the process, which a runtime reads as "nah did not block".
//!
//! The shell's group walk, the Python and JavaScript statement walks, the
//! Go statement and call walks, the Java and PHP body walks, the Rust
//! expression walk, every nested execution level (any language) and every
//! shell function call take units from one [`NestingBudget`] (held by the
//! analysis-wide `Budget`) for as long as they are on the stack. A frame the
//! budget cannot admit is not entered: the walker records a nesting limit
//! refusal (`lang::frontend::record_walk_nesting_stop` for Java, PHP and
//! Rust), so the unread interior never reads as a finished plan.
//!
//! Summary extraction takes units too: the Rust function-summary and
//! call-edge walks and the Java summary walk (`Frontend::summarize` receives
//! the budget). An analysis summarizing a dependency passes its own budget,
//! since the summary runs on top of its stack (`dependency_calls`), and a
//! summary cut short is a nesting-limit refusal there; `module_summaries`
//! alone starts a budget of its own. A cut summary carries the limit
//! boundary (`lang::frontend::nesting_budget_stop_boundary`).
//!
//! The Rust and Go parsers (`syn`, `gosyn`) descend once per nesting level
//! with no bound of their own, so a parse takes units too: as many as the
//! pre-parse token scan (`lang::parse_stack`) says it needs, while it runs.
//! A source the budget has no room to parse is refused before the parser
//! starts (`Frontend::parse_nesting`).
//!
//! Uncounted: the internal walks of the Ruby frontend and of the languages
//! `lang::analyze` dispatches directly (Perl, PowerShell, Lua, R, Julia, cmd,
//! Swift), the summary walks of the other frontends (PHP's are iterative),
//! expression recursion and control-flow graph construction that returns
//! before the walk descends, and the other parsers, which are iterative
//! (tree-sitter, LALRPOP) or bounded before they run (JS/TS and Ruby,
//! `lang::depth`). Each stays within its own per-level bound; only their
//! execution levels take units.
//!
//! [`ANALYSIS_STACK_BYTES`] is the stack the budget needs, and `nah` runs
//! each decision on a thread of that size (`run_on_analysis_stack` in
//! `nah-cli`'s `dispatch.rs`), so the bound does not depend on the
//! platform's main-thread stack.

use std::cell::Cell;

/// One kind of stack frame the nesting budget counts, by what it holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NestingFrame {
    /// One recursive statement or group walk: the shell's `walk_items`,
    /// Python's statement walk, JavaScript's node walk, PHP's body walk
    /// (`exec`: about 9 KB per followed function, 11 KB per method, 12 KB
    /// per closure in a debug build), Rust's expression walk
    /// (`walk_expr_at_state`: about 20 KB per awaited async block or
    /// closure, 22 KB per local call), Rust's function-summary walk (about
    /// 24 KB per bound future), Rust's call-edge expression walk (up to
    /// 7 KB) or Java's summary walk (about 25 KB per lambda).
    Walk,
    /// A Go statement or call walk. Together the two frames in a local
    /// call used about 40 KB in a debug build, before the next statement.
    GoWalk,
    /// A Java body walk (`walk_calls`): one followed method used about
    /// 37 KB in a debug build, a lambda run as a callback about 33 KB.
    JavaWalk,
    /// One nested execution level: a shell buffer (a script, `sh -c`,
    /// `eval`, a sourced file, a command substitution) or another
    /// frontend's program. It covers the frames between the launching
    /// command's walk and the nested walk: command dispatch, the launch's
    /// model, source resolution and that level's parse.
    ExecutionLevel,
    /// One shell function call: argument binding, the call's environment
    /// frames and dispatch, before the body's own walk frames.
    FunctionCall,
    /// One recursive-descent parse of a source and the drop of what it
    /// built, needing `units` by the frontend's pre-parse token scan
    /// (`lang::parse_stack`). It holds them only while the parser runs, less
    /// the share of the uncounted reserve a parse may use
    /// ([`PARSE_RESERVE_UNITS`]).
    Parse { units: u32 },
}

impl NestingFrame {
    /// Units of the budget the frame holds while it is on the stack, in
    /// shell `if` walk frames. Measured on a debug build (the largest
    /// frames): such a walk frame holds about 9.4 KB, a nested script level
    /// about 200 KB beyond its walk frames, a function call about 97 KB.
    pub(crate) const fn units(self) -> u32 {
        match self {
            NestingFrame::Walk => 1,
            NestingFrame::GoWalk | NestingFrame::JavaWalk => 2,
            NestingFrame::ExecutionLevel => 24,
            NestingFrame::FunctionCall => 12,
            NestingFrame::Parse { units } => units.saturating_sub(PARSE_RESERVE_UNITS),
        }
    }
}

/// Units the frames of one analysis may hold at once, across every
/// execution level. One shell level at its own walk bound holds about 512
/// walk frames (`MAX_WALK_DEPTH` counts groups, and a group can hold two
/// frames), so a single script never meets this budget before its own
/// bound; a chain of levels shares what is left.
pub(crate) const NESTING_BUDGET_UNITS: u32 = 1024;

#[cfg(test)]
thread_local! {
    static TEST_NESTING_LIMIT: Cell<u32> = const { Cell::new(NESTING_BUDGET_UNITS) };
}

/// Stack bytes one budget unit may use, sized from the costliest unit
/// measured, with margin. A walk frame's cost depends on the construct it
/// walks; on a debug build, filling the budget measured per unit about
/// 9 KB through `if`, `&&`, background jobs and Python blocks, 11 KB
/// through pipes and redirected groups, 14 KB through `while`, 16 KB
/// through `while read`, 22 KB through `for` and 24 KB through `select`
/// (24 MB in all). An optimized build's frames are smaller.
const NESTING_UNIT_STACK_BYTES: usize = 32 * 1024;

/// Stack bytes for what the budget does not count: the frames below the
/// first walk (the hook's dispatch, the pipeline, the engine's entry) and
/// one bounded recursion on top of the deepest admitted frame, such as a
/// parse (the shell parser's own `MAX_NEST` frames), an expression
/// evaluation or a summary walk.
const UNCOUNTED_STACK_RESERVE_BYTES: usize = 4 * 1024 * 1024;

/// Units of stack a parse may take from [`UNCOUNTED_STACK_RESERVE_BYTES`]
/// (1 MB): the bounded recursion on top of the deepest frame that reserve
/// holds. An ordinary source's parse fits in it whole, so only a deeper
/// parse takes units of the budget.
const PARSE_RESERVE_UNITS: u32 = 32;

/// The stack an analysis needs when its frames fill the nesting budget.
/// Run every analysis a hook decides on a thread of at least this size.
pub const ANALYSIS_STACK_BYTES: usize =
    NESTING_BUDGET_UNITS as usize * NESTING_UNIT_STACK_BYTES + UNCOUNTED_STACK_RESERVE_BYTES;

/// The detail of the limit boundary a walk records when the budget has no
/// room for its next frame.
pub(crate) const NESTING_BUDGET_STOP: &str = "nesting budget across execution levels reached";

/// The nesting budget of one analysis. Frames take units with
/// [`NestingBudget::enter`] and give them back when their guard drops.
pub(crate) struct NestingBudget {
    held: Cell<u32>,
}

/// Units one admitted frame holds; dropping it gives them back.
#[must_use = "the frame holds its units only while the guard lives"]
pub(crate) struct NestingGuard<'a> {
    budget: &'a NestingBudget,
    units: u32,
}

impl NestingBudget {
    pub(crate) fn new() -> Self {
        Self { held: Cell::new(0) }
    }

    /// Admit one frame, or None when its units would pass
    /// [`NESTING_BUDGET_UNITS`]: the caller records a nesting limit
    /// instead of recursing.
    pub(crate) fn enter(&self, frame: NestingFrame) -> Option<NestingGuard<'_>> {
        self.take(frame.units()).then(|| NestingGuard {
            budget: self,
            units: frame.units(),
        })
    }

    /// Admit one walk frame that the walker leaves itself, without a guard:
    /// walkers that track their depth in a field (`walk_depth += 1` and
    /// `-= 1`) pair this with [`NestingBudget::leave_walk`].
    pub(crate) fn enter_walk(&self) -> bool {
        self.take(NestingFrame::Walk.units())
    }

    /// Give back the unit of one frame [`NestingBudget::enter_walk`] admitted.
    pub(crate) fn leave_walk(&self) {
        self.give_back(NestingFrame::Walk.units());
    }

    fn take(&self, units: u32) -> bool {
        #[cfg(not(test))]
        let limit = NESTING_BUDGET_UNITS;
        #[cfg(test)]
        let limit = TEST_NESTING_LIMIT.get();
        match self.held.get().checked_add(units) {
            Some(held) if held <= limit => {
                self.held.set(held);
                true
            }
            _ => false,
        }
    }

    fn give_back(&self, units: u32) {
        let held = self.held.get().checked_sub(units);
        self.held
            .set(held.expect("a nesting frame gives back only the units it took"));
    }
}

impl Drop for NestingGuard<'_> {
    fn drop(&mut self) {
        self.budget.give_back(self.units);
    }
}

#[cfg(test)]
mod tests {
    use effinterp_proto::{
        AnalysisOutcome, AnalysisRefusalKind, BoundaryClass, BoundaryReason, Plan, Subject,
    };

    use super::{NESTING_BUDGET_UNITS, NestingFrame, TEST_NESTING_LIMIT};
    use crate::Engine;

    fn analyze_with_nesting_limit(language: &str, source: &str, limit: u32) -> Plan {
        let saved = TEST_NESTING_LIMIT.replace(limit);
        let plan = Engine::new().analyze(&Subject::Source {
            language: language.to_string(),
            dialect: None,
            source: source.to_string(),
            cwd: None,
            context: Default::default(),
        });
        TEST_NESTING_LIMIT.set(saved);
        plan.unwrap()
    }

    fn assert_nesting_refusal(plan: &Plan) {
        assert_eq!(
            plan.analysis.outcome,
            AnalysisOutcome::Refused {
                kind: AnalysisRefusalKind::NestingLimit,
            }
        );
        assert!(plan.boundaries.iter().any(|boundary| {
            boundary.reason == BoundaryReason::PARTIAL_ANALYSIS
                && boundary.class == BoundaryClass::Limit
        }));
    }

    #[test]
    fn go_walks_stop_at_the_shared_nesting_budget() {
        let level = NestingFrame::ExecutionLevel.units();
        let walk = NestingFrame::GoWalk.units();
        let statement = "package main\nfunc main() { x := 1; _ = x }\n";
        assert_nesting_refusal(&analyze_with_nesting_limit("go", statement, level));
        assert_eq!(
            analyze_with_nesting_limit("go", statement, level + walk)
                .analysis
                .outcome,
            AnalysisOutcome::Complete
        );

        let calls = "package main\nfunc main() { println(1); println(2) }\n";
        assert_nesting_refusal(&analyze_with_nesting_limit("go", calls, level + walk));
        assert_eq!(
            analyze_with_nesting_limit("go", calls, level + 2 * walk)
                .analysis
                .outcome,
            AnalysisOutcome::Complete
        );
    }

    #[test]
    fn java_php_and_rust_bodies_stop_at_the_shared_nesting_budget() {
        let level = NestingFrame::ExecutionLevel.units();
        // Each program walks its entry body and one body it enters from
        // there: two walk frames, the second holding the delete.
        let walk = NestingFrame::Walk.units();
        let programs = [
            (
                "java",
                "class A { public static void main(String[] a) { f(); }\n static void f() { new java.io.File(\"x\").delete(); } }\n",
                NestingFrame::JavaWalk.units(),
            ),
            (
                "java",
                "class A { public static void main(String[] a) { java.util.List.of(1).forEach(x -> { new java.io.File(\"x\").delete(); }); } }\n",
                NestingFrame::JavaWalk.units(),
            ),
            ("php", "<?php\nf();\nfunction f() { unlink('x'); }\n", walk),
            ("php", "<?php\n(function () { unlink('x'); })();\n", walk),
            (
                "rust",
                "fn main() { f(); }\nfn f() { std::fs::remove_file(\"x\"); }\n",
                walk,
            ),
            (
                "rust",
                "fn main() { async { std::fs::remove_file(\"x\"); }.await; }\n",
                walk,
            ),
        ];
        for (language, source, frame) in programs {
            let refused = analyze_with_nesting_limit(language, source, level + frame);
            assert_nesting_refusal(&refused);
            assert!(refused.effects.is_empty(), "{source}");
            let read = analyze_with_nesting_limit(language, source, level + 2 * frame);
            assert_eq!(read.analysis.outcome, AnalysisOutcome::Complete, "{source}");
            assert!(!read.effects.is_empty(), "{source}");
        }
    }

    #[test]
    fn rust_and_java_summaries_stop_at_their_nesting_budget() {
        // A Rust future awaiting a bound future and a Java lambda run inside
        // another: each recursion of the summary walk takes a unit.
        let modules = [
            (
                crate::Lang::Rust,
                "pub async fn run() { let f0 = async { std::fs::remove_file(\"x\"); };\n let f1 = async { f0.await; };\n f1.await; }\n",
            ),
            (
                crate::Lang::Java,
                "class A { public void run() { java.util.List.of(1).forEach(x -> { java.util.List.of(2).forEach(y -> { new java.io.File(\"x\").delete(); }); }); } }\n",
            ),
        ];
        let summarize = |lang, source: &str, limit| {
            let saved = TEST_NESTING_LIMIT.replace(limit);
            let summary = crate::module_summaries(
                source,
                lang,
                "/m",
                crate::ScopeKey::Module { key: "/m".into() },
                &crate::SummaryBudget::new(20_000),
            );
            TEST_NESTING_LIMIT.set(saved);
            summary
        };
        for (lang, source) in modules {
            let cut = summarize(lang, source, 1);
            assert!(
                crate::module_summary::stopped_at_nesting_budget(&cut),
                "{source}"
            );
            assert!(cut.functions[0].summary.effects.is_empty(), "{source}");
            let whole = summarize(lang, source, NESTING_BUDGET_UNITS);
            assert!(
                !crate::module_summary::stopped_at_nesting_budget(&whole),
                "{source}"
            );
            assert!(!whole.functions[0].summary.effects.is_empty(), "{source}");
        }
    }

    #[test]
    fn direct_language_entry_stops_at_the_shared_nesting_budget() {
        let limit = NestingFrame::ExecutionLevel.units() - 1;
        for language in ["perl", "powershell", "lua", "r", "julia", "cmd", "swift"] {
            assert_nesting_refusal(&analyze_with_nesting_limit(language, "", limit));
        }
    }
}
