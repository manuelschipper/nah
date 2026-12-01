use std::collections::BTreeSet;

use super::{ControlCaps, ControlGraph};
use crate::control_flow::{ControlExit, ControlFact, ControlFlow};

const UNBOUNDED: ControlCaps = ControlCaps {
    nodes: u64::MAX,
    work: u64::MAX,
};

fn required(flow: &ControlFlow) -> BTreeSet<ControlFact> {
    flow.requirements(&mut |_| false, &mut |_| None, &mut |_, _| true)
        .on_success
}

fn fill(graph: &mut ControlGraph, facts: &[(u32, ControlFact)]) {
    for (node, fact) in facts {
        graph.flow.nodes[*node as usize].facts.push(*fact);
    }
}

#[test]
fn required_occurrences_respect_joins_unknown_exits_and_loop_backedges() {
    use ControlFact::Effect;
    let mut graph = ControlGraph::new(None, UNBOUNDED);
    let entry = graph.entry();
    let prefix = graph.site(entry, (0, 1), false);
    let yes = graph.site(prefix, (1, 2), false);
    let no = graph.site(prefix, (2, 3), false);
    let join = graph.join(&[yes, no]);
    let tail = graph.site(join, (3, 4), false);
    graph.exit(tail, ControlExit::Success);
    fill(
        &mut graph,
        &[
            (prefix.unwrap(), Effect(0)),
            (yes.unwrap(), Effect(1)),
            (no.unwrap(), Effect(2)),
            (tail.unwrap(), Effect(3)),
        ],
    );
    assert_eq!(
        required(&graph.flow),
        BTreeSet::from([Effect(0), Effect(3)])
    );
    // Unknown code after the prefix may complete without the tail.
    graph.unknown(prefix);
    assert_eq!(required(&graph.flow), BTreeSet::from([Effect(0)]));

    let mut graph = ControlGraph::new(None, UNBOUNDED);
    let entry = graph.entry();
    let header = graph.header(entry);
    let body = graph.site(header, (0, 1), false);
    graph.backedge(body, header);
    fill(&mut graph, &[(body.unwrap(), Effect(0))]);
    // A loop without an exit proves nothing, not everything.
    assert!(required(&graph.flow).is_empty());
    graph.exit(body, ControlExit::Success);
    assert_eq!(required(&graph.flow), BTreeSet::from([Effect(0)]));
    graph.exit(header, ControlExit::Success);
    assert!(required(&graph.flow).is_empty());
    assert!(
        graph
            .flow
            .requirements(&mut |_| false, &mut |_| None, &mut |_, _| false)
            .on_success
            .is_empty()
    );
    graph.widen();
    assert!(required(&graph.flow).is_empty());
}

#[test]
fn blocked_sites_and_discharged_imports_shape_exits() {
    use ControlFact::{Call, Effect};
    let mut graph = ControlGraph::new(None, UNBOUNDED);
    let entry = graph.entry();
    let import = graph.site(entry, (0, 1), true);
    graph.exit(
        import,
        ControlExit::Import {
            module: "helper".into(),
        },
    );
    let call = graph.site(import, (1, 2), true);
    let never = graph.site(call, (2, 3), true);
    let after = graph.site(never, (3, 4), false);
    graph.exit(after, ControlExit::Success);
    fill(
        &mut graph,
        &[(call.unwrap(), Call(0)), (after.unwrap(), Effect(0))],
    );
    graph.flow.nodes[never.unwrap() as usize].blocks = true;
    let flow = &graph.flow;
    let undischarged = flow.requirements(&mut |_| false, &mut |_| None, &mut |_, _| true);
    assert!(undischarged.on_success.is_empty() && undischarged.may_exit && !undischarged.succeeds);
    let discharged = flow.requirements(
        &mut |module| module == "helper",
        &mut |_| None,
        &mut |_, _| true,
    );
    // The only exit left was never reached: no vacuous requirement.
    assert!(discharged.on_success.is_empty() && !discharged.succeeds && !discharged.may_exit);
    graph.flow.nodes[never.unwrap() as usize].blocks = false;
    let discharged = graph.flow.requirements(
        &mut |module| module == "helper",
        &mut |_| None,
        &mut |_, _| true,
    );
    assert_eq!(discharged.on_success, BTreeSet::from([Call(0), Effect(0)]));
}
