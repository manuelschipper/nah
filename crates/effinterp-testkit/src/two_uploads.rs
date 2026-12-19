//! The two-upload plan consumers test effect–interaction pairing with:
//! Python reading `/fixture/a` and `/fixture/b` and posting each, in turn, to
//! one endpoint, so the two upload interactions copy the same execution,
//! operation, resource and attributes and differ only in provenance.

use effinterp_proto::{EffectInteractions, Plan, from_plan_json, validate_plan};

/// The engine's plan of the two uploads, frozen in
/// `crates/effinterp-proto/fixtures/python-two-uploads.json`: effect 1
/// uploads `/fixture/a`, effect 3 uploads `/fixture/b`.
pub fn two_uploads_plan() -> Plan {
    from_plan_json(include_str!(
        "../../effinterp-proto/fixtures/python-two-uploads.json"
    ))
    .unwrap()
}

/// The plan as the engine wrote it, then with its upload interactions
/// exchanged in graph order, then exchanged after both uploads take one
/// provenance so every field they copy is equal. Each exchanged node keeps
/// its ID, edges and effect reference, and every variant validates.
pub fn two_upload_variants() -> [Plan; 3] {
    let plan = two_uploads_plan();
    [
        plan.clone(),
        exchange_upload_interactions(plan.clone(), false),
        exchange_upload_interactions(plan, true),
    ]
}

fn exchange_upload_interactions(mut plan: Plan, equal_fields: bool) -> Plan {
    let uploads: Vec<usize> = (0..plan.effects.len())
        .filter(|effect| plan.effects[*effect].operation.as_str() == "network.upload")
        .collect();
    let [first, second] = uploads[..] else {
        panic!("the fixture holds two uploads")
    };
    let interactions = EffectInteractions::of_plan(&plan);
    let [at_first, at_second] =
        [first, second].map(|effect| interactions.position(effect).unwrap());
    let graph = plan.causality.graph.as_mut().unwrap();
    if equal_fields {
        let provenance = plan.effects[first].provenance.clone();
        plan.effects[second].provenance = provenance.clone();
        graph.nodes[at_second].provenance = provenance;
    }
    graph.nodes.swap(at_first, at_second);
    graph.nodes[at_first].order = at_first as u32;
    graph.nodes[at_second].order = at_second as u32;
    validate_plan(&plan).unwrap();
    plan
}
