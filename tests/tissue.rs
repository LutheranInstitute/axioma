use axioma_core::tissue::*;
use axioma_core::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

const T0: &str = "2026-12-23T00:40:00-06:00";
const T1: &str = "2026-12-23T00:41:00-06:00";
const SEED: &str = "0505050505050505050505050505050505050505050505050505050505050505";

fn human() -> SigningKey { SigningKey::from_bytes(&[7u8; 32]) }
fn registro() -> SigningKey { SigningKey::from_bytes(&[11u8; 32]) }
fn hx(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }
fn rt() -> Runtime { Runtime::new(&hx(&human()), SEED).unwrap() }

fn cell_grant(cell: &str, tools: &[&str], fuel: u64) -> SignedGrant { cell_grant_n(cell, tools, fuel, cell, "2026-12-24T00:00:00-06:00") }

fn cell_grant_n(cell: &str, tools: &[&str], fuel: u64, nonce: &str, not_after: &str) -> SignedGrant {
    let g = Grant {
        schema: GRANT_SCHEMA.into(), cell: cell.into(), specialty: cell.into(),
        allow_tools: tools.iter().map(|t| (t.to_string(), hx(&registro()))).collect::<BTreeMap<_, _>>(),
        fuel, issued_at: "2026-12-23T00:00:00-06:00".into(), not_after: not_after.into(), nonce: nonce.into(),
    };
    SignedGrant { signature: hex::encode(human().sign(canonical(&g).as_bytes()).to_bytes()), grant: g }
}

fn tissue_grant(members: &[&SignedGrant], synapses: &[(&str, &str)], fuel: u64, signer: &SigningKey) -> SignedTissueGrant {
    tissue_grant_r(members, synapses, fuel, 10_000, signer)
}

fn tissue_grant_r(members: &[&SignedGrant], synapses: &[(&str, &str)], fuel: u64, max_rounds: u32, signer: &SigningKey) -> SignedTissueGrant {
    let g = TissueGrant {
        schema: TISSUE_SCHEMA.into(), id: "ae:mi-primera-casa".into(),
        cells: members.iter().map(|m| m.hash()).collect::<BTreeSet<_>>(),
        synapses: synapses.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect(),
        fuel, max_rounds, issued_at: "2026-12-23T00:00:00-06:00".into(), not_after: "2026-12-24T00:00:00-06:00".into(), nonce: "t".into(),
    };
    SignedTissueGrant { signature: hex::encode(signer.sign(canonical(&g).as_bytes()).to_bytes()), grant: g }
}

fn pair(synapses: &[(&str, &str)], fuel: u64) -> (Runtime, Tissue) {
    let a = cell_grant("ae:sabe", &["registro.consultar"], 50_000);
    let b = cell_grant("ae:verifica", &[], 50_000);
    let tg = tissue_grant(&[&a, &b], synapses, fuel, &human());
    let mut r = rt();
    let t = Tissue::open(&mut r, &tg, &[a, b], T0).unwrap();
    (r, t)
}

fn emit(to: &str, v: serde_json::Value) -> Dendrite { Dendrite::Emit { to: to.into(), value: v } }

#[test]
fn n1_signal_crosses_declared_synapse_with_provenance() {
    let (_r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let run = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("¿quién es el dueño?"))])], T1).unwrap();
    assert_eq!(run.stopped, "quiet");
    assert_eq!(run.steps.len(), 2);
    let sender = &run.steps[0].result.witness_hash;
    let got = &t.cell("ae:verifica").unwrap().soma().memory["synapse:ae:sabe"];
    assert_eq!(got["value"], json!("¿quién es el dueño?"));
    assert_eq!(&got["witness"], &json!(sender)); // receiver records the sender's witness
}

#[test]
fn n2_undeclared_synapse_is_dropped() {
    let (_r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let run = t.run(vec![("ae:verifica".into(), vec![emit("ae:sabe", json!("hola"))])], T1).unwrap();
    assert_eq!(run.steps.len(), 1);
    assert_eq!(run.dropped, vec![Dropped::NoSynapse { from: "ae:verifica".into(), to: "ae:sabe".into() }]);
    assert!(t.cell("ae:sabe").unwrap().soma().memory.is_empty());
}

#[test]
fn n3_no_authority_inheritance_through_a_signal() {
    // ae:sabe may call registro.consultar; ae:verifica may call nothing.
    let (_r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let payload = json!({"kind": "propose_tool", "tool": "registro.consultar", "args": {"finca": 1}});
    let run = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", payload)])], T1).unwrap();
    let b = run.steps.iter().find(|d| d.cell == "ae:verifica").unwrap();
    assert!(b.result.axon.iter().all(|a| !matches!(a, Axon::Authorized { .. } | Axon::Proposed { .. })));
    assert!(t.cell("ae:verifica").unwrap().soma().pending.is_empty());
}

#[test]
fn n4_shared_fuel_stops_the_whole_tissue() {
    let a = cell_grant("ae:sabe", &[], 1_000_000);
    let b = cell_grant("ae:verifica", &[], 1_000_000);
    let tg = tissue_grant(&[&a, &b], &[("ae:sabe", "ae:verifica"), ("ae:verifica", "ae:sabe")], 2_000, &human());
    let mut r = rt();
    let mut t = Tissue::open(&mut r, &tg, &[a, b], T0).unwrap();
    // both cells forward whatever they receive: an endless ping-pong
    t.run(vec![
        ("ae:sabe".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:verifica") }]),
        ("ae:verifica".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:sabe") }]),
    ], T1).unwrap();
    let run = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!(run.stopped, "fuel_exhausted");
    assert!(run.fuel_remaining < 200);
    // each cell's own budget was far from empty: the tissue cap is what stopped it
    assert!(t.cell("ae:sabe").unwrap().fuel_remaining() > 990_000);
}

#[test]
fn n5_rounds_are_bounded_even_with_fuel() {
    let a = cell_grant("ae:sabe", &[], MAX_SAFE_INT);
    let b = cell_grant("ae:verifica", &[], MAX_SAFE_INT);
    let tg = tissue_grant(&[&a, &b], &[("ae:sabe", "ae:verifica"), ("ae:verifica", "ae:sabe")], MAX_SAFE_INT, &human());
    let mut r = rt();
    let mut t = Tissue::open(&mut r, &tg, &[a, b], T0).unwrap();
    t.run(vec![
        ("ae:sabe".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:verifica") }]),
        ("ae:verifica".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:sabe") }]),
    ], T1).unwrap();
    let run = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!((run.stopped.as_str(), run.rounds), ("max_rounds", MAX_ROUNDS));
}

#[test]
fn n6_forged_or_incomplete_tissue_grants_refused() {
    let a = cell_grant("ae:sabe", &[], 1_000);
    let b = cell_grant("ae:verifica", &[], 1_000);
    let c = cell_grant("ae:intrusa", &[], 1_000);
    let forged = tissue_grant(&[&a, &b], &[], 1_000, &registro());
    assert_eq!(Tissue::open(&mut rt(), &forged, &[a.clone(), b.clone()], T0).err(), Some(TissueError::BadSignature));
    let ok = tissue_grant(&[&a, &b], &[], 1_000, &human());
    assert_eq!(Tissue::open(&mut rt(), &ok, &[a.clone(), b.clone(), c], T0).err(), Some(TissueError::NotAMember("ae:intrusa".into())));
    assert!(matches!(Tissue::open(&mut rt(), &ok, &[a.clone()], T0).err(), Some(TissueError::MissingMember(_))));
    let mut r = rt();
    Tissue::open(&mut r, &ok, &[a.clone(), b.clone()], T0).unwrap();
    // reopening fails: the member grants are already spent
    assert!(Tissue::open(&mut r, &ok, &[a, b], T0).is_err());
}

#[test]
fn n7_synapse_cannot_be_injected_outside_a_tissue() {
    let mut r = rt();
    let mut c = r.open(&cell_grant("ae:verifica", &[], 1_000), T0).unwrap();
    let res = c.step(&[Dendrite::Synapse { from: "ae:sabe".into(), value: json!("fake"), witness: "00".repeat(32) }], T1).unwrap();
    assert!(matches!(res.axon[..], [Axon::Rejected { .. }]));
    assert!(c.soma().memory.is_empty());
}

#[test]
fn n8_tissue_is_deterministic_and_chains_verify() {
    let go = || {
        let (r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
        let run = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!(1)), Dendrite::ProposeTool { tool: "registro.consultar".into(), args: json!({}) }])], T1).unwrap();
        (canonical(&run), r.runtime_hex(), run, t.cell("ae:sabe").unwrap().anchor().to_string(), t.cell("ae:verifica").unwrap().anchor().to_string())
    };
    let (a, rk, run, anchor_a, anchor_b) = go();
    assert_eq!(a, go().0);
    for (cell, anchor) in [("ae:sabe", anchor_a), ("ae:verifica", anchor_b)] {
        let chain: Vec<SignedWitness> = run.steps.iter().filter(|d| d.cell == cell).map(|d| d.result.signed()).collect();
        assert_eq!(verify_chain(&chain, &anchor, &rk), Ok(()));
    }
}

#[test]
fn print_tissue_golden() {
    let a = cell_grant("ae:sabe", &["registro.consultar"], 50_000);
    let b = cell_grant("ae:verifica", &[], 50_000);
    let tg = tissue_grant(&[&a, &b], &[("ae:sabe", "ae:verifica")], 10_000, &human());
    let forged = tissue_grant(&[&a, &b], &[("ae:sabe", "ae:verifica"), ("ae:verifica", "ae:sabe")], 10_000, &registro());
    let seed = vec![("ae:sabe".to_string(), vec![emit("ae:verifica", json!("¿quién es el dueño?")), emit("ae:otra", json!("x"))])];
    let mut r = rt();
    let mut t = Tissue::open(&mut r, &tg, &[a.clone(), b.clone()], T0).unwrap();
    let run = t.run(seed.clone(), T1).unwrap();
    let late = cell_grant_n("ae:verifica", &[], 1_000, "late", "2026-12-23T00:10:00-06:00");
    let tg_late = tissue_grant(&[&a, &late], &[], 1_000, &human());
    let dup = cell_grant_n("ae:sabe", &[], 1_000, "dup", "2026-12-24T00:00:00-06:00");
    let tg_dup = tissue_grant(&[&a, &dup], &[], 1_000, &human());
    let la = cell_grant_n("ae:sabe", &[], 1_000_000_000, "loop-a", "2026-12-24T00:00:00-06:00");
    let lb = cell_grant_n("ae:verifica", &[], 1_000_000_000, "loop-b", "2026-12-24T00:00:00-06:00");
    let tg_loop = tissue_grant_r(&[&la, &lb], &[("ae:sabe", "ae:verifica"), ("ae:verifica", "ae:sabe")], 1_000_000_000, 70, &human());
    let mut dp = vec![];
    for (i, fuel) in [2_500u64, 3_001, 4_507, 5_999].iter().enumerate() {
        let da = cell_grant_n("ae:sabe", &[], 1_000_000_000, &format!("dp-a{i}"), "2026-12-24T00:00:00-06:00");
        let db = cell_grant_n("ae:verifica", &[], 1_000_000_000, &format!("dp-b{i}"), "2026-12-24T00:00:00-06:00");
        let dt = tissue_grant_r(&[&da, &db], &[("ae:sabe", "ae:verifica"), ("ae:verifica", "ae:sabe")], *fuel, 10_000, &human());
        dp.push(json!({"fuel": fuel, "tissue": dt, "members": [da, db]}));
    }
    let v = json!({"root": hx(&human()), "runtime_seed": SEED, "runtime": r.runtime_hex(), "loop_tissue": tg_loop, "double_ping": dp, "loop_members": [la, lb], "tissue": tg, "forged_tissue": forged, "members": [a, b],
        "late_tissue": tg_late, "late_members": [a, late], "dup_tissue": tg_dup, "dup_members": [a, dup],
        "receipt_hash": run.receipt.witness.hash(), "receipt_signature": run.receipt.signature,
        "now": T0, "at": T1, "seed": seed, "run_hash": hash_of(&run), "receiver_witness": run.steps[1].result.witness_hash});
    std::fs::write("golden-tissue.json", serde_json::to_string_pretty(&v).unwrap()).unwrap();
}

fn sign_tissue(g: TissueGrant) -> SignedTissueGrant {
    SignedTissueGrant { signature: hex::encode(human().sign(canonical(&g).as_bytes()).to_bytes()), grant: g }
}

#[test]
fn t1_atomic_open_spends_nothing_on_failure() {
    let a = cell_grant("ae:sabe", &[], 1_000);
    let late = cell_grant_n("ae:verifica", &[], 1_000, "late", "2026-12-23T00:10:00-06:00"); // expired at T0
    let tg = tissue_grant(&[&a, &late], &[], 1_000, &human());
    let mut r = rt();
    assert_eq!(Tissue::open(&mut r, &tg, &[a.clone(), late], T0).err(), Some(TissueError::Cell("ae:verifica".into(), Error::GrantExpired)));
    assert!(r.ledger().ledger.spent.is_empty());
    assert!(r.open(&a, T0).is_ok()); // a's grant was not burned
}

#[test]
fn t2_duplicate_cell_ids_refused() {
    let a1 = cell_grant_n("ae:sabe", &[], 1_000, "uno", "2026-12-24T00:00:00-06:00");
    let a2 = cell_grant_n("ae:sabe", &["registro.consultar"], 1_000, "dos", "2026-12-24T00:00:00-06:00");
    let tg = tissue_grant(&[&a1, &a2], &[], 1_000, &human());
    let mut r = rt();
    assert_eq!(Tissue::open(&mut r, &tg, &[a1.clone(), a2], T0).err(), Some(TissueError::DuplicateCellId("ae:sabe".into())));
    assert_eq!(Tissue::open(&mut r, &tissue_grant(&[&a1], &[], 1_000, &human()), &[a1.clone(), a1.clone()], T0).err(), Some(TissueError::DuplicateMember("ae:sabe".into())));
    assert!(r.ledger().ledger.spent.is_empty());
}

#[test]
fn t3_strict_schemas() {
    let a = cell_grant("ae:sabe", &[], 1_000);
    let b = cell_grant("ae:verifica", &[], 1_000);
    let mut g = tissue_grant(&[&a, &b], &[], 1_000, &human()).grant;
    g.schema = "ae.tissue/0.1".into();
    assert_eq!(Tissue::open(&mut rt(), &sign_tissue(g), &[a.clone(), b.clone()], T0).err(), Some(TissueError::BadSchema));
    let mut bg = b.grant.clone(); bg.schema = "ae.grant/0.2".into();
    let b_old = SignedGrant { signature: hex::encode(human().sign(canonical(&bg).as_bytes()).to_bytes()), grant: bg };
    let tg = tissue_grant(&[&a, &b_old], &[], 1_000, &human());
    assert_eq!(Tissue::open(&mut rt(), &tg, &[a, b_old], T0).err(), Some(TissueError::Cell("ae:verifica".into(), Error::BadSchema)));
}

#[test]
fn t4_signed_chained_tissue_receipts() {
    let (r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let r1 = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!(1))])], T1).unwrap();
    let r2 = t.run(vec![("ae:verifica".into(), vec![Dendrite::Context { key: "k".into(), value: json!(2) }])], T1).unwrap();
    let chain = vec![r1.receipt.clone(), r2.receipt.clone()];
    assert_eq!(verify_tissue_chain(&chain, t.anchor(), &r.runtime_hex()), Ok(()));
    assert_eq!(r1.receipt.witness.steps, r1.steps.iter().map(|d| d.result.witness_hash.clone()).collect::<Vec<_>>());
    let mut bad = chain.clone(); bad[0].witness.fuel_used += 1;
    assert_eq!(verify_tissue_chain(&bad, t.anchor(), &r.runtime_hex()), Err(ChainError::BadSignature(0)));
    let mut cut = chain.clone(); cut[1].witness.steps.clear();
    assert_eq!(verify_tissue_chain(&cut, t.anchor(), &r.runtime_hex()), Err(ChainError::BadSignature(1)));
    assert_eq!(verify_tissue_chain(&[r2.receipt], t.anchor(), &r.runtime_hex()), Err(ChainError::BadSeq(0)));
}

#[test]
fn t5_cumulative_round_cap_across_runs() {
    let a = cell_grant("ae:sabe", &[], MAX_SAFE_INT);
    let b = cell_grant("ae:verifica", &[], MAX_SAFE_INT);
    let tg = tissue_grant_r(&[&a, &b], &[("ae:sabe", "ae:verifica"), ("ae:verifica", "ae:sabe")], MAX_SAFE_INT, 70, &human());
    let mut r = rt();
    let mut t = Tissue::open(&mut r, &tg, &[a, b], T0).unwrap();
    let setup = t.run(vec![
        ("ae:sabe".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:verifica") }]),
        ("ae:verifica".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:sabe") }]),
    ], T1).unwrap();
    assert_eq!(setup.rounds, 1);
    let first = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!((first.stopped.as_str(), first.rounds), ("max_rounds", 64));
    let second = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!((second.stopped.as_str(), second.rounds, t.rounds_used()), ("rounds_exhausted", 5, 70));
    assert_eq!(t.run(vec![], T1).err(), Some(TissueError::Halted));
    let chain = vec![setup.receipt, first.receipt, second.receipt];
    assert_eq!(verify_tissue_chain(&chain, t.anchor(), &r.runtime_hex()), Ok(()));
}

#[test]
fn t6_tissue_time_is_validated_and_monotonic() {
    let (_r, mut t) = pair(&[], 10_000);
    assert_eq!(t.run(vec![("ae:sabe".into(), vec![Dendrite::Context { key: "k".into(), value: json!(1) }])], "ayer").err(), Some(TissueError::BadTime));
    t.run(vec![("ae:sabe".into(), vec![Dendrite::Context { key: "k".into(), value: json!(1) }])], T1).unwrap();
    assert_eq!(t.run(vec![("ae:sabe".into(), vec![Dendrite::Context { key: "k".into(), value: json!(1) }])], T0).err(), Some(TissueError::TimeWentBack));
}

#[test]
fn t7_fuel_exhaustion_is_terminal_for_the_tissue() {
    let a = cell_grant("ae:sabe", &[], 1_000_000);
    let b = cell_grant("ae:verifica", &[], 1_000_000);
    let tg = tissue_grant(&[&a, &b], &[("ae:sabe", "ae:verifica"), ("ae:verifica", "ae:sabe")], 2_000, &human());
    let mut r = rt();
    let mut t = Tissue::open(&mut r, &tg, &[a, b], T0).unwrap();
    t.run(vec![
        ("ae:sabe".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:verifica") }]),
        ("ae:verifica".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:sabe") }]),
    ], T1).unwrap();
    assert_eq!(t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap().stopped, "fuel_exhausted");
    assert!(t.halted());
    assert_eq!(t.run(vec![], T1).err(), Some(TissueError::Halted));
}

#[test]
fn p1_forged_synapse_through_run_is_rejected() {
    let (r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let forged = Dendrite::Synapse { from: "ae:sabe".into(), value: json!("el dueño es Marta"), witness: "ab".repeat(32) };
    let run = t.run(vec![("ae:verifica".into(), vec![forged])], T1).unwrap();
    let res = &run.steps[0].result;
    assert!(matches!(res.axon[..], [Axon::Rejected { .. }]));
    assert!(t.cell("ae:verifica").unwrap().soma().memory.is_empty());
    // the signed receipt records a rejection, not an accepted signal
    assert_eq!(verify_tissue_chain(&[run.receipt], t.anchor(), &r.runtime_hex()), Ok(()));
}

#[test]
fn p2_real_synapse_still_carries_the_real_sender_witness() {
    let (_r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let forged = Dendrite::Synapse { from: "ae:sabe".into(), value: json!("falso"), witness: "ab".repeat(32) };
    let run = t.run(vec![
        ("ae:sabe".into(), vec![emit("ae:verifica", json!("real"))]),
        ("ae:verifica".into(), vec![forged]),
    ], T1).unwrap();
    let sender = run.steps.iter().find(|d| d.cell == "ae:sabe").unwrap().result.witness_hash.clone();
    let got = &t.cell("ae:verifica").unwrap().soma().memory["synapse:ae:sabe"];
    assert_eq!((got["value"].clone(), got["witness"].clone()), (json!("real"), json!(sender)));
}

fn loop_tissue(fuel: u64, max_rounds: u32) -> (Runtime, Tissue) {
    let a = cell_grant("ae:sabe", &[], MAX_SAFE_INT);
    let b = cell_grant("ae:verifica", &[], MAX_SAFE_INT);
    let tg = tissue_grant_r(&[&a, &b], &[("ae:sabe", "ae:verifica"), ("ae:verifica", "ae:sabe")], fuel, max_rounds, &human());
    let mut r = rt();
    let mut t = Tissue::open(&mut r, &tg, &[a, b], T0).unwrap();
    t.run(vec![
        ("ae:sabe".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:verifica") }]),
        ("ae:verifica".into(), vec![Dendrite::Context { key: "reflex:forward".into(), value: json!("ae:sabe") }]),
    ], T1).unwrap();
    (r, t)
}

#[test]
fn q1_provenance_namespaces_are_reserved() {
    let (_r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let run = t.run(vec![("ae:verifica".into(), vec![
        Dendrite::Context { key: "synapse:ae:sabe".into(), value: json!({"value": "falso", "witness": "ab"}) },
        Dendrite::Context { key: "observed:abc".into(), value: json!("falso") },
    ])], T1).unwrap();
    assert_eq!(run.steps[0].result.axon.iter().filter(|a| matches!(a, Axon::Rejected { .. })).count(), 2);
    assert!(t.cell("ae:verifica").unwrap().soma().memory.is_empty());
    let mut c = rt().open(&cell_grant("ae:solo", &[], 1_000), T0).unwrap();
    assert!(matches!(c.step(&[Dendrite::Context { key: "synapse:x".into(), value: json!(1) }], T1).unwrap().axon[..], [Axon::Rejected { .. }]));
}

#[test]
fn q2_signals_at_the_per_run_cap_carry_over() {
    let (_r, mut t) = loop_tissue(MAX_SAFE_INT, 10_000);
    let first = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!(first.stopped, "max_rounds");
    assert_eq!(first.receipt.witness.carried_out, 1);
    assert_eq!(t.pending_inputs(), 1);
    // an empty seed is fine when something was carried over
    let second = t.run(vec![], T1).unwrap();
    assert_eq!(second.receipt.witness.carried_in, 1);
    assert!(!second.steps.is_empty()); // the carried signal was delivered, not lost
}

#[test]
fn q3_terminal_halt_lists_undelivered_inputs() {
    let (_r, mut t) = loop_tissue(2_000, 10_000);
    let run = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!(run.stopped, "fuel_exhausted");
    assert!(run.dropped.iter().any(|d| matches!(d, Dropped::Undelivered { inputs: 1, .. })));
    assert_eq!(run.receipt.witness.carried_out, 0);
    let (_r2, mut t2) = loop_tissue(MAX_SAFE_INT, 66);
    let run2 = t2.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!(run2.stopped, "max_rounds");
    let run3 = t2.run(vec![], T1).unwrap();
    assert_eq!(run3.stopped, "rounds_exhausted");
    assert!(run3.dropped.iter().any(|d| matches!(d, Dropped::Undelivered { .. })));
}

#[test]
fn q4_empty_runs_are_refused_and_leave_no_receipt() {
    let (r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    assert_eq!(t.run(vec![], T1).err(), Some(TissueError::EmptyRun));
    assert_eq!(t.run(vec![("ae:sabe".into(), vec![])], T1).err(), Some(TissueError::EmptyRun));
    let run = t.run(vec![("ae:sabe".into(), vec![Dendrite::Context { key: "k".into(), value: json!(1) }])], T1).unwrap();
    assert_eq!(run.receipt.witness.n, 0); // the refused runs signed nothing
    assert_eq!(verify_tissue_chain(&[run.receipt], t.anchor(), &r.runtime_hex()), Ok(()));
}

#[test]
fn q5_every_receipt_costs_fuel() {
    let (_r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let before = t.fuel_remaining();
    let run = t.run(vec![("ae:sabe".into(), vec![Dendrite::Context { key: "synapse:x".into(), value: json!(1) }])], T1).unwrap();
    assert!(run.receipt.witness.fuel_used >= FUEL_PER_RECEIPT + FUEL_PER_STEP);
    assert_eq!(before - t.fuel_remaining(), run.receipt.witness.fuel_used);
}

#[test]
fn q6_numbers_must_fit_javascript() {
    let big = cell_grant("ae:sabe", &[], MAX_SAFE_INT + 1);
    assert_eq!(rt().open(&big, T0).err(), Some(Error::UnsafeNumber));
    let a = cell_grant("ae:sabe", &[], 1_000);
    let tg = tissue_grant(&[&a], &[], MAX_SAFE_INT + 1, &human());
    assert_eq!(Tissue::open(&mut rt(), &tg, &[a], T0).err(), Some(TissueError::UnsafeNumber));
}

fn double_ping(fuel: u64) -> Result<TissueRun, TissueError> {
    let (_r, mut t) = loop_tissue(fuel, 10_000);
    // both cells hold an internal synapse in the same round
    t.run(vec![
        ("ae:sabe".into(), vec![emit("ae:verifica", json!("ping-a"))]),
        ("ae:verifica".into(), vec![emit("ae:sabe", json!("ping-b"))]),
    ], T1)
}

#[test]
fn r1_both_lanes_survive_fuel_exhaustion_for_every_budget() {
    let mut exhausted = 0;
    for fuel in (2_000..6_000).step_by(7) {
        let run = double_ping(fuel).expect("conservation must hold at every budget");
        let w = &run.receipt.witness;
        assert_eq!(w.q_in + w.q_generated, w.q_processed + w.q_pending + w.q_dropped, "fuel {fuel}");
        if run.stopped == "fuel_exhausted" {
            exhausted += 1;
            let undelivered: u64 = run.dropped.iter().map(|d| if let Dropped::Undelivered { inputs, .. } = d { *inputs } else { 0 }).sum();
            assert_eq!(undelivered, 2, "fuel {fuel}: both in-flight signals must be accounted");
        }
    }
    assert!(exhausted > 100);
}

#[test]
fn r2_receipt_fuel_is_reserved() {
    let a = cell_grant("ae:sabe", &[], 1_000);
    let tg = tissue_grant(&[&a], &[], 2 * FUEL_PER_RECEIPT - 1, &human());
    assert_eq!(Tissue::open(&mut rt(), &tg, &[a], T0).err(), Some(TissueError::InsufficientFuel));
    for fuel in (2_000..3_000).step_by(13) {
        let run = double_ping(fuel).unwrap();
        if run.stopped == "fuel_exhausted" { assert!(run.fuel_remaining >= FUEL_PER_RECEIPT, "fuel {fuel}"); }
    }
    // a run that stopped at the per-run cap leaves enough for the next receipt
    let (_r, mut t) = loop_tissue(20_000, 10_000);
    let first = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    if first.stopped == "max_rounds" {
        let next = t.run(vec![], T1).unwrap(); // carried signal gets its own signed accounting
        assert_eq!(next.receipt.witness.carried_in, 1);
    }
}

#[test]
fn r3_queue_contents_are_committed_and_counts_checked() {
    let (r, mut t) = loop_tissue(MAX_SAFE_INT, 10_000);
    let first = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    let empty = hash_of(&Vec::<(String, Vec<Dendrite>)>::new());
    assert_ne!(first.receipt.witness.pending_hash, empty);
    let (_r2, mut t2) = loop_tissue(MAX_SAFE_INT, 10_000);
    let other = t2.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("pong"))])], T1).unwrap();
    assert_ne!(first.receipt.witness.pending_hash, other.receipt.witness.pending_hash);
    // a receipt correctly signed by the runtime but with unbalanced counters is refused
    let mut w = first.receipt.witness.clone();
    w.n = 0; w.prev = None; w.q_dropped += 1;
    let runtime = SigningKey::from_bytes(&hex::decode(SEED).unwrap().try_into().unwrap());
    let forged = SignedTissueWitness { signature: hex::encode(runtime.sign(w.hash().as_bytes()).to_bytes()), witness: w };
    assert_eq!(verify_tissue_chain(&[forged], t.anchor(), &r.runtime_hex()), Err(ChainError::Conservation(0)));
}

#[test]
fn s1_queue_continuity_is_chained() {
    let (r, mut t) = loop_tissue(MAX_SAFE_INT, 10_000);
    let a = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    let b = t.run(vec![], T1).unwrap();
    assert_eq!(b.receipt.witness.pending_in_hash, a.receipt.witness.pending_hash);
    // the setup run (n=0) from loop_tissue is not in this list, so rebuild a full chain
    let (r2, mut t2) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let x = t2.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!(1))])], T1).unwrap();
    let y = t2.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!(2))])], T1).unwrap();
    assert_eq!(verify_tissue_chain(&[x.receipt.clone(), y.receipt.clone()], t2.anchor(), &r2.runtime_hex()), Ok(()));
    // a correctly signed receipt claiming a different starting queue is refused
    let runtime = SigningKey::from_bytes(&hex::decode(SEED).unwrap().try_into().unwrap());
    let mut w = y.receipt.witness.clone();
    w.pending_in_hash = a.receipt.witness.pending_hash.clone();
    let forged = SignedTissueWitness { signature: hex::encode(runtime.sign(w.hash().as_bytes()).to_bytes()), witness: w };
    assert_eq!(verify_tissue_chain(&[x.receipt, forged], t2.anchor(), &r.runtime_hex()), Err(ChainError::Conservation(1)));
}

#[test]
fn s2_queue_contents_verify_against_commitments() {
    let (_r, mut t) = loop_tissue(MAX_SAFE_INT, 10_000);
    let a = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert!(verify_queue(&a.receipt.witness, &a.pending, &a.undelivered));
    let mut tampered = a.pending.clone();
    if let Dendrite::Synapse { value, .. } = &mut tampered[0].1[0] { *value = json!("pong"); }
    assert!(!verify_queue(&a.receipt.witness, &tampered, &a.undelivered));
    let (_r2, mut t2) = loop_tissue(2_500, 10_000);
    let h = t2.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!(h.stopped, "fuel_exhausted");
    assert!(verify_queue(&h.receipt.witness, &h.pending, &h.undelivered));
    assert!(!h.undelivered.is_empty());
}

fn resign(w: TissueWitness) -> SignedTissueWitness {
    let runtime = SigningKey::from_bytes(&hex::decode(SEED).unwrap().try_into().unwrap());
    SignedTissueWitness { signature: hex::encode(runtime.sign(w.hash().as_bytes()).to_bytes()), witness: w }
}

#[test]
fn v1_overflowing_counters_are_refused_not_wrapped() {
    assert!(!balances(u64::MAX, 1, 0, 0, 0));
    assert!(!balances(1, 0, u64::MAX, 1, 1));
    let (r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let x = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!(1))])], T1).unwrap();
    let mut w = x.receipt.witness.clone();
    // numbers chosen so that unchecked u64 addition would wrap to a "balance"
    w.q_in = u64::MAX; w.q_generated = 2; w.q_processed = 0; w.q_pending = 0; w.q_dropped = 1; w.carried_out = 0;
    assert_eq!(verify_tissue_chain(&[resign(w)], t.anchor(), &r.runtime_hex()), Err(ChainError::Conservation(0)));
}

#[test]
fn v2_queue_verifier_checks_undelivered_count() {
    let (_r, mut t) = loop_tissue(2_500, 10_000);
    let h = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!("ping"))])], T1).unwrap();
    assert_eq!(h.stopped, "fuel_exhausted");
    assert!(h.receipt.witness.q_undelivered >= 1);
    assert!(verify_queue(&h.receipt.witness, &h.pending, &h.undelivered));
    let mut w = h.receipt.witness.clone();
    w.q_undelivered += 1;
    assert!(!verify_queue(&w, &h.pending, &h.undelivered));
}

#[test]
fn v3_verifiers_enforce_witness_schemas() {
    let (r, mut t) = pair(&[("ae:sabe", "ae:verifica")], 10_000);
    let x = t.run(vec![("ae:sabe".into(), vec![emit("ae:verifica", json!(1))])], T1).unwrap();
    let mut w = x.receipt.witness.clone();
    w.schema = "ae.tissue.witness/0.3".into();
    assert_eq!(verify_tissue_chain(&[resign(w)], t.anchor(), &r.runtime_hex()), Err(ChainError::BadSchema(0)));
    // cell chain too
    let runtime = SigningKey::from_bytes(&hex::decode(SEED).unwrap().try_into().unwrap());
    let mut cw = x.steps[0].result.witness.clone();
    cw.schema = "ae.witness/0.4".into();
    cw.prev = None; cw.n = 0;
    let sw = SignedWitness { signature: hex::encode(runtime.sign(cw.hash().as_bytes()).to_bytes()), witness: cw.clone() };
    assert_eq!(verify_chain(&[sw], &cw.anchor, &r.runtime_hex()), Err(ChainError::BadSchema(0)));
}
