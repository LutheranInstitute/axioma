//! axioma-host · reference host CLI.
//!   axioma-host demo [workdir]               the 0.3.0 demonstration (TEST keys only)
//!   axioma-host inspect <dir> [checkpoint]   read-only: verify a host directory, execute nothing

use axioma_core::*;
use axioma_host::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

// Fixed, public TEST keys. Never use them for anything real.
fn human() -> SigningKey { SigningKey::from_bytes(&[7u8; 32]) }
fn registro() -> SigningKey { SigningKey::from_bytes(&[11u8; 32]) }
const SEED_A: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const SEED_B: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

fn seed_pub(seed: &str) -> String {
    key_hex(&SigningKey::from_bytes(&hex::decode(seed).unwrap().try_into().unwrap()))
}

fn grant() -> SignedGrant {
    let g = Grant {
        schema: GRANT_SCHEMA.into(),
        cell: "ae:sabe".into(),
        specialty: "separar lo que sé de lo que hay que verificar".into(),
        allow_tools: BTreeMap::from([("registro.consultar".to_string(), key_hex(&registro()))]),
        fuel: 50_000,
        issued_at: "2026-12-23T09:00:00-06:00".into(),
        not_after: "2026-12-30T09:00:00-06:00".into(),
        nonce: "axioma-host-demo-0.3.0".into(),
    };
    let s = human().sign(canonical(&g).as_bytes());
    SignedGrant { grant: g, signature: hex::encode(s.to_bytes()) }
}

fn result(call_id: &str, value: Value) -> Dendrite {
    let signature = hex::encode(registro().sign(result_message(call_id, &value).as_bytes()).to_bytes());
    Dendrite::ToolResult { call_id: call_id.into(), value, signature }
}

struct Proof { checks: Vec<Value>, failed: usize }
impl Proof {
    fn check(&mut self, name: &str, ok: bool, detail: Value) {
        println!("{} {name}", if ok { "ok  " } else { "FAIL" });
        if !ok { self.failed += 1; }
        self.checks.push(json!({"check": name, "ok": ok, "detail": detail}));
    }
}

fn kinds(r: &StepResult) -> Vec<String> {
    r.axon.iter().map(|a| serde_json::to_value(a).unwrap()["kind"].as_str().unwrap().to_string()).collect()
}

fn demo(work: &Path) -> i32 {
    let _ = std::fs::remove_dir_all(work);
    let (a_dir, b_dir, vault) = (work.join("machine-a"), work.join("machine-b"), work.join("human"));
    std::fs::create_dir_all(&vault).unwrap();
    let root = key_hex(&human());
    let (a_pub, b_pub) = (seed_pub(SEED_A), seed_pub(SEED_B));
    let mut p = Proof { checks: vec![], failed: 0 };
    println!(">_ axioma-host {HOST_VERSION} · core {VERSION} · TEST keys only\n");

    // 0 · genesis: host A opens the grant; it cannot execute yet.
    let mut a = Host::genesis(&a_dir, SEED_A, &root, grant(), "2026-12-23T09:00:00-06:00").unwrap();
    let e = a.step(vec![Dendrite::Context { key: "x".into(), value: json!(1) }], "2026-12-23T09:01:00-06:00").err();
    p.check("host refuses to execute before HUMAN://ROOT signs a checkpoint", e == Some(HostError::NotAuthorized), json!(format!("{e:?}")));
    let cp0 = human_seal(&human(), Checkpoint { freshness: ON_ACCEPT.into(), ..a.draft(0, None, &a_pub, 2_000, "2026-12-23T09:02:00-06:00", "cp0") });
    p.check("default guarantee: a grant that reaches tools drafts every_step (this demo chooses on_accept explicitly)",
        a.draft(0, None, &a_pub, 1, "2026-12-23T09:02:00-06:00", "probe").freshness == EVERY_STEP && default_mode(&grant().grant) == EVERY_STEP, json!(EVERY_STEP));
    write_json(&vault.join("checkpoint-0.json"), &cp0).unwrap();
    let e = a.authorize(cp0.clone(), None).err();
    p.check("a signed checkpoint without freshness is refused", e == Some(HostError::FreshnessUnproven), json!(format!("{e:?}")));
    let ch = a.challenge().unwrap();
    let f0 = human_attest(&human(), &cp0, &a_pub, &ch, "2026-12-23T09:02:30-06:00");
    p.check("human signs checkpoint 0 naming host A; device attests it is the latest", a.authorize(cp0.clone(), Some(&f0)).is_ok(), json!({"checkpoint": cp0.hash()}));

    // 1–3 · three transitions on A
    let r1 = a.step(vec![
        Dendrite::Context { key: "caso".into(), value: json!("Marta") },
        Dendrite::ProposeTool { tool: "registro.consultar".into(), args: json!({"finca": 1}) },
        Dendrite::ProposeTool { tool: "banco.pagar".into(), args: json!({"monto": 5000}) },
    ], "2026-12-23T09:10:00-06:00").unwrap();
    let call_id = r1.axon.iter().find_map(|x| if let Axon::Authorized { call_id, .. } = x { Some(call_id.clone()) } else { None }).unwrap();
    p.check("transition 1: registro authorized, banco.pagar goes to the human", kinds(&r1) == ["proposed", "authorized", "proposed", "request_human"], json!(kinds(&r1)));
    let r2 = a.step(vec![result(&call_id, json!({"dueño": "don Ernesto", "deudas": "por verificar"}))], "2026-12-23T09:11:00-06:00").unwrap();
    p.check("transition 2: executor-signed result observed", kinds(&r2) == ["observed"], json!(kinds(&r2)));
    let r3 = a.step(vec![Dendrite::Context { key: "ficha".into(), value: json!("lo que sé / lo que hay que verificar") }], "2026-12-23T09:12:00-06:00").unwrap();
    p.check("transition 3: context written", r3.witness.n == 2 && a.seq() == 3, json!({"seq": a.seq()}));
    p.check("æ⛽️ meter matches the witnesses", a.meter().spent_total == r1.witness.fuel_used + r2.witness.fuel_used + r3.witness.fuel_used,
        json!(a.meter()));

    // seal · the human keeps the latest checkpoint outside the host
    let cp1 = human_seal(&human(), Checkpoint { freshness: ON_ACCEPT.into(), ..a.draft(1, Some(cp0.hash()), &a_pub, 2_000, "2026-12-23T09:13:00-06:00", "cp1") });
    write_json(&vault.join("checkpoint-1.json"), &cp1).unwrap();
    let ch = a.challenge().unwrap();
    let f1 = human_attest(&human(), &cp1, &a_pub, &ch, "2026-12-23T09:13:30-06:00");
    p.check("human seals checkpoint 1 at seq 3", a.authorize(cp1.clone(), Some(&f1)).is_ok(), json!({"seq": 3, "state_hash": a.state_hash(), "checkpoint": cp1.hash()}));
    let latest_a: SignedSnapshot = read_json(&a_dir.join("snapshot-3.json")).unwrap();
    let older: SignedSnapshot = read_json(&a_dir.join("snapshot-2.json")).unwrap();
    drop(a);

    // rollback · an older, correctly signed snapshot must be refused
    let sig_ok = { let s = &older.snapshot; Host::restore(&work.join("scratch"), SEED_A, &root, &older,
        human_seal(&human(), Checkpoint { seq: s.seq, state_hash: s.state_hash.clone(), chain_head: s.chain_head.clone(), ..cp1.checkpoint.clone() })).is_ok() };
    let _ = std::fs::remove_dir_all(work.join("scratch"));
    p.check("snapshot 2 is authentic (it would load if a human had signed it)", sig_ok, json!({"seq": 2}));
    let e = Host::restore(&a_dir, SEED_A, &root, &older, cp1.clone()).err();
    p.check("ROLLBACK REFUSED: older valid snapshot vs retained checkpoint", matches!(e, Some(HostError::SnapshotBehindCheckpoint { snapshot: 2, checkpoint: 3 })), json!(format!("{e:?}")));
    let snap0: SignedSnapshot = Host::genesis(&work.join("scratch"), SEED_A, &root, grant(), "2026-12-23T09:00:00-06:00").unwrap().snapshot();
    let _ = std::fs::remove_dir_all(work.join("scratch"));
    let e = Host::restore(&a_dir, SEED_A, &root, &snap0, cp0.clone()).err();
    p.check("ROLLBACK REFUSED: older checkpoint + matching older snapshot (local epoch)", matches!(e, Some(HostError::CheckpointRolledBack { presented: 0, seen: 1 })), json!(format!("{e:?}")));
    let mut tampered = latest_a.clone(); tampered.snapshot.transitions[2].inputs = vec![Dendrite::Context { key: "ficha".into(), value: json!("otra cosa") }];
    let e = Host::restore(&a_dir, SEED_A, &root, &tampered, cp1.clone()).err();
    p.check("tampered snapshot refused", e == Some(HostError::BadSnapshotSignature), json!(format!("{e:?}")));

    // migration · the latest state moves to machine B
    std::fs::create_dir_all(&b_dir).unwrap();
    write_json(&b_dir.join("incoming-snapshot-3.json"), &latest_a).unwrap();
    let e = Host::restore(&b_dir, SEED_B, &root, &latest_a, cp1.clone()).err();
    p.check("AUTHORITY NOT INHERITED: B refuses A's checkpoint", e == Some(HostError::NotAuthorizedHost), json!(format!("{e:?}")));
    let mut forged = cp1.clone(); forged.checkpoint.host = b_pub.clone();
    let e = Host::restore(&b_dir, SEED_B, &root, &latest_a, forged).err();
    p.check("B refuses a checkpoint edited to name B", e == Some(HostError::BadCheckpointSignature), json!(format!("{e:?}")));
    let cp2 = human_seal(&human(), Checkpoint { epoch: 2, prev: Some(cp1.hash()), host: b_pub.clone(), lease_fuel: 1_000,
        issued_at: "2026-12-23T09:20:00-06:00".into(), nonce: "cp2-move-to-b".into(), ..cp1.checkpoint.clone() });
    write_json(&vault.join("checkpoint-2.json"), &cp2).unwrap();
    let mut b = match Host::restore(&b_dir, SEED_B, &root, &latest_a, cp2.clone()) {
        Ok(h) => h,
        Err(e) => { p.check("B loads the snapshot against the retained checkpoint that names B", false, json!(format!("{e:?}"))); return finish(work, p) }
    };
    let e = b.step(vec![Dendrite::Context { key: "x".into(), value: json!(1) }], "2026-12-23T09:20:30-06:00").err();
    p.check("B loaded but not authorized: no step before freshness", e == Some(HostError::NotAuthorized), json!(format!("{e:?}")));
    let e = b.authorize(cp2.clone(), Some(&f1)).err();
    p.check("a replayed attestation is refused (answers another challenge)", e == Some(HostError::ChallengeMismatch), json!(format!("{e:?}")));
    let ch = b.challenge().unwrap();
    let f2 = human_attest(&human(), &cp2, &b_pub, &ch, "2026-12-23T09:20:45-06:00");
    p.check("B resumes against the retained checkpoint that names B, freshness attested", b.authorize(cp2.clone(), Some(&f2)).is_ok(), json!({"checkpoint": cp2.hash()}));
    p.check("replayed state on B == state the human signed", b.state_hash() == cp2.checkpoint.state_hash, json!(b.state_hash()));
    p.check("intelligence migrated: memory intact on B", b.soma().memory.get("caso") == Some(&json!("Marta")) && b.soma().memory.contains_key("ficha"), json!(b.soma().memory.keys().collect::<Vec<_>>()));
    let r4 = b.step(vec![Dendrite::Context { key: "nota".into(), value: json!("continuado en B") }], "2026-12-23T09:21:00-06:00").unwrap();
    p.check("transition 4 executes on B", b.seq() == 4 && r4.witness.runtime == b_pub, json!({"seq": b.seq(), "witness": r4.witness_hash}));
    let e = b.step(vec![Dendrite::Context { key: "big".into(), value: json!("x".repeat(1_200)) }], "2026-12-23T09:22:00-06:00").err();
    p.check("æ⛽️ lease refuses a step it cannot pay for", matches!(e, Some(HostError::LeaseExhausted { .. })), json!(format!("{e:?}")));
    let e = Host::restore(&work.join("machine-a-again"), SEED_A, &root, &latest_a, cp2.clone()).err();
    p.check("A refuses the latest checkpoint (it names B)", e == Some(HostError::NotAuthorizedHost), json!(format!("{e:?}")));
    p.check("æ🔏 evidence on B verifies (signed, chained)", verify_evidence(b.evidence()).is_ok(), json!({"entries": b.evidence().len(), "head": b.evidence_head()}));
    let a_ev: Vec<SignedReceipt> = std::fs::read_to_string(a_dir.join("evidence.jsonl")).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    p.check("æ🔏 evidence on A verifies and records its refusals", verify_evidence(&a_ev).is_ok() && a_ev.iter().filter(|r| r.receipt.kind == "refused").count() >= 3,
        json!({"entries": a_ev.len(), "refusals": a_ev.iter().filter(|r| r.receipt.kind == "refused").count()}));
    // ADVERSARIAL · a brand-new host (A's key, wiped disk, no local record)
    // is handed an old but correctly signed checkpoint and its matching snapshot.
    let wiped = work.join("machine-a-wiped");
    let mut w = Host::restore(&wiped, SEED_A, &root, &snap0, cp0.clone()).expect("old snapshot and old checkpoint are both authentic");
    p.check("ADV: wiped host has no local record, so the old pair loads as authentic", true, json!({"seq": w.seq(), "epoch": 0}));
    let e = w.authorize(cp0.clone(), None).err();
    p.check("ADV: no execution without freshness from outside the host", e == Some(HostError::FreshnessUnproven), json!(format!("{e:?}")));
    let _ = w.challenge().unwrap();
    let e = w.authorize(cp0.clone(), Some(&f0)).err();
    p.check("ADV: the old attestation for checkpoint 0 is a replay", e == Some(HostError::ChallengeMismatch), json!(format!("{e:?}")));
    let ch = w.challenge().unwrap();
    let fw = human_attest(&human(), &cp2, &a_pub, &ch, "2026-12-23T09:23:00-06:00");
    let e = w.authorize(cp0.clone(), Some(&fw)).err();
    p.check("ADV: the human's device attests epoch 2, so checkpoint 0 is stale", e == Some(HostError::StaleCheckpoint { presented: 0, latest: 2 }), json!(format!("{e:?}")));
    let e = w.step(vec![Dendrite::Context { key: "fork".into(), value: json!(true) }], "2026-12-23T09:23:30-06:00").err();
    p.check("ADV: the wiped host executed nothing", e == Some(HostError::NotAuthorized) && w.seq() == 0, json!(format!("{e:?}")));
    let mut g = Host::genesis(&work.join("machine-a-genesis"), SEED_A, &root, grant(), "2026-12-23T09:00:00-06:00").unwrap();
    let ch = g.challenge().unwrap();
    let fg = human_attest(&human(), &cp2, &a_pub, &ch, "2026-12-23T09:24:00-06:00");
    let e = g.authorize(cp0.clone(), Some(&fg)).err();
    p.check("ADV: re-opening the grant on a new host with checkpoint 0 is stale too", e == Some(HostError::StaleCheckpoint { presented: 0, latest: 2 }), json!(format!("{e:?}")));
    concurrent(work, ON_ACCEPT, &mut p);
    concurrent(work, EVERY_STEP, &mut p);
    let m = b.manifest();
    write_json(&b_dir.join("manifest.json"), &m).unwrap();
    p.check("æ:/// manifest is read-only and names the lineage", m["lineage"].as_array().map(|l| l.len()) == Some(1) && m["capabilities"]["mcp"] == "not wired", json!(m["uri"]));
    finish(work, p)
}

/// A is still running when the human moves authority to B. What A may do next
/// is the guarantee the human chose in the checkpoint A runs under.
fn concurrent(work: &Path, mode: &str, p: &mut Proof) {
    let dir = work.join(format!("concurrent-{mode}"));
    let root = key_hex(&human());
    let (a_pub, b_pub) = (seed_pub(SEED_A), seed_pub(SEED_B));
    let mut dev = HumanDevice::new(human());
    let ctx = |k: &str| vec![Dendrite::Context { key: k.into(), value: json!(k) }];
    let tag = if mode == EVERY_STEP { "EVERY_STEP" } else { "LEASE" };

    let mut a = Host::genesis(&dir.join("a"), SEED_A, &root, grant(), "2026-12-23T10:00:00-06:00").unwrap();
    let d0 = Checkpoint { freshness: mode.into(), ..a.draft(0, None, &a_pub, 600, "2026-12-23T10:00:10-06:00", &format!("{mode}-0")) };
    let c0 = dev.seal(d0, &a_pub).unwrap();
    let ch = a.challenge().unwrap();
    a.authorize(c0.clone(), dev.attest(&a_pub, &ch, "2026-12-23T10:00:20-06:00").as_ref()).unwrap();
    let mut t = 0u32;
    let mut next = |h: &mut Host, dev: &HumanDevice, k: &str, at: &str| -> Result<StepResult, HostError> {
        t += 1;
        if h.mode() == Some(EVERY_STEP) {
            let ch = h.challenge()?;
            let f = dev.attest(&h.key_hex(), &ch, at);
            h.step_attested(ctx(k), at, f.as_ref())
        } else { h.step(ctx(k), at) }
    };
    next(&mut a, &dev, "uno", "2026-12-23T10:01:00-06:00").unwrap();
    next(&mut a, &dev, "dos", "2026-12-23T10:02:00-06:00").unwrap();
    // In flight: under every_step, A asks for freshness just BEFORE the handoff.
    let pre = if mode == EVERY_STEP {
        let ch = a.challenge().unwrap();
        dev.attest(&a_pub, &ch, "2026-12-23T10:02:30-06:00")
    } else { None };
    let handoff: SignedSnapshot = a.snapshot();
    // The human moves authority to B while A keeps running.
    let d1 = Checkpoint { host: b_pub.clone(), lease_fuel: 600, freshness: mode.into(), ..a.draft(1, Some(c0.hash()), &b_pub, 600, "2026-12-23T10:03:00-06:00", &format!("{mode}-1")) };
    let c1 = dev.seal(d1, &a_pub).unwrap();
    let mut b = Host::restore(&dir.join("b"), SEED_B, &root, &handoff, c1.clone()).unwrap();
    let ch = b.challenge().unwrap();
    b.authorize(c1.clone(), dev.attest(&b_pub, &ch, "2026-12-23T10:03:30-06:00").as_ref()).unwrap();
    let rb = next(&mut b, &dev, "b-tres", "2026-12-23T10:04:00-06:00");
    p.check(&format!("{tag}: B runs under the new checkpoint"), rb.is_ok() && b.seq() == 3, json!({"seq": b.seq()}));

    if mode == EVERY_STEP {
        let s0 = a.seq();
        let r = a.step_attested(ctx("en-vuelo"), "2026-12-23T10:04:30-06:00", pre.as_ref());
        p.check("EVERY_STEP (in flight): an attestation obtained just before the handoff still lets exactly one step run",
            r.is_ok() && a.seq() == s0 + 1, json!({"seq": a.seq(), "note": "one previously authorized step may complete after authority moves"}));
        let e = a.step_attested(ctx("otra-vez"), "2026-12-23T10:04:45-06:00", pre.as_ref()).err();
        p.check("EVERY_STEP (in flight): the same attestation cannot be reused for a second step", e == Some(HostError::ChallengeMismatch) && a.seq() == s0 + 1, json!(format!("{e:?}")));
    }
    let before = a.seq();
    let left_at_handoff = a.meter().lease_fuel - a.meter().spent_in_lease;
    let mut fork = 0; let mut last = None;
    for i in 0..20 {
        match next(&mut a, &dev, &format!("a-fork-{i}"), &format!("2026-12-23T10:{:02}:00-06:00", 5 + i)) { Ok(_) => fork += 1, Err(e) => { last = Some(e); break } }
    }
    let spent_after = a.meter().spent_in_lease - (a.meter().lease_fuel - left_at_handoff);
    if mode == EVERY_STEP {
        p.check("EVERY_STEP: A stops at its next step once the device holds B's checkpoint", fork == 0 && matches!(last, Some(HostError::StaleCheckpoint { presented: 0, latest: 1 })), json!(format!("{last:?}")));
        let e = a.step(ctx("again"), "2026-12-23T10:30:00-06:00").err();
        p.check("EVERY_STEP: A dropped its authority; nothing more runs", e == Some(HostError::NotAuthorized) && a.seq() == before && a.mode().is_none(), json!(format!("{e:?}")));
    } else {
        p.check("LEASE: A may keep computing offline after B's checkpoint", fork > 0, json!({"fork_steps": fork}));
        p.check("LEASE: A's fork is bounded by the fuel left in its lease", matches!(last, Some(HostError::LeaseExhausted { .. })) && spent_after <= left_at_handoff,
            json!({"fuel_left_at_handoff": left_at_handoff, "spent_after_handoff": spent_after, "stopped": format!("{last:?}")}));
        let fd = a.draft(2, Some(c1.hash()), &a_pub, 600, "2026-12-23T10:40:00-06:00", "fork");
        let e = dev.seal(fd, &a_pub).err();
        p.check("LEASE: A's fork can never be sealed (the latest checkpoint names B)", matches!(e, Some(HostError::SealRefused(_))), json!(format!("{e:?}")));
        let e = a.authorize(c1.clone(), None).err();
        p.check("LEASE: A cannot take B's checkpoint", e == Some(HostError::NotAuthorizedHost), json!(format!("{e:?}")));
    }
    let bd = b.draft(2, Some(c1.hash()), &b_pub, 600, "2026-12-23T10:41:00-06:00", "b-next");
    p.check(&format!("{tag}: the human's next seal extends B"), dev.seal(bd, &b_pub).is_ok(), json!({"epoch": 2}));
}

fn finish(work: &Path, p: Proof) -> i32 {
    let total = p.checks.len();
    let r = json!({"schema": "ae.host.demo/0.1", "version": HOST_VERSION, "core": VERSION, "keys": "fixed public TEST keys",
        "passed": total - p.failed, "failed": p.failed, "checks": p.checks,
        "principle": "Intelligence can migrate; human authority cannot be inherited."});
    write_json(&work.join("demo-receipt.json"), &r).unwrap();
    println!("\n{} passed, {} failed", total - p.failed, p.failed);
    if p.failed > 0 { 1 } else { 0 }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("demo") => std::process::exit(demo(&PathBuf::from(a.get(2).cloned().unwrap_or("axioma-host-demo".into())))),
        Some("inspect") if a.len() >= 3 => {
            let cp: Option<SignedCheckpoint> = a.get(3).and_then(|p| read_json(Path::new(p)).ok());
            println!("{}", serde_json::to_string_pretty(&inspect(Path::new(&a[2]), cp.as_ref())).unwrap());
        }
        _ => { eprintln!("usage: axioma-host demo [workdir] | axioma-host inspect <dir> [checkpoint.json]"); std::process::exit(2) }
    }
}
