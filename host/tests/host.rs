use axioma_host::*;
use std::process::Command;

fn run_demo(dir: &str) -> (i32, serde_json::Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_axioma-host")).args(["demo", dir]).output().unwrap();
    let r: serde_json::Value = serde_json::from_slice(&std::fs::read(format!("{dir}/demo-receipt.json")).unwrap()).unwrap();
    (out.status.code().unwrap_or(-1), r)
}

#[test]
fn h1_demo_passes_every_check() {
    let dir = std::env::temp_dir().join("axioma-host-h1");
    let (code, r) = run_demo(dir.to_str().unwrap());
    assert_eq!(code, 0, "{r:#}");
    assert_eq!(r["failed"], 0);
    assert_eq!(r["passed"], 41);
}

#[test]
fn h2_demo_is_deterministic_except_challenges() {
    // Challenges are random by design; every verdict and every state is not.
    let a = std::env::temp_dir().join("axioma-host-h2a");
    let b = std::env::temp_dir().join("axioma-host-h2b");
    let (_, ra) = run_demo(a.to_str().unwrap());
    let (_, rb) = run_demo(b.to_str().unwrap());
    let verdicts = |r: &serde_json::Value| r["checks"].as_array().unwrap().iter().map(|c| (c["check"].clone(), c["ok"].clone())).collect::<Vec<_>>();
    assert_eq!(verdicts(&ra), verdicts(&rb));
    let sa: SignedSnapshot = read_json(&a.join("machine-b/snapshot-4.json")).unwrap();
    let sb: SignedSnapshot = read_json(&b.join("machine-b/snapshot-4.json")).unwrap();
    assert_eq!(sa.snapshot.state_hash, sb.snapshot.state_hash);
    assert_eq!(sa.snapshot.chain_head, sb.snapshot.chain_head);
}

#[test]
fn h3_edited_evidence_fails_verification() {
    let dir = std::env::temp_dir().join("axioma-host-h3");
    run_demo(dir.to_str().unwrap());
    let path = dir.join("machine-a/evidence.jsonl");
    let mut log: Vec<SignedReceipt> = std::fs::read_to_string(&path).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert!(verify_evidence(&log).is_ok());
    // delete one refusal: the chain breaks
    let i = log.iter().position(|r| r.receipt.kind == "refused").unwrap();
    log.remove(i);
    assert!(verify_evidence(&log).is_err());
}

#[test]
fn h4_inspect_is_read_only() {
    let dir = std::env::temp_dir().join("axioma-host-h4");
    run_demo(dir.to_str().unwrap());
    let before = std::fs::read(dir.join("machine-b/evidence.jsonl")).unwrap();
    let v = inspect(&dir.join("machine-b"), None);
    assert_eq!(v["evidence"]["ok"], true);
    assert_eq!(v["latest"]["signature_ok"], true);
    assert_eq!(std::fs::read(dir.join("machine-b/evidence.jsonl")).unwrap(), before);
}

/// The trust boundary (reproduced as a failure on host-0.3.0, where the wiped
/// host executed): a brand-new host with an old, correctly signed checkpoint
/// and its matching snapshot must not execute without freshness established
/// outside the host.
#[test]
fn h5_brand_new_host_with_old_checkpoint_does_not_execute() {
    use axioma_core::*;
    let d = std::env::temp_dir().join("axioma-host-h5");
    let (code, _) = run_demo(d.to_str().unwrap());
    assert_eq!(code, 0);
    let cp0: SignedCheckpoint = read_json(&d.join("human/checkpoint-0.json")).unwrap();
    let a1: SignedSnapshot = read_json(&d.join("machine-a/snapshot-1.json")).unwrap();
    let seed_a = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
    let wiped = d.join("brand-new");
    let mut h = Host::genesis(&wiped, seed_a, &cp0.checkpoint.root, a1.snapshot.grant.clone(), &a1.snapshot.opened_at).unwrap();
    assert_eq!(h.authorize(cp0.clone(), None), Err(HostError::FreshnessUnproven));
    let e = h.step(vec![Dendrite::Context { key: "fork".into(), value: serde_json::json!(true) }], "2026-12-23T09:40:00-06:00").err();
    assert_eq!(e, Some(HostError::NotAuthorized));
    assert_eq!(h.seq(), 0);
}
