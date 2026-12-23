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
    assert_eq!(r["passed"], 22);
}

#[test]
fn h2_demo_is_deterministic() {
    let a = std::env::temp_dir().join("axioma-host-h2a");
    let b = std::env::temp_dir().join("axioma-host-h2b");
    let (_, ra) = run_demo(a.to_str().unwrap());
    let (_, rb) = run_demo(b.to_str().unwrap());
    assert_eq!(ra["checks"], rb["checks"]);
    let sa = std::fs::read(a.join("machine-b/snapshot-4.json")).unwrap();
    let sb = std::fs::read(b.join("machine-b/snapshot-4.json")).unwrap();
    assert_eq!(sa, sb);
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
