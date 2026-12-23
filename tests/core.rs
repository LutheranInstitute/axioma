use axioma_core::*;
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const T0: &str = "2026-12-23T00:30:00-06:00";
const T1: &str = "2026-12-23T00:31:00-06:00";
const SEED: &str = "0505050505050505050505050505050505050505050505050505050505050505";

fn human() -> SigningKey { SigningKey::from_bytes(&[7u8; 32]) }
fn registro() -> SigningKey { SigningKey::from_bytes(&[11u8; 32]) }
fn banco() -> SigningKey { SigningKey::from_bytes(&[12u8; 32]) }
fn hx(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }
fn root_hex() -> String { hx(&human()) }
fn rt() -> Runtime { Runtime::new(&root_hex(), SEED).unwrap() }
fn runtime_pub() -> String { rt().runtime_hex() }

fn grant(cell: &str, tools: &[(&str, &SigningKey)], fuel: u64, nonce: &str) -> SignedGrant {
    let g = Grant {
        schema: GRANT_SCHEMA.into(),
        cell: cell.into(),
        specialty: "separar lo que sé".into(),
        allow_tools: tools.iter().map(|(t, k)| (t.to_string(), hx(k))).collect::<BTreeMap<_, _>>(),
        fuel,
        issued_at: "2026-12-23T00:00:00-06:00".into(),
        not_after: "2026-12-24T00:00:00-06:00".into(),
        nonce: nonce.into(),
    };
    let sig = human().sign(canonical(&g).as_bytes());
    SignedGrant { grant: g, signature: hex::encode(sig.to_bytes()) }
}

fn std_tools() -> Vec<(&'static str, SigningKey)> { vec![("registro.consultar", registro()), ("banco.consultar", banco())] }
fn open(fuel: u64, nonce: &str) -> Cell {
    let t = std_tools();
    let refs: Vec<(&str, &SigningKey)> = t.iter().map(|(a, b)| (*a, b)).collect();
    rt().open(&grant("ae:sabe", &refs, fuel, nonce), T0).unwrap()
}

fn inputs() -> Vec<Dendrite> {
    vec![
        Dendrite::Context { key: "caso".into(), value: json!("Marta") },
        Dendrite::ProposeTool { tool: "registro.consultar".into(), args: json!({"finca": 1}) },
        Dendrite::ProposeTool { tool: "banco.pagar".into(), args: json!({"monto": 5000}) },
    ]
}

fn kinds(r: &StepResult) -> Vec<String> {
    r.axon.iter().map(|x| serde_json::to_value(x).unwrap()["kind"].as_str().unwrap().to_string()).collect()
}
fn call_ids(r: &StepResult) -> Vec<String> {
    r.axon.iter().filter_map(|a| if let Axon::Authorized { call_id, .. } = a { Some(call_id.clone()) } else { None }).collect()
}
fn result(k: &SigningKey, call_id: &str, value: Value) -> Dendrite {
    let signature = hex::encode(k.sign(result_message(call_id, &value).as_bytes()).to_bytes());
    Dendrite::ToolResult { call_id: call_id.into(), value, signature }
}

#[test]
fn deterministic_core_including_signatures() {
    let run = || { let mut c = open(50_000, "d1"); let r = c.step(&inputs(), T1).unwrap(); (canonical(&r), r.witness_hash, r.signature) };
    assert_eq!(run(), run());
}

#[test]
fn canonical_sorts_keys() {
    let a: Value = serde_json::from_str(r#"{"b":1,"a":{"d":2,"c":3}}"#).unwrap();
    assert_eq!(canonical(&a), r#"{"a":{"c":3,"d":2},"b":1}"#);
}

#[test]
fn forged_grant_rejected() {
    let mut r = rt();
    let mut sg = grant("ae:sabe", &[], 100, "g1");
    sg.grant.fuel = 1_000_000_000;
    assert_eq!(r.open(&sg, T0).unwrap_err(), Error::BadSignature);
    let mut sg2 = grant("ae:sabe", &[], 100, "g2");
    sg2.signature = hex::encode(banco().sign(canonical(&sg2.grant).as_bytes()).to_bytes());
    assert_eq!(r.open(&sg2, T0).unwrap_err(), Error::BadSignature);
}

#[test]
fn default_deny_and_observed_once() {
    let mut c = open(50_000, "o1");
    let r = c.step(&inputs(), T1).unwrap();
    assert_eq!(kinds(&r), ["proposed", "authorized", "proposed", "request_human"]);
    let id = &call_ids(&r)[0];
    assert_eq!(kinds(&c.step(&[result(&registro(), id, json!({"dueño": "otro"}))], T1).unwrap()), ["observed"]);
    assert_eq!(kinds(&c.step(&[result(&registro(), id, json!(1))], T1).unwrap()), ["rejected"]);
}

// ---- 0.1.1 audit findings (kept) ----

#[test]
fn f1_empty_step_costs_fuel() {
    let mut c = open(12, "f1");
    assert_eq!(c.step(&[], T1).unwrap().witness.fuel_used, FUEL_PER_STEP);
}

#[test]
fn f2_invented_call_id_rejected() {
    let mut c = open(50_000, "f2");
    assert_eq!(kinds(&c.step(&[result(&registro(), "invented", json!({"pagado": true}))], T1).unwrap()), ["rejected"]);
}

#[test]
fn f3_state_is_runtime_owned() {
    let mut c = open(50_000, "f3");
    c.step(&[Dendrite::Context { key: "k".into(), value: json!(1) }], T1).unwrap();
    let r = c.step(&[], T1).unwrap();
    assert_eq!((r.witness.soma_seq, r.witness.n), (1, 1));
}

#[test]
fn f4b_grant_window_enforced() {
    let mut r = rt();
    let sg = grant("ae:sabe", &[], 100, "w");
    assert_eq!(r.open(&sg, "2026-12-25T00:00:00-06:00").unwrap_err(), Error::GrantExpired);
    assert_eq!(r.open(&sg, "2026-12-22T00:00:00-06:00").unwrap_err(), Error::GrantNotYetValid);
}

#[test]
fn f5_wrong_root_rejects_human_grants() {
    let mut r = Runtime::new(&hx(&banco()), SEED).unwrap();
    assert_eq!(r.open(&grant("ae:sabe", &[], 100, "f5"), T0).unwrap_err(), Error::BadSignature);
}

#[test]
fn f7_time_validated_and_monotonic() {
    let mut c = open(50_000, "f7");
    for bad in ["ayer", "2026-12-23 00:31:00", "2026-13-01T00:00:00Z", "2026-02-30T00:00:00Z", "2026-12-23T00:31:00", "2026-12-23T24:00:00Z"] {
        assert_eq!(c.step(&[], bad).unwrap_err(), Error::BadTime, "{bad}");
    }
    c.step(&[], T1).unwrap();
    assert_eq!(c.step(&[], "2026-12-23T00:30:59-06:00").unwrap_err(), Error::TimeWentBack);
    c.step(&[], "2026-12-23T06:31:00Z").unwrap();
}

#[test]
fn time_parser_matches_epoch() {
    assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_time("2024-02-29T00:00:00.123+00:00"), Some(1_709_164_800));
}

#[test]
fn bounded_loft_shares_budget() {
    let mut c = open(2_500, "l1");
    c.loft().unwrap(); c.loft().unwrap();
    assert_eq!(c.loft().unwrap_err(), Error::FuelExhausted);
    let mut big = open(MAX_SAFE_INT, "l2");
    for _ in 0..MAX_LOFT_DEPTH { big.loft().unwrap(); }
    assert_eq!(big.loft().unwrap_err(), Error::LoftTooDeep);
}

// ---- 0.1.2 acceptance criteria ----

#[test]
fn ac1_terminal_halt_cannot_resume() {
    let mut c = open(20, "h1");
    let s = c.soma().clone();
    let r = c.step(&inputs(), T1).unwrap();
    assert_eq!((kinds(&r), r.soma.clone()), (vec!["halt".to_string()], s));
    assert!(c.halted());
    assert_eq!(c.step(&[], T1).unwrap_err(), Error::Halted);
    assert_eq!(c.loft().unwrap_err(), Error::Halted);
}

#[test]
fn ac2_signed_witness_any_field_change_fails() {
    let mut c = open(50_000, "s1");
    let mut chain = vec![];
    for i in 0..3 { chain.push(c.step(&[Dendrite::Context { key: format!("k{i}"), value: json!(i) }], T1).unwrap().signed()); }
    let rk = runtime_pub();
    assert_eq!(verify_chain(&chain, c.anchor(), &rk), Ok(()));
    let fields = ["schema","cell","n","soma_seq","at","prev","anchor","soma_before","inputs","soma_after","outputs","fuel_used","fuel_remaining","runtime"];
    for f in fields {
        let mut bad = chain.clone();
        let mut w = serde_json::to_value(&bad[2].witness).unwrap();
        w[f] = match &w[f] { Value::Number(n) => json!(n.as_u64().unwrap() + 1), Value::String(s) => json!(format!("{s}x")), _ => json!("x") };
        bad[2].witness = serde_json::from_value(w).unwrap();
        let want = if f == "schema" { ChainError::BadSchema(2) } else { ChainError::BadSignature(2) };
        assert_eq!(verify_chain(&bad, c.anchor(), &rk), Err(want), "field {f}");
    }
    // a different runtime key cannot vouch for the chain
    let other = Runtime::new(&root_hex(), &"06".repeat(32)).unwrap().runtime_hex();
    assert_eq!(verify_chain(&chain, c.anchor(), &other), Err(ChainError::BadSignature(0)));
}

#[test]
fn ac2b_nothing_may_follow_a_halt_in_a_chain() {
    let mut c = open(40, "s2");
    let a = c.step(&[], T1).unwrap().signed();
    let h = c.step(&inputs(), T1).unwrap().signed();
    assert!(c.halted());
    assert_eq!(verify_chain(&[a, h], c.anchor(), &runtime_pub()), Ok(()));
}

#[test]
fn ac3_result_signed_by_another_executor_rejected() {
    let mut c = open(50_000, "e1");
    let id = call_ids(&c.step(&inputs(), T1).unwrap())[0].clone();
    // registro.consultar's executor is `registro`; banco signs instead
    assert_eq!(kinds(&c.step(&[result(&banco(), &id, json!({"dueño": "Marta"}))], T1).unwrap()), ["rejected"]);
    assert_eq!(kinds(&c.step(&[result(&SigningKey::from_bytes(&[99u8; 32]), &id, json!(1))], T1).unwrap()), ["rejected"]);
    assert!(c.soma().pending.contains_key(&id)); // still waiting for the real executor
}

#[test]
fn ac4_valid_signature_cannot_be_moved_to_another_result() {
    let mut c = open(50_000, "e2");
    let r = c.step(&[
        Dendrite::ProposeTool { tool: "registro.consultar".into(), args: json!({"finca": 1}) },
        Dendrite::ProposeTool { tool: "registro.consultar".into(), args: json!({"finca": 2}) },
    ], T1).unwrap();
    let ids = call_ids(&r);
    let good = result(&registro(), &ids[0], json!({"dueño": "Marta"}));
    // same signature, other call_id
    let Dendrite::ToolResult { signature, value, .. } = good.clone() else { panic!() };
    let moved = Dendrite::ToolResult { call_id: ids[1].clone(), value: value.clone(), signature: signature.clone() };
    assert_eq!(kinds(&c.step(&[moved], T1).unwrap()), ["rejected"]);
    // same signature, other value
    let altered = Dendrite::ToolResult { call_id: ids[0].clone(), value: json!({"dueño": "don Ernesto"}), signature };
    assert_eq!(kinds(&c.step(&[altered], T1).unwrap()), ["rejected"]);
    assert_eq!(kinds(&c.step(&[good], T1).unwrap()), ["observed"]);
}

#[test]
fn ac5_restart_cannot_restore_consumed_grant() {
    let sg = grant("ae:sabe", &[], 100, "r1");
    let mut r1 = rt();
    r1.open(&sg, T0).unwrap();
    let ledger = r1.ledger();
    assert_eq!(ledger.ledger.counter, 1);
    let mut r2 = Runtime::with_ledger(&root_hex(), SEED, &ledger).unwrap();
    assert_eq!(r2.open(&sg, T0).unwrap_err(), Error::GrantAlreadyOpened);
    // a host that edits the ledger to forget the grant is caught
    let mut forged = ledger.clone();
    forged.ledger.spent.clear();
    assert_eq!(Runtime::with_ledger(&root_hex(), SEED, &forged).err(), Some(Error::BadLedger));
    // a ledger signed by another runtime key is refused
    let other = Runtime::new(&root_hex(), &"06".repeat(32)).unwrap().ledger();
    assert_eq!(Runtime::with_ledger(&root_hex(), SEED, &other).err(), Some(Error::BadLedger));
}

#[test]
fn ac6_key_material_never_leaves_the_runtime() {
    // Nothing the runtime returns contains the seed or the expanded secret.
    let mut r = rt();
    let t = std_tools();
    let refs: Vec<(&str, &SigningKey)> = t.iter().map(|(a, b)| (*a, b)).collect();
    let mut c = r.open(&grant("ae:sabe", &refs, 50_000, "k1"), T0).unwrap();
    let out = format!("{}{}{}{:?}", canonical(&c.step(&inputs(), T1).unwrap()), canonical(&r.ledger()), r.runtime_hex(), c.soma());
    assert!(!out.contains(SEED));
    assert!(!out.to_lowercase().contains(&SEED[..16]));
}

#[test]
fn print_golden_vector() {
    let t = std_tools();
    let refs: Vec<(&str, &SigningKey)> = t.iter().map(|(a, b)| (*a, b)).collect();
    let sg = grant("ae:sabe", &refs, 50_000, "golden");
    let mut r = rt();
    let mut c = r.open(&sg, T0).unwrap();
    let res = c.step(&inputs(), T1).unwrap();
    let id = call_ids(&res)[0].clone();
    let v = json!({
        "root": root_hex(), "runtime_seed": SEED, "runtime": r.runtime_hex(), "grant": sg, "now": T0,
        "inputs": inputs(), "at": T1, "witness_hash": res.witness_hash, "signature": res.signature, "anchor": c.anchor(),
        "call_id": id,
        "good_result": result(&registro(), &id, json!({"dueño": "otro"})),
        "wrong_executor_result": result(&banco(), &id, json!({"dueño": "otro"})),
    });
    std::fs::write("golden.json", serde_json::to_string_pretty(&v).unwrap()).unwrap();
}
