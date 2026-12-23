//! æ🔐 control room store · simulated TEST authenticator, fixed P-256 TEST key.
use axioma_host::passkey::*;
use axioma_host::seal::*;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn key() -> SigningKey { SigningKey::from_bytes(&[9u8; 32].into()).unwrap() }
fn pubhex(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_encoded_point(false).as_bytes()) }
fn cred() -> Credential { Credential { id: "test-cred-1".into(), public_key: pubhex(&key()), label: "TEST · simulated".into() } }
fn dir(n: &str) -> PathBuf { let d = std::env::temp_dir().join(format!("axioma-seal-{n}")); let _ = std::fs::remove_dir_all(&d); d }
fn assert_for(ap: &Approval, count: u32, k: &SigningKey) -> Assertion {
    let cd = format!(r#"{{"type":"webauthn.get","challenge":"{}","origin":"{}","crossOrigin":false}}"#, b64url_encode(&ap.challenge()), ORIGIN);
    let mut ad: Vec<u8> = Sha256::digest(RP_ID.as_bytes()).to_vec(); ad.push(0x05); ad.extend_from_slice(&count.to_be_bytes());
    let mut msg = ad.clone(); msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
    let sig: Signature = k.sign(&msg);
    Assertion { credential_id: "test-cred-1".into(), authenticator_data: b64url_encode(&ad), client_data_json: b64url_encode(cd.as_bytes()), signature: b64url_encode(sig.to_der().as_bytes()) }
}
fn store(n: &str) -> (SealStore, PathBuf) { let d = dir(n); let mut s = SealStore::open(&d).unwrap(); s.enroll_test(cred()).unwrap(); (s, d) }
const T: u64 = 1_800_000_000;

#[test] fn s01_exact_approval_consumed_once() {
    let (mut s, d) = store("s01"); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap();
    assert_eq!(s.state().pending[&ap.nonce].checkpoint, ap.checkpoint);
    assert!(s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 10).is_ok());
    assert!(s.state().pending.is_empty());
    assert_eq!(s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 11).err(), Some(SealError::AlreadyConsumed));
    assert_eq!(std::fs::read_to_string(d.join("seal-receipts.jsonl")).unwrap().lines().count(), 1);
}
#[test] fn s02_consumed_survives_restart() {
    let (mut s, d) = store("s02"); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap(); s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 1).unwrap(); drop(s);
    let mut s = SealStore::open(&d).unwrap();
    assert_eq!(s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 2).err(), Some(SealError::AlreadyConsumed));
}
#[test] fn s03_pending_survives_restart() {
    let (mut s, d) = store("s03"); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap(); drop(s);
    let mut s = SealStore::open(&d).unwrap();
    assert!(s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 5).is_ok());
}
#[test] fn s04_expired_refused_and_removed() {
    let (mut s, _) = store("s04"); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap();
    assert_eq!(s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 300).err(), Some(SealError::Expired));
    assert!(s.state().pending.is_empty());
    assert_eq!(s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 1).err(), Some(SealError::NoPending));
}
#[test] fn s05_other_checkpoint_refused() {
    let (mut s, _) = store("s05"); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap();
    let mut other = cp.clone(); other.lease_fuel = 1;
    assert_eq!(s.approve(&other, &ap, &assert_for(&ap, 0, &key()), T + 1).err(), Some(SealError::PendingMismatch("checkpoint")));
    assert!(s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 2).is_ok(), "a refused attempt does not consume the pending approval");
}
#[test] fn s06_approval_not_issued_refused() {
    let (mut s, _) = store("s06"); let cp = test_checkpoint(T);
    let forged = Approval::for_checkpoint(&cp, &"ab".repeat(32));
    assert_eq!(s.approve(&cp, &forged, &assert_for(&forged, 0, &key()), T).err(), Some(SealError::NoPending));
}
#[test] fn s07_edited_approval_refused() {
    let (mut s, _) = store("s07"); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap(); let mut e = ap.clone(); e.action = "execute_tool".into();
    assert_eq!(s.approve(&cp, &e, &assert_for(&e, 0, &key()), T + 1).err(), Some(SealError::PendingMismatch("approval")));
}
#[test] fn s08_only_test_credentials_enroll() {
    let mut s = SealStore::open(&dir("s08")).unwrap();
    assert_eq!(s.enroll_test(Credential { label: "iPhone".into(), ..cred() }).err(), Some(SealError::NotTestCredential));
}
#[test] fn s09_counter_persists_across_restart() {
    let (mut s, d) = store("s09"); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap(); s.approve(&cp, &ap, &assert_for(&ap, 7, &key()), T + 1).unwrap(); drop(s);
    let mut s = SealStore::open(&d).unwrap(); let ap = s.begin(&cp, T + 2, 300).unwrap();
    assert!(matches!(s.approve(&cp, &ap, &assert_for(&ap, 7, &key()), T + 3), Err(SealError::Passkey(PasskeyError::CounterWentBackwards { seen: 7, got: 7 }))));
}
#[test] fn s10_unknown_credential_refused() {
    let mut s = SealStore::open(&dir("s10")).unwrap(); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap();
    assert_eq!(s.approve(&cp, &ap, &assert_for(&ap, 0, &key()), T + 1).err(), Some(SealError::UnknownCredential));
}
#[test] fn s11_harmless_test_checkpoint_grants_nothing() {
    let cp = test_checkpoint(T);
    assert_eq!(cp.lease_fuel, 0); assert_eq!(cp.host, "00".repeat(32)); assert_eq!(cp.root, "TEST");
}
#[test] fn s12_http_surface_has_no_execution_endpoints() {
    let (mut s, _) = store("s12");
    for p in ["/execute", "/step", "/authorize", "/seal-root"] { assert_eq!(handle(&mut s, "POST", p, "{}", T).0, 404); }
    let (c, _, b) = handle(&mut s, "POST", "/begin-test", "", T); assert_eq!(c, 200);
    let v: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert_eq!(v["publicKey"]["rpId"], "seal.cli.llc"); assert_eq!(v["publicKey"]["userVerification"], "required");
    let ap: Approval = serde_json::from_value(v["approval"].clone()).unwrap();
    let body = serde_json::json!({"checkpoint": v["checkpoint"], "approval": ap, "assertion": assert_for(&ap, 0, &key())}).to_string();
    assert_eq!(handle(&mut s, "POST", "/approve", &body, T + 1).0, 200);
    assert_eq!(handle(&mut s, "POST", "/approve", &body, T + 2).0, 403);
}
/// A registration ceremony built the way a browser builds it (attestation "none").
fn registration(challenge: &[u8], k: &SigningKey, origin: &str, rp: &str) -> Registration {
    let p = k.verifying_key().to_encoded_point(false); let (x, y) = (p.x().unwrap().to_vec(), p.y().unwrap().to_vec());
    let mut cose = vec![0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]; cose.extend(&x); cose.extend([0x22, 0x58, 0x20]); cose.extend(&y);
    let id = b"cred-xyz-0123456789".to_vec();
    let mut ad: Vec<u8> = Sha256::digest(rp.as_bytes()).to_vec(); ad.push(0x45); ad.extend([0, 0, 0, 0]); ad.extend([0u8; 16]);
    ad.extend((id.len() as u16).to_be_bytes()); ad.extend(&id); ad.extend(&cose);
    let mut ao = vec![0xa3, 0x63]; ao.extend(b"fmt"); ao.extend([0x64]); ao.extend(b"none"); ao.extend([0x67]); ao.extend(b"attStmt"); ao.push(0xa0);
    ao.push(0x68); ao.extend(b"authData"); ao.extend([0x59]); ao.extend((ad.len() as u16).to_be_bytes()); ao.extend(&ad);
    let cd = format!(r#"{{"type":"webauthn.create","challenge":"{}","origin":"{}","crossOrigin":false}}"#, b64url_encode(challenge), origin);
    Registration { credential_id: b64url_encode(&id), client_data_json: b64url_encode(cd.as_bytes()), attestation_object: b64url_encode(&ao) }
}
#[test] fn s13_test_enrollment_then_approval() {
    let mut s = SealStore::open(&dir("s13")).unwrap(); let k = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
    let ch = s.enroll_begin(T, 300).unwrap();
    let c = s.enroll_finish(&registration(&ch, &k, ORIGIN, RP_ID), &ch, "TEST · sim", T + 1).unwrap();
    assert_eq!(c.public_key, pubhex(&k));
    assert_eq!(s.enroll_finish(&registration(&ch, &k, ORIGIN, RP_ID), &ch, "TEST · sim", T + 2).err(), Some(SealError::NoPending), "challenge single use");
    let cp = test_checkpoint(T); let ap = s.begin(&cp, T, 300).unwrap();
    let mut a = assert_for(&ap, 0, &k); a.credential_id = c.id.clone();
    assert!(s.approve(&cp, &ap, &a, T + 3).is_ok());
}
#[test] fn s14_enrollment_bound_to_origin_rp_and_test_label() {
    let mut s = SealStore::open(&dir("s14")).unwrap(); let k = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
    let ch = s.enroll_begin(T, 300).unwrap();
    assert!(matches!(s.enroll_finish(&registration(&ch, &k, "https://cli.llc", RP_ID), &ch, "TEST", T + 1), Err(SealError::Passkey(PasskeyError::WrongOrigin(_)))));
    let ch = s.enroll_begin(T, 300).unwrap();
    assert_eq!(s.enroll_finish(&registration(&ch, &k, ORIGIN, "cli.llc"), &ch, "TEST", T + 1).err(), Some(SealError::Passkey(PasskeyError::WrongRpId)));
    let ch = s.enroll_begin(T, 300).unwrap();
    assert_eq!(s.enroll_finish(&registration(&ch, &k, ORIGIN, RP_ID), &ch, "my real iPhone", T + 1).err(), Some(SealError::NotTestCredential));
    assert!(s.state().credentials.is_empty());
}

#[test] fn s15_begin_refuses_anything_but_harmless_test() {
    let (mut s, _) = store("s15"); let base = test_checkpoint(T);
    let mut fuel = base.clone(); fuel.lease_fuel = 1;
    let mut host = base.clone(); host.host = "ab".repeat(32);
    let mut root = base.clone(); root.root = "HUMAN://ROOT".into();
    let mut prev = base.clone(); prev.prev = Some("00".repeat(32));
    for cp in [&fuel, &host, &root, &prev] {
        assert_eq!(s.begin(cp, T, 300).err(), Some(SealError::NotTestCheckpoint));
        assert_eq!(handle(&mut s, "POST", "/begin", &serde_json::to_string(cp).unwrap(), T).0, 403);
    }
    assert!(s.state().pending.is_empty());
    assert_eq!(handle(&mut s, "POST", "/begin", &serde_json::to_string(&base).unwrap(), T).0, 200);
}
#[test] fn s16_two_simultaneous_submissions_store() {
    use std::sync::{Arc, Barrier, Mutex};
    for round in 0..50 {
        let (mut s, _) = store(&format!("s16-{round}")); let cp = test_checkpoint(T);
        let ap = s.begin(&cp, T, 300).unwrap(); let a = assert_for(&ap, 0, &key());
        let s = Arc::new(Mutex::new(s)); let b = Arc::new(Barrier::new(2));
        let hs: Vec<_> = (0..2).map(|_| { let (s, b, cp, ap, a) = (s.clone(), b.clone(), cp.clone(), ap.clone(), a.clone());
            std::thread::spawn(move || { b.wait(); s.lock().unwrap().approve(&cp, &ap, &a, T + 1).is_ok() }) }).collect();
        let ok: usize = hs.into_iter().map(|h| h.join().unwrap() as usize).sum();
        assert_eq!(ok, 1, "round {round}: exactly one of two simultaneous approvals wins");
        assert_eq!(s.lock().unwrap().state().consumed.len(), 1);
    }
}
#[test] fn s17_two_simultaneous_http_submissions() {
    use std::io::{Read, Write}; use std::sync::{Arc, Barrier, Mutex};
    let (mut s, d) = store("s17"); let cp = test_checkpoint(T);
    let ap = s.begin(&cp, T, 300).unwrap();
    // The server stamps its own clock; give this pending approval a far expiry by beginning "now".
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let ap = { let _ = ap; s.begin(&test_checkpoint(now), now, 300).unwrap() };
    let cp = test_checkpoint(now);
    let body = serde_json::json!({"checkpoint": cp, "approval": ap, "assertion": assert_for(&ap, 0, &key())}).to_string();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let addr = l.local_addr().unwrap();
    let store = Arc::new(Mutex::new(s)); { let st = store.clone(); std::thread::spawn(move || serve(l, st)); }
    let b = Arc::new(Barrier::new(2));
    let hs: Vec<_> = (0..2).map(|_| { let (b, body) = (b.clone(), body.clone()); std::thread::spawn(move || {
        let mut c = std::net::TcpStream::connect(addr).unwrap(); b.wait();
        write!(c, "POST /approve HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).unwrap();
        let mut out = String::new(); c.read_to_string(&mut out).unwrap(); out[9..12].to_string() }) }).collect();
    let mut codes: Vec<String> = hs.into_iter().map(|h| h.join().unwrap()).collect(); codes.sort();
    assert_eq!(codes, vec!["200".to_string(), "403".to_string()]);
    assert_eq!(std::fs::read_to_string(d.join("seal-receipts.jsonl")).unwrap().lines().count(), 1);
}
#[test] fn s18_second_process_on_same_state_refused() {
    let (_s, d) = store("s18");
    assert_eq!(SealStore::open(&d).err(), Some(SealError::Locked));
}
