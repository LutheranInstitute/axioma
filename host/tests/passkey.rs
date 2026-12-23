//! æ🔐 passkey approval · simulated authenticator with a fixed TEST P-256 key.
//! No real enrollment: these vectors exercise the verifier only.
use axioma_host::passkey::*;
use axioma_host::*;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use sha2::{Digest, Sha256};

fn test_key(b: u8) -> SigningKey { SigningKey::from_bytes(&[b; 32].into()).unwrap() }
fn cred(k: &SigningKey) -> Credential {
    Credential { id: "test-cred-1".into(), public_key: hex::encode(k.verifying_key().to_encoded_point(false).as_bytes()), label: "TEST · simulated".into() }
}
fn cp(lease: u64) -> Checkpoint {
    Checkpoint { schema: "ae.checkpoint/0.2".into(), root: "aa".repeat(32), epoch: 2, prev: Some("bb".repeat(32)), host: "cc".repeat(32),
        anchor: "dd".repeat(32), seq: 4, state_hash: "ee".repeat(32), chain_head: None, evidence_head: None, lease_fuel: lease,
        freshness: "every_step".into(), issued_at: "2026-12-23T15:30:00-06:00".into(), nonce: "p".into() }
}
struct Auth { key: SigningKey, origin: String, rp: String, typ: String, flags: u8, count: u32, cross: bool }
impl Auth {
    fn new(key: SigningKey) -> Self { Auth { key, origin: ORIGIN.into(), rp: RP_ID.into(), typ: "webauthn.get".into(), flags: 0x05, count: 0, cross: false } }
    fn get(&self, challenge: &[u8]) -> Assertion {
        let cd = format!(r#"{{"type":"{}","challenge":"{}","origin":"{}","crossOrigin":{}}}"#, self.typ, b64url_encode(challenge), self.origin, self.cross);
        let mut ad: Vec<u8> = Sha256::digest(self.rp.as_bytes()).to_vec();
        ad.push(self.flags); ad.extend_from_slice(&self.count.to_be_bytes());
        let mut msg = ad.clone(); msg.extend_from_slice(&Sha256::digest(cd.as_bytes()));
        let sig: Signature = self.key.sign(&msg);
        Assertion { credential_id: "test-cred-1".into(), authenticator_data: b64url_encode(&ad), client_data_json: b64url_encode(cd.as_bytes()), signature: b64url_encode(sig.to_der().as_bytes()) }
    }
}
fn setup() -> (PasskeyVerifier, Approval, Checkpoint) {
    let mut v = PasskeyVerifier::new(cred(&test_key(9)));
    let c = cp(600); let n = v.nonce();
    (v, Approval::for_checkpoint(&c, &n), c)
}

#[test] fn p01_exact_checkpoint_approved() {
    let (mut v, ap, c) = setup();
    let r = v.verify(&c, &ap, &Auth::new(test_key(9)).get(&ap.challenge())).unwrap();
    assert_eq!(r.checkpoint, ap.checkpoint); assert_eq!(r.rp_id, "seal.cli.llc"); assert!(r.user_verified);
}
#[test] fn p02_github_pages_origin_refused() {
    let (mut v, ap, c) = setup(); let mut a = Auth::new(test_key(9)); a.origin = "https://lutheraninstitute.github.io".into();
    assert_eq!(v.verify(&c, &ap, &a.get(&ap.challenge())).err(), Some(PasskeyError::WrongOrigin("https://lutheraninstitute.github.io".into())));
}
#[test] fn p03_parent_domain_origin_refused() {
    let (mut v, ap, c) = setup(); let mut a = Auth::new(test_key(9)); a.origin = "https://cli.llc".into();
    assert!(matches!(v.verify(&c, &ap, &a.get(&ap.challenge())), Err(PasskeyError::WrongOrigin(_))));
}
#[test] fn p04_broad_rp_id_refused() {
    let (mut v, ap, c) = setup(); let mut a = Auth::new(test_key(9)); a.rp = "cli.llc".into();
    assert_eq!(v.verify(&c, &ap, &a.get(&ap.challenge())).err(), Some(PasskeyError::WrongRpId));
}
#[test] fn p05_other_checkpoint_refused() {
    let (mut v, ap, _) = setup();
    assert_eq!(v.verify(&cp(601), &ap, &Auth::new(test_key(9)).get(&ap.challenge())).err(), Some(PasskeyError::ApprovalMismatch("checkpoint")));
}
#[test] fn p06_other_action_refused() {
    let (mut v, mut ap, c) = setup(); ap.action = "execute_tool".into();
    assert_eq!(v.verify(&c, &ap, &Auth::new(test_key(9)).get(&ap.challenge())).err(), Some(PasskeyError::ApprovalMismatch("action")));
}
#[test] fn p07_nonce_single_use() {
    let (mut v, ap, c) = setup(); let a = Auth::new(test_key(9)).get(&ap.challenge());
    assert!(v.verify(&c, &ap, &a).is_ok());
    assert_eq!(v.verify(&c, &ap, &a).err(), Some(PasskeyError::NonceNotIssued));
}
#[test] fn p08_user_verification_required() {
    let (mut v, ap, c) = setup(); let mut a = Auth::new(test_key(9)); a.flags = 0x01;
    assert_eq!(v.verify(&c, &ap, &a.get(&ap.challenge())).err(), Some(PasskeyError::UserNotVerified));
}
#[test] fn p09_cross_origin_refused() {
    let (mut v, ap, c) = setup(); let mut a = Auth::new(test_key(9)); a.cross = true;
    assert_eq!(v.verify(&c, &ap, &a.get(&ap.challenge())).err(), Some(PasskeyError::CrossOrigin));
}
#[test] fn p10_assertion_for_another_approval_refused() {
    let (mut v, ap, c) = setup(); let other = Approval { nonce: "00".repeat(32), ..ap.clone() };
    assert_eq!(v.verify(&c, &ap, &Auth::new(test_key(9)).get(&other.challenge())).err(), Some(PasskeyError::ChallengeMismatch));
}
#[test] fn p11_other_key_refused() {
    let (mut v, ap, c) = setup();
    assert_eq!(v.verify(&c, &ap, &Auth::new(test_key(10)).get(&ap.challenge())).err(), Some(PasskeyError::BadSignature));
}
#[test] fn p12_tampered_client_data_refused() {
    let (mut v, ap, c) = setup(); let mut a = Auth::new(test_key(9)).get(&ap.challenge());
    let cd = String::from_utf8(b64url_decode(&a.client_data_json).unwrap()).unwrap().replace("\"crossOrigin\":false", "\"crossOrigin\":false ");
    a.client_data_json = b64url_encode(cd.as_bytes());
    assert_eq!(v.verify(&c, &ap, &a).err(), Some(PasskeyError::BadSignature));
}
#[test] fn p13_registration_ceremony_refused() {
    let (mut v, ap, c) = setup(); let mut a = Auth::new(test_key(9)); a.typ = "webauthn.create".into();
    assert_eq!(v.verify(&c, &ap, &a.get(&ap.challenge())).err(), Some(PasskeyError::WrongType));
}
#[test] fn p14_counter_never_goes_backwards() {
    let mut v = PasskeyVerifier::new(cred(&test_key(9))); let c = cp(600);
    let mut a = Auth::new(test_key(9)); a.count = 5;
    let n = v.nonce(); let ap = Approval::for_checkpoint(&c, &n); assert!(v.verify(&c, &ap, &a.get(&ap.challenge())).is_ok());
    a.count = 5; let n = v.nonce(); let ap = Approval::for_checkpoint(&c, &n);
    assert_eq!(v.verify(&c, &ap, &a.get(&ap.challenge())).err(), Some(PasskeyError::CounterWentBackwards { seen: 5, got: 5 }));
}
#[test] fn p15_base64url_roundtrip() {
    for n in 0..40u8 { let b: Vec<u8> = (0..n).collect(); assert_eq!(b64url_decode(&b64url_encode(&b)).unwrap(), b); }
}
