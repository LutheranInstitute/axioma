//! æ🔐 passkey approval (0.3.3 · research, TEST credential only).
//!
//! A WebAuthn assertion is **not** a drop-in Ed25519 checkpoint signature.
//! The authenticator signs `authenticatorData || SHA-256(clientDataJSON)`, and
//! the browser, not the user, writes `clientDataJSON`. So this module accepts
//! an assertion only when every one of these is bound and checked:
//!
//! 1. the **intended action** (`seal_checkpoint`) and the **exact checkpoint**
//!    (hash of the unsigned `Checkpoint` draft), inside an `ae.seal.approval`
//!    whose canonical SHA-256 is the WebAuthn challenge;
//! 2. a **fresh, single-use nonce** issued by this verifier;
//! 3. the **origin**: `clientDataJSON.origin` must equal exactly
//!    `https://seal.cli.llc`, `type` must be `webauthn.get`, never cross-origin;
//! 4. the **relying party**: `authenticatorData.rpIdHash` must equal
//!    SHA-256(`seal.cli.llc`), with user presence **and** user verification;
//! 5. the **enrolled credential**: its id and P-256 public key (COSE alg -7,
//!    ES256), and a signature counter that never goes backwards when it is used.
//!
//! What it does not prove: which physical device answered. A synced passkey
//! (iCloud Keychain) can live on several devices. This approval sits **beside**
//! the HUMAN://ROOT TEST signature; it does not replace it, and `Host::authorize`
//! does not read it yet.

use axioma_core::*;
use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Checkpoint;

pub const APPROVAL_SCHEMA: &str = "ae.seal.approval/0.1";
pub const RP_ID: &str = "seal.cli.llc";
pub const ORIGIN: &str = "https://seal.cli.llc";
pub const ACTION_SEAL: &str = "seal_checkpoint";

/// What the human approves. Its canonical SHA-256 is the WebAuthn challenge.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Approval {
    pub schema: String,
    pub action: String,
    /// hash_of(Checkpoint): the exact unsigned draft being sealed.
    pub checkpoint: String,
    pub epoch: u64,
    pub host: String,
    pub rp_id: String,
    pub origin: String,
    /// Issued by the verifier, used once.
    pub nonce: String,
}

impl Approval {
    pub fn for_checkpoint(cp: &Checkpoint, nonce: &str) -> Self {
        Approval { schema: APPROVAL_SCHEMA.into(), action: ACTION_SEAL.into(), checkpoint: hash_of(cp),
            epoch: cp.epoch, host: cp.host.clone(), rp_id: RP_ID.into(), origin: ORIGIN.into(), nonce: nonce.into() }
    }
    /// The 32 bytes the authenticator is asked to sign over (as the WebAuthn challenge).
    pub fn challenge(&self) -> [u8; 32] { Sha256::digest(canonical(self).as_bytes()).into() }
}

/// What the browser returns from navigator.credentials.get (base64url fields).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Assertion {
    pub credential_id: String,
    pub authenticator_data: String,
    pub client_data_json: String,
    /// DER-encoded ECDSA P-256 signature.
    pub signature: String,
}

/// An enrolled credential. TEST only in 0.3.3: no real enrollment exists.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Credential {
    pub id: String,
    /// SEC1 uncompressed P-256 public key, hex.
    pub public_key: String,
    pub label: String,
}

#[derive(Debug, PartialEq)]
pub enum PasskeyError {
    UnknownCredential,
    BadEncoding(&'static str),
    WrongType,
    WrongOrigin(String),
    CrossOrigin,
    ChallengeMismatch,
    ApprovalMismatch(&'static str),
    NonceNotIssued,
    WrongRpId,
    UserNotPresent,
    UserNotVerified,
    CounterWentBackwards { seen: u32, got: u32 },
    BadSignature,
}

/// The receipt a verified approval leaves. It names everything it bound.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ApprovalReceipt {
    pub schema: String,
    pub approval: String,
    pub checkpoint: String,
    pub credential: String,
    pub rp_id: String,
    pub origin: String,
    pub sign_count: u32,
    pub user_verified: bool,
    pub note: String,
}

pub struct PasskeyVerifier {
    credential: Credential,
    sign_count: u32,
    issued: Option<String>,
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62, b'_' => 63, b'=' => continue, _ => return None } as u32;
        buf = (buf << 6) | v; bits += 6;
        if bits >= 8 { bits -= 8; out.push((buf >> bits) as u8); buf &= (1 << bits) - 1; }
    }
    Some(out)
}

pub fn b64url_encode(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut s = String::new();
    for ch in b.chunks(3) {
        let n = (ch[0] as u32) << 16 | (*ch.get(1).unwrap_or(&0) as u32) << 8 | *ch.get(2).unwrap_or(&0) as u32;
        for i in 0..=ch.len() { s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char); }
    }
    s
}

impl PasskeyVerifier {
    pub fn new(credential: Credential) -> Self { PasskeyVerifier { credential, sign_count: 0, issued: None } }

    /// A fresh 32-byte nonce, used once.
    pub fn nonce(&mut self) -> String {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).expect("os randomness");
        let n = hex::encode(b);
        self.issued = Some(n.clone());
        n
    }

    /// Verify against the nonce this verifier issued (consumed once).
    pub fn verify(&mut self, cp: &Checkpoint, approval: &Approval, a: &Assertion) -> Result<ApprovalReceipt, PasskeyError> {
        if a.credential_id != self.credential.id { return Err(PasskeyError::UnknownCredential) }
        match self.issued.take() { Some(n) if n == approval.nonce => {}, _ => return Err(PasskeyError::NonceNotIssued) }
        let r = verify_assertion(&self.credential, self.sign_count, cp, approval, a)?;
        self.sign_count = r.sign_count;
        Ok(r)
    }
}

/// Stateless core of the check. The caller owns the nonce (issued once) and
/// the stored counter, and persists the new counter on success.
pub fn verify_assertion(cred: &Credential, seen_count: u32, cp: &Checkpoint, approval: &Approval, a: &Assertion) -> Result<ApprovalReceipt, PasskeyError> {
    use PasskeyError::*;
    if a.credential_id != cred.id { return Err(UnknownCredential) }
    // 1 · the approval names this action, this exact checkpoint, this RP and origin
    if approval.schema != APPROVAL_SCHEMA { return Err(ApprovalMismatch("schema")) }
    if approval.action != ACTION_SEAL { return Err(ApprovalMismatch("action")) }
    if approval.checkpoint != hash_of(cp) { return Err(ApprovalMismatch("checkpoint")) }
    if approval.epoch != cp.epoch || approval.host != cp.host { return Err(ApprovalMismatch("epoch/host")) }
    if approval.rp_id != RP_ID || approval.origin != ORIGIN { return Err(ApprovalMismatch("rp/origin")) }
    // 3 · clientDataJSON: type, exact origin, no cross-origin, challenge
    let cdj = b64url_decode(&a.client_data_json).ok_or(BadEncoding("clientDataJSON"))?;
    let cd: serde_json::Value = serde_json::from_slice(&cdj).map_err(|_| BadEncoding("clientDataJSON"))?;
    if cd["type"] != "webauthn.get" { return Err(WrongType) }
    let origin = cd["origin"].as_str().unwrap_or("");
    if origin != ORIGIN { return Err(WrongOrigin(origin.into())) }
    if cd["crossOrigin"].as_bool() == Some(true) || cd.get("topOrigin").is_some() { return Err(CrossOrigin) }
    let ch = b64url_decode(cd["challenge"].as_str().unwrap_or("")).ok_or(BadEncoding("challenge"))?;
    if ch != approval.challenge() { return Err(ChallengeMismatch) }
    // 4 · authenticatorData: rpIdHash, UP and UV, counter
    let ad = b64url_decode(&a.authenticator_data).ok_or(BadEncoding("authenticatorData"))?;
    if ad.len() < 37 { return Err(BadEncoding("authenticatorData")) }
    let rp_hash: [u8; 32] = Sha256::digest(RP_ID.as_bytes()).into();
    if ad[..32] != rp_hash { return Err(WrongRpId) }
    let flags = ad[32];
    if flags & 0x01 == 0 { return Err(UserNotPresent) }
    if flags & 0x04 == 0 { return Err(UserNotVerified) }
    let count = u32::from_be_bytes([ad[33], ad[34], ad[35], ad[36]]);
    // 5 · signature over authenticatorData || SHA-256(clientDataJSON)
    let key = VerifyingKey::from_sec1_bytes(&hex::decode(&cred.public_key).map_err(|_| BadEncoding("public key"))?)
        .map_err(|_| BadEncoding("public key"))?;
    let sig = Signature::from_der(&b64url_decode(&a.signature).ok_or(BadEncoding("signature"))?).map_err(|_| BadEncoding("signature"))?;
    let mut msg = ad.clone();
    msg.extend_from_slice(&Sha256::digest(&cdj));
    key.verify(&msg, &sig).map_err(|_| BadSignature)?;
    // a counter that is used must grow (synced passkeys often report 0 forever)
    if (count != 0 || seen_count != 0) && count <= seen_count {
        return Err(CounterWentBackwards { seen: seen_count, got: count })
    }
    Ok(ApprovalReceipt {
        schema: "ae.seal.approval.receipt/0.1".into(), approval: hash_of(approval), checkpoint: approval.checkpoint.clone(),
        credential: cred.id.clone(), rp_id: RP_ID.into(), origin: ORIGIN.into(), sign_count: count, user_verified: true,
        note: "Approval of one exact checkpoint by an enrolled passkey. Does not identify a physical device; sits beside HUMAN://ROOT, does not replace it.".into(),
    })
}

// ---------- TEST enrollment (registration ceremony, attestation "none") ----------

/// Minimal CBOR (RFC 8949) reader: just what a WebAuthn attestationObject and
/// a COSE EC2 key need (unsigned/negative ints, byte/text strings, maps, arrays).
#[derive(Clone, Debug, PartialEq)]
pub enum Cbor { Int(i64), Bytes(Vec<u8>), Text(String), Array(Vec<Cbor>), Map(Vec<(Cbor, Cbor)>), Other }

pub fn cbor_read(b: &[u8], i: &mut usize, depth: u8) -> Option<Cbor> {
    if depth > 8 { return None }
    let ib = *b.get(*i)?; *i += 1;
    let (major, info) = (ib >> 5, ib & 31);
    let mut arg = |info: u8| -> Option<u64> {
        Some(match info { 0..=23 => info as u64,
            24 => { let v = *b.get(*i)? as u64; *i += 1; v }
            25 => { let v = u16::from_be_bytes(b.get(*i..*i + 2)?.try_into().ok()?) as u64; *i += 2; v }
            26 => { let v = u32::from_be_bytes(b.get(*i..*i + 4)?.try_into().ok()?) as u64; *i += 4; v }
            27 => { let v = u64::from_be_bytes(b.get(*i..*i + 8)?.try_into().ok()?); *i += 8; v }
            _ => return None })
    };
    let n = arg(info)?;
    Some(match major {
        0 => Cbor::Int(i64::try_from(n).ok()?),
        1 => Cbor::Int(-1 - i64::try_from(n).ok()?),
        2 => { let n = n as usize; let v = b.get(*i..*i + n)?.to_vec(); *i += n; Cbor::Bytes(v) }
        3 => { let n = n as usize; let v = String::from_utf8(b.get(*i..*i + n)?.to_vec()).ok()?; *i += n; Cbor::Text(v) }
        4 => { let mut v = vec![]; for _ in 0..n.min(64) { v.push(cbor_read(b, i, depth + 1)?) } Cbor::Array(v) }
        5 => { let mut v = vec![]; for _ in 0..n.min(64) { let k = cbor_read(b, i, depth + 1)?; let x = cbor_read(b, i, depth + 1)?; v.push((k, x)) } Cbor::Map(v) }
        _ => Cbor::Other,
    })
}

fn map_get<'a>(m: &'a Cbor, k: &Cbor) -> Option<&'a Cbor> {
    if let Cbor::Map(v) = m { v.iter().find(|(a, _)| a == k).map(|(_, x)| x) } else { None }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Registration {
    pub credential_id: String,
    pub client_data_json: String,
    pub attestation_object: String,
}

/// Verify a registration ceremony for a TEST credential at seal.cli.llc and
/// return the credential (ES256 only). Attestation format must be "none": this
/// proves the key was created for this RP with user verification, not which
/// device or vendor holds it.
pub fn verify_registration(reg: &Registration, challenge: &[u8], label: &str) -> Result<Credential, PasskeyError> {
    use PasskeyError::*;
    let cdj = b64url_decode(&reg.client_data_json).ok_or(BadEncoding("clientDataJSON"))?;
    let cd: serde_json::Value = serde_json::from_slice(&cdj).map_err(|_| BadEncoding("clientDataJSON"))?;
    if cd["type"] != "webauthn.create" { return Err(WrongType) }
    let origin = cd["origin"].as_str().unwrap_or("");
    if origin != ORIGIN { return Err(WrongOrigin(origin.into())) }
    if cd["crossOrigin"].as_bool() == Some(true) || cd.get("topOrigin").is_some() { return Err(CrossOrigin) }
    if b64url_decode(cd["challenge"].as_str().unwrap_or("")).as_deref() != Some(challenge) { return Err(ChallengeMismatch) }
    let ao = b64url_decode(&reg.attestation_object).ok_or(BadEncoding("attestationObject"))?;
    let mut i = 0; let obj = cbor_read(&ao, &mut i, 0).ok_or(BadEncoding("attestationObject"))?;
    if map_get(&obj, &Cbor::Text("fmt".into())) != Some(&Cbor::Text("none".into())) { return Err(BadEncoding("attestation fmt (only none)")) }
    let ad = match map_get(&obj, &Cbor::Text("authData".into())) { Some(Cbor::Bytes(b)) => b.clone(), _ => return Err(BadEncoding("authData")) };
    if ad.len() < 55 { return Err(BadEncoding("authData")) }
    let rp_hash: [u8; 32] = Sha256::digest(RP_ID.as_bytes()).into();
    if ad[..32] != rp_hash { return Err(WrongRpId) }
    let flags = ad[32];
    if flags & 0x01 == 0 { return Err(UserNotPresent) }
    if flags & 0x04 == 0 { return Err(UserNotVerified) }
    if flags & 0x40 == 0 { return Err(BadEncoding("no attested credential data")) }
    let idlen = u16::from_be_bytes([ad[53], ad[54]]) as usize;
    let id = ad.get(55..55 + idlen).ok_or(BadEncoding("credential id"))?.to_vec();
    if b64url_encode(&id) != reg.credential_id { return Err(UnknownCredential) }
    let mut j = 55 + idlen; let key = cbor_read(&ad, &mut j, 0).ok_or(BadEncoding("COSE key"))?;
    // COSE: 1 kty = 2 (EC2), 3 alg = -7 (ES256), -1 crv = 1 (P-256), -2 x, -3 y
    if map_get(&key, &Cbor::Int(1)) != Some(&Cbor::Int(2)) || map_get(&key, &Cbor::Int(3)) != Some(&Cbor::Int(-7)) || map_get(&key, &Cbor::Int(-1)) != Some(&Cbor::Int(1)) {
        return Err(BadEncoding("only ES256 P-256 keys"))
    }
    let (x, y) = match (map_get(&key, &Cbor::Int(-2)), map_get(&key, &Cbor::Int(-3))) { (Some(Cbor::Bytes(x)), Some(Cbor::Bytes(y))) if x.len() == 32 && y.len() == 32 => (x, y), _ => return Err(BadEncoding("EC2 x/y")) };
    let mut sec1 = vec![4u8]; sec1.extend_from_slice(x); sec1.extend_from_slice(y);
    VerifyingKey::from_sec1_bytes(&sec1).map_err(|_| BadEncoding("public key"))?;
    Ok(Credential { id: reg.credential_id.clone(), public_key: hex::encode(sec1), label: label.into() })
}
