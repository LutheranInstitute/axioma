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

    /// Verify that the human, through the enrolled credential, approved exactly
    /// `cp` for action seal_checkpoint, at seal.cli.llc, answering our nonce.
    pub fn verify(&mut self, cp: &Checkpoint, approval: &Approval, a: &Assertion) -> Result<ApprovalReceipt, PasskeyError> {
        use PasskeyError::*;
        if a.credential_id != self.credential.id { return Err(UnknownCredential) }
        // 1 · the approval names this action, this exact checkpoint, this RP and origin
        if approval.schema != APPROVAL_SCHEMA { return Err(ApprovalMismatch("schema")) }
        if approval.action != ACTION_SEAL { return Err(ApprovalMismatch("action")) }
        if approval.checkpoint != hash_of(cp) { return Err(ApprovalMismatch("checkpoint")) }
        if approval.epoch != cp.epoch || approval.host != cp.host { return Err(ApprovalMismatch("epoch/host")) }
        if approval.rp_id != RP_ID || approval.origin != ORIGIN { return Err(ApprovalMismatch("rp/origin")) }
        // 2 · single-use nonce
        match self.issued.take() { Some(n) if n == approval.nonce => {}, _ => return Err(NonceNotIssued) }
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
        let key = VerifyingKey::from_sec1_bytes(&hex::decode(&self.credential.public_key).map_err(|_| BadEncoding("public key"))?)
            .map_err(|_| BadEncoding("public key"))?;
        let sig = Signature::from_der(&b64url_decode(&a.signature).ok_or(BadEncoding("signature"))?).map_err(|_| BadEncoding("signature"))?;
        let mut msg = ad.clone();
        msg.extend_from_slice(&Sha256::digest(&cdj));
        key.verify(&msg, &sig).map_err(|_| BadSignature)?;
        // a counter that is used must grow (synced passkeys often report 0 forever)
        if (count != 0 || self.sign_count != 0) && count <= self.sign_count {
            return Err(CounterWentBackwards { seen: self.sign_count, got: count })
        }
        self.sign_count = count;
        Ok(ApprovalReceipt {
            schema: "ae.seal.approval.receipt/0.1".into(), approval: hash_of(approval), checkpoint: approval.checkpoint.clone(),
            credential: self.credential.id.clone(), rp_id: RP_ID.into(), origin: ORIGIN.into(), sign_count: count, user_verified: true,
            note: "Approval of one exact checkpoint by an enrolled passkey. Does not identify a physical device; sits beside HUMAN://ROOT, does not replace it.".into(),
        })
    }
}
