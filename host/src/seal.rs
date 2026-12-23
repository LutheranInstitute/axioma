//! æ🔐 control room store (0.3.3 · private prototype, TEST credentials only).
//!
//! Server-side state for passkey approvals, kept in one directory:
//!   seal-state.json      enrolled TEST credentials, their counters, pending
//!                        approvals (checkpoint hash, approval hash, nonce,
//!                        expiry) and the approvals already consumed
//!   seal-receipts.jsonl  one line per accepted approval (append-only)
//!
//! `begin` stores exactly one pending approval for one exact checkpoint and
//! returns it. `approve` accepts an assertion only if that pending entry
//! exists, has not expired, names the same checkpoint and approval, and the
//! passkey check passes. It then consumes the entry: the same approval can
//! never be accepted twice, also after a restart.
//!
//! What this store does NOT do: authorize a host, execute anything, enroll a
//! real credential (only labels starting with "TEST" are accepted), or prove
//! which physical device answered.

use axioma_core::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::passkey::{verify_registration, Registration, verify_assertion, Approval, ApprovalReceipt, Assertion, Credential, PasskeyError};
use crate::Checkpoint;

pub const STATE_SCHEMA: &str = "ae.seal.state/0.1";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Pending {
    pub checkpoint: String,
    pub approval: String,
    pub epoch: u64,
    pub host: String,
    /// Unix seconds. After this the entry is refused and removed.
    pub expires_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct SealState {
    pub schema: String,
    pub credentials: BTreeMap<String, Credential>,
    pub sign_counts: BTreeMap<String, u32>,
    /// nonce -> pending approval
    pub pending: BTreeMap<String, Pending>,
    /// enrollment challenge (hex) -> expiry (unix seconds); single use
    #[serde(default)]
    pub enroll_pending: BTreeMap<String, u64>,
    /// approval hashes already accepted (never accepted again)
    pub consumed: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum SealError {
    NotTestCredential,
    /// The deployed prototype only approves zero-fuel TEST checkpoints for no real host.
    NotTestCheckpoint,
    /// Another process holds this state directory.
    Locked,
    UnknownCredential,
    NoPending,
    Expired,
    AlreadyConsumed,
    PendingMismatch(&'static str),
    Passkey(PasskeyError),
    Io(String),
}

pub struct SealStore { dir: PathBuf, state: SealState, _lock: std::fs::File }

impl SealStore {
    pub fn open(dir: &Path) -> Result<Self, SealError> {
        std::fs::create_dir_all(dir).map_err(|e| SealError::Io(e.to_string()))?;
        // One process per state directory: a second server could otherwise accept the same approval.
        let lock = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("seal.lock")).map_err(|e| SealError::Io(e.to_string()))?;
        lock.try_lock().map_err(|_| SealError::Locked)?;
        let p = dir.join("seal-state.json");
        let state = if p.exists() {
            serde_json::from_str(&std::fs::read_to_string(&p).map_err(|e| SealError::Io(e.to_string()))?).map_err(|e| SealError::Io(e.to_string()))?
        } else { SealState { schema: STATE_SCHEMA.into(), ..Default::default() } };
        Ok(SealStore { dir: dir.to_path_buf(), state, _lock: lock })
    }

    pub fn state(&self) -> &SealState { &self.state }

    /// Write to a temp file, then rename: a crash leaves the old or the new state, never half.
    fn save(&self) -> Result<(), SealError> {
        let tmp = self.dir.join("seal-state.json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&self.state).unwrap()).map_err(|e| SealError::Io(e.to_string()))?;
        std::fs::rename(&tmp, self.dir.join("seal-state.json")).map_err(|e| SealError::Io(e.to_string()))
    }

    /// TEST enrollment only: the credential's label must start with "TEST".
    pub fn enroll_test(&mut self, c: Credential) -> Result<(), SealError> {
        if !c.label.starts_with("TEST") { return Err(SealError::NotTestCredential) }
        self.state.sign_counts.entry(c.id.clone()).or_insert(0);
        self.state.credentials.insert(c.id.clone(), c);
        self.save()
    }

    /// Start a TEST enrollment: one 32-byte challenge, valid `ttl` seconds, used once.
    pub fn enroll_begin(&mut self, now: u64, ttl: u64) -> Result<[u8; 32], SealError> {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|e| SealError::Io(e.to_string()))?;
        self.state.enroll_pending.retain(|_, e| *e > now);
        self.state.enroll_pending.insert(hex::encode(b), now + ttl);
        self.save()?;
        Ok(b)
    }

    /// Finish a TEST enrollment (registration ceremony, attestation "none").
    pub fn enroll_finish(&mut self, reg: &Registration, challenge: &[u8], label: &str, now: u64) -> Result<Credential, SealError> {
        if !label.starts_with("TEST") { return Err(SealError::NotTestCredential) }
        let k = hex::encode(challenge);
        let exp = self.state.enroll_pending.remove(&k).ok_or(SealError::NoPending)?;
        self.save()?;
        if now >= exp { return Err(SealError::Expired) }
        let c = verify_registration(reg, challenge, label).map_err(SealError::Passkey)?;
        self.enroll_test(c.clone())?;
        Ok(c)
    }

    /// Store one pending approval for this exact checkpoint, valid for `ttl` seconds.
    pub fn begin(&mut self, cp: &Checkpoint, now: u64, ttl: u64) -> Result<Approval, SealError> {
        if !is_harmless_test(cp) { return Err(SealError::NotTestCheckpoint) }
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|e| SealError::Io(e.to_string()))?;
        let nonce = hex::encode(b);
        let ap = Approval::for_checkpoint(cp, &nonce);
        self.state.pending.retain(|_, p| p.expires_at > now);
        self.state.pending.insert(nonce, Pending { checkpoint: ap.checkpoint.clone(), approval: hash_of(&ap),
            epoch: cp.epoch, host: cp.host.clone(), expires_at: now + ttl });
        self.save()?;
        Ok(ap)
    }

    /// Consume the pending approval once, if the assertion approves exactly it.
    pub fn approve(&mut self, cp: &Checkpoint, ap: &Approval, a: &Assertion, now: u64) -> Result<ApprovalReceipt, SealError> {
        let ah = hash_of(ap);
        if self.state.consumed.contains(&ah) { return Err(SealError::AlreadyConsumed) }
        let p = self.state.pending.get(&ap.nonce).cloned().ok_or(SealError::NoPending)?;
        if now >= p.expires_at {
            self.state.pending.remove(&ap.nonce);
            self.save()?;
            return Err(SealError::Expired)
        }
        if p.approval != ah { return Err(SealError::PendingMismatch("approval")) }
        if p.checkpoint != hash_of(cp) { return Err(SealError::PendingMismatch("checkpoint")) }
        let cred = self.state.credentials.get(&a.credential_id).cloned().ok_or(SealError::UnknownCredential)?;
        let seen = *self.state.sign_counts.get(&cred.id).unwrap_or(&0);
        let r = verify_assertion(&cred, seen, cp, ap, a).map_err(SealError::Passkey)?;
        // consume: remove pending, remember the approval, persist the counter
        self.state.pending.remove(&ap.nonce);
        self.state.consumed.push(ah);
        self.state.sign_counts.insert(cred.id.clone(), r.sign_count);
        self.save()?;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(self.dir.join("seal-receipts.jsonl")).map_err(|e| SealError::Io(e.to_string()))?;
        writeln!(f, "{}", serde_json::to_string(&r).unwrap()).map_err(|e| SealError::Io(e.to_string()))?;
        Ok(r)
    }
}

// ---------- private HTTP surface (loopback only; see bin axioma-seal) ----------

/// One request in, one response out. No execution endpoints exist.
pub fn handle(store: &mut SealStore, method: &str, path: &str, body: &str, now: u64) -> (u16, &'static str, String) {
    use serde_json::{json, Value};
    let err = |code: u16, e: String| (code, "application/json", json!({"error": e}).to_string());
    match (method, path) {
        ("GET", "/") => (200, "text/html; charset=utf-8", CONTROL_ROOM_HTML.to_string()),
        ("GET", "/pending") => {
            let list: Vec<Value> = store.state.pending.iter().filter(|(_, p)| p.expires_at > now)
                .map(|(n, p)| json!({"nonce": n, "checkpoint": p.checkpoint, "epoch": p.epoch, "host": p.host, "expires_in": p.expires_at - now})).collect();
            (200, "application/json", json!({"pending": list, "consumed": store.state.consumed.len(), "credentials": store.state.credentials.len()}).to_string())
        }
        ("POST", "/begin") => {
            let cp: Checkpoint = match serde_json::from_str(body) { Ok(c) => c, Err(e) => return err(400, e.to_string()) };
            match store.begin(&cp, now, 300) {
                Ok(ap) => {
                    let allow: Vec<Value> = store.state.credentials.keys().map(|id| json!({"type": "public-key", "id": id})).collect();
                    (200, "application/json", json!({"approval": ap, "publicKey": {
                        "challenge": crate::passkey::b64url_encode(&ap.challenge()), "rpId": crate::passkey::RP_ID,
                        "allowCredentials": allow, "userVerification": "required", "timeout": 120000 }}).to_string())
                }
                Err(SealError::NotTestCheckpoint) => err(403, "NotTestCheckpoint: only zero-fuel TEST checkpoints for no real host".into()),
                Err(e) => err(500, format!("{e:?}")),
            }
        }
        ("POST", "/begin-test") => {
            // A harmless TEST checkpoint: names no real host and leases zero fuel.
            let cp = test_checkpoint(now);
            match store.begin(&cp, now, 300) {
                Ok(ap) => {
                    let allow: Vec<Value> = store.state.credentials.keys().map(|id| json!({"type": "public-key", "id": id})).collect();
                    (200, "application/json", json!({"checkpoint": cp, "approval": ap, "publicKey": {
                        "challenge": crate::passkey::b64url_encode(&ap.challenge()), "rpId": crate::passkey::RP_ID,
                        "allowCredentials": allow, "userVerification": "required", "timeout": 120000 }}).to_string())
                }
                Err(e) => err(500, format!("{e:?}")),
            }
        }
        ("POST", "/enroll-begin") => match store.enroll_begin(now, 300) {
            Ok(ch) => (200, "application/json", json!({"challenge": crate::passkey::b64url_encode(&ch), "rp": {"id": crate::passkey::RP_ID, "name": "æ seal · TEST"},
                "user": {"id": crate::passkey::b64url_encode(b"ae-seal-test"), "name": "TEST", "displayName": "TEST · æ seal"},
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}], "attestation": "none",
                "authenticatorSelection": {"residentKey": "required", "userVerification": "required"}, "timeout": 120000}).to_string()),
            Err(e) => err(500, format!("{e:?}")),
        },
        ("POST", "/enroll-finish") => {
            let v: Value = match serde_json::from_str(body) { Ok(v) => v, Err(e) => return err(400, e.to_string()) };
            let reg: Registration = match serde_json::from_value(v["registration"].clone()) { Ok(r) => r, Err(e) => return err(400, e.to_string()) };
            let ch = match crate::passkey::b64url_decode(v["challenge"].as_str().unwrap_or("")) { Some(c) => c, None => return err(400, "challenge".into()) };
            match store.enroll_finish(&reg, &ch, v["label"].as_str().unwrap_or(""), now) {
                Ok(c) => (200, "application/json", json!({"enrolled": c.id, "label": c.label}).to_string()),
                Err(e) => err(403, format!("{e:?}")),
            }
        }
        ("POST", "/approve") => {
            let v: Value = match serde_json::from_str(body) { Ok(v) => v, Err(e) => return err(400, e.to_string()) };
            let (cp, ap, a) = match (serde_json::from_value::<Checkpoint>(v["checkpoint"].clone()), serde_json::from_value::<Approval>(v["approval"].clone()), serde_json::from_value::<Assertion>(v["assertion"].clone())) {
                (Ok(c), Ok(p), Ok(a)) => (c, p, a), _ => return err(400, "need checkpoint, approval, assertion".into()) };
            match store.approve(&cp, &ap, &a, now) {
                Ok(r) => (200, "application/json", serde_json::to_string(&r).unwrap()),
                Err(e) => err(403, format!("{e:?}")),
            }
        }
        _ => err(404, "no such endpoint (this control room has no execution endpoints)".into()),
    }
}

/// The harmless checkpoint the first real-device test approves: a TEST root,
/// a host key of zeros that no machine holds, and a zero fuel lease.
/// Zero fuel, TEST root, no real host: approving it can never let anything run.
pub fn is_harmless_test(cp: &Checkpoint) -> bool {
    cp.root == "TEST" && cp.lease_fuel == 0 && cp.host == "00".repeat(32) && cp.prev.is_none()
}

/// Serve on an already-bound listener; one thread per connection, one lock around the store,
/// so simultaneous submissions are decided one at a time against the same consumed set.
pub fn serve(l: std::net::TcpListener, store: std::sync::Arc<std::sync::Mutex<SealStore>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    for s in l.incoming().flatten() {
        let store = store.clone();
        std::thread::spawn(move || {
            let mut r = BufReader::new(match s.try_clone() { Ok(c) => c, Err(_) => return });
            let mut line = String::new(); if r.read_line(&mut line).is_err() { return }
            let mut it = line.split_whitespace(); let (m, p) = (it.next().unwrap_or("").to_string(), it.next().unwrap_or("").to_string());
            let mut len = 0usize;
            loop { let mut h = String::new(); if r.read_line(&mut h).is_err() || h == "\r\n" || h.is_empty() { break }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") { len = v.trim().parse().unwrap_or(0).min(65_536) } }
            let mut body = vec![0u8; len]; let _ = r.read_exact(&mut body);
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
            let (code, ct, out) = { let mut g = match store.lock() { Ok(g) => g, Err(p) => p.into_inner() };
                handle(&mut g, &m, &p, &String::from_utf8_lossy(&body), now) };
            let mut s = s;
            let _ = write!(s, "HTTP/1.1 {code} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Robots-Tag: noindex\r\nConnection: close\r\n\r\n{out}", out.len());
        });
    }
}

pub fn test_checkpoint(now: u64) -> Checkpoint {
    Checkpoint { schema: "ae.checkpoint/0.2".into(), root: "TEST".into(), epoch: 0, prev: None, host: "00".repeat(32),
        anchor: "TEST · harmless".into(), seq: 0, state_hash: "00".repeat(32), chain_head: None, evidence_head: None,
        lease_fuel: 0, freshness: "every_step".into(), issued_at: format!("unix:{now}"), nonce: "harmless-test".into() }
}

pub const CONTROL_ROOM_HTML: &str = include_str!("control-room.html");
