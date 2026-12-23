//! Axioma 0.3.0 · The Sovereign Host.
//!
//! A reference host around the frozen axioma-core 0.2.6. The core is not
//! modified: the host only calls its public API.
//!
//! - æ⛽️://  meters compute: a step runs only inside the fuel lease the human signed.
//! - æ🔏://  persists authenticated evidence: host-signed, hash-chained receipts
//!           and host-signed snapshots.
//! - HUMAN://ROOT signs checkpoints. A checkpoint names the one host allowed to
//!           execute, the exact state, the witness-chain head and the evidence head.
//! - æ:///   a read-only manifest that connects the host to the rest of the
//!           ecosystem (æ Studio inspector). It executes nothing.
//!
//! The core cannot export a live cell, so a host resumes by deterministic
//! replay of the recorded transitions and accepts the result only if the
//! rebuilt state equals the state the human signed.
//!
//! Intelligence can migrate; human authority cannot be inherited.

pub mod passkey;
pub mod seal;

use axioma_core::*;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const HOST_VERSION: &str = "0.3.3";
pub const CHECKPOINT_SCHEMA: &str = "ae.checkpoint/0.2";
/// Freshness modes the human chooses per checkpoint.
pub const ON_ACCEPT: &str = "on_accept";
pub const EVERY_STEP: &str = "every_step";
pub const SNAPSHOT_SCHEMA: &str = "ae.host.snapshot/0.1";
pub const RECEIPT_SCHEMA: &str = "ae.host.receipt/0.1";
pub const MANIFEST_SCHEMA: &str = "ae.host.manifest/0.1";
pub const LOCAL_SCHEMA: &str = "ae.host.local/0.1";
pub const FRESHNESS_SCHEMA: &str = "ae.freshness/0.1";

// ---------- small helpers ----------

pub fn key_hex(k: &SigningKey) -> String { hex::encode(k.verifying_key().to_bytes()) }

fn vk(hexkey: &str) -> Option<VerifyingKey> {
    let b: [u8; 32] = hex::decode(hexkey).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&b).ok()
}
fn sig(hexsig: &str) -> Option<Signature> {
    let b: [u8; 64] = hex::decode(hexsig).ok()?.try_into().ok()?;
    Some(Signature::from_bytes(&b))
}
fn sign_hex<T: Serialize>(k: &SigningKey, v: &T) -> String { hex::encode(k.sign(canonical(v).as_bytes()).to_bytes()) }
fn verify<T: Serialize>(pubhex: &str, v: &T, s: &str) -> bool {
    match (vk(pubhex), sig(s)) { (Some(k), Some(g)) => k.verify(canonical(v).as_bytes(), &g).is_ok(), _ => false }
}

/// The fuel a step will cost, computed with the core's own public formula,
/// so the meter can refuse before the core spends anything.
pub fn step_cost(inputs: &[Dendrite]) -> u64 {
    FUEL_PER_STEP + inputs.iter().map(|d| FUEL_PER_INPUT + canonical(d).len() as u64).sum::<u64>()
}

// ---------- types ----------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Transition { pub inputs: Vec<Dendrite>, pub at: String }

/// Signed by HUMAN://ROOT. Authority for exactly one host to execute from
/// exactly this state, within a fuel lease. Checkpoints chain by `prev` and
/// `epoch`, so the human's next seal can only extend the latest one.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Checkpoint {
    pub schema: String,
    pub root: String,
    pub epoch: u64,
    pub prev: Option<String>,
    /// The only host key allowed to execute from this checkpoint.
    pub host: String,
    /// Hash of the human-signed grant (the core's anchor).
    pub anchor: String,
    /// Number of transitions since the grant was opened.
    pub seq: u64,
    pub state_hash: String,
    /// Head of the witness chain the state was computed in (host-signed witnesses).
    pub chain_head: Option<String>,
    /// Head of the evidence (receipt) chain of the host that reported the state.
    pub evidence_head: Option<String>,
    /// æ⛽️ fuel this host may spend before it needs a new checkpoint.
    pub lease_fuel: u64,
    /// The guarantee the human chose for this checkpoint:
    /// - "on_accept": freshness is proven when the checkpoint is accepted; the
    ///   host may then spend at most `lease_fuel` without reaching the human's
    ///   device (bounded lease, works offline).
    /// - "every_step": every step needs a fresh attestation; the moment the
    ///   human's device holds a newer checkpoint, the host stops (online only).
    pub freshness: String,
    pub issued_at: String,
    pub nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedCheckpoint { pub checkpoint: Checkpoint, pub signature: String }
impl SignedCheckpoint { pub fn hash(&self) -> String { hash_of(self) } }

/// What the human's device does: sign a checkpoint draft after reading it.
pub fn human_seal(human: &SigningKey, c: Checkpoint) -> SignedCheckpoint {
    let signature = sign_hex(human, &c);
    SignedCheckpoint { checkpoint: c, signature }
}

/// Freshness, established outside the host. The human's device, which keeps
/// the latest checkpoint, signs which checkpoint is latest in answer to a
/// random challenge the host has just generated. A replayed attestation names
/// another challenge; an old checkpoint is not the latest.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Freshness {
    pub schema: String,
    pub root: String,
    pub host: String,
    pub challenge: String,
    /// Hash of the checkpoint the human's device holds as its latest.
    pub latest: String,
    pub epoch: u64,
    pub issued_at: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedFreshness { pub freshness: Freshness, pub signature: String }

/// What the human's device does when a host asks "is this the latest?":
/// it attests its own latest checkpoint, never the one the host presents.
pub fn human_attest(human: &SigningKey, latest: &SignedCheckpoint, host: &str, challenge: &str, at: &str) -> SignedFreshness {
    let f = Freshness { schema: FRESHNESS_SCHEMA.into(), root: key_hex(human), host: host.into(), challenge: challenge.into(),
        latest: latest.hash(), epoch: latest.checkpoint.epoch, issued_at: at.into() };
    SignedFreshness { signature: sign_hex(human, &f), freshness: f }
}

/// Default guarantee (Yael, 2026-12-23): a grant that can reach tools, i.e.
/// real effects, runs "every_step"; pure computation may run on a bounded
/// "on_accept" lease. The human can still choose either in the checkpoint.
pub fn default_mode(g: &Grant) -> &'static str {
    if g.allow_tools.is_empty() { ON_ACCEPT } else { EVERY_STEP }
}

/// The human's device: keeps the latest checkpoint, attests it, and seals only
/// drafts that extend it, reported by the host it names.
pub struct HumanDevice { key: SigningKey, latest: Option<SignedCheckpoint> }
impl HumanDevice {
    pub fn new(key: SigningKey) -> Self { HumanDevice { key, latest: None } }
    pub fn latest(&self) -> Option<&SignedCheckpoint> { self.latest.as_ref() }
    /// Seal a draft. Genesis (epoch 0) needs no predecessor; every later seal
    /// must name the latest as prev, the next epoch, and come from the host the
    /// latest names, or from that host's state when the human moves it.
    pub fn seal(&mut self, d: Checkpoint, reported_by: &str) -> Result<SignedCheckpoint, HostError> {
        if let Some(l) = &self.latest {
            if d.prev.as_deref() != Some(l.hash().as_str()) { return Err(HostError::SealRefused("does not extend the latest checkpoint".into())); }
            if d.epoch != l.checkpoint.epoch + 1 { return Err(HostError::SealRefused("epoch is not next".into())); }
            if reported_by != l.checkpoint.host { return Err(HostError::SealRefused("reported by a host the latest checkpoint does not name".into())); }
        } else if d.epoch != 0 || d.prev.is_some() { return Err(HostError::SealRefused("first seal must be epoch 0".into())); }
        if d.freshness != ON_ACCEPT && d.freshness != EVERY_STEP { return Err(HostError::SealRefused("unknown freshness mode".into())); }
        let s = human_seal(&self.key, d);
        self.latest = Some(s.clone());
        Ok(s)
    }
    pub fn attest(&self, host: &str, challenge: &str, at: &str) -> Option<SignedFreshness> {
        self.latest.as_ref().map(|l| human_attest(&self.key, l, host, challenge, at))
    }
}

/// æ🔏 one evidence entry, host-signed and hash-chained.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Receipt {
    pub schema: String,
    pub host: String,
    pub n: u64,
    pub kind: String,
    pub data: Value,
    pub prev: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedReceipt { pub receipt: Receipt, pub signature: String }
impl SignedReceipt { pub fn hash(&self) -> String { hash_of(self) } }

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Meter { pub lease_fuel: u64, pub spent_in_lease: u64, pub spent_total: u64 }

/// Host-signed. Authentic, but not authority: a snapshot is only executed
/// when a human checkpoint names this host and this exact state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Snapshot {
    pub schema: String,
    pub host: String,
    pub grant: SignedGrant,
    pub opened_at: String,
    pub transitions: Vec<Transition>,
    pub seq: u64,
    pub state_hash: String,
    pub chain: Vec<SignedWitness>,
    pub chain_head: Option<String>,
    pub evidence_head: Option<String>,
    pub meter: Meter,
    /// Hosts that executed earlier segments: (host, chain head, checkpoint hash).
    pub lineage: Vec<Value>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedSnapshot { pub snapshot: Snapshot, pub signature: String }

#[derive(Debug, PartialEq)]
pub enum HostError {
    Core(String),
    BadCheckpointSignature,
    BadCheckpointSchema,
    WrongRoot,
    NotAuthorizedHost,
    AnchorMismatch,
    /// The snapshot is older than the human's checkpoint: rollback.
    SnapshotBehindCheckpoint { snapshot: u64, checkpoint: u64 },
    /// Unsealed transitions after the checkpoint: the human never saw them.
    SnapshotAheadOfCheckpoint { snapshot: u64, checkpoint: u64 },
    /// A checkpoint older than one this machine already accepted.
    CheckpointRolledBack { presented: u64, seen: u64 },
    BadSnapshotSignature,
    BadSnapshotSchema,
    StateMismatch,
    ChainMismatch,
    BadWitnessChain(String),
    ReplayDiverged(usize),
    NotAuthorized,
    LeaseExhausted { need: u64, left: u64 },
    /// No attestation of freshness from outside the host.
    FreshnessUnproven,
    BadFreshness,
    /// The attestation answers another challenge (replayed).
    ChallengeMismatch,
    /// The human's device holds a newer checkpoint than the one presented.
    StaleCheckpoint { presented: u64, latest: u64 },
    /// The human's device refuses to seal a draft that does not extend its latest.
    SealRefused(String),
    Io(String),
}
impl From<Error> for HostError { fn from(e: Error) -> Self { HostError::Core(format!("{e:?}")) } }

// ---------- the host ----------

pub struct Host {
    key: SigningKey,
    root: String,
    dir: PathBuf,
    cell: Cell,
    grant: SignedGrant,
    opened_at: String,
    transitions: Vec<Transition>,
    chain: Vec<SignedWitness>,
    evidence: Vec<SignedReceipt>,
    meter: Meter,
    lineage: Vec<Value>,
    authority: Option<SignedCheckpoint>,
    challenge: Option<String>,
    /// After a migration, the checkpoint names the writer's chain head.
    foreign_head: Option<Option<String>>,
}

fn state_hash_of(cell: &Cell, seq: u64) -> String {
    hash_of(&json!({"soma": cell.soma(), "fuel_remaining": cell.fuel_remaining(), "halted": cell.halted(), "seq": seq}))
}

/// Witness fields that do not depend on which runtime key signed them.
fn content(w: &Witness) -> Value {
    json!([w.n, w.soma_seq, w.at, w.anchor, w.soma_before, w.inputs, w.soma_after, w.outputs, w.fuel_used, w.fuel_remaining])
}

/// Rebuild a cell by replaying recorded transitions under this host's key.
fn replay(root: &str, seed_hex: &str, grant: &SignedGrant, opened_at: &str, ts: &[Transition])
    -> Result<(Cell, Vec<SignedWitness>), HostError> {
    let mut rt = Runtime::new(root, seed_hex)?;
    let mut cell = rt.open(grant, opened_at)?;
    let mut chain = Vec::new();
    for t in ts { chain.push(cell.step(&t.inputs, &t.at)?.signed()); }
    Ok((cell, chain))
}

impl Host {
    pub fn key_hex(&self) -> String { key_hex(&self.key) }
    pub fn seq(&self) -> u64 { self.transitions.len() as u64 }
    pub fn state_hash(&self) -> String { state_hash_of(&self.cell, self.seq()) }
    pub fn chain_head(&self) -> Option<String> { self.chain.last().map(|w| w.witness.hash()) }
    pub fn evidence_head(&self) -> Option<String> { self.evidence.last().map(|r| r.hash()) }
    pub fn evidence(&self) -> &[SignedReceipt] { &self.evidence }
    pub fn chain(&self) -> &[SignedWitness] { &self.chain }
    pub fn soma(&self) -> &Soma { self.cell.soma() }
    pub fn meter(&self) -> &Meter { &self.meter }

    /// Open a grant on this host. It cannot execute until a human checkpoint names it.
    pub fn genesis(dir: &Path, seed_hex: &str, root: &str, grant: SignedGrant, opened_at: &str) -> Result<Host, HostError> {
        let (cell, chain) = replay(root, seed_hex, &grant, opened_at, &[])?;
        let key = SigningKey::from_bytes(&hex::decode(seed_hex).unwrap().try_into().unwrap());
        let mut h = Host { key, root: root.into(), dir: dir.into(), cell, grant, opened_at: opened_at.into(),
            transitions: vec![], chain, evidence: vec![], meter: Meter { lease_fuel: 0, spent_in_lease: 0, spent_total: 0 },
            lineage: vec![], authority: None, challenge: None, foreign_head: None };
        std::fs::create_dir_all(dir).map_err(|e| HostError::Io(e.to_string()))?;
        h.record("open", json!({"anchor": h.grant.hash(), "state_hash": h.state_hash()}))?;
        Ok(h)
    }

    /// A checkpoint draft for the human to read and seal.
    pub fn draft(&self, epoch: u64, prev: Option<String>, host: &str, lease_fuel: u64, issued_at: &str, nonce: &str) -> Checkpoint {
        Checkpoint { schema: CHECKPOINT_SCHEMA.into(), root: self.root.clone(), epoch, prev, host: host.into(),
            anchor: self.grant.hash(), seq: self.seq(), state_hash: self.state_hash(), chain_head: self.chain_head(),
            evidence_head: self.evidence_head(), lease_fuel, freshness: default_mode(&self.grant.grant).into(), issued_at: issued_at.into(), nonce: nonce.into() }
    }

    fn check_cp(&self, cp: &SignedCheckpoint) -> Result<(), HostError> {
        let c = &cp.checkpoint;
        if c.schema != CHECKPOINT_SCHEMA || (c.freshness != ON_ACCEPT && c.freshness != EVERY_STEP) { return Err(HostError::BadCheckpointSchema); }
        if c.root != self.root { return Err(HostError::WrongRoot); }
        if !verify(&self.root, c, &cp.signature) { return Err(HostError::BadCheckpointSignature); }
        if c.host != self.key_hex() { return Err(HostError::NotAuthorizedHost); }
        if c.anchor != self.grant.hash() { return Err(HostError::AnchorMismatch); }
        if let Some(seen) = self.local_epoch() {
            if c.epoch < seen { return Err(HostError::CheckpointRolledBack { presented: c.epoch, seen }); }
        }
        if self.seq() < c.seq { return Err(HostError::SnapshotBehindCheckpoint { snapshot: self.seq(), checkpoint: c.seq }); }
        if self.seq() > c.seq { return Err(HostError::SnapshotAheadOfCheckpoint { snapshot: self.seq(), checkpoint: c.seq }); }
        if c.state_hash != self.state_hash() { return Err(HostError::StateMismatch); }
        Ok(())
    }

    /// A new random challenge. Freshness must answer this one, and it is used once.
    pub fn challenge(&mut self) -> Result<String, HostError> {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|e| HostError::Io(e.to_string()))?;
        let c = hex::encode(b);
        self.record("challenge", json!({"challenge": c}))?;
        self.challenge = Some(c.clone());
        Ok(c)
    }

    fn check_fresh(&self, cp: &SignedCheckpoint, fresh: Option<&SignedFreshness>) -> Result<(), HostError> {
        let f = fresh.ok_or(HostError::FreshnessUnproven)?;
        let x = &f.freshness;
        if x.schema != FRESHNESS_SCHEMA || x.root != self.root || !verify(&self.root, x, &f.signature) { return Err(HostError::BadFreshness); }
        match &self.challenge { Some(c) if *c == x.challenge => {}, _ => return Err(HostError::ChallengeMismatch) }
        if x.host != self.key_hex() { return Err(HostError::BadFreshness); }
        if x.latest != cp.hash() { return Err(HostError::StaleCheckpoint { presented: cp.checkpoint.epoch, latest: x.epoch }); }
        Ok(())
    }

    /// Accept a human checkpoint for the current state, only with freshness
    /// established outside this host; grants a fresh fuel lease.
    pub fn authorize(&mut self, cp: SignedCheckpoint, fresh: Option<&SignedFreshness>) -> Result<(), HostError> {
        let head_ok = match &self.foreign_head { Some(h) => cp.checkpoint.chain_head == *h, None => cp.checkpoint.chain_head == self.chain_head() };
        let r = self.check_cp(&cp)
            .and_then(|_| if head_ok { Ok(()) } else { Err(HostError::ChainMismatch) })
            .and_then(|_| self.check_fresh(&cp, fresh));
        self.challenge = None; // one answer per challenge, right or wrong
        if let Err(e) = r { self.refuse("authorize", &e)?; return Err(e); }
        self.record("freshness", json!({"latest": cp.hash(), "epoch": cp.checkpoint.epoch}))?;
        self.accept(cp)
    }

    fn accept(&mut self, cp: SignedCheckpoint) -> Result<(), HostError> {
        self.meter.lease_fuel = cp.checkpoint.lease_fuel;
        self.meter.spent_in_lease = 0;
        self.set_local_epoch(cp.checkpoint.epoch)?;
        self.record("checkpoint", json!({"checkpoint": cp.hash(), "epoch": cp.checkpoint.epoch, "seq": cp.checkpoint.seq, "lease_fuel": cp.checkpoint.lease_fuel}))?;
        self.authority = Some(cp);
        Ok(())
    }

    /// The freshness mode of the checkpoint this host runs under, if any.
    pub fn mode(&self) -> Option<&str> { self.authority.as_ref().map(|c| c.checkpoint.freshness.as_str()) }

    /// One transition under an "on_accept" checkpoint (bounded lease).
    pub fn step(&mut self, inputs: Vec<Dendrite>, at: &str) -> Result<StepResult, HostError> {
        self.step_attested(inputs, at, None)
    }

    /// In flight: an attestation fetched just before authority moves can still be
    /// consumed once afterwards (one previously authorized step); the challenge
    /// is single-use, so never twice. See README "In-flight bound".
    ///
    /// One transition. Under "every_step" it needs a fresh attestation that the
    /// checkpoint it runs under is still the latest; if the human's device holds
    /// a newer one, the host drops its authority and stops. æ⛽️ refuses before
    /// the core spends; æ🔏 records after.
    pub fn step_attested(&mut self, inputs: Vec<Dendrite>, at: &str, fresh: Option<&SignedFreshness>) -> Result<StepResult, HostError> {
        let Some(cp) = self.authority.clone() else { self.refuse("step", &HostError::NotAuthorized)?; return Err(HostError::NotAuthorized) };
        if cp.checkpoint.freshness == EVERY_STEP {
            let r = self.check_fresh(&cp, fresh);
            self.challenge = None;
            if let Err(e) = r {
                if matches!(e, HostError::StaleCheckpoint { .. }) {
                    self.authority = None;
                    self.record("authority_dropped", json!({"checkpoint": cp.hash(), "reason": format!("{e:?}")}))?;
                } else { self.refuse("step", &e)?; }
                return Err(e);
            }
        }
        let need = step_cost(&inputs);
        let left = self.meter.lease_fuel - self.meter.spent_in_lease;
        if need > left { let e = HostError::LeaseExhausted { need, left }; self.refuse("step", &e)?; return Err(e); }
        let r = self.cell.step(&inputs, at)?;
        self.meter.spent_in_lease += r.witness.fuel_used;
        self.meter.spent_total += r.witness.fuel_used;
        self.transitions.push(Transition { inputs, at: at.into() });
        self.chain.push(r.signed());
        self.foreign_head = None;
        self.record("step", json!({"seq": self.seq(), "witness": r.witness_hash, "fuel_used": r.witness.fuel_used, "state_hash": self.state_hash()}))?;
        self.save_snapshot()?;
        Ok(r)
    }

    pub fn snapshot(&self) -> SignedSnapshot {
        let s = Snapshot { schema: SNAPSHOT_SCHEMA.into(), host: self.key_hex(), grant: self.grant.clone(), opened_at: self.opened_at.clone(),
            transitions: self.transitions.clone(), seq: self.seq(), state_hash: self.state_hash(), chain: self.chain.clone(),
            chain_head: self.chain_head(), evidence_head: self.evidence_head(), meter: self.meter.clone(), lineage: self.lineage.clone() };
        let signature = sign_hex(&self.key, &s);
        SignedSnapshot { snapshot: s, signature }
    }

    fn save_snapshot(&self) -> Result<PathBuf, HostError> {
        let p = self.dir.join(format!("snapshot-{}.json", self.seq()));
        write_json(&p, &self.snapshot())?;
        Ok(p)
    }

    /// Restore from a snapshot (possibly written by another host) against the
    /// human's independently retained checkpoint. The host comes back loaded but
    /// not authorized: it executes only after `authorize` with freshness.
    pub fn restore(dir: &Path, seed_hex: &str, root: &str, ss: &SignedSnapshot, cp: SignedCheckpoint) -> Result<Host, HostError> {
        let s = &ss.snapshot;
        if s.schema != SNAPSHOT_SCHEMA { return Err(HostError::BadSnapshotSchema); }
        if !verify(&s.host, s, &ss.signature) { return Err(HostError::BadSnapshotSignature); }
        // the writer's witness chain must verify under the writer's key
        if !s.chain.is_empty() {
            verify_chain(&s.chain, &s.grant.hash(), &s.host).map_err(|e| HostError::BadWitnessChain(format!("{e:?}")))?;
        }
        if s.chain.last().map(|w| w.witness.hash()) != s.chain_head { return Err(HostError::ChainMismatch); }
        let (cell, chain) = replay(root, seed_hex, &s.grant, &s.opened_at, &s.transitions)?;
        // the replay must agree with the writer's evidence on every key-independent field
        if chain.len() != s.chain.len() { return Err(HostError::ReplayDiverged(chain.len())); }
        for (i, (a, b)) in chain.iter().zip(&s.chain).enumerate() {
            if content(&a.witness) != content(&b.witness) { return Err(HostError::ReplayDiverged(i)); }
        }
        let key = SigningKey::from_bytes(&hex::decode(seed_hex).map_err(|_| HostError::Core("BadKey".into()))?
            .try_into().map_err(|_| HostError::Core("BadKey".into()))?);
        std::fs::create_dir_all(dir).map_err(|e| HostError::Io(e.to_string()))?;
        let migrating = s.host != key_hex(&key);
        let mut lineage = s.lineage.clone();
        if migrating {
            lineage.push(json!({"host": s.host, "chain_head": s.chain_head, "evidence_head": s.evidence_head, "checkpoint": cp.hash()}));
        }
        let mut h = Host { key, root: root.into(), dir: dir.into(), cell, grant: s.grant.clone(), opened_at: s.opened_at.clone(),
            transitions: s.transitions.clone(), chain, evidence: load_evidence(dir), meter: Meter { lease_fuel: 0, spent_in_lease: 0, spent_total: s.meter.spent_total },
            lineage, authority: None, challenge: None, foreign_head: if migrating { Some(s.chain_head.clone()) } else { None } };
        if let Err(e) = h.check_cp(&cp) { h.refuse("restore", &e)?; return Err(e); }
        // the checkpoint names the chain the human saw: the writer's
        if cp.checkpoint.chain_head != s.chain_head { h.refuse("restore", &HostError::ChainMismatch)?; return Err(HostError::ChainMismatch); }
        if migrating {
            h.record("migrate_in", json!({"from": s.host, "from_chain_head": s.chain_head, "from_evidence_head": s.evidence_head,
                "replayed_chain_head": h.chain_head(), "state_hash": h.state_hash()}))?;
        } else {
            h.record("restore", json!({"seq": h.seq(), "state_hash": h.state_hash()}))?;
        }
        // Loaded, not authorized: execution waits for `authorize` with freshness.
        Ok(h)
    }

    // ---------- æ🔏 evidence ----------

    fn record(&mut self, kind: &str, data: Value) -> Result<(), HostError> {
        let r = Receipt { schema: RECEIPT_SCHEMA.into(), host: self.key_hex(), n: self.evidence.len() as u64,
            kind: kind.into(), data, prev: self.evidence_head() };
        let sr = SignedReceipt { signature: sign_hex(&self.key, &r), receipt: r };
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().create(true).append(true).open(self.dir.join("evidence.jsonl"))
            .map_err(|e| HostError::Io(e.to_string()))?;
        writeln!(f, "{}", canonical(&sr)).map_err(|e| HostError::Io(e.to_string()))?;
        self.evidence.push(sr);
        Ok(())
    }

    fn refuse(&mut self, what: &str, e: &HostError) -> Result<(), HostError> {
        self.record("refused", json!({"action": what, "reason": format!("{e:?}")}))
    }

    // Best-effort local monotonic record. On a fresh machine only the
    // human-held latest checkpoint protects against an older one.
    fn local_path(&self) -> PathBuf { self.dir.join("local.json") }
    fn local_epoch(&self) -> Option<u64> {
        let v: Value = serde_json::from_slice(&std::fs::read(self.local_path()).ok()?).ok()?;
        v["highest_epoch"].as_u64()
    }
    fn set_local_epoch(&self, e: u64) -> Result<(), HostError> {
        if self.local_epoch().map_or(true, |s| e > s) {
            write_json(&self.local_path(), &json!({"schema": LOCAL_SCHEMA, "highest_epoch": e}))?;
        }
        Ok(())
    }

    // ---------- æ:/// read-only manifest ----------

    pub fn manifest(&self) -> Value {
        let cp = self.authority.as_ref();
        json!({
            "schema": MANIFEST_SCHEMA,
            "uri": format!("æ:///host/{}", &self.key_hex()[..16]),
            "version": HOST_VERSION,
            "core": VERSION,
            "host": self.key_hex(),
            "root": self.root,
            "cell": self.soma().id,
            "anchor": self.grant.hash(),
            "seq": self.seq(),
            "state_hash": self.state_hash(),
            "chain_head": self.chain_head(),
            "evidence_head": self.evidence_head(),
            "checkpoint": cp.map(|c| json!({"hash": c.hash(), "epoch": c.checkpoint.epoch, "seq": c.checkpoint.seq})),
            "authorized": cp.is_some(),
            "meter": self.meter,
            "lineage": self.lineage,
            "capabilities": {"inspect": "read-only", "tools": "proposed by the core, never executed by the host", "mcp": "not wired"}
        })
    }
}

pub fn write_json<T: Serialize>(p: &Path, v: &T) -> Result<(), HostError> {
    std::fs::write(p, serde_json::to_string_pretty(v).unwrap()).map_err(|e| HostError::Io(e.to_string()))
}
pub fn read_json<T: for<'de> Deserialize<'de>>(p: &Path) -> Result<T, HostError> {
    serde_json::from_slice(&std::fs::read(p).map_err(|e| HostError::Io(e.to_string()))?).map_err(|e| HostError::Io(e.to_string()))
}
fn load_evidence(dir: &Path) -> Vec<SignedReceipt> {
    std::fs::read_to_string(dir.join("evidence.jsonl")).unwrap_or_default().lines()
        .filter_map(|l| serde_json::from_str(l).ok()).collect()
}

/// Verify an evidence log: signatures, sequence and hash links.
pub fn verify_evidence(log: &[SignedReceipt]) -> Result<(), usize> {
    for (i, r) in log.iter().enumerate() {
        let x = &r.receipt;
        if x.schema != RECEIPT_SCHEMA || x.n != i as u64 || !verify(&x.host, x, &r.signature) { return Err(i); }
        let expected = if i == 0 { None } else { Some(log[i - 1].hash()) };
        if x.prev != expected { return Err(i); }
    }
    Ok(())
}

/// Read-only inspection of a host directory against a checkpoint file: checks
/// signatures and the evidence chain, executes nothing.
pub fn inspect(dir: &Path, cp: Option<&SignedCheckpoint>) -> Value {
    let mut snaps: Vec<(u64, PathBuf)> = std::fs::read_dir(dir).map(|rd| rd.filter_map(|e| e.ok()).filter_map(|e| {
        let n = e.file_name().to_string_lossy().to_string();
        n.strip_prefix("snapshot-")?.strip_suffix(".json")?.parse::<u64>().ok().map(|k| (k, e.path()))
    }).collect()).unwrap_or_default();
    snaps.sort();
    let ev = load_evidence(dir);
    let latest: Option<SignedSnapshot> = snaps.last().and_then(|(_, p)| read_json(p).ok());
    let snap = latest.as_ref().map(|ss| {
        let s = &ss.snapshot;
        json!({"seq": s.seq, "host": s.host, "signature_ok": verify(&s.host, s, &ss.signature), "state_hash": s.state_hash,
               "chain_head": s.chain_head, "chain_ok": s.chain.is_empty() || verify_chain(&s.chain, &s.grant.hash(), &s.host).is_ok(),
               "meter": s.meter, "lineage": s.lineage})
    });
    let cpv = cp.map(|c| {
        let k = &c.checkpoint;
        let matches = latest.as_ref().map(|ss| ss.snapshot.seq == k.seq && ss.snapshot.state_hash == k.state_hash);
        json!({"epoch": k.epoch, "seq": k.seq, "host": k.host, "signature_ok": verify(&k.root, k, &c.signature), "matches_latest_snapshot": matches})
    });
    json!({"schema": MANIFEST_SCHEMA, "mode": "inspect (read-only)", "dir": dir.display().to_string(),
           "snapshots": snaps.iter().map(|(k, _)| *k).collect::<Vec<_>>(), "latest": snap,
           "evidence": {"entries": ev.len(), "ok": verify_evidence(&ev).is_ok(), "head": ev.last().map(|r| r.hash()),
                        "refusals": ev.iter().filter(|r| r.receipt.kind == "refused").count()},
           "checkpoint": cpv})
}
