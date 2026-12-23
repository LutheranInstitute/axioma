//! axioma-core 0.1.2 · signed · deterministic core of the æ agentic neuron
//!
//! S_{t+1} = F(S_t, I_t, G_t)
//!
//! Status: lab build. Proposed semantics, not a security product.
//! Intelligence compounds. Authority does not. (HUMAN://ROOT)
//!
//! 0.1.1 changes (audit 2026-12-23):
//! - every step costs fuel, even an empty one
//! - a tool_result must name a pending authorized call_id
//! - the runtime holds the cell's state; callers cannot hand back an old soma
//! - grants carry not_after; spent grants can be exported to and loaded from a host ledger
//! - the WASM root key is fixed at build time or set once per instance
//! - WASM exposes ax_free
//! - timestamps must be RFC 3339 with offset and may not go backwards
//! - witnesses carry a strict sequence number n
//!
//! 0.1.2 changes (audit 2026-12-23, second pass):
//! - terminal halt: once fuel runs out the cell is closed; no more witnesses
//! - witnesses are signed by the runtime's ed25519 key; verify_chain checks them
//! - tool results must be signed by the executor key the human named per tool
//! - the spent-grant ledger is runtime-signed with a monotonic counter

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const VERSION: &str = "0.2.6";
pub const WITNESS_SCHEMA: &str = "ae.witness/0.5";
pub const GRANT_SCHEMA: &str = "ae.grant/0.3";
/// Bound on Loft depth, independent of fuel (boundedRecursion).
pub const MAX_LOFT_DEPTH: u32 = 8;
/// Fuel every step pays, even with no inputs.
pub const FUEL_PER_STEP: u64 = 5;
/// Base fuel cost of one dendrite; plus its canonical byte length.
pub const FUEL_PER_INPUT: u64 = 10;
/// Fuel cost of one Loft.
pub const FUEL_PER_LOFT: u64 = 1_000;
pub const LEDGER_SCHEMA: &str = "ae.ledger/0.1";
/// Largest integer a JavaScript host reads exactly (2^53 - 1). Grants above
/// it would fail their signature check in a JS host, so the core refuses them.
pub const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;
/// Memory namespaces only the runtime may write (provenance).
pub const RESERVED_PREFIXES: [&str; 2] = ["synapse:", "observed:"];

// ---------- canonical serialization ----------

/// Canonical JSON: object keys sorted (serde_json's BTreeMap), no whitespace.
/// Limitation: number formatting follows serde_json, not full RFC 8785.
pub fn canonical<T: Serialize>(v: &T) -> String {
    let val = serde_json::to_value(v).expect("serializable");
    serde_json::to_string(&val).expect("json")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn hash_of<T: Serialize>(v: &T) -> String {
    sha256_hex(canonical(v).as_bytes())
}

fn key_from_hex(h: &str) -> Option<VerifyingKey> {
    let b: [u8; 32] = hex::decode(h).ok()?.try_into().ok()?;
    VerifyingKey::from_bytes(&b).ok()
}

fn sig_from_hex(h: &str) -> Option<Signature> {
    let b: [u8; 64] = hex::decode(h).ok()?.try_into().ok()?;
    Some(Signature::from_bytes(&b))
}

/// What an executor signs for a tool result: canonical {"call_id","value"}.
pub fn result_message(call_id: &str, value: &Value) -> String {
    canonical(&serde_json::json!({"call_id": call_id, "value": value}))
}

// ---------- time (supplied by the host, validated here) ----------

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn num(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) { return None; }
    s.parse().ok()
}

/// RFC 3339 with an explicit offset (Z or ±HH:MM) → seconds since the epoch.
pub fn parse_time(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d) = (num(&s[0..4])?, num(&s[5..7])?, num(&s[8..10])?);
    let (h, mi, se) = (num(&s[11..13])?, num(&s[14..16])?, num(&s[17..19])?);
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        let n = r.bytes().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 { return None; }
        rest = &r[n..];
    }
    let off = if rest == "Z" {
        0
    } else {
        let rb = rest.as_bytes();
        if rb.len() != 6 || rb[3] != b':' { return None; }
        let sign = match rb[0] { b'+' => 1, b'-' => -1, _ => return None };
        let (oh, om) = (num(&rest[1..3])?, num(&rest[4..6])?);
        if oh > 23 || om > 59 { return None; }
        sign * (oh * 3600 + om * 60)
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&mo) || d < 1 || d > dim[(mo - 1) as usize] || h > 23 || mi > 59 || se > 59 {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se - off)
}

// ---------- types ----------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Soma {
    pub id: String,
    pub specialty: String,
    pub seq: u64,
    /// isolatedMemory: a cell only ever writes its own map.
    pub memory: BTreeMap<String, Value>,
    /// Authorized calls awaiting an observed result: call_id → tool.
    pub pending: BTreeMap<String, String>,
}

impl Soma {
    pub fn new(id: &str, specialty: &str) -> Self {
        Soma { id: id.into(), specialty: specialty.into(), seq: 0, memory: BTreeMap::new(), pending: BTreeMap::new() }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Dendrite {
    /// Write a value into this cell's own memory.
    Context { key: String, value: Value },
    /// Send a signal to another cell (becomes an axon signal).
    Emit { to: String, value: Value },
    /// Ask for a tool. Always produces a Proposed axon; never executes.
    ProposeTool { tool: String, args: Value },
    /// The host reports what it observed after executing an authorized call.
    /// signature: hex ed25519 by the executor key the grant names for this tool,
    /// over result_message(call_id, value).
    ToolResult { call_id: String, value: Value, signature: String },
    /// A signal from another cell, delivered only by a tissue along a synapse
    /// the human declared. `witness` is the sender's witness hash (provenance).
    /// Data only: it never authorizes anything in the receiver.
    Synapse { from: String, value: Value, witness: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Axon {
    Signal { to: String, value: Value },
    /// What the cell asked for.
    Proposed { tool: String, args: Value },
    /// Proposed and covered by the human grant. Still not executed by the core.
    Authorized { call_id: String, tool: String, args: Value, grant: String },
    /// An effect the host observed for a pending authorized call.
    Observed { call_id: String, tool: String, value: Value },
    /// Proposed but not covered: the human must decide.
    RequestHuman { tool: String, reason: String },
    /// An input the core refused (e.g. a tool_result nobody authorized).
    Rejected { reason: String },
    Halt { reason: String },
}

/// The grant a human signs. Bound to one cell: authorityInheritance = false.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Grant {
    pub schema: String,
    pub cell: String,
    pub specialty: String,
    /// tool → hex ed25519 key of the executor whose signed results count.
    pub allow_tools: BTreeMap<String, String>,
    pub fuel: u64,
    pub issued_at: String,
    pub not_after: String,
    pub nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedGrant {
    pub grant: Grant,
    /// hex ed25519 signature over canonical(grant)
    pub signature: String,
}

impl SignedGrant {
    pub fn hash(&self) -> String { hash_of(self) }
}

#[derive(Debug, PartialEq)]
pub enum Error {
    BadKey,
    BadSignature,
    BadTime,
    TimeWentBack,
    GrantNotYetValid,
    GrantExpired,
    GrantAlreadyOpened,
    LoftTooDeep,
    FuelExhausted,
    Halted,
    BadLedger,
    BadSchema,
    UnsafeNumber,
}

/// sharedFuelBudget: one budget per grant. No method adds fuel.
#[derive(Debug)]
struct Budget {
    remaining: u64,
}

impl Budget {
    fn spend(&mut self, n: u64) -> Result<(), Error> {
        if n > self.remaining { return Err(Error::FuelExhausted); }
        self.remaining -= n;
        Ok(())
    }
}

/// Holds the trusted HUMAN://ROOT key and the set of grants already opened.
pub struct Runtime {
    root: VerifyingKey,
    signer: SigningKey,
    spent: BTreeSet<String>,
    counter: u64,
}

/// The spent-grant ledger, signed by the runtime. The counter only grows, so a
/// host can detect a shrunken ledger, but it can still hand back an older
/// signed copy (rollback) unless it stores the counter somewhere durable.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Ledger {
    pub schema: String,
    pub runtime: String,
    pub counter: u64,
    pub spent: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedLedger {
    pub ledger: Ledger,
    pub signature: String,
}

impl Runtime {
    /// root: the human's public key. runtime_seed: 32-byte hex secret of this
    /// runtime's signing key (held by the host; it signs witnesses and the ledger).
    pub fn new(root_pubkey_hex: &str, runtime_seed_hex: &str) -> Result<Self, Error> {
        let root = key_from_hex(root_pubkey_hex).ok_or(Error::BadKey)?;
        let seed: [u8; 32] = hex::decode(runtime_seed_hex)
            .map_err(|_| Error::BadKey)?
            .try_into()
            .map_err(|_| Error::BadKey)?;
        Ok(Runtime { root, signer: SigningKey::from_bytes(&seed), spent: BTreeSet::new(), counter: 0 })
    }

    /// Load a ledger this same runtime key signed earlier.
    pub fn with_ledger(root_pubkey_hex: &str, runtime_seed_hex: &str, l: &SignedLedger) -> Result<Self, Error> {
        let mut rt = Self::new(root_pubkey_hex, runtime_seed_hex)?;
        let sig = sig_from_hex(&l.signature).ok_or(Error::BadLedger)?;
        if l.ledger.schema != LEDGER_SCHEMA || l.ledger.runtime != rt.runtime_hex() {
            return Err(Error::BadLedger);
        }
        rt.signer.verifying_key().verify(canonical(&l.ledger).as_bytes(), &sig).map_err(|_| Error::BadLedger)?;
        rt.spent = l.ledger.spent.iter().cloned().collect();
        rt.counter = l.ledger.counter;
        Ok(rt)
    }

    pub fn root_hex(&self) -> String { hex::encode(self.root.to_bytes()) }
    pub fn runtime_hex(&self) -> String { hex::encode(self.signer.verifying_key().to_bytes()) }

    /// Grants opened so far, signed, for the host to persist.
    pub fn ledger(&self) -> SignedLedger {
        let ledger = Ledger {
            schema: LEDGER_SCHEMA.into(),
            runtime: self.runtime_hex(),
            counter: self.counter,
            spent: self.spent.iter().cloned().collect(),
        };
        let signature = hex::encode(self.signer.sign(canonical(&ledger).as_bytes()).to_bytes());
        SignedLedger { ledger, signature }
    }

    /// Every check `open` makes, without consuming the grant. Returns
    /// (anchor, now, not_after) on success.
    pub fn check(&self, sg: &SignedGrant, now: &str) -> Result<(String, i64, i64), Error> {
        if sg.grant.schema != GRANT_SCHEMA { return Err(Error::BadSchema); }
        if sg.grant.fuel > MAX_SAFE_INT { return Err(Error::UnsafeNumber); }
        let sig = sig_from_hex(&sg.signature).ok_or(Error::BadSignature)?;
        // every executor key in the grant must parse
        if sg.grant.allow_tools.values().any(|k| key_from_hex(k).is_none()) {
            return Err(Error::BadKey);
        }
        self.root
            .verify(canonical(&sg.grant).as_bytes(), &sig)
            .map_err(|_| Error::BadSignature)?;
        let now_t = parse_time(now).ok_or(Error::BadTime)?;
        let from = parse_time(&sg.grant.issued_at).ok_or(Error::BadTime)?;
        let until = parse_time(&sg.grant.not_after).ok_or(Error::BadTime)?;
        if now_t < from { return Err(Error::GrantNotYetValid); }
        if now_t > until { return Err(Error::GrantExpired); }
        let anchor = sg.hash();
        if self.spent.contains(&anchor) { return Err(Error::GrantAlreadyOpened); }
        Ok((anchor, now_t, until))
    }

    /// Verify the human signature and validity window, then hand out the cell.
    pub fn open(&mut self, sg: &SignedGrant, now: &str) -> Result<Cell, Error> {
        let (anchor, now_t, until) = self.check(sg, now)?;
        self.spent.insert(anchor.clone());
        self.counter += 1;
        Ok(Cell {
            soma: Soma::new(&sg.grant.cell, &sg.grant.specialty),
            grant: sg.grant.clone(),
            not_after: until,
            anchor,
            budget: Budget { remaining: sg.grant.fuel },
            n: 0,
            last_witness: None,
            last_at: now_t,
            depth: 0,
            halted: false,
            signer: self.signer.clone(),
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Witness {
    pub schema: String,
    pub cell: String,
    /// Strict step counter: 0, 1, 2… including halted and rejected steps.
    pub n: u64,
    pub soma_seq: u64,
    /// Supplied by the host, validated, never earlier than the previous step.
    pub at: String,
    pub prev: Option<String>,
    /// Hash of the human-signed grant this chain hangs from.
    pub anchor: String,
    pub soma_before: String,
    pub inputs: String,
    pub soma_after: String,
    pub outputs: String,
    pub fuel_used: u64,
    pub fuel_remaining: u64,
    /// hex public key of the runtime that signs this witness.
    pub runtime: String,
}

impl Witness {
    pub fn hash(&self) -> String { hash_of(self) }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct StepResult {
    pub soma: Soma,
    pub axon: Vec<Axon>,
    pub witness: Witness,
    pub witness_hash: String,
    /// Runtime ed25519 signature over the witness_hash (as ASCII hex).
    pub signature: String,
}

/// A witness with its runtime signature, as a host stores it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedWitness {
    pub witness: Witness,
    pub signature: String,
}

impl StepResult {
    pub fn signed(&self) -> SignedWitness {
        SignedWitness { witness: self.witness.clone(), signature: self.signature.clone() }
    }
}

/// A cell owned by the runtime. Its state only moves forward through `step`.
#[derive(Debug)]
pub struct Cell {
    soma: Soma,
    grant: Grant,
    not_after: i64,
    anchor: String,
    budget: Budget,
    n: u64,
    last_witness: Option<String>,
    last_at: i64,
    depth: u32,
    halted: bool,
    signer: SigningKey,
}

impl Cell {
    pub fn soma(&self) -> &Soma { &self.soma }
    pub fn anchor(&self) -> &str { &self.anchor }
    pub fn fuel_remaining(&self) -> u64 { self.budget.remaining }
    pub fn head(&self) -> Option<&str> { self.last_witness.as_deref() }
    pub fn halted(&self) -> bool { self.halted }

    fn call_id(&self, i: usize, tool: &str, args: &Value) -> String {
        hash_of(&serde_json::json!({"cell": self.soma.id, "n": self.n, "i": i, "tool": tool, "args": args}))[..32].to_string()
    }

    /// F. Deterministic given (state, inputs, at). Time is validated and monotonic.
    pub fn step(&mut self, inputs: &[Dendrite], at: &str) -> Result<StepResult, Error> {
        self.step_inner(inputs, &[], at)
    }

    /// `external`: whatever the caller supplied; a synapse here is always rejected.
    /// `internal`: synapses only the tissue scheduler can construct.
    pub(crate) fn step_inner(&mut self, external: &[Dendrite], internal: &[InternalSynapse], at: &str) -> Result<StepResult, Error> {
        let n_ext = external.len();
        let mut all: Vec<Dendrite> = external.to_vec();
        all.extend(internal.iter().map(|x| Dendrite::Synapse { from: x.from.clone(), value: x.value.clone(), witness: x.witness.clone() }));
        let inputs: &[Dendrite] = &all;
        if self.halted { return Err(Error::Halted); }
        let at_t = parse_time(at).ok_or(Error::BadTime)?;
        if at_t < self.last_at { return Err(Error::TimeWentBack); }
        if at_t > self.not_after { return Err(Error::GrantExpired); }

        let cost: u64 = FUEL_PER_STEP
            + inputs.iter().map(|d| FUEL_PER_INPUT + canonical(d).len() as u64).sum::<u64>();

        let before = self.soma.clone();
        let mut next = self.soma.clone();
        let mut axon = Vec::new();
        let fuel_used;

        if self.budget.spend(cost).is_err() {
            // Terminal: this witness is the last one this cell will ever write.
            fuel_used = 0;
            self.halted = true;
            axon.push(Axon::Halt { reason: "fuel_exhausted".into() });
        } else {
            fuel_used = cost;
            for (i, d) in inputs.iter().enumerate() {
                match d {
                    Dendrite::Context { key, value } => {
                        if RESERVED_PREFIXES.iter().any(|p| key.starts_with(p)) {
                            axon.push(Axon::Rejected { reason: format!("reserved key: {key}") });
                        } else {
                            next.memory.insert(key.clone(), value.clone());
                        }
                    }
                    Dendrite::Emit { to, value } => {
                        axon.push(Axon::Signal { to: to.clone(), value: value.clone() });
                    }
                    Dendrite::ProposeTool { tool, args } => {
                        axon.push(Axon::Proposed { tool: tool.clone(), args: args.clone() });
                        // defaultDeny: only tools named in the human grant.
                        if self.grant.allow_tools.contains_key(tool) {
                            let call_id = self.call_id(i, tool, args);
                            next.pending.insert(call_id.clone(), tool.clone());
                            axon.push(Axon::Authorized {
                                call_id,
                                tool: tool.clone(),
                                args: args.clone(),
                                grant: self.anchor.clone(),
                            });
                        } else {
                            axon.push(Axon::RequestHuman { tool: tool.clone(), reason: "not in grant".into() });
                        }
                    }
                    Dendrite::Synapse { from, value, witness } => {
                        if i >= n_ext {
                            next.memory.insert(format!("synapse:{from}"), serde_json::json!({"value": value, "witness": witness}));
                            // The only built-in behavior: a forward reflex the cell's own
                            // context set ("reflex:forward" = target cell id).
                            if let Some(Value::String(to)) = next.memory.get("reflex:forward").cloned() {
                                axon.push(Axon::Signal { to, value: value.clone() });
                            }
                        } else {
                            axon.push(Axon::Rejected { reason: "synapse inputs only come from a tissue".into() });
                        }
                    }
                    Dendrite::ToolResult { call_id, value, signature } => match next.pending.get(call_id).cloned() {
                        Some(tool) => {
                            let ok = self
                                .grant
                                .allow_tools
                                .get(&tool)
                                .and_then(|k| key_from_hex(k))
                                .zip(sig_from_hex(signature))
                                .map(|(k, sig)| k.verify(result_message(call_id, value).as_bytes(), &sig).is_ok())
                                .unwrap_or(false);
                            if ok {
                                next.pending.remove(call_id);
                                next.memory.insert(format!("observed:{call_id}"), value.clone());
                                axon.push(Axon::Observed { call_id: call_id.clone(), tool, value: value.clone() });
                            } else {
                                axon.push(Axon::Rejected { reason: "tool_result not signed by the executor in the grant".into() });
                            }
                        }
                        None => axon.push(Axon::Rejected { reason: "tool_result without pending authorized call".into() }),
                    },
                }
            }
            next.seq += 1;
        }

        let witness = Witness {
            schema: WITNESS_SCHEMA.into(),
            cell: before.id.clone(),
            n: self.n,
            soma_seq: before.seq,
            at: at.into(),
            prev: self.last_witness.clone(),
            anchor: self.anchor.clone(),
            soma_before: hash_of(&before),
            inputs: hash_of(&inputs),
            soma_after: hash_of(&next),
            outputs: hash_of(&axon),
            fuel_used,
            fuel_remaining: self.budget.remaining,
            runtime: hex::encode(self.signer.verifying_key().to_bytes()),
        };
        let witness_hash = witness.hash();
        let signature = hex::encode(self.signer.sign(witness_hash.as_bytes()).to_bytes());
        self.soma = next.clone();
        self.n += 1;
        self.last_witness = Some(witness_hash.clone());
        self.last_at = at_t;
        Ok(StepResult { soma: next, axon, witness, witness_hash, signature })
    }

    /// Loft: T_{n+1} = Loft(T_n). Spends from this cell's budget; depth is capped.
    /// Returns only the child's soma: it has no authority until a human signs
    /// a grant for its id (authorityInheritance = false).
    pub fn loft(&mut self) -> Result<Soma, Error> {
        if self.halted { return Err(Error::Halted); }
        if self.depth >= MAX_LOFT_DEPTH { return Err(Error::LoftTooDeep); }
        self.budget.spend(FUEL_PER_LOFT)?;
        self.depth += 1;
        Ok(Soma::new(&format!("{}/{}", self.soma.id, self.depth), &self.soma.specialty))
    }
}

#[derive(Debug, PartialEq)]
pub enum ChainError {
    Empty,
    AnchorMismatch(usize),
    BrokenLink(usize),
    BadSeq(usize),
    BadTime(usize),
    BadSignature(usize),
    AfterHalt(usize),
    Conservation(usize),
    BadSchema(usize),
}

/// Checks the runtime signature on every witness, linkage, strict sequence,
/// time order, the anchor, and that nothing follows a halt. The grant behind
/// the anchor is human-signed; the witnesses are runtime-signed. A runtime
/// whose key leaks can still forge witnesses.
pub fn verify_chain(chain: &[SignedWitness], anchor: &str, runtime_pubkey_hex: &str) -> Result<(), ChainError> {
    if chain.is_empty() { return Err(ChainError::Empty); }
    let rk = key_from_hex(runtime_pubkey_hex).ok_or(ChainError::BadSignature(0))?;
    let halt_hash = hash_of(&vec![Axon::Halt { reason: "fuel_exhausted".into() }]);
    let mut last_t = i64::MIN;
    for (i, sw) in chain.iter().enumerate() {
        let w = &sw.witness;
        let sig = sig_from_hex(&sw.signature).ok_or(ChainError::BadSignature(i))?;
        if w.schema != WITNESS_SCHEMA { return Err(ChainError::BadSchema(i)); }
        if w.runtime != runtime_pubkey_hex || rk.verify(w.hash().as_bytes(), &sig).is_err() {
            return Err(ChainError::BadSignature(i));
        }
        if i > 0 && chain[i - 1].witness.outputs == halt_hash {
            return Err(ChainError::AfterHalt(i)); // halts are terminal
        }
        if w.anchor != anchor { return Err(ChainError::AnchorMismatch(i)); }
        if w.n != i as u64 { return Err(ChainError::BadSeq(i)); }
        let t = parse_time(&w.at).ok_or(ChainError::BadTime(i))?;
        if t < last_t { return Err(ChainError::BadTime(i)); }
        last_t = t;
        let expected = if i == 0 { None } else { Some(chain[i - 1].witness.hash()) };
        if w.prev != expected { return Err(ChainError::BrokenLink(i)); }
    }
    Ok(())
}

/// A synapse built by the tissue scheduler from a real sender step. Not
/// constructible outside this crate, so callers cannot forge provenance.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct InternalSynapse {
    pub(crate) from: String,
    pub(crate) value: Value,
    pub(crate) witness: String,
}

pub mod tissue;

// ---------- WASM ABI (JSON in, JSON out; state lives in the instance) ----------

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use std::cell::RefCell;

    /// Set at build time with AXIOMA_ROOT_PUBKEY=<hex> to pin the human key.
    const BUILD_ROOT: Option<&str> = option_env!("AXIOMA_ROOT_PUBKEY");

    #[derive(Default)]
    struct Session { rt: Option<Runtime>, cell: Option<Cell>, tissue: Option<tissue::Tissue> }
    thread_local! {
        static S: RefCell<Session> = RefCell::new(Session::default());
        static OUT: RefCell<Vec<u8>> = RefCell::new(Vec::new());
    }

    fn out(r: Result<Value, String>) -> u64 {
        let s = match r { Ok(v) => serde_json::json!({"ok": v}), Err(e) => serde_json::json!({"err": e}) }.to_string();
        OUT.with(|o| {
            let mut o = o.borrow_mut();
            *o = s.into_bytes();
            ((o.as_ptr() as u64) << 32) | o.len() as u64
        })
    }

    fn input(ptr: *const u8, len: usize) -> Result<Value, String> {
        let b = unsafe { core::slice::from_raw_parts(ptr, len) };
        serde_json::from_slice(b).map_err(|e| e.to_string())
    }

    #[no_mangle]
    pub extern "C" fn ax_alloc(len: usize) -> *mut u8 {
        let mut v = Vec::<u8>::with_capacity(len);
        let p = v.as_mut_ptr();
        core::mem::forget(v);
        p
    }

    /// Free a buffer from ax_alloc (pass the same len).
    #[no_mangle]
    pub extern "C" fn ax_free(ptr: *mut u8, len: usize) {
        if !ptr.is_null() { unsafe { drop(Vec::from_raw_parts(ptr, 0, len)) } }
    }

    /// {"root": hex, "runtime_seed": hex32, "ledger": SignedLedger?} · once per instance.
    /// With a build-time root, "root" must match it (or be omitted).
    #[no_mangle]
    pub extern "C" fn ax_init(ptr: *const u8, len: usize) -> u64 {
        out((|| {
            let v = input(ptr, len)?;
            S.with(|s| {
                let mut s = s.borrow_mut();
                if s.rt.is_some() { return Err("root already set".to_string()); }
                let given = v["root"].as_str();
                let root = match (BUILD_ROOT, given) {
                    (Some(b), Some(g)) if b != g => return Err("root differs from build".into()),
                    (Some(b), _) => b,
                    (None, Some(g)) => g,
                    (None, None) => return Err("root".into()),
                };
                let seed = v["runtime_seed"].as_str().ok_or("runtime_seed")?;
                let rt = if v["ledger"].is_null() {
                    Runtime::new(root, seed)
                } else {
                    let l: SignedLedger = serde_json::from_value(v["ledger"].clone()).map_err(|e| e.to_string())?;
                    Runtime::with_ledger(root, seed, &l)
                }
                .map_err(|e| format!("{e:?}"))?;
                let res = serde_json::json!({"version": VERSION, "root_pinned_at_build": BUILD_ROOT.is_some(), "runtime": rt.runtime_hex()});
                s.rt = Some(rt);
                Ok(res)
            })
        })())
    }

    /// {"grant": SignedGrant, "now": rfc3339}
    #[no_mangle]
    pub extern "C" fn ax_open(ptr: *const u8, len: usize) -> u64 {
        out((|| {
            let v = input(ptr, len)?;
            let sg: SignedGrant = serde_json::from_value(v["grant"].clone()).map_err(|e| e.to_string())?;
            let now = v["now"].as_str().ok_or("now")?;
            S.with(|s| {
                let mut s = s.borrow_mut();
                let rt = s.rt.as_mut().ok_or("call ax_init first")?;
                let cell = rt.open(&sg, now).map_err(|e| format!("{e:?}"))?;
                let res = serde_json::json!({"anchor": cell.anchor(), "fuel": cell.fuel_remaining(), "soma": cell.soma()});
                s.cell = Some(cell);
                Ok(res)
            })
        })())
    }

    /// {"inputs": [Dendrite], "at": rfc3339} · the soma is held here, not passed in.
    #[no_mangle]
    pub extern "C" fn ax_step(ptr: *const u8, len: usize) -> u64 {
        out((|| {
            let v = input(ptr, len)?;
            let inputs: Vec<Dendrite> = serde_json::from_value(v["inputs"].clone()).map_err(|e| e.to_string())?;
            let at = v["at"].as_str().ok_or("at")?;
            S.with(|s| {
                let mut s = s.borrow_mut();
                let cell = s.cell.as_mut().ok_or("no open cell")?;
                let r = cell.step(&inputs, at).map_err(|e| format!("{e:?}"))?;
                serde_json::to_value(&r).map_err(|e| e.to_string())
            })
        })())
    }

    /// {"tissue": SignedTissueGrant, "members": [SignedGrant], "now": rfc3339}
    #[no_mangle]
    pub extern "C" fn ax_tissue_open(ptr: *const u8, len: usize) -> u64 {
        out((|| {
            let v = input(ptr, len)?;
            let tg: tissue::SignedTissueGrant = serde_json::from_value(v["tissue"].clone()).map_err(|e| e.to_string())?;
            let members: Vec<SignedGrant> = serde_json::from_value(v["members"].clone()).map_err(|e| e.to_string())?;
            let now = v["now"].as_str().ok_or("now")?;
            S.with(|s| {
                let mut s = s.borrow_mut();
                let rt = s.rt.as_mut().ok_or("call ax_init first")?;
                let t = tissue::Tissue::open(rt, &tg, &members, now).map_err(|e| format!("{e:?}"))?;
                let res = serde_json::json!({"anchor": t.anchor(), "fuel": t.fuel_remaining()});
                s.tissue = Some(t);
                Ok(res)
            })
        })())
    }

    /// {"seed": [[cell_id, [Dendrite]]], "at": rfc3339}
    #[no_mangle]
    pub extern "C" fn ax_tissue_run(ptr: *const u8, len: usize) -> u64 {
        out((|| {
            let v = input(ptr, len)?;
            let seed: Vec<(String, Vec<Dendrite>)> = serde_json::from_value(v["seed"].clone()).map_err(|e| e.to_string())?;
            let at = v["at"].as_str().ok_or("at")?;
            S.with(|s| {
                let mut s = s.borrow_mut();
                let t = s.tissue.as_mut().ok_or("no open tissue")?;
                let r = t.run(seed, at).map_err(|e| format!("{e:?}"))?;
                serde_json::to_value(&r).map_err(|e| e.to_string())
            })
        })())
    }

    /// The runtime-signed spent-grant ledger, for the host to persist.
    #[no_mangle]
    pub extern "C" fn ax_ledger() -> u64 {
        out(S.with(|s| {
            let s = s.borrow();
            let rt = s.rt.as_ref().ok_or("call ax_init first")?;
            serde_json::to_value(rt.ledger()).map_err(|e| e.to_string())
        }))
    }
}
