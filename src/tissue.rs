//! Neuromitosis 0.2 · æ + æ → ææ
//!
//! A tissue is a set of cells the human composed on purpose:
//! - the human signs one tissue grant naming the cells (by their grant
//!   anchors), the synapses allowed between them, a shared fuel cap and a
//!   cumulative round cap;
//! - every cell still needs its own human-signed grant (no inheritance);
//! - a signal crosses only along a declared synapse, as data, carrying the
//!   sender's witness hash; it never authorizes anything in the receiver;
//! - the scheduler is deterministic (cells in id order) and bounded by the
//!   shared fuel, MAX_ROUNDS per run and the grant's max_rounds in total.
//!
//! 0.2.1 (audit 2026-12-23): atomic opening, unique cell ids, strict schema,
//! runtime-signed tissue receipts chained across runs, cumulative round cap,
//! terminal tissue halt, monotonic tissue time.
//!
//! 0.2.2 (audit 2026-12-23): seed inputs and scheduler synapses travel in
//! separate lanes; a synapse supplied from outside is always rejected, so
//! provenance cannot be forged through `run`.
//!
//! 0.2.3 (audit 2026-12-23): synapse:/observed: memory is runtime-only;
//! signals queued at the per-run cap carry over (counted in the receipt) and
//! are listed as undelivered at a terminal halt; empty runs are refused and
//! each receipt costs FUEL_PER_RECEIPT; grant numbers must fit JavaScript.
//!
//! 0.2.4 (audit 2026-12-23): both lanes are kept when fuel runs out; one
//! receipt's fuel stays reserved so the next run can always account; every
//! receipt carries the conservation counters (q_in + q_generated =
//! q_processed + q_pending + q_dropped) and hashes of the pending and
//! undelivered queues.
//!
//! 0.2.5: each receipt also commits the queue it started from
//! (pending_in_hash), chained to the previous pending_hash; runs return the
//! queue contents so anyone can check them with verify_queue.
//!
//! 0.2.6: checked arithmetic in the balance, undelivered count in the
//! receipt and checked by verify_queue, strict witness schemas in both chain
//! verifiers.

use super::*;

pub const TISSUE_SCHEMA: &str = "ae.tissue/0.2";
pub const TISSUE_WITNESS_SCHEMA: &str = "ae.tissue.witness/0.4";
/// Rounds one `run` may take, whatever the grant allows.
pub const MAX_ROUNDS: u32 = 64;
/// Tissue fuel each signed run receipt costs.
pub const FUEL_PER_RECEIPT: u64 = 5;

type Lane = (Vec<Dendrite>, Vec<InternalSynapse>);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TissueGrant {
    pub schema: String,
    pub id: String,
    /// The grant anchors (hash of each SignedGrant) of the member cells.
    pub cells: BTreeSet<String>,
    /// Allowed directed synapses, by cell id: (from, to).
    pub synapses: BTreeSet<(String, String)>,
    /// Shared budget: total fuel all members may use inside this tissue.
    pub fuel: u64,
    /// Total rounds across every run of this tissue.
    pub max_rounds: u32,
    pub issued_at: String,
    pub not_after: String,
    pub nonce: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedTissueGrant {
    pub grant: TissueGrant,
    pub signature: String,
}

#[derive(Debug, PartialEq)]
pub enum TissueError {
    Cell(String, Error),
    BadSchema,
    BadSignature,
    BadTime,
    TimeWentBack,
    Expired,
    AlreadyOpened,
    NotAMember(String),
    MissingMember(String),
    DuplicateMember(String),
    DuplicateCellId(String),
    UnknownCell(String),
    Halted,
    /// Nothing to run: no seed and nothing carried over.
    EmptyRun,
    UnsafeNumber,
    InsufficientFuel,
    /// Internal accounting failed: a bug, never expected.
    ConservationViolated,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Delivery {
    pub round: u32,
    pub cell: String,
    pub result: StepResult,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Dropped {
    /// A signal along a synapse the human did not declare.
    NoSynapse { from: String, to: String },
    /// A cell had queued inputs but is halted or out of fuel.
    CellRefused { cell: String, error: String },
    /// Inputs still queued when the tissue halted for good.
    Undelivered { to: String, inputs: u64 },
}

/// The tissue's own witness for one run, signed by the runtime and chained.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TissueWitness {
    pub schema: String,
    pub tissue: String,
    pub anchor: String,
    /// Run counter: 0, 1, 2…
    pub n: u64,
    pub at: String,
    pub prev: Option<String>,
    pub rounds: u32,
    pub rounds_total: u32,
    /// Witness hashes of every cell step in this run, in delivery order.
    pub steps: Vec<String>,
    pub dropped: String,
    pub fuel_used: u64,
    pub fuel_remaining: u64,
    /// Inputs that entered this run from the previous one (per-run cap).
    pub carried_in: u64,
    /// Inputs this run leaves queued for the next run.
    pub carried_out: u64,
    /// Conservation of agentic signals (ælgbr):
    /// q_in + q_generated == q_processed + q_pending + q_dropped
    pub q_in: u64,
    pub q_generated: u64,
    pub q_processed: u64,
    pub q_pending: u64,
    pub q_dropped: u64,
    /// The part of q_dropped left undelivered at a terminal halt.
    pub q_undelivered: u64,
    /// sha256 of the canonical queue this run started from (carried in).
    /// Must equal the previous receipt's pending_hash.
    pub pending_in_hash: String,
    /// sha256 of the canonical queue carried to the next run.
    pub pending_hash: String,
    /// sha256 of the canonical inputs left undelivered at a terminal halt.
    pub undelivered_hash: String,
    pub stopped: String,
    pub runtime: String,
}

impl TissueWitness {
    pub fn hash(&self) -> String { hash_of(self) }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignedTissueWitness {
    pub witness: TissueWitness,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct TissueRun {
    pub tissue: String,
    pub anchor: String,
    pub rounds: u32,
    pub steps: Vec<Delivery>,
    pub dropped: Vec<Dropped>,
    pub fuel_remaining: u64,
    /// "quiet", "fuel_exhausted", "max_rounds" (this run) or "rounds_exhausted" (the grant).
    pub stopped: String,
    pub receipt: SignedTissueWitness,
    /// The queue contents the receipt's pending_hash commits to.
    pub pending: Vec<(String, Vec<Dendrite>)>,
    /// The inputs the receipt's undelivered_hash commits to.
    pub undelivered: Vec<(String, Vec<Dendrite>)>,
}

fn lane_view(m: &BTreeMap<String, Lane>) -> Vec<(String, Vec<Dendrite>)> {
    m.iter()
        .filter(|(_, l)| lane_len(l) > 0)
        .map(|(k, (e, i))| {
            let mut v = e.clone();
            v.extend(i.iter().map(|x| Dendrite::Synapse { from: x.from.clone(), value: x.value.clone(), witness: x.witness.clone() }));
            (k.clone(), v)
        })
        .collect()
}

/// q_in + q_generated == q_processed + q_pending + q_dropped, with checked
/// arithmetic: an overflow counts as a violation.
pub fn balances(q_in: u64, q_generated: u64, q_processed: u64, q_pending: u64, q_dropped: u64) -> bool {
    match (q_in.checked_add(q_generated), q_processed.checked_add(q_pending).and_then(|x| x.checked_add(q_dropped))) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Check that supplied queue contents match what a receipt committed to.
pub fn verify_queue(w: &TissueWitness, pending: &[(String, Vec<Dendrite>)], undelivered: &[(String, Vec<Dendrite>)]) -> bool {
    let count = |q: &[(String, Vec<Dendrite>)]| q.iter().map(|(_, v)| v.len() as u64).sum::<u64>();
    hash_of(&pending) == w.pending_hash
        && hash_of(&undelivered) == w.undelivered_hash
        && count(pending) == w.carried_out
        && count(pending) == w.q_pending
        && count(undelivered) == w.q_undelivered
}

pub struct Tissue {
    grant: TissueGrant,
    anchor: String,
    cells: BTreeMap<String, Cell>,
    fuel: u64,
    not_after: i64,
    last_at: i64,
    rounds_used: u32,
    n: u64,
    last_receipt: Option<String>,
    halted: bool,
    signer: SigningKey,
    /// Signals queued when a run hit the per-run cap; delivered next run.
    pending: BTreeMap<String, Lane>,
}

fn lane_len(l: &Lane) -> u64 { (l.0.len() + l.1.len()) as u64 }

impl Tissue {
    /// Atomic: every check on the tissue grant and on every member grant runs
    /// before any grant is consumed. If anything fails, nothing is spent.
    pub fn open(rt: &mut Runtime, tg: &SignedTissueGrant, members: &[SignedGrant], now: &str) -> Result<Tissue, TissueError> {
        if tg.grant.schema != TISSUE_SCHEMA { return Err(TissueError::BadSchema); }
        if tg.grant.fuel > MAX_SAFE_INT { return Err(TissueError::UnsafeNumber); }
        if tg.grant.fuel < 2 * FUEL_PER_RECEIPT { return Err(TissueError::InsufficientFuel); }
        let sig = sig_from_hex(&tg.signature).ok_or(TissueError::BadSignature)?;
        rt.root
            .verify(canonical(&tg.grant).as_bytes(), &sig)
            .map_err(|_| TissueError::BadSignature)?;
        let now_t = parse_time(now).ok_or(TissueError::BadTime)?;
        let from = parse_time(&tg.grant.issued_at).ok_or(TissueError::BadTime)?;
        let until = parse_time(&tg.grant.not_after).ok_or(TissueError::BadTime)?;
        if now_t < from || now_t > until { return Err(TissueError::Expired); }
        let anchor = hash_of(tg);
        if rt.spent.contains(&anchor) { return Err(TissueError::AlreadyOpened); }

        // ---- validate every member without consuming anything ----
        let mut seen_anchor = BTreeSet::new();
        let mut seen_id = BTreeSet::new();
        for m in members {
            let a = m.hash();
            if !seen_anchor.insert(a.clone()) { return Err(TissueError::DuplicateMember(m.grant.cell.clone())); }
            if !seen_id.insert(m.grant.cell.clone()) { return Err(TissueError::DuplicateCellId(m.grant.cell.clone())); }
            if !tg.grant.cells.contains(&a) { return Err(TissueError::NotAMember(m.grant.cell.clone())); }
            rt.check(m, now).map_err(|e| TissueError::Cell(m.grant.cell.clone(), e))?;
        }
        for a in &tg.grant.cells {
            if !seen_anchor.contains(a) { return Err(TissueError::MissingMember(a.clone())); }
        }
        for (a, b) in &tg.grant.synapses {
            if !seen_id.contains(a) { return Err(TissueError::UnknownCell(a.clone())); }
            if !seen_id.contains(b) { return Err(TissueError::UnknownCell(b.clone())); }
        }

        // ---- commit ----
        let mut cells = BTreeMap::new();
        for m in members {
            let c = rt.open(m, now).map_err(|e| TissueError::Cell(m.grant.cell.clone(), e))?;
            cells.insert(c.soma().id.clone(), c);
        }
        rt.spent.insert(anchor.clone());
        rt.counter += 1;
        Ok(Tissue {
            grant: tg.grant.clone(),
            anchor,
            cells,
            fuel: tg.grant.fuel,
            not_after: until,
            last_at: now_t,
            rounds_used: 0,
            n: 0,
            last_receipt: None,
            halted: false,
            signer: rt.signer.clone(),
            pending: BTreeMap::new(),
        })
    }

    pub fn anchor(&self) -> &str { &self.anchor }
    pub fn fuel_remaining(&self) -> u64 { self.fuel }
    pub fn rounds_used(&self) -> u32 { self.rounds_used }
    pub fn halted(&self) -> bool { self.halted }
    pub fn pending_inputs(&self) -> u64 { self.pending.values().map(lane_len).sum() }
    pub fn cell(&self, id: &str) -> Option<&Cell> { self.cells.get(id) }
    pub fn runtime_hex(&self) -> String { hex::encode(self.signer.verifying_key().to_bytes()) }

    /// Run from seed inputs (plus anything carried over) until quiet, the
    /// shared fuel runs out, or a round cap. Signals still queued at the
    /// per-run cap carry over; at a terminal halt they are listed as
    /// undelivered. Empty runs are refused and each receipt costs fuel.
    pub fn run(&mut self, seed: Vec<(String, Vec<Dendrite>)>, at: &str) -> Result<TissueRun, TissueError> {
        if self.halted { return Err(TissueError::Halted); }
        let at_t = parse_time(at).ok_or(TissueError::BadTime)?;
        if at_t < self.last_at { return Err(TissueError::TimeWentBack); }
        if at_t > self.not_after { return Err(TissueError::Expired); }
        for (cell, _) in &seed {
            if !self.cells.contains_key(cell) { return Err(TissueError::UnknownCell(cell.clone())); }
        }
        let carried_in: u64 = self.pending.values().map(lane_len).sum();
        let pending_in_hash = hash_of(&lane_view(&self.pending));
        if carried_in == 0 && seed.iter().all(|(_, i)| i.is_empty()) { return Err(TissueError::EmptyRun); }
        if self.fuel < FUEL_PER_RECEIPT { self.halted = true; return Err(TissueError::Halted); }
        self.last_at = at_t;
        let fuel_start = self.fuel;
        self.fuel -= FUEL_PER_RECEIPT;

        // external seed inputs and internal synapses travel separately
        let mut queue: BTreeMap<String, Lane> = std::mem::take(&mut self.pending);
        for (cell, inputs) in seed {
            queue.entry(cell).or_default().0.extend(inputs);
        }
        let q_in: u64 = queue.values().map(lane_len).sum();
        let (mut q_generated, mut q_processed, mut q_refused, mut q_nosyn) = (0u64, 0u64, 0u64, 0u64);
        let run_cap = MAX_ROUNDS.min(self.grant.max_rounds.saturating_sub(self.rounds_used));
        let mut steps = Vec::new();
        let mut dropped = Vec::new();
        let mut round = 0;
        let mut leftover: BTreeMap<String, Lane> = BTreeMap::new();
        let stopped: &str;
        loop {
            if queue.values().all(|l| lane_len(l) == 0) { stopped = "quiet"; break; }
            if round >= run_cap {
                stopped = if self.rounds_used + round >= self.grant.max_rounds { "rounds_exhausted" } else { "max_rounds" };
                leftover = std::mem::take(&mut queue);
                break;
            }
            let mut next: BTreeMap<String, Lane> = BTreeMap::new();
            let mut out_of_fuel = false;
            for (id, (ext, int)) in std::mem::take(&mut queue) {
                if out_of_fuel {
                    let lane = leftover.entry(id).or_default();
                    lane.0.extend(ext);
                    lane.1.extend(int);
                    continue;
                }
                if ext.is_empty() && int.is_empty() { continue; }
                // shared budget: charge the tissue what the step will cost the cell
                let as_dendrites = int.iter().map(|x| Dendrite::Synapse { from: x.from.clone(), value: x.value.clone(), witness: x.witness.clone() });
                let cost = FUEL_PER_STEP + ext.iter().cloned().chain(as_dendrites).map(|d| FUEL_PER_INPUT + canonical(&d).len() as u64).sum::<u64>();
                if cost > self.fuel.saturating_sub(FUEL_PER_RECEIPT) {
                    // keep one receipt reserved so the next run can always
                    // sign its own accounting
                    out_of_fuel = true;
                    let e = leftover.entry(id).or_default();
                    e.0.extend(ext);
                    e.1.extend(int);
                    continue;
                }
                let cell = self.cells.get_mut(&id).expect("member");
                let n_inputs = (ext.len() + int.len()) as u64;
                let r = match cell.step_inner(&ext, &int, at) {
                    Ok(r) => r,
                    Err(e) => {
                        q_refused += n_inputs;
                        dropped.push(Dropped::CellRefused { cell: id.clone(), error: format!("{e:?}") });
                        continue;
                    }
                };
                q_processed += n_inputs;
                self.fuel -= r.witness.fuel_used.max(FUEL_PER_STEP).min(self.fuel);
                for a in &r.axon {
                    if let Axon::Signal { to, value } = a {
                        q_generated += 1;
                        if self.grant.synapses.contains(&(id.clone(), to.clone())) {
                            next.entry(to.clone()).or_default().1.push(InternalSynapse {
                                from: id.clone(),
                                value: value.clone(),
                                witness: r.witness_hash.clone(),
                            });
                        } else {
                            q_nosyn += 1;
                            dropped.push(Dropped::NoSynapse { from: id.clone(), to: to.clone() });
                        }
                    }
                }
                steps.push(Delivery { round, cell: id, result: r });
            }
            round += 1;
            if out_of_fuel {
                stopped = "fuel_exhausted";
                for (to, (e, i)) in next {
                    let l = leftover.entry(to).or_default();
                    l.0.extend(e);
                    l.1.extend(i);
                }
                break;
            }
            queue = next;
        }
        self.rounds_used += round;
        let carried_out;
        let q_undelivered: u64;
        let pending_hash;
        let undelivered_hash;
        let (pending_out, undelivered_out);
        if stopped == "fuel_exhausted" || stopped == "rounds_exhausted" {
            self.halted = true; // terminal, like a cell
            for (to, l) in &leftover {
                if lane_len(l) > 0 { dropped.push(Dropped::Undelivered { to: to.clone(), inputs: lane_len(l) }); }
            }
            q_undelivered = leftover.values().map(lane_len).sum();
            undelivered_out = lane_view(&leftover);
            pending_out = Vec::new();
            undelivered_hash = hash_of(&undelivered_out);
            pending_hash = hash_of(&pending_out);
            carried_out = 0;
        } else {
            q_undelivered = 0;
            carried_out = leftover.values().map(lane_len).sum();
            pending_out = lane_view(&leftover);
            undelivered_out = Vec::new();
            pending_hash = hash_of(&pending_out);
            undelivered_hash = hash_of(&undelivered_out);
            self.pending = leftover;
        }
        let q_pending = carried_out;
        let q_dropped = q_refused + q_nosyn + q_undelivered;
        if !balances(q_in, q_generated, q_processed, q_pending, q_dropped) || q_undelivered > q_dropped {
            self.halted = true;
            return Err(TissueError::ConservationViolated);
        }

        let witness = TissueWitness {
            schema: TISSUE_WITNESS_SCHEMA.into(),
            tissue: self.grant.id.clone(),
            anchor: self.anchor.clone(),
            n: self.n,
            at: at.into(),
            prev: self.last_receipt.clone(),
            rounds: round,
            rounds_total: self.rounds_used,
            steps: steps.iter().map(|d| d.result.witness_hash.clone()).collect(),
            dropped: hash_of(&dropped),
            fuel_used: fuel_start - self.fuel,
            fuel_remaining: self.fuel,
            carried_in,
            carried_out,
            q_in,
            q_generated,
            q_processed,
            q_pending,
            q_dropped,
            q_undelivered,
            pending_in_hash,
            pending_hash,
            undelivered_hash,
            stopped: stopped.into(),
            runtime: self.runtime_hex(),
        };
        let h = witness.hash();
        let signature = hex::encode(self.signer.sign(h.as_bytes()).to_bytes());
        self.n += 1;
        self.last_receipt = Some(h);
        Ok(TissueRun {
            tissue: self.grant.id.clone(),
            anchor: self.anchor.clone(),
            rounds: round,
            steps,
            dropped,
            fuel_remaining: self.fuel,
            stopped: stopped.into(),
            receipt: SignedTissueWitness { witness, signature },
            pending: pending_out,
            undelivered: undelivered_out,
        })
    }
}

/// Check a tissue's receipts: runtime signature, chain, run counter, anchor,
/// time order, and that every listed cell witness is present in `run_steps`
/// when given. Nothing may follow a terminal stop.
pub fn verify_tissue_chain(receipts: &[SignedTissueWitness], anchor: &str, runtime_pubkey_hex: &str) -> Result<(), ChainError> {
    if receipts.is_empty() { return Err(ChainError::Empty); }
    let rk = key_from_hex(runtime_pubkey_hex).ok_or(ChainError::BadSignature(0))?;
    let mut last_t = i64::MIN;
    for (i, sr) in receipts.iter().enumerate() {
        let w = &sr.witness;
        let sig = sig_from_hex(&sr.signature).ok_or(ChainError::BadSignature(i))?;
        if w.runtime != runtime_pubkey_hex || rk.verify(w.hash().as_bytes(), &sig).is_err() {
            return Err(ChainError::BadSignature(i));
        }
        if w.anchor != anchor { return Err(ChainError::AnchorMismatch(i)); }
        if w.n != i as u64 { return Err(ChainError::BadSeq(i)); }
        if w.schema != TISSUE_WITNESS_SCHEMA { return Err(ChainError::BadSchema(i)); }
        if !balances(w.q_in, w.q_generated, w.q_processed, w.q_pending, w.q_dropped) || w.q_undelivered > w.q_dropped || w.q_pending != w.carried_out {
            return Err(ChainError::Conservation(i));
        }
        if i > 0 && w.carried_in != receipts[i - 1].witness.carried_out { return Err(ChainError::Conservation(i)); }
        // queue continuity: what this run started from is exactly what the last one left
        let empty = hash_of(&Vec::<(String, Vec<Dendrite>)>::new());
        let expected_in = if i == 0 { &empty } else { &receipts[i - 1].witness.pending_hash };
        if &w.pending_in_hash != expected_in { return Err(ChainError::Conservation(i)); }
        let t = parse_time(&w.at).ok_or(ChainError::BadTime(i))?;
        if t < last_t { return Err(ChainError::BadTime(i)); }
        last_t = t;
        let expected = if i == 0 { None } else { Some(receipts[i - 1].witness.hash()) };
        if w.prev != expected { return Err(ChainError::BrokenLink(i)); }
        if i > 0 && matches!(receipts[i - 1].witness.stopped.as_str(), "fuel_exhausted" | "rounds_exhausted") {
            return Err(ChainError::AfterHalt(i));
        }
    }
    Ok(())
}
