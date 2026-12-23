/**
 * æ · the agentic neuron · SSI (Super Specialized Intelligence)
 * ælgbr spec v0.11 · codemode contract for axioma-core 0.2.6 (Neuromitosis 0.2)
 * Mirrors the Rust types field for field (serde JSON). Rust/WASM enforces; this only describes.
 * Three signatures, three claims: human → authority · executor → effects · runtime → computation.
 * Intelligence propagates. Authority does not. (HUMAN://ROOT)
 */
declare namespace Ae {
  type Sha256 = string;          // 64 hex chars
  type Rfc3339 = string;         // with offset, e.g. "2026-12-23T00:31:00-06:00"; never earlier than the last step
  type Json = null | boolean | number | string | Json[] | { [k: string]: Json };

  interface Soma {
    id: string;
    specialty: string;
    seq: number;
    memory: Record<string, Json>;     // isolated; keys "synapse:*" and "observed:*" are runtime-only
    pending: Record<string, string>;  // call_id -> tool, authorized and not yet observed
  }

  /** Signed by the human root key (ed25519 over canonical JSON). Bound to one cell. */
  interface Grant {
    schema: "ae.grant/0.3";
    cell: string;
    specialty: string;
    allow_tools: Record<string, string>;  // tool -> executor ed25519 public key (hex); default deny
    fuel: number;                     // the only fuel this cell will ever get; keep <= 2^53 - 1 for JS hosts
    issued_at: Rfc3339;
    not_after: Rfc3339;
    nonce: string;
  }
  interface SignedGrant { grant: Grant; signature: string }

  type Dendrite =
    | { kind: "context"; key: string; value: Json }
    | { kind: "emit"; to: string; value: Json }
    | { kind: "propose_tool"; tool: string; args: Json }
    | { kind: "tool_result"; call_id: string; value: Json; signature: string }   // executor signs canonical {call_id, value}
    | { kind: "synapse"; from: string; value: Json; witness: Sha256 };          // built by the scheduler only; if a caller sends one it is rejected

  type Axon =
    | { kind: "signal"; to: string; value: Json }
    | { kind: "proposed"; tool: string; args: Json }
    | { kind: "authorized"; call_id: string; tool: string; args: Json; grant: Sha256 }  // not executed by the core
    | { kind: "observed"; call_id: string; tool: string; value: Json }
    | { kind: "request_human"; tool: string; reason: string }
    | { kind: "rejected"; reason: string }
    | { kind: "halt"; reason: "fuel_exhausted" };

  interface Witness {
    schema: "ae.witness/0.5";
    cell: string;
    n: number;                        // strict 0,1,2… including halts
    soma_seq: number;
    at: Rfc3339;
    prev: Sha256 | null;
    anchor: Sha256;                   // hash of the SignedGrant
    soma_before: Sha256;
    inputs: Sha256;
    soma_after: Sha256;
    outputs: Sha256;
    fuel_used: number;
    fuel_remaining: number;
    runtime: string;                  // runtime ed25519 public key (hex)
  }

  interface StepResult { soma: Soma; axon: Axon[]; witness: Witness; witness_hash: Sha256; signature: string }

  interface SignedLedger {
    ledger: { schema: "ae.ledger/0.1"; runtime: string; counter: number; spent: Sha256[] };
    signature: string;              // runtime signature; persist it with its counter somewhere durable
  }

  /** Neuromitosis: æ + æ → ææ. Human signs the composition; each member keeps its own grant. */
  interface TissueGrant {
    schema: "ae.tissue/0.2";
    id: string;
    cells: Sha256[];                  // member grant anchors
    synapses: [string, string][];     // allowed (from, to) by cell id
    fuel: number;                     // shared cap across all members
    max_rounds: number;               // cumulative across every run; per run still <= 64
    issued_at: Rfc3339;
    not_after: Rfc3339;
    nonce: string;
  }
  interface SignedTissueGrant { grant: TissueGrant; signature: string }
  type Dropped =
    | { kind: "no_synapse"; from: string; to: string }
    | { kind: "cell_refused"; cell: string; error: string }
    | { kind: "undelivered"; to: string; inputs: number };
  interface TissueRun {
    tissue: string; anchor: Sha256; rounds: number;   // rounds <= 64
    steps: { round: number; cell: string; result: StepResult }[];
    dropped: Dropped[];
    fuel_remaining: number;
    stopped: "quiet" | "fuel_exhausted" | "max_rounds" | "rounds_exhausted";   // the last two halt nothing / halt the tissue
    receipt: { witness: TissueWitness; signature: string };
    pending: [string, Dendrite[]][];      // contents behind pending_hash
    undelivered: [string, Dendrite[]][];  // contents behind undelivered_hash
  }
  interface TissueWitness {
    schema: "ae.tissue.witness/0.4";
    tissue: string; anchor: Sha256; n: number; at: Rfc3339; prev: Sha256 | null;
    rounds: number; rounds_total: number;
    steps: Sha256[];                  // every cell witness hash in this run
    dropped: Sha256; fuel_used: number; fuel_remaining: number;
    carried_in: number; carried_out: number;   // signals moved across the per-run cap
    // conservation: q_in + q_generated === q_processed + q_pending + q_dropped
    q_in: number; q_generated: number; q_processed: number; q_pending: number; q_dropped: number;
    q_undelivered: number;            // part of q_dropped; equals the undelivered contents
    pending_in_hash: Sha256;          // == previous receipt pending_hash (continuity)
    pending_hash: Sha256; undelivered_hash: Sha256;   // commit the queue contents, not just counts
    stopped: string; runtime: string; // runtime signs sha256(canonical(witness)) as ASCII hex
  }

  type Err =
    | "BadKey" | "BadSignature" | "BadTime" | "TimeWentBack" | "GrantNotYetValid"
    | "GrantExpired" | "GrantAlreadyOpened" | "LoftTooDeep" | "FuelExhausted" | "Halted" | "BadLedger" | "BadSchema" | "UnsafeNumber" | "EmptyRun" | "InsufficientFuel" | "ConservationViolated";
  type Result<T> = { ok: T } | { err: Err | string };

  /** WASM surface. One root per instance, one open cell per instance; the soma is never passed in. */
  interface Runtime {
    init(a: { root?: string; runtime_seed: string; ledger?: SignedLedger }): Result<{ version: "0.2.6"; root_pinned_at_build: boolean; runtime: string }>;   // host only: never give runtime_seed to generated code
    open(a: { grant: SignedGrant; now: Rfc3339 }): Result<{ anchor: Sha256; fuel: number; soma: Soma }>;
    step(a: { inputs: Dendrite[]; at: Rfc3339 }): Result<StepResult>;
    tissue_open(a: { tissue: SignedTissueGrant; members: SignedGrant[]; now: Rfc3339 }): Result<{ anchor: Sha256; fuel: number }>;
    tissue_run(a: { seed: [string, Dendrite[]][]; at: Rfc3339 }): Result<TissueRun>;
    ledger(): Result<SignedLedger>;   // persist this; pass it to init after a restart
  }
}

/** The one global an LLM gets in codemode. */
declare const ae: Ae.Runtime;

/* Example:
// host: ae.init({ runtime_seed, ledger });  (generated code never sees runtime_seed or WASM memory)
const o = ae.open({ grant: signedByHuman, now: "2026-12-23T00:30:00-06:00" });
const r = ae.step({ inputs: [{ kind: "propose_tool", tool: "registro.consultar", args: { finca: 1 } }], at: "2026-12-23T00:31:00-06:00" });
// The host, not the LLM, executes r.ok.axon[1] if it is "authorized", then:
// ae.step({ inputs: [{ kind: "tool_result", call_id, value, signature: executorSig }], at: ... });
*/
