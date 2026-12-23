# Axioma 0.3.0 · The Sovereign Host (proposed, on branch)

A reference host in Rust around the **frozen axioma-core 0.2.6**. The core is not modified: `src/lib.rs` and `src/tissue.rs` keep the sha256 in `receipts/0.2.6-local-build.json`.

> Intelligence can migrate; human authority cannot be inherited.

| Scheme | In this host |
|---|---|
| `æ⛽️://` | Meters compute. A step runs only inside the fuel lease the human signed; the cost is computed with the core's public formula, so the host refuses before the core spends. |
| `æ🔏://` | Persists authenticated evidence: host-signed, hash-chained receipts (`evidence.jsonl`, refusals included) and a host-signed snapshot after every transition. |
| `HUMAN://ROOT` | Signs checkpoints (`ae.checkpoint/0.1`): epoch, prev, **the one host allowed to execute**, grant anchor, seq, state hash, witness-chain head, evidence head, fuel lease. |
| `æ:///` | A read-only manifest (`ae.host.manifest/0.1`) for æ Studio. It executes nothing. Tools stay proposed by the core; MCP is not wired. |

## How resume works
The 0.2.6 core cannot export a live cell. A host restores by **deterministic replay** of the recorded transitions under its own key, and accepts the result only if:
1. the snapshot signature verifies under the key of the host that wrote it (authentic, not authority);
2. the writer's witness chain verifies, and every replayed witness matches it on all key-independent fields;
3. the human checkpoint verifies under HUMAN://ROOT, **names this host**, has the same anchor, the same seq, the same state hash and the same chain head;
4. its epoch is not lower than one this machine already accepted.

A snapshot behind the checkpoint is a rollback; one ahead of it holds transitions the human never sealed. Both are refused.

## Demonstration
    cd host && cargo run --release -- demo ./demo
    cargo run --release -- inspect ./demo/machine-b ./demo/human/checkpoint-2.json

22 checks, written to `demo/demo-receipt.json`: refuse to run before a checkpoint; three transitions on A; the human seals seq 3; **an older, correctly signed snapshot is refused**; an older checkpoint with its matching snapshot is refused; a tampered snapshot is refused; B refuses A's checkpoint and an edited one; the human signs a checkpoint naming B; **B replays, matches the signed state and resumes**; transition 4 runs on B; the lease refuses an unpaid step; A refuses the latest checkpoint; both evidence logs verify. `cargo test` adds determinism, evidence-tamper and read-only-inspect tests.

## Honest limits
- The rollback guarantee rests on the human keeping the **latest** checkpoint outside the host. A fresh machine handed an older checkpoint and its matching snapshot cannot tell on its own; the local epoch record only protects a machine that already saw a newer one. A TPM counter or a transparency log can strengthen this.
- A host fed only an old checkpoint could fork offline; its work can never be sealed, because the human's next checkpoint extends the latest one (`prev`, `epoch`).
- On migration, B re-signs the replayed history with its own key; A's chain stays as evidence in the lineage. B attests that it recomputed it, not that A's key signed it.
- Keys in the demo are fixed public TEST keys. Key custody, revocation, RFC 8785 and cross-runtime synapses remain open.
