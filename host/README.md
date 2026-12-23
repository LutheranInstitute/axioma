# Axioma 0.3.1 · The Sovereign Host + freshness (proposed, on branch)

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

A restored host comes back **loaded, not authorized**. It executes only after `authorize` with **freshness established outside the host** (`ae.freshness/0.1`): the host generates a random 32-byte challenge; the human's device, which keeps the latest checkpoint, signs which checkpoint is its latest in answer to that challenge. The host refuses if the attestation is missing (`FreshnessUnproven`), answers another challenge (`ChallengeMismatch`, a replay), or names a newer checkpoint than the one presented (`StaleCheckpoint`). Each challenge is answered once. The same rule applies to a host that opens the grant from genesis.

A snapshot behind the checkpoint is a rollback; one ahead of it holds transitions the human never sealed. Both are refused.

## Demonstration
    cd host && cargo run --release -- demo ./demo
    cargo run --release -- inspect ./demo/machine-b ./demo/human/checkpoint-2.json

31 checks, written to `demo/demo-receipt.json`: refuse to run before a checkpoint; three transitions on A; the human seals seq 3; **an older, correctly signed snapshot is refused**; an older checkpoint with its matching snapshot is refused; a tampered snapshot is refused; B refuses A's checkpoint and an edited one; the human signs a checkpoint naming B; **B replays, matches the signed state and resumes**; transition 4 runs on B; the lease refuses an unpaid step; A refuses the latest checkpoint; both evidence logs verify. `cargo test` adds determinism (verdicts and states; challenges are random by design), evidence-tamper, read-only-inspect and the brand-new-host test `h5`.

## Honest limits
- 0.3.0 failed the trust-boundary test: a wiped machine with A's key and no local record accepted checkpoint 0 and executed (reproduced 2026-12-23). 0.3.1 refuses it (`h5`, and the ADV checks in the demo).
- Freshness now depends on the human's device being reachable and keeping the latest checkpoint. Offline, the host cannot execute; that is the intended trade. If the human's root key or device is compromised, freshness falls with it. A transparency log or a second witness could share the role; not built.
- The challenge is only as unpredictable as the OS random source (`getrandom`).
- A host fed only an old checkpoint could fork offline; its work can never be sealed, because the human's next checkpoint extends the latest one (`prev`, `epoch`).
- On migration, B re-signs the replayed history with its own key; A's chain stays as evidence in the lineage. B attests that it recomputed it, not that A's key signed it.
- Keys in the demo are fixed public TEST keys. Key custody, revocation, RFC 8785 and cross-runtime synapses remain open.
