# Axioma 0.3.2 · The Sovereign Host + freshness + chosen guarantee (research prerelease)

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

## Two guarantees, chosen by the human per checkpoint
`ae.checkpoint/0.2` carries `freshness`, signed by HUMAN://ROOT:

| Mode | What an already-authorized host may do after the human moves authority elsewhere | Needs |
|---|---|---|
| `on_accept` (bounded lease) | Keep computing **without reaching the human's device**, until its `lease_fuel` is spent. Those transitions are witnessed but **never sealable**: the human's device seals only drafts that extend its latest checkpoint and come from the host it names. | Device reachable at accept time only. Works offline. |
| `every_step` (stop at the next step) | At most **one** previously authorized step already in flight (see below), then nothing. Every step needs a fresh attestation; the first attestation that names a newer checkpoint makes the host **drop its authority** (`authority_dropped` receipt). | Device reachable on every step. No offline work. |

Default (Yael, 2026-12-23): a grant that can reach tools drafts `every_step`; pure computation may run `on_accept`. The human can still choose either per checkpoint (`default_mode`).

**In-flight bound (review of c47d6cf, Yael, 2026-12-23).** Under `every_step`, a host can obtain a valid attestation just *before* authority moves and consume it just *after*. That is one previously authorized step, not a new authorization; the challenge is single-use, so the same attestation cannot run a second step, and the next fresh attestation makes the host drop its authority. Regression: `h6_every_step_in_flight_bound_is_one_step` and the two "in flight" demo checks. Closing this window entirely would need the device to sign the step itself (or a revocation the host must hear before committing); not built.

Demonstrated in `concurrent-on_accept/` and `concurrent-every_step/`: A keeps running while B receives its checkpoint. Under the lease, A ran 6 more transitions (414 of the 482 fuel left at handoff) and stopped at `LeaseExhausted`; its fork was refused for sealing. Under every-step, A stopped at its next step with `StaleCheckpoint { presented: 0, latest: 1 }`. In both, the human's next seal extends B. A valid witness is evidence of computation, not a new human authorization.

## Demonstration
    cd host && cargo run --release -- demo ./demo
    cargo run --release -- inspect ./demo/machine-b ./demo/human/checkpoint-2.json

44 checks, written to `demo/demo-receipt.json`: refuse to run before a checkpoint; three transitions on A; the human seals seq 3; **an older, correctly signed snapshot is refused**; an older checkpoint with its matching snapshot is refused; a tampered snapshot is refused; B refuses A's checkpoint and an edited one; the human signs a checkpoint naming B; **B replays, matches the signed state and resumes**; transition 4 runs on B; the lease refuses an unpaid step; A refuses the latest checkpoint; both evidence logs verify. `cargo test` adds determinism (verdicts and states; challenges are random by design), evidence-tamper, read-only-inspect and the brand-new-host test `h5`.

## Honest limits
- 0.3.0 failed the trust-boundary test: a wiped machine with A's key and no local record accepted checkpoint 0 and executed (reproduced 2026-12-23). 0.3.1 refuses it (`h5`, and the ADV checks in the demo).
- Freshness now depends on the human's device being reachable and keeping the latest checkpoint. Offline, the host cannot execute; that is the intended trade. If the human's root key or device is compromised, freshness falls with it. A transparency log or a second witness could share the role; not built.
- The challenge is only as unpredictable as the OS random source (`getrandom`).
- A host fed only an old checkpoint could fork offline; its work can never be sealed, because the human's next checkpoint extends the latest one (`prev`, `epoch`).
- On migration, B re-signs the replayed history with its own key; A's chain stays as evidence in the lineage. B attests that it recomputed it, not that A's key signed it.
- Keys in the demo are fixed public TEST keys. Key custody, revocation, RFC 8785 and cross-runtime synapses remain open.


## 0.3.3 · æ🔐 passkey approval (research branch, TEST credential only)

A WebAuthn assertion is **not** a drop-in Ed25519 checkpoint signature: the authenticator signs `authenticatorData || SHA-256(clientDataJSON)`, and the browser writes `clientDataJSON`. `src/passkey.rs` accepts an assertion only when all of this is bound and checked:

| bound | how |
| --- | --- |
| intended action + exact checkpoint | `ae.seal.approval/0.1` names `seal_checkpoint`, `hash_of(Checkpoint)`, epoch and host; its canonical SHA-256 **is** the WebAuthn challenge |
| fresh challenge | a 32-byte nonce issued by the verifier, used once |
| origin | `clientDataJSON.origin` must be exactly `https://seal.cli.llc`; `type` = `webauthn.get`; cross-origin refused |
| relying party | `rpIdHash` = SHA-256(`seal.cli.llc`) — not `cli.llc`, not a GitHub Pages origin; user presence **and** user verification required |
| credential | enrolled id + P-256 key (ES256); a signature counter that is used never goes backwards |

Tests `p01`–`p15` (`tests/passkey.rs`) use a **simulated authenticator with a fixed TEST P-256 key**: the exact approval passes; GitHub Pages origin, parent-domain origin, broad RP ID, another checkpoint, another action, a reused nonce, missing UV, cross-origin, an assertion for another approval, another key, tampered client data, a registration ceremony and a stale counter are refused.

**Not done, on purpose.** No real key enrollment; no real browser assertion yet; `Host::authorize` does not read the approval, and the HUMAN://ROOT TEST key is not replaced. An approval proves an enrolled passkey approved one exact checkpoint, **not which physical device** answered: an iCloud-synced passkey can live on several devices. The control room at `seal.cli.llc` will be private and separate from the public museum; it does not exist yet (no DNS, no page).

### Control room prototype (`axioma-seal`, private, TEST only)
`src/seal.rs` keeps server-side state in one directory: enrolled TEST credentials and their counters, and each **pending approval** with its exact checkpoint hash, approval hash, nonce and expiry. An approval is accepted only if that pending entry exists, has not expired and names the same checkpoint; it is then **consumed once**, also across restarts (state written atomically, receipts appended to `seal-receipts.jsonl`). A refused attempt does not consume it. Enrollment accepts only a registration ceremony at `seal.cli.llc` (attestation `none`, ES256, UV) with a label starting `TEST`. `axioma-seal <dir> [port]` serves the page and JSON on **127.0.0.1 only**; it has no execution endpoints. Tests `s01`–`s18`: `/begin` accepts only zero-fuel TEST checkpoints, and of two simultaneous submissions exactly one wins. The DNS/TLS change is prepared, not applied: `SEAL-DNS-PLAN.md`.
