# Third-party licenses

axioma-core is Apache-2.0. Its Rust dependencies (from Cargo.lock, checked against crates.io on 2026-12-23 and on every CI run with `cargo deny check licenses`) are all permissive:

- MIT OR Apache-2.0 (or Apache-2.0 OR MIT): serde, serde_json, serde_core, serde_derive, sha2, digest, block-buffer, crypto-common, hex, itoa, cfg-if, cpufeatures, getrandom, rand_core, libc, proc-macro2, quote, syn, semver, rustc_version, typenum, version_check, ed25519, signature, pkcs8, spki, der, const-oid, base64ct, zeroize, curve25519-dalek-derive
- MIT: generic-array, zmij
- BSD-3-Clause: ed25519-dalek, curve25519-dalek, subtle (keep their copyright notices when redistributing binaries)
- MIT OR Apache-2.0 OR BSD-1-Clause: fiat-crypto
- Unlicense OR MIT: memchr
- (MIT OR Apache-2.0) AND Unicode-3.0: unicode-ident (build time only)
- Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT: wasi

No model weights, datasets, recordings, images or fonts are included.
