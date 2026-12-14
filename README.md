# solana-pq-multisig

A Solana multisig where each member signs with **Ed25519**, **Falcon-512** or
**ML-DSA-44**, with the post-quantum signatures verified on-chain. The target
demo is a 2-of-3 vault (Falcon-512 + ML-DSA-44 + Ed25519) that moves SOL once
both post-quantum members approve.

## Status: work in progress

| Part | State |
|---|---|
| `crates/pq-verify`: `no_std` SHAKE128/256, NTT, Falcon-512 and ML-DSA-44 verifiers | written, **not yet compiled or tested** |
| `programs/pq-multisig`: on-chain program (pinocchio 0.12) | not started |
| `cli`: key generation, signing, end-to-end demo | not started |

Nothing here has run yet. Treat it as a draft until tests against `fips204`
and `fn-dsa` pass.

## Design

- **Falcon-512**: round-3 Falcon / PQClean encoding (897-byte keys,
  signatures up to 752 bytes, padded 666-byte form accepted). Hash-to-point
  is SHAKE256(nonce || message), the same as `fn-dsa` 0.3 with
  `HASH_ID_ORIGINAL_FALCON`.
- **ML-DSA-44**: FIPS 204, pure mode with a context string.
- Key preparation is separate from verification, so a program can store
  derived values once per key: Falcon's `NTT(h)`, and ML-DSA's `tr` and
  `NTT(t1 * 2^d)`, plus optionally the expanded `A_hat`.
- No large stack arrays (sBPF frames are 4 KB), and reduction is plain `%`
  because sBPF has single-instruction 64-bit multiply and modulo.
- Keys (2.2 KB) and signatures (up to 2.4 KB) exceed Solana's 1232-byte
  transaction limit, so they are uploaded into accounts in chunks before
  verification.

## License

Apache-2.0
