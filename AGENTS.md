# AGENTS.md

Guidance for AI coding agents (Claude Code, Codex, Cursor, Gemini CLI, Copilot and others)
working in this repository. Humans: start with [README.md](README.md).

## What this is

A Solana multisig whose members sign with Ed25519, Falcon-512 or ML-DSA-44. The post-quantum
signatures are verified on-chain by the program (pinocchio 0.12), using the `no_std`
verifiers in `crates/pq-verify`. `cli` (`pqms`) runs a 2-of-3 demo end to end.

**Status:** builds, tests pass, and the full demo runs on a local validator (Agave 4.5.0,
platform-tools v1.58). Not yet run on devnet or mainnet. Unaudited.

## Layout

| Path | What |
|---|---|
| `crates/pq-verify/src/keccak.rs` | Keccak-f[1600], SHAKE128/256 |
| `crates/pq-verify/src/ntt.rs` | negacyclic NTT (FIPS 204 layout), shared by both schemes |
| `crates/pq-verify/src/falcon512.rs` | Falcon-512 verify (round-3 / PQClean encoding) + key preparation |
| `crates/pq-verify/src/mldsa44.rs` | ML-DSA-44 verify (FIPS 204) + `tr`, `NTT(t1·2^d)`, `Â` preparation |
| `crates/pq-verify/tests/cross_check.rs` | accept/reject tests against `fips204` and `fn-dsa` 0.3 |
| `programs/pq-multisig/src/state.rs` | account layouts, seeds, instruction tags, proposal encoding, signed messages; host + sBPF, shared with the CLI |
| `programs/pq-multisig/src/processor.rs` | instruction handlers (sBPF only) |
| `cli/src/solana.rs` | legacy transactions, PDAs, JSON-RPC (no solana-sdk) |
| `cli/src/keys.rs` | key files and signing (fn-dsa 0.3, fips204) |
| `cli/src/main.rs` | `pqms demo`, `pqms addresses` |

## Commands

```bash
cargo test -p pq-verify                                          # verifier cross-checks (host)
cargo build -p pqms --release                                    # CLI
scripts/build-sbf.sh                                             # program -> target/deploy/pq_multisig.so
scripts/localnet-demo.sh                                         # full demo on a throwaway local validator
solana program deploy target/deploy/pq_multisig.so
cargo run -p pqms --release -- demo --program-id <ID> --url devnet
```

## Rules

- Keep `pq-verify` `no_std` with heap buffers: sBPF stack frames are 4 KB.
- `state.rs` is the wire format. When you change a layout or an instruction, update the
  program, the CLI and the README table in the same commit.
- Falcon signing must stay on `fn-dsa` 0.3 with `HASH_ID_ORIGINAL_FALCON`. 0.4 dropped
  round-3 Falcon, and the on-chain verifier implements round 3.
- Agave 4.x archives don't ship `cargo build-sbf`; `scripts/build-sbf.sh` builds with
  platform-tools' own cargo for `sbpf-solana-solana` (SBPF v0).
- ML-DSA-44 approvals only fit in 1.4M CU with the stored `Â` (857,818 CU measured);
  without it they fail. Re-measure with `scripts/localnet-demo.sh` after verifier changes.
- Never commit `keys/`: it holds secret keys.
- Don't run the demo against mainnet without the owner's explicit approval. The CLI refuses
  unless given `--yes-mainnet`.
- Commit as `nirholas <22895867+nirholas@users.noreply.github.com>` and push to `main`.
