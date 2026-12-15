# solana-pq-multisig

A Solana multisig where each member signs with **Ed25519**, **Falcon-512** or
**ML-DSA-44**, and the post-quantum signatures are verified **on-chain**, by
the program itself, with no precompile and no off-chain oracle.

The demo builds the setup that made the rounds on 2026-12-14: a 2-of-3 vault
whose members are a Falcon-512 key, an ML-DSA-44 key and a plain Ed25519
wallet. The two post-quantum members approve a transfer and the vault pays
out, while the Ed25519 member sleeps through it.

```
member 0  Falcon-512   897-byte key   666-byte signature    ✓
member 1  ML-DSA-44   1312-byte key  2420-byte signature    ✓
member 2  Ed25519       32-byte key    64-byte signature    zzz
          2 of 3 → execute
```

> **Status: runs end to end on a local validator** (Agave 4.5.0,
> platform-tools v1.58, 2026-12-15). The verifier tests pass against
> `fips204` and `fn-dsa`. The demo registers both keys, rejects a forged
> Falcon-512 approval on-chain, accepts the real Falcon-512 and ML-DSA-44
> approvals and executes. Not yet run on devnet or mainnet. Unaudited;
> don't put real funds behind it.

Measured on the local validator:

| Step | Compute units (one run; varies a little with each signature) |
|---|---|
| Falcon-512 approval (666-byte signature) | 514,193 |
| ML-DSA-44 approval (2,420-byte signature, stored `Â`) | 857,818 |
| ML-DSA-44 approval without stored `Â` | over 1,400,000: fails |
| Falcon-512 key finalize | 115,579 |
| ML-DSA-44 key finalize, then 4 × `Â` row | 406,457, then ~518,400 each |

## Layout

| Path | What |
|---|---|
| [`crates/pq-verify`](crates/pq-verify) | `no_std` SHAKE128/256, NTT, Falcon-512 and ML-DSA-44 verifiers sized for sBPF; tests against `fips204` and `fn-dsa` |
| [`programs/pq-multisig`](programs/pq-multisig) | the on-chain program ([pinocchio](https://github.com/anza-xyz/pinocchio) 0.12); `state.rs` holds the layouts and is shared with clients |
| [`cli`](cli) | `pqms`: key files, hand-rolled transactions and JSON-RPC (no `solana-sdk`), and the end-to-end `demo` |

## Run it

Needs Rust ≥ 1.89 (pinocchio 0.12) and, for the on-chain parts, the Agave
CLI. `scripts/build-sbf.sh` fetches platform-tools v1.58 itself and builds
with plain `cargo`, because Agave 4.x release archives no longer ship
`cargo build-sbf`.

```sh
cargo test -p pq-verify                     # verifier cross-checks
scripts/build-sbf.sh                        # -> target/deploy/pq_multisig.so
scripts/localnet-demo.sh                    # whole demo on a throwaway local validator

# devnet:
solana program deploy target/deploy/pq_multisig.so        # note the program id
cargo run -p pqms --release -- demo --program-id <PROGRAM_ID> --url devnet
# --no-a-hat: don't store ML-DSA's expanded matrix. Saves ~0.085 SOL rent,
# but the ML-DSA approval then exceeds the 1.4M CU limit and fails.
```

`demo` creates `keys/` (gitignored, files are mode 0600) holding the fee
payer, the Ed25519 member and both post-quantum key pairs. On devnet or
localhost it airdrops 1 SOL if the payer is short. On mainnet it refuses to
run unless you pass `--yes-mainnet`. Before the real Falcon-512 approval it submits a copy
with one byte flipped and stops unless the program rejects it. It prints
explorer links for both post-quantum approvals and for the execution.

## How it works

Post-quantum keys and signatures are larger than a Solana transaction
(1232 bytes), so they travel in pieces:

1. **Register a key** (once per key). Create a `PqKey` account owned by the
   program, `InitPqKey` with `sha256(pk)`, `WritePqKey` in chunks, then
   `FinalizePqKey`. Finalize checks the hash and stores prepared data:
   Falcon's `NTT(h)`, and ML-DSA's `tr` and `NTT(t1·2^d)`. By default (`--no-a-hat` opts out) it
   also stores ML-DSA's matrix `Â`, expanded on-chain over four more steps.
   After finalizing, the key is frozen.
2. **Create the multisig**, a PDA `["multisig", create_key]` with up to 10
   members and a threshold. A PQ member is identified by its `PqKey`
   account. The vault is the PDA `["vault", multisig]`, a System account
   that signs the proposal's instructions.
3. **Propose** a list of instructions. The program stores them with
   `hash = sha256(domain ‖ program ‖ multisig ‖ index ‖ instructions)`. Only
   the vault may be marked as a signer, and a proposal can't call back into
   this program.
4. **Approve.**
   - PQ members sign `domain ‖ ":approve" ‖ proposal ‖ hash`. ML-DSA uses the
     FIPS 204 context `solana-pq-multisig`.
   - The signature is uploaded with `WriteSig` into a PDA buffer
     `["sig", proposal, writer, member]`.
   - `ApprovePq` verifies it, sets the member's bit and closes the buffer.
   - An Ed25519 member just signs an `ApproveEd25519` transaction.
5. **Execute** once the approvals reach the threshold. Anyone can call it.
   The proposal is marked executed first, then each instruction runs by CPI
   with the vault's seeds. `CloseProposal` returns the rent to the proposer.

### The verifiers

- **Falcon-512** is round-3 Falcon, the NIST submission and PQClean format:
  hash-to-point is `SHAKE256(nonce ‖ msg)`, the public key is 897 bytes, and
  both the compressed and the padded (666-byte) signature encodings are
  accepted. Signing uses `fn-dsa` 0.3 with `HASH_ID_ORIGINAL_FALCON`; 0.4
  dropped that mode.
- **ML-DSA-44** is FIPS 204 `ML-DSA.Verify`, the pure variant with a context
  string.
- Both share one negacyclic NTT, in the FIPS 204 layout. sBPF has
  single-instruction 64-bit multiply and modulo, so plain `%` reduction is
  cheaper than Montgomery.
- Working buffers live on the heap, not the stack, because sBPF stack frames
  are 4 KB. Approve and finalize transactions request the full 256 KB heap
  and 1.4M compute units.
- Without a stored `Â`, ML-DSA re-derives it from `rho` on every
  verification, about 80 Keccak permutations. Measured, that pushes a
  verification past the 1.4M CU limit, so the demo stores `Â` by default
  (12,288 more bytes, ~0.085 SOL more rent per key).

### Account sizes

| Account | Bytes | Notes |
|---|---|---|
| Falcon-512 `PqKey` | 1,989 | key + `NTT(h)` |
| ML-DSA-44 `PqKey` | 5,540 | key + `tr` + `NTT(t1·2^d)` |
| ML-DSA-44 `PqKey` with `Â` | 17,828 | + 12,288 bytes of matrix |
| Multisig | 378 | up to 10 members |
| Proposal | 114 + instructions | rent refunded on close |
| Signature buffer | 72 + signature | closed by `ApprovePq` |

## Security notes

- Unaudited demo code.
- `PqKey` accounts are never closed: their rent stays locked, a one-time
  cost per key.
- Anyone can propose, paying the rent, and anyone can execute once the
  threshold is met. Neither can move funds without the approvals.
- An approval commits to the proposal address, which depends on the
  program id, the multisig and the index, but not on the cluster. Don't
  reuse a `create_key` across clusters with the same keys.
- Verification is variable-time. That's fine here, because every input to
  verification is public.

## License

Apache-2.0
