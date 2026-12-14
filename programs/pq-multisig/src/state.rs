//! Account layouts, seeds and instruction encodings, shared by the on-chain
//! program and off-chain clients. Everything here is plain bytes, with no
//! Solana SDK types, so it builds for the host as well as for sBPF.

use alloc::vec::Vec;
use pq_verify::{falcon512, mldsa44};

/// Domain separator for everything a member signs.
pub const DOMAIN: &[u8] = b"solana-pq-multisig/v1";

pub const MAX_MEMBERS: usize = 10;

// ---------------------------------------------------------------- schemes

pub const SCHEME_ED25519: u8 = 0;
pub const SCHEME_FALCON512: u8 = 1;
pub const SCHEME_MLDSA44: u8 = 2;

pub fn public_key_len(scheme: u8) -> Option<usize> {
    match scheme {
        SCHEME_FALCON512 => Some(falcon512::PUBLIC_KEY_LEN),
        SCHEME_MLDSA44 => Some(mldsa44::PUBLIC_KEY_LEN),
        _ => None,
    }
}

/// Bounds on the signature length a member of `scheme` may upload.
pub fn signature_len_ok(scheme: u8, len: usize) -> bool {
    match scheme {
        SCHEME_FALCON512 => (42..=falcon512::SIGNATURE_MAX_LEN).contains(&len),
        SCHEME_MLDSA44 => len == mldsa44::SIGNATURE_LEN,
        _ => false,
    }
}

// ---------------------------------------------------------------- PqKey
//
// A keypair account (not a PDA: an ML-DSA key with A_hat is ~17.8 KB, above
// the 10 KB a program may allocate through CPI). The client creates it with
// the System Program, owned by this program, then calls InitPqKey in the
// same transaction.
//
//   0      discriminator 'K'
//   1      scheme
//   2      state (KEY_WRITING, KEY_PARTIAL, KEY_READY)
//   3      A_hat rows done (bitmask, ML-DSA with A_hat only)
//   4..36  authority (may write the key until it is finalized)
//   36..68 sha256(public key)
//   68..   public key, then prepared data

pub const KEY_DISC: u8 = b'K';
pub const KEY_WRITING: u8 = 0;
pub const KEY_PARTIAL: u8 = 1;
pub const KEY_READY: u8 = 2;
pub const KEY_HEADER: usize = 68;
pub const KEY_OFF_AUTHORITY: usize = 4;
pub const KEY_OFF_HASH: usize = 36;
pub const KEY_OFF_PK: usize = KEY_HEADER;

pub const fn mldsa_tr_off() -> usize {
    KEY_OFF_PK + mldsa44::PUBLIC_KEY_LEN
}
pub const fn mldsa_t1_off() -> usize {
    mldsa_tr_off() + mldsa44::TR_LEN
}
pub const fn mldsa_a_off() -> usize {
    mldsa_t1_off() + mldsa44::T1_NTT_LEN
}
pub const fn falcon_h_off() -> usize {
    KEY_OFF_PK + falcon512::PUBLIC_KEY_LEN
}

pub const FALCON_KEY_LEN: usize = falcon_h_off() + falcon512::PREPARED_LEN;
pub const MLDSA_KEY_LEN: usize = mldsa_a_off();
pub const MLDSA_KEY_LEN_WITH_A: usize = mldsa_a_off() + mldsa44::A_HAT_LEN;

/// Account size for a key of `scheme`; `with_a` stores ML-DSA's A_hat,
/// which costs ~0.085 SOL more rent and saves ~0.8M compute units per
/// verification.
pub fn pq_key_account_len(scheme: u8, with_a: bool) -> Option<usize> {
    match (scheme, with_a) {
        (SCHEME_FALCON512, false) => Some(FALCON_KEY_LEN),
        (SCHEME_MLDSA44, false) => Some(MLDSA_KEY_LEN),
        (SCHEME_MLDSA44, true) => Some(MLDSA_KEY_LEN_WITH_A),
        _ => None,
    }
}

// ---------------------------------------------------------------- Multisig
//
// PDA [b"multisig", create_key]. The vault is PDA [b"vault", multisig], a
// System-owned account that signs the proposal's instructions.
//
//   0       discriminator 'M'
//   1       bump
//   2       vault bump
//   3       threshold
//   4       member count
//   5..8    reserved
//   8..40   create_key
//   40..48  proposal count (u64 LE); proposal i uses index i (from 1)
//   48..    members: MAX_MEMBERS x (scheme u8, key [u8; 32])
//           Ed25519: the wallet address. PQ: the PqKey account address.

pub const MULTISIG_DISC: u8 = b'M';
pub const MULTISIG_SEED: &[u8] = b"multisig";
pub const VAULT_SEED: &[u8] = b"vault";
pub const MS_OFF_CREATE_KEY: usize = 8;
pub const MS_OFF_TX_INDEX: usize = 40;
pub const MS_OFF_MEMBERS: usize = 48;
pub const MEMBER_LEN: usize = 33;
pub const MULTISIG_LEN: usize = MS_OFF_MEMBERS + MAX_MEMBERS * MEMBER_LEN;

// ---------------------------------------------------------------- Proposal
//
// PDA [b"proposal", multisig, index u64 LE].
//
//   0        discriminator 'P'
//   1        bump
//   2        status
//   3        reserved
//   4..6     approvals bitmap (u16 LE, bit i = member i)
//   6..8     reserved
//   8..40    multisig
//   40..48   index
//   48..80   proposer (receives the rent back on close)
//   80..112  message hash
//   112..114 instructions length
//   114..    instructions (see `parse_instructions`)

pub const PROPOSAL_DISC: u8 = b'P';
pub const PROPOSAL_SEED: &[u8] = b"proposal";
pub const STATUS_ACTIVE: u8 = 0;
pub const STATUS_EXECUTED: u8 = 1;
pub const PR_OFF_APPROVALS: usize = 4;
pub const PR_OFF_MULTISIG: usize = 8;
pub const PR_OFF_INDEX: usize = 40;
pub const PR_OFF_PROPOSER: usize = 48;
pub const PR_OFF_HASH: usize = 80;
pub const PR_OFF_IXS_LEN: usize = 112;
pub const PR_HEADER: usize = 114;
/// Bounded by the transaction size anyway; this keeps accounts small.
pub const MAX_IXS_LEN: usize = 900;

// ---------------------------------------------------------------- SigBuffer
//
// PDA [b"sig", proposal, writer, [member]]: a PQ signature uploaded in
// chunks, consumed (and closed, rent to the writer) by ApprovePq.
//
//   0       discriminator 'S'
//   1       bump
//   2       member index
//   3       reserved
//   4..6    signature length (u16 LE)
//   6..8    reserved
//   8..40   writer
//   40..72  proposal
//   72..    signature bytes

pub const SIG_DISC: u8 = b'S';
pub const SIG_SEED: &[u8] = b"sig";
pub const SIG_OFF_LEN: usize = 4;
pub const SIG_OFF_WRITER: usize = 8;
pub const SIG_OFF_PROPOSAL: usize = 40;
pub const SIG_HEADER: usize = 72;

// ---------------------------------------------------------------- instructions

pub mod ix {
    /// [authority (signer), key (writable)]  data: scheme u8, sha256(pk) [32]
    pub const INIT_PQ_KEY: u8 = 0;
    /// [authority (signer), key (writable)]  data: offset u16, bytes
    pub const WRITE_PQ_KEY: u8 = 1;
    /// [authority (signer), key (writable)]  data: step u8
    /// step 0 checks the hash and prepares the key; ML-DSA keys with A_hat
    /// then need steps 1..=4 (one row of A_hat each).
    pub const FINALIZE_PQ_KEY: u8 = 2;
    /// [payer (signer, writable), create_key (signer), multisig (writable),
    ///  system program, PqKey accounts of the PQ members, in member order]
    /// data: threshold u8, count u8, count x (scheme u8, key [32])
    pub const CREATE_MULTISIG: u8 = 3;
    /// [payer (signer, writable), multisig (writable), proposal (writable),
    ///  system program]  data: instructions (see parse_instructions)
    pub const PROPOSE: u8 = 4;
    /// [writer (signer, writable), proposal, sig buffer (writable), system]
    /// data: member u8, total_len u16, offset u16, bytes
    pub const WRITE_SIG: u8 = 5;
    /// [writer (writable), multisig, proposal (writable), PqKey,
    ///  sig buffer (writable)]  data: member u8
    pub const APPROVE_PQ: u8 = 6;
    /// [member (signer), multisig, proposal (writable)]  data: member u8
    pub const APPROVE_ED25519: u8 = 7;
    /// [multisig, proposal (writable), vault (writable), then every account
    ///  and program the proposal's instructions use]
    pub const EXECUTE: u8 = 8;
    /// [proposer (writable), proposal (writable)]  executed proposals only
    pub const CLOSE_PROPOSAL: u8 = 9;
}

// ---------------------------------------------------------------- errors

pub mod err {
    pub const BAD_THRESHOLD: u32 = 1;
    pub const DUPLICATE_MEMBER: u32 = 2;
    pub const BAD_MEMBER: u32 = 3;
    pub const KEY_NOT_READY: u32 = 4;
    pub const KEY_HASH_MISMATCH: u32 = 5;
    pub const BAD_PUBLIC_KEY: u32 = 6;
    pub const PROPOSAL_NOT_ACTIVE: u32 = 7;
    pub const ALREADY_APPROVED: u32 = 8;
    pub const BAD_SIGNATURE: u32 = 9;
    pub const BELOW_THRESHOLD: u32 = 10;
    pub const BAD_INSTRUCTIONS: u32 = 11;
    pub const MISSING_ACCOUNT: u32 = 12;
    pub const KEY_FROZEN: u32 = 13;
    pub const BAD_STEP: u32 = 14;
}

// ---------------------------------------------------------------- proposal instructions
//
//   u8 count
//   count x:
//     program id [32]
//     u8 account count
//     account count x (address [32], flags u8: 1 = signer, 2 = writable)
//     u16 LE data length, data
//
// Only the vault may be marked signer: it is the one account the program
// can sign for.

pub const META_SIGNER: u8 = 1;
pub const META_WRITABLE: u8 = 2;

pub struct ParsedMeta<'a> {
    pub address: &'a [u8; 32],
    pub flags: u8,
}

pub struct ParsedIx<'a> {
    pub program_id: &'a [u8; 32],
    pub accounts: Vec<ParsedMeta<'a>>,
    pub data: &'a [u8],
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    if b.len() < n {
        return None;
    }
    let (h, t) = b.split_at(n);
    *b = t;
    Some(h)
}

fn take32<'a>(b: &mut &'a [u8]) -> Option<&'a [u8; 32]> {
    take(b, 32).and_then(|s| s.try_into().ok())
}

pub fn parse_instructions(mut b: &[u8]) -> Option<Vec<ParsedIx<'_>>> {
    let count = take(&mut b, 1)?[0] as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let program_id = take32(&mut b)?;
        let n = take(&mut b, 1)?[0] as usize;
        let mut accounts = Vec::with_capacity(n);
        for _ in 0..n {
            let address = take32(&mut b)?;
            let flags = take(&mut b, 1)?[0];
            if flags & !(META_SIGNER | META_WRITABLE) != 0 {
                return None;
            }
            accounts.push(ParsedMeta { address, flags });
        }
        let len = take(&mut b, 2)?;
        let len = u16::from_le_bytes([len[0], len[1]]) as usize;
        let data = take(&mut b, len)?;
        out.push(ParsedIx { program_id, accounts, data });
    }
    if !b.is_empty() {
        return None;
    }
    Some(out)
}

/// Encoder for clients.
pub struct IxBuilder<'a> {
    pub program_id: [u8; 32],
    pub accounts: &'a [([u8; 32], u8)],
    pub data: &'a [u8],
}

pub fn encode_instructions(ixs: &[IxBuilder]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(ixs.len() as u8);
    for ix in ixs {
        out.extend_from_slice(&ix.program_id);
        out.push(ix.accounts.len() as u8);
        for (a, f) in ix.accounts {
            out.extend_from_slice(a);
            out.push(*f);
        }
        out.extend_from_slice(&(ix.data.len() as u16).to_le_bytes());
        out.extend_from_slice(ix.data);
    }
    out
}

// ---------------------------------------------------------------- signed messages

/// The parts hashed (SHA-256) into a proposal's message hash.
pub fn message_hash_parts<'a>(
    program_id: &'a [u8; 32],
    multisig: &'a [u8; 32],
    index_le: &'a [u8; 8],
    ixs: &'a [u8],
) -> [&'a [u8]; 5] {
    [DOMAIN, program_id, multisig, index_le, ixs]
}

/// What a PQ member signs to approve: DOMAIN || ":approve" || proposal ||
/// message hash. The proposal address commits to the program, the multisig
/// and the index; the hash commits to the instructions.
pub fn approval_message(proposal: &[u8; 32], message_hash: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + 8 + 64);
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(b":approve");
    m.extend_from_slice(proposal);
    m.extend_from_slice(message_hash);
    m
}

/// ML-DSA context string (FIPS 204 ctx).
pub const MLDSA_CONTEXT: &[u8] = b"solana-pq-multisig";
