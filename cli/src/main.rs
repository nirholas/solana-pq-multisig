//! pqms: end-to-end demo of the pq-multisig program.
//!
//!   pqms demo --program-id <ID> [--url <RPC>] [--keys <DIR>] [--no-a-hat] [--yes-mainnet]
//!   pqms addresses [--keys <DIR>]
//!
//! `demo` registers a Falcon-512 and an ML-DSA-44 key, creates a 2-of-3
//! multisig (Falcon-512, ML-DSA-44, Ed25519), funds its vault, proposes a
//! SOL transfer plus a memo, approves it with the two post-quantum keys
//! (verified on-chain), executes it and closes the proposal.

mod keys;
mod solana;

use anyhow::{anyhow, bail, Result};
use pq_multisig::state::{self, ix};
use sha2::{Digest, Sha256};
use solana::{
    memo_program, request_heap_frame, set_compute_unit_limit, system_create_account, system_transfer,
    system_transfer_data, AccountMeta, Instruction, Keypair, Pubkey, Rpc, SYSTEM_PROGRAM,
};
use std::path::{Path, PathBuf};

const LAMPORTS_PER_SOL: u64 = 1_000_000_000;
const CHUNK: usize = 850;
const MEMO: &str = "shor's algorithm? never heard of her. 2/3 signatures, quantum can't touch this.";

struct Args {
    command: String,
    url: String,
    program_id: Option<Pubkey>,
    keys: PathBuf,
    a_hat: bool,
    yes_mainnet: bool,
}

fn parse_args() -> Result<Args> {
    let mut it = std::env::args().skip(1);
    let command = it.next().unwrap_or_else(|| "help".into());
    let mut a = Args {
        command,
        url: "https://api.devnet.solana.com".into(),
        program_id: None,
        keys: PathBuf::from("keys"),
        // Store ML-DSA's expanded matrix by default. Without it, measured on
        // a local validator, an ML-DSA-44 verification exceeds 1.4M CU.
        a_hat: true,
        yes_mainnet: false,
    };
    while let Some(flag) = it.next() {
        let mut value = || it.next().ok_or_else(|| anyhow!("{flag} needs a value"));
        match flag.as_str() {
            "--url" | "-u" => {
                a.url = match value()?.as_str() {
                    "devnet" | "d" => "https://api.devnet.solana.com".into(),
                    "localhost" | "l" => "http://127.0.0.1:8899".into(),
                    "mainnet" | "m" => "https://api.mainnet-beta.solana.com".into(),
                    other => other.into(),
                }
            }
            "--program-id" | "-p" => a.program_id = Some(Pubkey::from_str(&value()?)?),
            "--keys" | "-k" => a.keys = PathBuf::from(value()?),
            "--a-hat" => a.a_hat = true,
            "--no-a-hat" => a.a_hat = false,
            "--yes-mainnet" => a.yes_mainnet = true,
            other => bail!("unknown flag {other}"),
        }
    }
    Ok(a)
}

fn main() -> Result<()> {
    let a = parse_args()?;
    match a.command.as_str() {
        "demo" => demo(&a),
        "addresses" => addresses(&a),
        _ => {
            println!(
                "usage:\n  pqms demo --program-id <ID> [--url devnet|localhost|<RPC>] [--keys DIR] [--no-a-hat] [--yes-mainnet]\n  pqms addresses [--keys DIR]"
            );
            Ok(())
        }
    }
}

fn is_mainnet(url: &str) -> bool {
    url.contains("mainnet")
}

fn explorer(url: &str, sig: &str) -> String {
    let cluster = if is_mainnet(url) {
        String::new()
    } else if url.contains("devnet") {
        "?cluster=devnet".into()
    } else {
        format!("?cluster=custom&customUrl={url}")
    };
    format!("https://explorer.solana.com/tx/{sig}{cluster}")
}

fn sol(lamports: u64) -> String {
    format!("{:.6} SOL", lamports as f64 / LAMPORTS_PER_SOL as f64)
}

struct Members {
    payer: Keypair,
    ed25519: Keypair,
    falcon: keys::PqKeypair,
    mldsa: keys::PqKeypair,
}

fn load_members(dir: &Path) -> Result<Members> {
    Ok(Members {
        payer: keys::load_or_create_ed25519(&dir.join("payer.json"))?,
        ed25519: keys::load_or_create_ed25519(&dir.join("member-ed25519.json"))?,
        falcon: keys::load_or_create_falcon(&dir.join("member-falcon512.json"))?,
        mldsa: keys::load_or_create_mldsa(&dir.join("member-mldsa44.json"))?,
    })
}

fn addresses(a: &Args) -> Result<()> {
    let m = load_members(&a.keys)?;
    println!("payer            {}", m.payer.pubkey());
    println!("Ed25519 member   {}", m.ed25519.pubkey());
    println!("Falcon-512 key   {} bytes, sha256 {}", m.falcon.public.len(), hex::encode(Sha256::digest(&m.falcon.public)));
    println!("ML-DSA-44 key    {} bytes, sha256 {}", m.mldsa.public.len(), hex::encode(Sha256::digest(&m.mldsa.public)));
    Ok(())
}

fn budget(ixs: Vec<Instruction>) -> Vec<Instruction> {
    let mut out = vec![set_compute_unit_limit(1_400_000), request_heap_frame(256 * 1024)];
    out.extend(ixs);
    out
}

fn step(n: usize, what: &str) {
    println!("\n[{n}] {what}");
}

/// Creates a PqKey account, uploads the public key and finalizes it.
/// Reuses a READY account recorded in the keys directory.
fn register_pq_key(
    rpc: &Rpc,
    program_id: &Pubkey,
    payer: &Keypair,
    scheme: u8,
    public: &[u8],
    with_a: bool,
    record: &Path,
) -> Result<Pubkey> {
    if let Ok(s) = std::fs::read_to_string(record) {
        let addr = Pubkey::from_str(s.trim())?;
        if let Some(d) = rpc.account_data(&addr)? {
            if d.len() > state::KEY_HEADER && d[2] == state::KEY_READY && d[state::KEY_OFF_PK..].starts_with(public) {
                println!("    reusing {addr}");
                return Ok(addr);
            }
        }
    }

    let key = Keypair::generate();
    let len = state::pq_key_account_len(scheme, with_a).ok_or(anyhow!("bad scheme"))?;
    let rent = rpc.rent_exempt(len)?;
    let hash: [u8; 32] = Sha256::digest(public).into();
    let metas = vec![AccountMeta::signer(payer.pubkey(), true), AccountMeta::writable(key.pubkey())];

    let mut init = vec![ix::INIT_PQ_KEY, scheme];
    init.extend_from_slice(&hash);
    let t = rpc.send(
        &[
            system_create_account(payer.pubkey(), key.pubkey(), rent, len as u64, *program_id),
            Instruction { program_id: *program_id, accounts: metas.clone(), data: init },
        ],
        &[payer, &key],
    )?;
    println!("    account {} ({} bytes, rent {}): {}", key.pubkey(), len, sol(rent), t.signature);

    for (i, chunk) in public.chunks(CHUNK).enumerate() {
        let mut data = vec![ix::WRITE_PQ_KEY];
        data.extend_from_slice(&((i * CHUNK) as u16).to_le_bytes());
        data.extend_from_slice(chunk);
        let t = rpc.send(&[Instruction { program_id: *program_id, accounts: metas.clone(), data }], &[payer])?;
        println!("    wrote bytes {}..{}: {}", i * CHUNK, i * CHUNK + chunk.len(), t.signature);
    }

    let steps = if with_a { 0..=4u8 } else { 0..=0u8 };
    for s in steps {
        let fin = Instruction { program_id: *program_id, accounts: metas.clone(), data: vec![ix::FINALIZE_PQ_KEY, s] };
        let t = rpc.send(&budget(vec![fin]), &[payer])?;
        let what = if s == 0 { "hash checked, key prepared".to_string() } else { format!("A_hat row {}", s - 1) };
        println!("    finalize step {s} ({what}): {} CU, {}", t.compute_units.unwrap_or(0), t.signature);
    }
    std::fs::write(record, key.pubkey().to_string())?;
    Ok(key.pubkey())
}

/// Uploads a PQ signature into its buffer and approves with it.
#[allow(clippy::too_many_arguments)]
fn approve_pq(
    rpc: &Rpc,
    program_id: &Pubkey,
    payer: &Keypair,
    multisig: &Pubkey,
    proposal: &Pubkey,
    key_account: &Pubkey,
    member: u8,
    sig: &[u8],
) -> Result<solana::Landed> {
    let (sigbuf, _) = Pubkey::find_program_address(
        &[state::SIG_SEED, &proposal.0, &payer.pubkey().0, &[member]],
        program_id,
    );
    for (i, chunk) in sig.chunks(CHUNK).enumerate() {
        let mut data = vec![ix::WRITE_SIG, member];
        data.extend_from_slice(&(sig.len() as u16).to_le_bytes());
        data.extend_from_slice(&((i * CHUNK) as u16).to_le_bytes());
        data.extend_from_slice(chunk);
        let t = rpc.send(
            &[Instruction {
                program_id: *program_id,
                accounts: vec![
                    AccountMeta::signer(payer.pubkey(), true),
                    AccountMeta::readonly(*proposal),
                    AccountMeta::writable(sigbuf),
                    AccountMeta::readonly(SYSTEM_PROGRAM),
                ],
                data,
            }],
            &[payer],
        )?;
        println!("    uploaded signature bytes {}..{}: {}", i * CHUNK, i * CHUNK + chunk.len(), t.signature);
    }
    let approve = Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::writable(payer.pubkey()),
            AccountMeta::readonly(*multisig),
            AccountMeta::writable(*proposal),
            AccountMeta::readonly(*key_account),
            AccountMeta::writable(sigbuf),
        ],
        data: vec![ix::APPROVE_PQ, member],
    };
    rpc.send(&budget(vec![approve]), &[payer])
}

fn demo(a: &Args) -> Result<()> {
    let program_id = a.program_id.ok_or(anyhow!("--program-id is required (deploy the program first)"))?;
    if is_mainnet(&a.url) && !a.yes_mainnet {
        bail!("{} is mainnet: this spends real SOL. Re-run with --yes-mainnet to confirm.", a.url);
    }
    let rpc = Rpc::new(&a.url);
    let m = load_members(&a.keys)?;
    let payer = &m.payer;

    step(0, "Keys");
    println!("    payer {}  ({})", payer.pubkey(), a.url);
    if !a.a_hat {
        println!("    warning: --no-a-hat. Without the stored matrix an ML-DSA-44 verification");
        println!("    needs more than 1.4M CU, so step 7 is expected to fail.");
    }
    println!("    member 0: Falcon-512, {}-byte public key", m.falcon.public.len());
    println!("    member 1: ML-DSA-44, {}-byte public key", m.mldsa.public.len());
    println!("    member 2: Ed25519 {}", m.ed25519.pubkey());
    let mut balance = rpc.balance(&payer.pubkey())?;
    if balance < LAMPORTS_PER_SOL / 2 && !is_mainnet(&a.url) {
        println!("    balance {}, requesting an airdrop", sol(balance));
        rpc.airdrop(&payer.pubkey(), LAMPORTS_PER_SOL)?;
        balance = rpc.balance(&payer.pubkey())?;
    }
    println!("    balance {}", sol(balance));
    let needed = if a.a_hat { 3 * LAMPORTS_PER_SOL / 10 } else { 2 * LAMPORTS_PER_SOL / 10 };
    if balance < needed {
        bail!("payer {} needs at least {} (rent is refundable except for the key accounts)", payer.pubkey(), sol(needed));
    }

    step(1, "Register the Falcon-512 key on-chain");
    let pid = program_id.to_string();
    let falcon_key = register_pq_key(
        &rpc,
        &program_id,
        payer,
        state::SCHEME_FALCON512,
        &m.falcon.public,
        false,
        &a.keys.join(format!("falcon512-account-{pid}.txt")),
    )?;

    step(2, "Register the ML-DSA-44 key on-chain");
    let mldsa_key = register_pq_key(
        &rpc,
        &program_id,
        payer,
        state::SCHEME_MLDSA44,
        &m.mldsa.public,
        a.a_hat,
        &a.keys.join(format!("mldsa44-account-{pid}{}.txt", if a.a_hat { "-ahat" } else { "" })),
    )?;

    step(3, "Create the 2-of-3 multisig");
    let create_key = Keypair::generate();
    let (multisig, _) = Pubkey::find_program_address(&[state::MULTISIG_SEED, &create_key.pubkey().0], &program_id);
    let (vault, _) = Pubkey::find_program_address(&[state::VAULT_SEED, &multisig.0], &program_id);
    let mut data = vec![ix::CREATE_MULTISIG, 2, 3];
    for (scheme, key) in [
        (state::SCHEME_FALCON512, falcon_key),
        (state::SCHEME_MLDSA44, mldsa_key),
        (state::SCHEME_ED25519, m.ed25519.pubkey()),
    ] {
        data.push(scheme);
        data.extend_from_slice(&key.0);
    }
    let t = rpc.send(
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::signer(payer.pubkey(), true),
                AccountMeta::signer(create_key.pubkey(), false),
                AccountMeta::writable(multisig),
                AccountMeta::readonly(SYSTEM_PROGRAM),
                AccountMeta::readonly(falcon_key),
                AccountMeta::readonly(mldsa_key),
            ],
            data,
        }],
        &[payer, &create_key],
    )?;
    println!("    multisig {multisig}\n    vault    {vault}\n    {}", t.signature);

    step(4, "Fund the vault");
    let t = rpc.send(&[system_transfer(payer.pubkey(), vault, LAMPORTS_PER_SOL / 50)], &[payer])?;
    println!("    sent {} to the vault: {}", sol(LAMPORTS_PER_SOL / 50), t.signature);

    step(5, "Propose: vault pays 0.01 SOL to the payer, plus a memo signed by the vault");
    let recipient = payer.pubkey();
    let ixs = state::encode_instructions(&[
        state::IxBuilder {
            program_id: SYSTEM_PROGRAM.0,
            accounts: &[
                (vault.0, state::META_SIGNER | state::META_WRITABLE),
                (recipient.0, state::META_WRITABLE),
            ],
            data: &system_transfer_data(LAMPORTS_PER_SOL / 100),
        },
        state::IxBuilder {
            program_id: memo_program().0,
            accounts: &[(vault.0, state::META_SIGNER)],
            data: MEMO.as_bytes(),
        },
    ]);
    let ms_data = rpc.account_data(&multisig)?.ok_or(anyhow!("multisig not found"))?;
    let mut idx = [0u8; 8];
    idx.copy_from_slice(&ms_data[state::MS_OFF_TX_INDEX..state::MS_OFF_TX_INDEX + 8]);
    let index = u64::from_le_bytes(idx) + 1;
    let (proposal, _) =
        Pubkey::find_program_address(&[state::PROPOSAL_SEED, &multisig.0, &index.to_le_bytes()], &program_id);
    let mut data = vec![ix::PROPOSE];
    data.extend_from_slice(&ixs);
    let t = rpc.send(
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::signer(payer.pubkey(), true),
                AccountMeta::writable(multisig),
                AccountMeta::writable(proposal),
                AccountMeta::readonly(SYSTEM_PROGRAM),
            ],
            data,
        }],
        &[payer],
    )?;
    println!("    proposal #{index} {proposal}: {}", t.signature);

    let p = rpc.account_data(&proposal)?.ok_or(anyhow!("proposal not found"))?;
    let mut hash = [0u8; 32];
    hash.copy_from_slice(&p[state::PR_OFF_HASH..state::PR_OFF_HASH + 32]);
    let mut local = Sha256::new();
    for part in state::message_hash_parts(&program_id.0, &multisig.0, &index.to_le_bytes(), &ixs) {
        local.update(part);
    }
    if <[u8; 32]>::from(local.finalize()) != hash {
        bail!("on-chain message hash differs from the local one");
    }
    let message = state::approval_message(&proposal.0, &hash);
    println!("    members sign: {} bytes, message hash {}", message.len(), hex::encode(hash));

    step(6, "Approve with Falcon-512 (verified on-chain)");
    let sig = keys::falcon_sign(&m.falcon, &message)?;
    // First a forged approval: the real signature with one byte flipped.
    // The program must reject it; it rolls back, so the buffer is simply
    // overwritten by the real signature below.
    let mut forged = sig.clone();
    let mid = forged.len() / 2;
    forged[mid] ^= 0x01;
    match approve_pq(&rpc, &program_id, payer, &multisig, &proposal, &falcon_key, 0, &forged) {
        Ok(t) => bail!("the program accepted a forged Falcon-512 signature: {}", t.signature),
        Err(e) if format!("{e:#}").contains("signature rejected") => {
            println!("    forged signature (byte {mid} flipped) rejected on-chain, as it should be")
        }
        Err(e) => return Err(e.context("forged-signature check failed for an unexpected reason")),
    }
    let falcon_tx = approve_pq(&rpc, &program_id, payer, &multisig, &proposal, &falcon_key, 0, &sig)?;
    println!("    {}-byte signature verified: {} CU, {}", sig.len(), falcon_tx.compute_units.unwrap_or(0), falcon_tx.signature);

    step(7, "Approve with ML-DSA-44 (verified on-chain)");
    let sig = keys::mldsa_sign(&m.mldsa, &message, state::MLDSA_CONTEXT)?;
    let mldsa_tx = approve_pq(&rpc, &program_id, payer, &multisig, &proposal, &mldsa_key, 1, &sig)?;
    println!("    {}-byte signature verified: {} CU, {}", sig.len(), mldsa_tx.compute_units.unwrap_or(0), mldsa_tx.signature);
    println!("    member 2 (Ed25519) sleeps through it: 2 of 3 is enough");

    step(8, "Execute");
    let vault_before = rpc.balance(&vault)?;
    let exec = rpc.send(
        &[Instruction {
            program_id,
            accounts: vec![
                AccountMeta::readonly(multisig),
                AccountMeta::writable(proposal),
                AccountMeta::writable(vault),
                AccountMeta::writable(recipient),
                AccountMeta::readonly(SYSTEM_PROGRAM),
                AccountMeta::readonly(memo_program()),
            ],
            data: vec![ix::EXECUTE],
        }],
        &[payer],
    )?;
    let vault_after = rpc.balance(&vault)?;
    println!("    vault {} -> {}: {}", sol(vault_before), sol(vault_after), exec.signature);

    step(9, "Close the proposal (rent back to the proposer)");
    let t = rpc.send(
        &[Instruction {
            program_id,
            accounts: vec![AccountMeta::writable(payer.pubkey()), AccountMeta::writable(proposal)],
            data: vec![ix::CLOSE_PROPOSAL],
        }],
        &[payer],
    )?;
    println!("    {}", t.signature);

    println!("\nDone. A 2-of-3 multisig moved SOL on two post-quantum signatures:");
    println!("  Falcon-512 approval  {}", explorer(&a.url, &falcon_tx.signature));
    println!("  ML-DSA-44 approval   {}", explorer(&a.url, &mldsa_tx.signature));
    println!("  execution            {}", explorer(&a.url, &exec.signature));
    Ok(())
}
