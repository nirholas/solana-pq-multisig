//! Just enough Solana for this demo: legacy transactions, PDAs and a
//! blocking JSON-RPC client. No solana-sdk, so the CLI builds quickly.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fmt, thread, time::Duration};

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pubkey(pub [u8; 32]);

impl Pubkey {
    pub fn from_str(s: &str) -> Result<Self> {
        let v = bs58::decode(s).into_vec().with_context(|| format!("bad base58 address {s}"))?;
        Ok(Pubkey(v.try_into().map_err(|_| anyhow!("address {s} is not 32 bytes"))?))
    }

    pub fn find_program_address(seeds: &[&[u8]], program_id: &Pubkey) -> (Pubkey, u8) {
        for bump in (0..=255u8).rev() {
            let mut h = Sha256::new();
            for s in seeds {
                h.update(s);
            }
            h.update([bump]);
            h.update(program_id.0);
            h.update(b"ProgramDerivedAddress");
            let out: [u8; 32] = h.finalize().into();
            // A PDA must not be a valid Ed25519 point.
            if curve25519_dalek::edwards::CompressedEdwardsY(out).decompress().is_none() {
                return (Pubkey(out), bump);
            }
        }
        panic!("no viable bump seed");
    }
}

impl fmt::Display for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(&bs58::encode(self.0).into_string())
    }
}

impl fmt::Debug for Pubkey {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

pub const SYSTEM_PROGRAM: Pubkey = Pubkey([0; 32]);

pub fn compute_budget_program() -> Pubkey {
    Pubkey::from_str("ComputeBudget111111111111111111111111111111").unwrap()
}

pub fn memo_program() -> Pubkey {
    Pubkey::from_str("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr").unwrap()
}

pub struct Keypair(pub SigningKey);

impl Keypair {
    pub fn generate() -> Self {
        Keypair(SigningKey::generate(&mut rand_core::OsRng))
    }
    pub fn pubkey(&self) -> Pubkey {
        Pubkey(self.0.verifying_key().to_bytes())
    }
    /// The 64-byte (secret || public) layout of `solana-keygen` JSON files.
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0.to_keypair_bytes()
    }
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let b: [u8; 64] = b.try_into().map_err(|_| anyhow!("keypair must be 64 bytes"))?;
        Ok(Keypair(SigningKey::from_keypair_bytes(&b).map_err(|e| anyhow!("bad keypair: {e}"))?))
    }
}

#[derive(Clone)]
pub struct AccountMeta {
    pub pubkey: Pubkey,
    pub is_signer: bool,
    pub is_writable: bool,
}

impl AccountMeta {
    pub fn new(pubkey: Pubkey, is_signer: bool, is_writable: bool) -> Self {
        Self { pubkey, is_signer, is_writable }
    }
    pub fn writable(pubkey: Pubkey) -> Self {
        Self::new(pubkey, false, true)
    }
    pub fn readonly(pubkey: Pubkey) -> Self {
        Self::new(pubkey, false, false)
    }
    pub fn signer(pubkey: Pubkey, writable: bool) -> Self {
        Self::new(pubkey, true, writable)
    }
}

#[derive(Clone)]
pub struct Instruction {
    pub program_id: Pubkey,
    pub accounts: Vec<AccountMeta>,
    pub data: Vec<u8>,
}

pub fn set_compute_unit_limit(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction { program_id: compute_budget_program(), accounts: vec![], data }
}

pub fn request_heap_frame(bytes: u32) -> Instruction {
    let mut data = vec![1u8];
    data.extend_from_slice(&bytes.to_le_bytes());
    Instruction { program_id: compute_budget_program(), accounts: vec![], data }
}

pub fn system_create_account(from: Pubkey, to: Pubkey, lamports: u64, space: u64, owner: Pubkey) -> Instruction {
    let mut data = 0u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&space.to_le_bytes());
    data.extend_from_slice(&owner.0);
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::signer(from, true), AccountMeta::signer(to, true)],
        data,
    }
}

pub fn system_transfer_data(lamports: u64) -> Vec<u8> {
    let mut data = 2u32.to_le_bytes().to_vec();
    data.extend_from_slice(&lamports.to_le_bytes());
    data
}

pub fn system_transfer(from: Pubkey, to: Pubkey, lamports: u64) -> Instruction {
    Instruction {
        program_id: SYSTEM_PROGRAM,
        accounts: vec![AccountMeta::signer(from, true), AccountMeta::writable(to)],
        data: system_transfer_data(lamports),
    }
}

fn shortvec(out: &mut Vec<u8>, mut n: usize) {
    loop {
        let mut b = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            b |= 0x80;
        }
        out.push(b);
        if n == 0 {
            break;
        }
    }
}

/// Compiles and signs a legacy transaction. `signers[0]` pays the fee.
pub fn build_transaction(ixs: &[Instruction], signers: &[&Keypair], blockhash: &[u8; 32]) -> Result<Vec<u8>> {
    let payer = signers.first().ok_or(anyhow!("no fee payer"))?.pubkey();
    // Merge account metas: payer first, then by (signer, writable) class.
    let mut keys: Vec<AccountMeta> = vec![AccountMeta::signer(payer, true)];
    let mut add = |m: &AccountMeta| match keys.iter_mut().find(|k| k.pubkey == m.pubkey) {
        Some(k) => {
            k.is_signer |= m.is_signer;
            k.is_writable |= m.is_writable;
        }
        None => keys.push(m.clone()),
    };
    for ix in ixs {
        for m in &ix.accounts {
            add(m);
        }
        add(&AccountMeta::readonly(ix.program_id));
    }
    let class = |m: &AccountMeta| match (m.is_signer, m.is_writable) {
        (true, true) => 0,
        (true, false) => 1,
        (false, true) => 2,
        (false, false) => 3,
    };
    let fee_payer = keys.remove(0);
    keys.sort_by_key(class); // stable: keeps first-seen order inside a class
    keys.insert(0, fee_payer);

    let num_signers = keys.iter().filter(|k| k.is_signer).count();
    let ro_signed = keys.iter().filter(|k| k.is_signer && !k.is_writable).count();
    let ro_unsigned = keys.iter().filter(|k| !k.is_signer && !k.is_writable).count();

    let mut msg = vec![num_signers as u8, ro_signed as u8, ro_unsigned as u8];
    shortvec(&mut msg, keys.len());
    for k in &keys {
        msg.extend_from_slice(&k.pubkey.0);
    }
    msg.extend_from_slice(blockhash);
    shortvec(&mut msg, ixs.len());
    let index = |p: &Pubkey| keys.iter().position(|k| &k.pubkey == p).unwrap() as u8;
    for ix in ixs {
        msg.push(index(&ix.program_id));
        shortvec(&mut msg, ix.accounts.len());
        for m in &ix.accounts {
            msg.push(index(&m.pubkey));
        }
        shortvec(&mut msg, ix.data.len());
        msg.extend_from_slice(&ix.data);
    }

    let mut tx = Vec::new();
    shortvec(&mut tx, num_signers);
    for k in keys.iter().take(num_signers) {
        let kp = signers
            .iter()
            .find(|s| s.pubkey() == k.pubkey)
            .ok_or_else(|| anyhow!("missing signer {}", k.pubkey))?;
        tx.extend_from_slice(&kp.0.sign(&msg).to_bytes());
    }
    tx.extend_from_slice(&msg);
    if tx.len() > 1232 {
        bail!("transaction is {} bytes, over the 1232-byte limit", tx.len());
    }
    Ok(tx)
}

pub struct Rpc {
    pub url: String,
    agent: ureq::Agent,
}

pub struct Landed {
    pub signature: String,
    pub compute_units: Option<u64>,
}

impl Rpc {
    pub fn new(url: &str) -> Self {
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(60)).build();
        Self { url: url.to_string(), agent }
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let resp: Value = self
            .agent
            .post(&self.url)
            .send_json(body)
            .with_context(|| format!("{method} request failed"))?
            .into_json()?;
        if let Some(err) = resp.get("error") {
            let logs = err
                .pointer("/data/logs")
                .and_then(|l| l.as_array())
                .map(|l| l.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join("\n    "))
                .unwrap_or_default();
            bail!("{method}: {}\n    {logs}", err.get("message").and_then(|m| m.as_str()).unwrap_or("error"));
        }
        Ok(resp["result"].clone())
    }

    pub fn latest_blockhash(&self) -> Result<[u8; 32]> {
        let r = self.call("getLatestBlockhash", json!([{"commitment": "confirmed"}]))?;
        Ok(Pubkey::from_str(r["value"]["blockhash"].as_str().ok_or(anyhow!("no blockhash"))?)?.0)
    }

    pub fn balance(&self, key: &Pubkey) -> Result<u64> {
        let r = self.call("getBalance", json!([key.to_string(), {"commitment": "confirmed"}]))?;
        r["value"].as_u64().ok_or(anyhow!("bad balance"))
    }

    pub fn rent_exempt(&self, len: usize) -> Result<u64> {
        self.call("getMinimumBalanceForRentExemption", json!([len]))?
            .as_u64()
            .ok_or(anyhow!("bad rent"))
    }

    pub fn account_data(&self, key: &Pubkey) -> Result<Option<Vec<u8>>> {
        let r = self.call("getAccountInfo", json!([key.to_string(), {"encoding": "base64", "commitment": "confirmed"}]))?;
        if r["value"].is_null() {
            return Ok(None);
        }
        let b64 = r["value"]["data"][0].as_str().ok_or(anyhow!("bad account data"))?;
        Ok(Some(B64.decode(b64)?))
    }

    pub fn airdrop(&self, key: &Pubkey, lamports: u64) -> Result<()> {
        let sig = self.call("requestAirdrop", json!([key.to_string(), lamports]))?;
        self.confirm(sig.as_str().ok_or(anyhow!("bad airdrop signature"))?)
    }

    fn confirm(&self, sig: &str) -> Result<()> {
        for _ in 0..90 {
            let r = self.call("getSignatureStatuses", json!([[sig], {"searchTransactionHistory": false}]))?;
            let st = &r["value"][0];
            if !st.is_null() {
                if !st["err"].is_null() {
                    bail!("transaction {sig} failed: {}", st["err"]);
                }
                if matches!(st["confirmationStatus"].as_str(), Some("confirmed") | Some("finalized")) {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(700));
        }
        bail!("transaction {sig} not confirmed in time")
    }

    /// Signs, sends (with preflight), confirms, and reads back compute units.
    pub fn send(&self, ixs: &[Instruction], signers: &[&Keypair]) -> Result<Landed> {
        let tx = build_transaction(ixs, signers, &self.latest_blockhash()?)?;
        let sig = self.call(
            "sendTransaction",
            json!([B64.encode(&tx), {"encoding": "base64", "preflightCommitment": "confirmed"}]),
        )?;
        let sig = sig.as_str().ok_or(anyhow!("bad signature"))?.to_string();
        self.confirm(&sig)?;
        let mut compute_units = None;
        for _ in 0..10 {
            let t = self.call(
                "getTransaction",
                json!([sig, {"encoding": "json", "commitment": "confirmed", "maxSupportedTransactionVersion": 0}]),
            )?;
            if !t.is_null() {
                compute_units = t["meta"]["computeUnitsConsumed"].as_u64();
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
        Ok(Landed { signature: sig, compute_units })
    }
}
