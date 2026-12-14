use crate::state::*;
use alloc::vec::Vec;
use pinocchio::{
    cpi::{invoke_signed_with_slice, Seed, Signer},
    error::ProgramError,
    instruction::{InstructionAccount, InstructionView},
    sysvars::{rent::Rent, Sysvar},
    AccountView, Address, ProgramResult,
};
use pq_verify::{falcon512, mldsa44};

const SYSTEM_PROGRAM: Address = Address::new_from_array([0; 32]);

fn custom(code: u32) -> ProgramError {
    ProgramError::Custom(code)
}

fn log(msg: &str) {
    unsafe { pinocchio::syscalls::sol_log_(msg.as_ptr(), msg.len() as u64) }
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut out = [0u8; 32];
    // A `&[u8]` is laid out as (pointer, length): the SolBytes the syscall reads.
    unsafe {
        pinocchio::syscalls::sol_sha256(parts.as_ptr() as *const u8, parts.len() as u64, out.as_mut_ptr());
    }
    out
}

fn u16_at(d: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([d[at], d[at + 1]])
}

fn u64_at(d: &[u8], at: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[at..at + 8]);
    u64::from_le_bytes(b)
}

fn arr32(d: &[u8], at: usize) -> [u8; 32] {
    let mut b = [0u8; 32];
    b.copy_from_slice(&d[at..at + 32]);
    b
}

fn require_signer(a: &AccountView) -> ProgramResult {
    if a.is_signer() {
        Ok(())
    } else {
        Err(ProgramError::MissingRequiredSignature)
    }
}

/// Checks owner, writability (if asked) and discriminator.
fn check_program_account(a: &AccountView, program_id: &Address, disc: u8, writable: bool) -> ProgramResult {
    if !a.owned_by(program_id) {
        return Err(ProgramError::IllegalOwner);
    }
    if writable && !a.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }
    let d = a.try_borrow()?;
    if d.is_empty() || d[0] != disc {
        return Err(ProgramError::InvalidAccountData);
    }
    Ok(())
}

// ---------------------------------------------------------------- System Program CPIs

fn system_cpi(views: &[&AccountView], metas: &[InstructionAccount], data: &[u8], signers: &[Signer]) -> ProgramResult {
    let ix = InstructionView { program_id: &SYSTEM_PROGRAM, accounts: metas, data };
    invoke_signed_with_slice(&ix, views, signers)
}

fn system_transfer(from: &AccountView, to: &AccountView, lamports: u64) -> ProgramResult {
    let mut d = [0u8; 12];
    d[..4].copy_from_slice(&2u32.to_le_bytes());
    d[4..].copy_from_slice(&lamports.to_le_bytes());
    system_cpi(
        &[from, to],
        &[InstructionAccount::writable_signer(from.address()), InstructionAccount::writable(to.address())],
        &d,
        &[],
    )
}

/// Creates a program-owned PDA, also when someone has pre-funded the address
/// (plain CreateAccount would fail and the address would be blocked).
fn create_pda(payer: &AccountView, pda: &AccountView, space: usize, owner: &Address, seeds: &[Seed]) -> ProgramResult {
    let rent = Rent::get()?.try_minimum_balance(space)?;
    let signer = [Signer::from(seeds)];
    let current = pda.lamports();
    if current == 0 {
        let mut d = [0u8; 52];
        d[..4].copy_from_slice(&0u32.to_le_bytes());
        d[4..12].copy_from_slice(&rent.to_le_bytes());
        d[12..20].copy_from_slice(&(space as u64).to_le_bytes());
        d[20..].copy_from_slice(owner.as_ref());
        return system_cpi(
            &[payer, pda],
            &[InstructionAccount::writable_signer(payer.address()), InstructionAccount::writable_signer(pda.address())],
            &d,
            &signer,
        );
    }
    if current < rent {
        system_transfer(payer, pda, rent - current)?;
    }
    let mut d = [0u8; 12];
    d[..4].copy_from_slice(&8u32.to_le_bytes()); // Allocate
    d[4..].copy_from_slice(&(space as u64).to_le_bytes());
    system_cpi(&[pda], &[InstructionAccount::writable_signer(pda.address())], &d, &signer)?;
    let mut d = [0u8; 36];
    d[..4].copy_from_slice(&1u32.to_le_bytes()); // Assign
    d[4..].copy_from_slice(owner.as_ref());
    system_cpi(&[pda], &[InstructionAccount::writable_signer(pda.address())], &d, &signer)
}

/// Moves all lamports to `to` and closes `from` (a program-owned account).
fn close_into(from: &mut AccountView, to: &mut AccountView) -> ProgramResult {
    let total = to.lamports().checked_add(from.lamports()).ok_or(ProgramError::ArithmeticOverflow)?;
    to.set_lamports(total);
    from.set_lamports(0);
    from.close()
}

// ---------------------------------------------------------------- dispatch

pub fn process_instruction(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let (&tag, rest) = data.split_first().ok_or(ProgramError::InvalidInstructionData)?;
    match tag {
        ix::INIT_PQ_KEY => init_pq_key(program_id, accounts, rest),
        ix::WRITE_PQ_KEY => write_pq_key(program_id, accounts, rest),
        ix::FINALIZE_PQ_KEY => finalize_pq_key(program_id, accounts, rest),
        ix::CREATE_MULTISIG => create_multisig(program_id, accounts, rest),
        ix::PROPOSE => propose(program_id, accounts, rest),
        ix::WRITE_SIG => write_sig(program_id, accounts, rest),
        ix::APPROVE_PQ => approve_pq(program_id, accounts, rest),
        ix::APPROVE_ED25519 => approve_ed25519(program_id, accounts, rest),
        ix::EXECUTE => execute(program_id, accounts),
        ix::CLOSE_PROPOSAL => close_proposal(program_id, accounts),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

// ---------------------------------------------------------------- PQ keys

#[inline(never)]
fn init_pq_key(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(authority)?;
    if !key.owned_by(program_id) || !key.is_writable() {
        return Err(ProgramError::IllegalOwner);
    }
    if data.len() != 33 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let scheme = data[0];
    let len = key.data_len();
    let size_ok = match scheme {
        SCHEME_FALCON512 => len == FALCON_KEY_LEN,
        SCHEME_MLDSA44 => len == MLDSA_KEY_LEN || len == MLDSA_KEY_LEN_WITH_A,
        _ => false,
    };
    if !size_ok {
        return Err(ProgramError::InvalidAccountData);
    }
    let authority_addr = *authority.address();
    let mut d = key.try_borrow_mut()?;
    if d[0] != 0 {
        return Err(ProgramError::AccountAlreadyInitialized);
    }
    d[0] = KEY_DISC;
    d[1] = scheme;
    d[2] = KEY_WRITING;
    d[3] = 0;
    d[KEY_OFF_AUTHORITY..KEY_OFF_AUTHORITY + 32].copy_from_slice(authority_addr.as_ref());
    d[KEY_OFF_HASH..KEY_OFF_HASH + 32].copy_from_slice(&data[1..33]);
    Ok(())
}

fn check_key_authority(program_id: &Address, authority: &AccountView, key: &AccountView) -> Result<u8, ProgramError> {
    require_signer(authority)?;
    check_program_account(key, program_id, KEY_DISC, true)?;
    let d = key.try_borrow()?;
    if d[KEY_OFF_AUTHORITY..KEY_OFF_AUTHORITY + 32] != *authority.address().as_ref() {
        return Err(ProgramError::IncorrectAuthority);
    }
    Ok(d[1])
}

#[inline(never)]
fn write_pq_key(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let scheme = check_key_authority(program_id, authority, key)?;
    if data.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let offset = u16_at(data, 0) as usize;
    let bytes = &data[2..];
    let pk_len = public_key_len(scheme).ok_or(ProgramError::InvalidAccountData)?;
    if offset + bytes.len() > pk_len {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut d = key.try_borrow_mut()?;
    if d[2] != KEY_WRITING {
        return Err(custom(err::KEY_FROZEN));
    }
    d[KEY_OFF_PK + offset..KEY_OFF_PK + offset + bytes.len()].copy_from_slice(bytes);
    Ok(())
}

#[inline(never)]
fn finalize_pq_key(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [authority, key, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let scheme = check_key_authority(program_id, authority, key)?;
    let step = *data.first().ok_or(ProgramError::InvalidInstructionData)?;
    let pk_len = public_key_len(scheme).ok_or(ProgramError::InvalidAccountData)?;
    let with_a = key.data_len() == MLDSA_KEY_LEN_WITH_A;
    let mut d = key.try_borrow_mut()?;

    if step == 0 {
        if d[2] != KEY_WRITING {
            return Err(custom(err::BAD_STEP));
        }
        let pk: Vec<u8> = d[KEY_OFF_PK..KEY_OFF_PK + pk_len].to_vec();
        if sha256(&[pk.as_slice()]) != d[KEY_OFF_HASH..KEY_OFF_HASH + 32] {
            return Err(custom(err::KEY_HASH_MISMATCH));
        }
        match scheme {
            SCHEME_FALCON512 => {
                let h = falcon512::prepare(&pk).map_err(|_| custom(err::BAD_PUBLIC_KEY))?;
                d[falcon_h_off()..falcon_h_off() + h.len()].copy_from_slice(&h);
                d[2] = KEY_READY;
            }
            SCHEME_MLDSA44 => {
                let tr = mldsa44::compute_tr(&pk);
                let t1 = mldsa44::compute_t1_ntt(&pk).map_err(|_| custom(err::BAD_PUBLIC_KEY))?;
                d[mldsa_tr_off()..mldsa_tr_off() + tr.len()].copy_from_slice(&tr);
                d[mldsa_t1_off()..mldsa_t1_off() + t1.len()].copy_from_slice(&t1);
                d[2] = if with_a { KEY_PARTIAL } else { KEY_READY };
            }
            _ => return Err(ProgramError::InvalidAccountData),
        }
        return Ok(());
    }

    // Steps 1..=4: one row of A_hat each, for ML-DSA keys that store it.
    if scheme != SCHEME_MLDSA44 || !with_a || d[2] != KEY_PARTIAL || step as usize > mldsa44::K {
        return Err(custom(err::BAD_STEP));
    }
    let r = step as usize - 1;
    let rho = arr32(&d, KEY_OFF_PK);
    let mut poly = alloc::vec![0u32; mldsa44::N];
    for s in 0..mldsa44::L {
        mldsa44::expand_a_entry(&rho, r, s, &mut poly);
        let at = mldsa_a_off() + (r * mldsa44::L + s) * mldsa44::N * 3;
        mldsa44::pack_a_entry(&poly, &mut d[at..at + mldsa44::N * 3]);
    }
    d[3] |= 1 << r;
    if d[3] == 0b1111 {
        d[2] = KEY_READY;
    }
    Ok(())
}

// ---------------------------------------------------------------- multisig

#[inline(never)]
fn create_multisig(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, create_key, multisig, _system, pq_keys @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(payer)?;
    require_signer(create_key)?;
    if data.len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (threshold, count) = (data[0] as usize, data[1] as usize);
    if count == 0 || count > MAX_MEMBERS || threshold == 0 || threshold > count {
        return Err(custom(err::BAD_THRESHOLD));
    }
    let members = &data[2..];
    if members.len() != count * MEMBER_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }

    let mut next_key = 0usize;
    for i in 0..count {
        let m = &members[i * MEMBER_LEN..(i + 1) * MEMBER_LEN];
        let (scheme, addr) = (m[0], &m[1..]);
        for j in 0..i {
            if members[j * MEMBER_LEN + 1..(j + 1) * MEMBER_LEN] == *addr {
                return Err(custom(err::DUPLICATE_MEMBER));
            }
        }
        match scheme {
            SCHEME_ED25519 => {}
            SCHEME_FALCON512 | SCHEME_MLDSA44 => {
                let key = pq_keys.get(next_key).ok_or(ProgramError::NotEnoughAccountKeys)?;
                next_key += 1;
                if key.address().as_ref() != addr || !key.owned_by(program_id) {
                    return Err(custom(err::BAD_MEMBER));
                }
                let k = key.try_borrow()?;
                if k[0] != KEY_DISC || k[1] != scheme {
                    return Err(custom(err::BAD_MEMBER));
                }
                if k[2] != KEY_READY {
                    return Err(custom(err::KEY_NOT_READY));
                }
            }
            _ => return Err(custom(err::BAD_MEMBER)),
        }
    }

    let ck = *create_key.address();
    let (expected, bump) = Address::find_program_address(&[MULTISIG_SEED, ck.as_ref()], program_id);
    if expected != *multisig.address() {
        return Err(ProgramError::InvalidSeeds);
    }
    let (_, vault_bump) = Address::find_program_address(&[VAULT_SEED, expected.as_ref()], program_id);

    let bump_seed = [bump];
    let seeds = [Seed::from(MULTISIG_SEED), Seed::from(ck.as_ref()), Seed::from(&bump_seed)];
    create_pda(payer, multisig, MULTISIG_LEN, program_id, &seeds)?;

    let mut d = multisig.try_borrow_mut()?;
    d[0] = MULTISIG_DISC;
    d[1] = bump;
    d[2] = vault_bump;
    d[3] = threshold as u8;
    d[4] = count as u8;
    d[MS_OFF_CREATE_KEY..MS_OFF_CREATE_KEY + 32].copy_from_slice(ck.as_ref());
    d[MS_OFF_TX_INDEX..MS_OFF_TX_INDEX + 8].copy_from_slice(&0u64.to_le_bytes());
    d[MS_OFF_MEMBERS..MS_OFF_MEMBERS + members.len()].copy_from_slice(members);
    log("pq-multisig: created");
    Ok(())
}

fn vault_address(program_id: &Address, multisig: &AccountView) -> Result<Address, ProgramError> {
    let vault_bump = [multisig.try_borrow()?[2]];
    Address::create_program_address(&[VAULT_SEED, multisig.address().as_ref(), &vault_bump], program_id)
        .map_err(|_| ProgramError::InvalidSeeds)
}

// ---------------------------------------------------------------- proposals

#[inline(never)]
fn propose(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [payer, multisig, proposal, _system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(payer)?;
    check_program_account(multisig, program_id, MULTISIG_DISC, true)?;
    if data.is_empty() || data.len() > MAX_IXS_LEN {
        return Err(custom(err::BAD_INSTRUCTIONS));
    }
    let parsed = parse_instructions(data).ok_or(custom(err::BAD_INSTRUCTIONS))?;
    let vault = vault_address(program_id, multisig)?;
    for ixn in &parsed {
        // No re-entry into this program from a proposal.
        if ixn.program_id == program_id.as_array() {
            return Err(custom(err::BAD_INSTRUCTIONS));
        }
        for m in &ixn.accounts {
            if m.flags & META_SIGNER != 0 && m.address != vault.as_array() {
                return Err(custom(err::BAD_INSTRUCTIONS));
            }
        }
    }

    let index = {
        let mut d = multisig.try_borrow_mut()?;
        let index = u64_at(&d, MS_OFF_TX_INDEX).checked_add(1).ok_or(ProgramError::ArithmeticOverflow)?;
        d[MS_OFF_TX_INDEX..MS_OFF_TX_INDEX + 8].copy_from_slice(&index.to_le_bytes());
        index
    };
    let index_le = index.to_le_bytes();
    let ms = *multisig.address();
    let (expected, bump) = Address::find_program_address(&[PROPOSAL_SEED, ms.as_ref(), &index_le], program_id);
    if expected != *proposal.address() {
        return Err(ProgramError::InvalidSeeds);
    }
    let hash = sha256(&message_hash_parts(program_id.as_array(), ms.as_array(), &index_le, data));

    let bump_seed = [bump];
    let seeds = [Seed::from(PROPOSAL_SEED), Seed::from(ms.as_ref()), Seed::from(&index_le), Seed::from(&bump_seed)];
    create_pda(payer, proposal, PR_HEADER + data.len(), program_id, &seeds)?;

    let payer_addr = *payer.address();
    let mut d = proposal.try_borrow_mut()?;
    d[0] = PROPOSAL_DISC;
    d[1] = bump;
    d[2] = STATUS_ACTIVE;
    d[PR_OFF_APPROVALS..PR_OFF_APPROVALS + 2].copy_from_slice(&0u16.to_le_bytes());
    d[PR_OFF_MULTISIG..PR_OFF_MULTISIG + 32].copy_from_slice(ms.as_ref());
    d[PR_OFF_INDEX..PR_OFF_INDEX + 8].copy_from_slice(&index_le);
    d[PR_OFF_PROPOSER..PR_OFF_PROPOSER + 32].copy_from_slice(payer_addr.as_ref());
    d[PR_OFF_HASH..PR_OFF_HASH + 32].copy_from_slice(&hash);
    d[PR_OFF_IXS_LEN..PR_OFF_IXS_LEN + 2].copy_from_slice(&(data.len() as u16).to_le_bytes());
    d[PR_HEADER..PR_HEADER + data.len()].copy_from_slice(data);
    Ok(())
}

/// Checks the proposal belongs to the multisig and is active; returns the
/// member's (scheme, key) and the current approvals bitmap.
fn load_vote(
    program_id: &Address,
    multisig: &AccountView,
    proposal: &AccountView,
    member: usize,
) -> Result<(u8, [u8; 32], u16), ProgramError> {
    check_program_account(multisig, program_id, MULTISIG_DISC, false)?;
    check_program_account(proposal, program_id, PROPOSAL_DISC, true)?;
    let m = multisig.try_borrow()?;
    let p = proposal.try_borrow()?;
    if p[PR_OFF_MULTISIG..PR_OFF_MULTISIG + 32] != *multisig.address().as_ref() {
        return Err(ProgramError::InvalidAccountData);
    }
    if p[2] != STATUS_ACTIVE {
        return Err(custom(err::PROPOSAL_NOT_ACTIVE));
    }
    if member >= m[4] as usize {
        return Err(custom(err::BAD_MEMBER));
    }
    let at = MS_OFF_MEMBERS + member * MEMBER_LEN;
    let approvals = u16_at(&p, PR_OFF_APPROVALS);
    if approvals & (1 << member) != 0 {
        return Err(custom(err::ALREADY_APPROVED));
    }
    Ok((m[at], arr32(&m, at + 1), approvals))
}

fn set_approval(proposal: &mut AccountView, approvals: u16, member: usize) -> ProgramResult {
    let mut p = proposal.try_borrow_mut()?;
    p[PR_OFF_APPROVALS..PR_OFF_APPROVALS + 2].copy_from_slice(&(approvals | (1 << member)).to_le_bytes());
    Ok(())
}

#[inline(never)]
fn write_sig(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [writer, proposal, sigbuf, _system, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(writer)?;
    check_program_account(proposal, program_id, PROPOSAL_DISC, false)?;
    if proposal.try_borrow()?[2] != STATUS_ACTIVE {
        return Err(custom(err::PROPOSAL_NOT_ACTIVE));
    }
    if data.len() < 5 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let member = data[0];
    let total = u16_at(data, 1) as usize;
    let offset = u16_at(data, 3) as usize;
    let bytes = &data[5..];
    if total == 0 || total > mldsa44::SIGNATURE_LEN || offset + bytes.len() > total {
        return Err(ProgramError::InvalidInstructionData);
    }

    let (pr, wr) = (*proposal.address(), *writer.address());
    let member_seed = [member];
    let (expected, bump) =
        Address::find_program_address(&[SIG_SEED, pr.as_ref(), wr.as_ref(), &member_seed], program_id);
    if expected != *sigbuf.address() {
        return Err(ProgramError::InvalidSeeds);
    }

    if !sigbuf.owned_by(program_id) {
        let bump_seed = [bump];
        let seeds = [
            Seed::from(SIG_SEED),
            Seed::from(pr.as_ref()),
            Seed::from(wr.as_ref()),
            Seed::from(&member_seed),
            Seed::from(&bump_seed),
        ];
        create_pda(writer, sigbuf, SIG_HEADER + total, program_id, &seeds)?;
        let mut d = sigbuf.try_borrow_mut()?;
        d[0] = SIG_DISC;
        d[1] = bump;
        d[2] = member;
        d[SIG_OFF_LEN..SIG_OFF_LEN + 2].copy_from_slice(&(total as u16).to_le_bytes());
        d[SIG_OFF_WRITER..SIG_OFF_WRITER + 32].copy_from_slice(wr.as_ref());
        d[SIG_OFF_PROPOSAL..SIG_OFF_PROPOSAL + 32].copy_from_slice(pr.as_ref());
    }

    let mut d = sigbuf.try_borrow_mut()?;
    if d[0] != SIG_DISC || u16_at(&d, SIG_OFF_LEN) as usize != total {
        return Err(ProgramError::InvalidAccountData);
    }
    d[SIG_HEADER + offset..SIG_HEADER + offset + bytes.len()].copy_from_slice(bytes);
    Ok(())
}

#[inline(never)]
fn approve_pq(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [writer, multisig, proposal, key, sigbuf, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let member = *data.first().ok_or(ProgramError::InvalidInstructionData)? as usize;
    let (scheme, member_key, approvals) = load_vote(program_id, multisig, proposal, member)?;
    if scheme != SCHEME_FALCON512 && scheme != SCHEME_MLDSA44 {
        return Err(custom(err::BAD_MEMBER));
    }
    if *key.address().as_array() != member_key {
        return Err(custom(err::BAD_MEMBER));
    }
    check_program_account(key, program_id, KEY_DISC, false)?;
    check_program_account(sigbuf, program_id, SIG_DISC, true)?;
    if !writer.is_writable() {
        return Err(ProgramError::InvalidArgument);
    }

    {
        let k = key.try_borrow()?;
        if k[1] != scheme || k[2] != KEY_READY {
            return Err(custom(err::KEY_NOT_READY));
        }
        let s = sigbuf.try_borrow()?;
        if s[2] as usize != member
            || s[SIG_OFF_WRITER..SIG_OFF_WRITER + 32] != *writer.address().as_ref()
            || s[SIG_OFF_PROPOSAL..SIG_OFF_PROPOSAL + 32] != *proposal.address().as_ref()
        {
            return Err(ProgramError::InvalidAccountData);
        }
        let sig_len = u16_at(&s, SIG_OFF_LEN) as usize;
        if !signature_len_ok(scheme, sig_len) {
            return Err(custom(err::BAD_SIGNATURE));
        }
        let sig = &s[SIG_HEADER..SIG_HEADER + sig_len];
        let hash = arr32(&proposal.try_borrow()?, PR_OFF_HASH);
        let msg = approval_message(proposal.address().as_array(), &hash);

        let ok = match scheme {
            SCHEME_FALCON512 => {
                falcon512::verify_prepared(&k[falcon_h_off()..falcon_h_off() + falcon512::PREPARED_LEN], &[msg.as_slice()], sig)
                    .is_ok()
            }
            _ => {
                let a_hat = if k.len() == MLDSA_KEY_LEN_WITH_A {
                    Some(&k[mldsa_a_off()..mldsa_a_off() + mldsa44::A_HAT_LEN])
                } else {
                    None
                };
                let prepared = mldsa44::Prepared {
                    rho: &k[KEY_OFF_PK..KEY_OFF_PK + 32],
                    tr: &k[mldsa_tr_off()..mldsa_tr_off() + mldsa44::TR_LEN],
                    t1_ntt: &k[mldsa_t1_off()..mldsa_t1_off() + mldsa44::T1_NTT_LEN],
                    a_hat,
                };
                mldsa44::verify_prepared(prepared, &[msg.as_slice()], MLDSA_CONTEXT, sig).is_ok()
            }
        };
        if !ok {
            log("pq-multisig: signature rejected");
            return Err(custom(err::BAD_SIGNATURE));
        }
    }

    set_approval(proposal, approvals, member)?;
    close_into(sigbuf, writer)?;
    log(if scheme == SCHEME_FALCON512 {
        "pq-multisig: Falcon-512 approval verified"
    } else {
        "pq-multisig: ML-DSA-44 approval verified"
    });
    Ok(())
}

#[inline(never)]
fn approve_ed25519(program_id: &Address, accounts: &mut [AccountView], data: &[u8]) -> ProgramResult {
    let [signer, multisig, proposal, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_signer(signer)?;
    let member = *data.first().ok_or(ProgramError::InvalidInstructionData)? as usize;
    let (scheme, member_key, approvals) = load_vote(program_id, multisig, proposal, member)?;
    if scheme != SCHEME_ED25519 || *signer.address().as_array() != member_key {
        return Err(custom(err::BAD_MEMBER));
    }
    set_approval(proposal, approvals, member)?;
    log("pq-multisig: Ed25519 approval");
    Ok(())
}

#[inline(never)]
fn execute(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [multisig, proposal, vault, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (multisig, mut proposal, vault) = (*multisig, *proposal, *vault);
    check_program_account(&multisig, program_id, MULTISIG_DISC, false)?;
    check_program_account(&proposal, program_id, PROPOSAL_DISC, true)?;
    let vault_expected = vault_address(program_id, &multisig)?;
    if vault_expected != *vault.address() {
        return Err(ProgramError::InvalidSeeds);
    }

    let ixs: Vec<u8> = {
        let m = multisig.try_borrow()?;
        let mut p = proposal.try_borrow_mut()?;
        if p[PR_OFF_MULTISIG..PR_OFF_MULTISIG + 32] != *multisig.address().as_ref() {
            return Err(ProgramError::InvalidAccountData);
        }
        if p[2] != STATUS_ACTIVE {
            return Err(custom(err::PROPOSAL_NOT_ACTIVE));
        }
        if (u16_at(&p, PR_OFF_APPROVALS).count_ones() as u8) < m[3] {
            return Err(custom(err::BELOW_THRESHOLD));
        }
        // Mark executed before any CPI.
        p[2] = STATUS_EXECUTED;
        let len = u16_at(&p, PR_OFF_IXS_LEN) as usize;
        p[PR_HEADER..PR_HEADER + len].to_vec()
    };

    let ms = *multisig.address();
    let vault_bump = [multisig.try_borrow()?[2]];
    let seeds = [Seed::from(VAULT_SEED), Seed::from(ms.as_ref()), Seed::from(&vault_bump)];
    let signer = [Signer::from(&seeds)];

    let parsed = parse_instructions(&ixs).ok_or(custom(err::BAD_INSTRUCTIONS))?;
    let all: &[AccountView] = accounts;
    for ixn in &parsed {
        let mut metas: Vec<InstructionAccount> = Vec::with_capacity(ixn.accounts.len());
        let mut views: Vec<&AccountView> = Vec::with_capacity(ixn.accounts.len());
        for meta in &ixn.accounts {
            let view = all
                .iter()
                .find(|a| a.address().as_array() == meta.address)
                .ok_or(custom(err::MISSING_ACCOUNT))?;
            metas.push(InstructionAccount::new(
                view.address(),
                meta.flags & META_WRITABLE != 0,
                meta.flags & META_SIGNER != 0,
            ));
            views.push(view);
        }
        let program = Address::new_from_array(*ixn.program_id);
        let cpi = InstructionView { program_id: &program, accounts: &metas, data: ixn.data };
        invoke_signed_with_slice(&cpi, &views, &signer)?;
    }
    log("pq-multisig: executed");
    Ok(())
}

#[inline(never)]
fn close_proposal(program_id: &Address, accounts: &mut [AccountView]) -> ProgramResult {
    let [proposer, proposal, ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_program_account(proposal, program_id, PROPOSAL_DISC, true)?;
    {
        let p = proposal.try_borrow()?;
        if p[2] != STATUS_EXECUTED {
            return Err(custom(err::PROPOSAL_NOT_ACTIVE));
        }
        if p[PR_OFF_PROPOSER..PR_OFF_PROPOSER + 32] != *proposer.address().as_ref() {
            return Err(ProgramError::IncorrectAuthority);
        }
    }
    close_into(proposal, proposer)
}
