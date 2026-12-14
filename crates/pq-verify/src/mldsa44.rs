//! ML-DSA-44 signature verification (FIPS 204, Algorithm 8), pure (not
//! pre-hash) variant with a context string.
//!
//! The work splits into a one-time key preparation and the per-signature
//! check, so an on-chain program can store the prepared key:
//! - `tr = H(pk, 64)`
//! - `t1_ntt = NTT(t1 * 2^d)`, 4 polynomials of 256 little-endian u32
//! - optionally `A_hat = ExpandA(rho)`, 16 polynomials of 256 coefficients
//!   packed in 3 bytes each. Without it, `A_hat` is re-derived from `rho` on
//!   every verification, which costs about 80 extra Keccak permutations.

use crate::keccak::{Shake128, Shake256};
use crate::ntt::{intt, ntt, zetas};
use alloc::vec;
use alloc::vec::Vec;

pub const Q: u32 = 8_380_417;
pub const N: usize = 256;
pub const K: usize = 4;
pub const L: usize = 4;
pub const D: u32 = 13;
pub const TAU: usize = 39;
pub const GAMMA1: i32 = 1 << 17;
pub const GAMMA2: u32 = (Q - 1) / 88;
pub const BETA: i32 = 78;
pub const OMEGA: usize = 80;
pub const LAMBDA_BYTES: usize = 32; // c~ length = lambda / 4

pub const PUBLIC_KEY_LEN: usize = 32 + K * 320;
pub const SIGNATURE_LEN: usize = LAMBDA_BYTES + L * 576 + OMEGA + K;
pub const TR_LEN: usize = 64;
pub const T1_NTT_LEN: usize = K * N * 4;
pub const A_HAT_LEN: usize = K * L * N * 3;
pub const MAX_CONTEXT_LEN: usize = 255;

static ZETAS: [u32; N] = zetas::<N>(Q, 1753);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BadPublicKey,
    BadPrepared,
    BadSignatureEncoding,
    ContextTooLong,
    ZOutOfRange,
    ChallengeMismatch,
}

/// A prepared key, borrowing its parts (from an account, say).
#[derive(Clone, Copy)]
pub struct Prepared<'a> {
    pub rho: &'a [u8],
    pub tr: &'a [u8],
    pub t1_ntt: &'a [u8],
    pub a_hat: Option<&'a [u8]>,
}

pub fn compute_tr(pk: &[u8]) -> [u8; TR_LEN] {
    let mut sh = Shake256::new();
    sh.absorb(pk);
    let mut tr = [0u8; TR_LEN];
    sh.squeeze(&mut tr);
    tr
}

/// NTT(t1 * 2^d) for each of the k polynomials, as little-endian u32.
pub fn compute_t1_ntt(pk: &[u8]) -> Result<Vec<u8>, Error> {
    if pk.len() != PUBLIC_KEY_LEN {
        return Err(Error::BadPublicKey);
    }
    let mut out = Vec::with_capacity(T1_NTT_LEN);
    let mut poly = vec![0u32; N];
    for i in 0..K {
        let packed = &pk[32 + 320 * i..32 + 320 * (i + 1)];
        for (j, c) in poly.iter_mut().enumerate() {
            *c = read_bits(packed, j * 10, 10) << D;
        }
        ntt(&mut poly, Q, &ZETAS);
        for c in &poly {
            out.extend_from_slice(&c.to_le_bytes());
        }
    }
    Ok(out)
}

/// RejNTTPoly(rho || s || r), FIPS 204 Algorithm 30, into `out`.
pub fn expand_a_entry(rho: &[u8], r: usize, s: usize, out: &mut [u32]) {
    let mut g = Shake128::new();
    g.absorb(rho);
    g.absorb(&[s as u8, r as u8]);
    let mut j = 0;
    let mut buf = [0u8; 168];
    while j < N {
        g.squeeze(&mut buf);
        for b in buf.chunks_exact(3) {
            let z = b[0] as u32 | (b[1] as u32) << 8 | ((b[2] & 0x7f) as u32) << 16;
            if z < Q {
                out[j] = z;
                j += 1;
                if j == N {
                    break;
                }
            }
        }
    }
}

/// Packs one A_hat entry for storage (3 bytes per coefficient).
pub fn pack_a_entry(poly: &[u32], out: &mut [u8]) {
    for (c, o) in poly.iter().zip(out.chunks_exact_mut(3)) {
        o.copy_from_slice(&c.to_le_bytes()[..3]);
    }
}

pub fn compute_a_hat(rho: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; A_HAT_LEN];
    let mut poly = vec![0u32; N];
    for r in 0..K {
        for s in 0..L {
            expand_a_entry(rho, r, s, &mut poly);
            let at = (r * L + s) * N * 3;
            pack_a_entry(&poly, &mut out[at..at + N * 3]);
        }
    }
    out
}

/// Little-endian bit reader: `bits` bits starting at bit offset `at`.
#[inline]
fn read_bits(buf: &[u8], at: usize, bits: usize) -> u32 {
    let byte = at / 8;
    let shift = at % 8;
    let mut w: u32 = 0;
    let need = (shift + bits).div_ceil(8);
    for i in 0..need {
        w |= (buf[byte + i] as u32) << (8 * i);
    }
    (w >> shift) & ((1u32 << bits) - 1)
}

/// FIPS 204 Algorithm 22 (HintBitUnpack). `None` on malformed hints.
fn decode_hint(y: &[u8], h: &mut [u8]) -> Option<()> {
    let mut index = 0usize;
    for i in 0..K {
        let end = y[OMEGA + i] as usize;
        if end < index || end > OMEGA {
            return None;
        }
        let first = index;
        while index < end {
            if index > first && y[index] <= y[index - 1] {
                return None;
            }
            h[i * N + y[index] as usize] = 1;
            index += 1;
        }
    }
    if y[index..OMEGA].iter().any(|&b| b != 0) {
        return None;
    }
    Some(())
}

/// SampleInBall, FIPS 204 Algorithm 29. Coefficients in {0, 1, q-1}.
fn sample_in_ball(seed: &[u8], c: &mut [u32]) {
    let mut sh = Shake256::new();
    sh.absorb(seed);
    let mut s = [0u8; 8];
    sh.squeeze(&mut s);
    let signs = u64::from_le_bytes(s);
    c.fill(0);
    for i in (N - TAU)..N {
        let mut j = sh.squeeze_byte() as usize;
        while j > i {
            j = sh.squeeze_byte() as usize;
        }
        c[i] = c[j];
        c[j] = if (signs >> (i + TAU - N)) & 1 == 1 { Q - 1 } else { 1 };
    }
}

/// HighBits after UseHint (FIPS 204 Algorithms 36 and 40), r in [0, q).
#[inline]
fn use_hint(hint: u8, r: u32) -> u32 {
    const ALPHA: u32 = 2 * GAMMA2;
    const M: u32 = (Q - 1) / ALPHA; // 44
    let mut r0 = (r % ALPHA) as i32;
    if r0 > (ALPHA / 2) as i32 {
        r0 -= ALPHA as i32;
    }
    let r1 = if (r as i32 - r0) as u32 == Q - 1 {
        r0 -= 1;
        0
    } else {
        ((r as i32 - r0) as u32) / ALPHA
    };
    if hint == 0 {
        r1
    } else if r0 > 0 {
        (r1 + 1) % M
    } else {
        (r1 + M - 1) % M
    }
}

/// Verifies `sig` on `msg` under the prepared key, with context `ctx`
/// (FIPS 204 Algorithm 3 with Algorithm 8: M' = 0 || |ctx| || ctx || M).
pub fn verify_prepared(key: Prepared, msg: &[&[u8]], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
    if ctx.len() > MAX_CONTEXT_LEN {
        return Err(Error::ContextTooLong);
    }
    if key.rho.len() != 32
        || key.tr.len() != TR_LEN
        || key.t1_ntt.len() != T1_NTT_LEN
        || key.a_hat.is_some_and(|a| a.len() != A_HAT_LEN)
    {
        return Err(Error::BadPrepared);
    }
    if sig.len() != SIGNATURE_LEN {
        return Err(Error::BadSignatureEncoding);
    }
    let c_tilde = &sig[..LAMBDA_BYTES];
    let z_bytes = &sig[LAMBDA_BYTES..LAMBDA_BYTES + L * 576];
    let h_bytes = &sig[LAMBDA_BYTES + L * 576..];

    let mut hint = vec![0u8; K * N];
    decode_hint(h_bytes, &mut hint).ok_or(Error::BadSignatureEncoding)?;

    // z: 18-bit fields, z = gamma1 - v. Check ||z||_inf < gamma1 - beta.
    let mut z = vec![0u32; L * N];
    for (i, zi) in z.iter_mut().enumerate() {
        let v = GAMMA1 - read_bits(z_bytes, i * 18, 18) as i32;
        if v.abs() >= GAMMA1 - BETA {
            return Err(Error::ZOutOfRange);
        }
        *zi = if v < 0 { (v + Q as i32) as u32 } else { v as u32 };
    }
    for s in 0..L {
        ntt(&mut z[s * N..(s + 1) * N], Q, &ZETAS);
    }

    // mu = H(tr || M', 64)
    let mut mu = [0u8; 64];
    {
        let mut sh = Shake256::new();
        sh.absorb(key.tr);
        sh.absorb(&[0, ctx.len() as u8]);
        sh.absorb(ctx);
        for part in msg {
            sh.absorb(part);
        }
        sh.squeeze(&mut mu);
    }

    let mut c = vec![0u32; N];
    sample_in_ball(c_tilde, &mut c);
    ntt(&mut c, Q, &ZETAS);

    let q = Q as u64;
    let mut a = vec![0u32; N];
    let mut w = vec![0u32; N];
    let mut w1_packed = [0u8; K * 192];
    let mut acc = vec![0u64; N];
    for r in 0..K {
        // w = sum_s A[r][s] * z[s] - c * t1[r] * 2^d   (NTT domain)
        acc.fill(0);
        for s in 0..L {
            match key.a_hat {
                Some(all) => {
                    let at = (r * L + s) * N * 3;
                    for (j, b) in all[at..at + N * 3].chunks_exact(3).enumerate() {
                        a[j] = b[0] as u32 | (b[1] as u32) << 8 | (b[2] as u32) << 16;
                    }
                }
                None => expand_a_entry(key.rho, r, s, &mut a),
            }
            let zs = &z[s * N..(s + 1) * N];
            for j in 0..N {
                acc[j] += a[j] as u64 * zs[j] as u64 % q;
            }
        }
        let t1 = &key.t1_ntt[r * N * 4..(r + 1) * N * 4];
        for j in 0..N {
            let t = u32::from_le_bytes([t1[4 * j], t1[4 * j + 1], t1[4 * j + 2], t1[4 * j + 3]]) as u64;
            let ct = c[j] as u64 * t % q;
            w[j] = ((acc[j] + q - ct) % q) as u32;
        }
        intt(&mut w, Q, &ZETAS);
        // w1 = UseHint(h, w), packed 6 bits per coefficient.
        let out = &mut w1_packed[r * 192..(r + 1) * 192];
        for (g, chunk) in out.chunks_exact_mut(3).enumerate() {
            let mut v = 0u32;
            for k in 0..4 {
                let j = 4 * g + k;
                v |= use_hint(hint[r * N + j], w[j]) << (6 * k);
            }
            chunk.copy_from_slice(&v.to_le_bytes()[..3]);
        }
    }

    let mut c_check = [0u8; LAMBDA_BYTES];
    let mut sh = Shake256::new();
    sh.absorb(&mu);
    sh.absorb(&w1_packed);
    sh.squeeze(&mut c_check);
    if c_check != c_tilde {
        return Err(Error::ChallengeMismatch);
    }
    Ok(())
}

pub fn verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
    let tr = compute_tr(pk);
    let t1_ntt = compute_t1_ntt(pk)?;
    verify_prepared(Prepared { rho: &pk[..32], tr: &tr, t1_ntt: &t1_ntt, a_hat: None }, &[msg], ctx, sig)
}
