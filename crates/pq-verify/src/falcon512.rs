//! Falcon-512 signature verification (round-3 Falcon, as in the NIST
//! submission and PQClean: hash-to-point is SHAKE256(nonce || message)).
//!
//! Encodings:
//! - public key: 1 header byte `0x09` followed by 512 coefficients of 14 bits
//!   (big-endian bit order), 897 bytes in all;
//! - signature: 1 header byte `0x39`, a 40-byte nonce, then the compressed
//!   `s2`. Both the variable-length ("compressed") and the fixed 666-byte
//!   ("padded", FN-DSA) forms are accepted; padding must be zero bytes.
//!
//! Verification does not need to be constant time: every input is public.

use crate::keccak::Shake256;
use crate::ntt::{find_psi, intt, ntt, zetas};
use alloc::vec;
use alloc::vec::Vec;

pub const N: usize = 512;
pub const Q: u32 = 12289;
pub const PUBLIC_KEY_LEN: usize = 897;
pub const NONCE_LEN: usize = 40;
/// Largest accepted signature: header + nonce + 625 bytes of compressed s2
/// (the PQClean bound for Falcon-512 compressed signatures is 752 bytes).
pub const SIGNATURE_MAX_LEN: usize = 752;
/// Fixed length of padded / FN-DSA Falcon-512 signatures.
pub const SIGNATURE_PADDED_LEN: usize = 666;
/// floor(beta^2) for n = 512.
pub const L2_BOUND: u64 = 34_034_726;
/// Byte size of a prepared key: h in NTT form, 512 little-endian u16.
pub const PREPARED_LEN: usize = N * 2;

const PSI: u32 = find_psi(Q, N);
static ZETAS: [u32; N] = zetas::<N>(Q, PSI);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    BadPublicKey,
    BadSignatureEncoding,
    NormTooLarge,
}

/// Decodes the public key polynomial h (coefficients in [0, q)).
pub fn decode_public_key(pk: &[u8]) -> Result<Vec<u32>, Error> {
    if pk.len() != PUBLIC_KEY_LEN || pk[0] != 0x09 {
        return Err(Error::BadPublicKey);
    }
    let mut h = Vec::with_capacity(N);
    let mut acc: u32 = 0;
    let mut acc_len = 0u32;
    for &b in &pk[1..] {
        acc = (acc << 8) | b as u32;
        acc_len += 8;
        if acc_len >= 14 {
            acc_len -= 14;
            let w = (acc >> acc_len) & 0x3fff;
            if w >= Q {
                return Err(Error::BadPublicKey);
            }
            h.push(w);
        }
    }
    // 896 bytes hold exactly 512 * 14 bits.
    debug_assert_eq!(h.len(), N);
    Ok(h)
}

/// h in NTT form, serialized as 512 little-endian u16. Computing this once
/// (when a key is registered on-chain) saves one NTT per verification.
pub fn prepare(pk: &[u8]) -> Result<Vec<u8>, Error> {
    let mut h = decode_public_key(pk)?;
    ntt(&mut h, Q, &ZETAS);
    let mut out = Vec::with_capacity(PREPARED_LEN);
    for c in h {
        out.extend_from_slice(&(c as u16).to_le_bytes());
    }
    Ok(out)
}

/// Decodes the compressed s2 (Falcon `comp_decode`). Returns the number of
/// bytes consumed.
fn decode_s2(buf: &[u8], out: &mut [i32]) -> Result<usize, Error> {
    let mut acc: u32 = 0;
    let mut acc_len = 0u32;
    let mut v = 0usize;
    for slot in out.iter_mut() {
        if v >= buf.len() {
            return Err(Error::BadSignatureEncoding);
        }
        acc = (acc << 8) | buf[v] as u32;
        v += 1;
        let b = acc >> acc_len;
        let s = b & 128;
        let mut m = b & 127;
        loop {
            if acc_len == 0 {
                if v >= buf.len() {
                    return Err(Error::BadSignatureEncoding);
                }
                acc = (acc << 8) | buf[v] as u32;
                v += 1;
                acc_len = 8;
            }
            acc_len -= 1;
            if (acc >> acc_len) & 1 != 0 {
                break;
            }
            m += 128;
            if m > 2047 {
                return Err(Error::BadSignatureEncoding);
            }
        }
        if s != 0 && m == 0 {
            return Err(Error::BadSignatureEncoding);
        }
        *slot = if s != 0 { -(m as i32) } else { m as i32 };
    }
    if acc & ((1u32 << acc_len) - 1) != 0 {
        return Err(Error::BadSignatureEncoding);
    }
    Ok(v)
}

/// HashToPoint: SHAKE256(nonce || msg) squeezed as 16-bit big-endian words,
/// keeping those below 5q and reducing them mod q.
fn hash_to_point(nonce: &[u8], msg: &[&[u8]], out: &mut [u32]) {
    let mut sh = Shake256::new();
    sh.absorb(nonce);
    for part in msg {
        sh.absorb(part);
    }
    let mut i = 0;
    let mut buf = [0u8; 136];
    while i < out.len() {
        sh.squeeze(&mut buf);
        for pair in buf.chunks_exact(2) {
            let w = ((pair[0] as u32) << 8) | pair[1] as u32;
            if w < 5 * Q {
                out[i] = w % Q;
                i += 1;
                if i == out.len() {
                    break;
                }
            }
        }
    }
}

/// Verifies with a key prepared by [`prepare`]. `msg` is the concatenation
/// of the given parts.
pub fn verify_prepared(h_ntt: &[u8], msg: &[&[u8]], sig: &[u8]) -> Result<(), Error> {
    if h_ntt.len() != PREPARED_LEN {
        return Err(Error::BadPublicKey);
    }
    if sig.len() < 1 + NONCE_LEN + 1 || sig.len() > SIGNATURE_MAX_LEN || sig[0] != 0x39 {
        return Err(Error::BadSignatureEncoding);
    }
    let nonce = &sig[1..1 + NONCE_LEN];
    let comp = &sig[1 + NONCE_LEN..];

    let mut s2 = vec![0i32; N];
    let used = decode_s2(comp, &mut s2)?;
    if comp[used..].iter().any(|&b| b != 0) {
        return Err(Error::BadSignatureEncoding);
    }

    // t = s2 * h mod (q, X^n + 1)
    let mut t: Vec<u32> = s2.iter().map(|&x| if x < 0 { (x + Q as i32) as u32 } else { x as u32 }).collect();
    ntt(&mut t, Q, &ZETAS);
    for (i, ti) in t.iter_mut().enumerate() {
        let hi = u16::from_le_bytes([h_ntt[2 * i], h_ntt[2 * i + 1]]) as u32;
        *ti = *ti * hi % Q;
    }
    intt(&mut t, Q, &ZETAS);

    let mut c = vec![0u32; N];
    hash_to_point(nonce, msg, &mut c);

    // s1 = c - s2 * h, centered; check ||(s1, s2)||^2 <= bound.
    let mut norm: u64 = 0;
    for i in 0..N {
        let d = if c[i] >= t[i] { c[i] - t[i] } else { c[i] + Q - t[i] };
        let centered = if d > Q / 2 { d as i64 - Q as i64 } else { d as i64 };
        norm += (centered * centered) as u64 + (s2[i] as i64 * s2[i] as i64) as u64;
    }
    if norm > L2_BOUND {
        return Err(Error::NormTooLarge);
    }
    Ok(())
}

pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    verify_prepared(&prepare(pk)?, &[msg], sig)
}
