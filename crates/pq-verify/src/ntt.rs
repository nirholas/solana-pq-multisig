//! Negacyclic number-theoretic transform over Z_q[X]/(X^n + 1), in the
//! layout of FIPS 204 Algorithms 41 and 42 (Cooley-Tukey forward, Gentleman-
//! Sande inverse, twiddles in bit-reversed order). One implementation serves
//! both ML-DSA (q = 8380417, n = 256) and Falcon (q = 12289, n = 512).
//!
//! sBPF has single-instruction 64-bit multiply and modulo, so plain `%`
//! reduction is cheaper here than Montgomery arithmetic.

const fn pow_mod(mut b: u64, mut e: u64, q: u64) -> u64 {
    let mut r = 1u64;
    b %= q;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % q;
        }
        b = b * b % q;
        e >>= 1;
    }
    r
}

const fn bit_rev(x: usize, bits: u32) -> usize {
    let mut r = 0usize;
    let mut i = 0;
    while i < bits {
        r |= ((x >> i) & 1) << (bits - 1 - i);
        i += 1;
    }
    r
}

/// zetas[k] = psi^brv(k) mod q, where psi is a primitive 2n-th root of unity.
pub const fn zetas<const N: usize>(q: u32, psi: u32) -> [u32; N] {
    let mut out = [0u32; N];
    let bits = N.trailing_zeros();
    let mut k = 0;
    while k < N {
        out[k] = pow_mod(psi as u64, bit_rev(k, bits) as u64, q as u64) as u32;
        k += 1;
    }
    out
}

/// Smallest primitive 2n-th root of unity of the form g^((q-1)/2n).
pub const fn find_psi(q: u32, n: usize) -> u32 {
    let e = (q as u64 - 1) / (2 * n as u64);
    let mut g = 2u64;
    loop {
        let psi = pow_mod(g, e, q as u64);
        if pow_mod(psi, n as u64, q as u64) == q as u64 - 1 {
            return psi as u32;
        }
        g += 1;
    }
}

pub fn ntt(a: &mut [u32], q: u32, zetas: &[u32]) {
    let n = a.len();
    let q64 = q as u64;
    let mut m = 0usize;
    let mut len = n / 2;
    while len >= 1 {
        let mut start = 0;
        while start < n {
            m += 1;
            let z = zetas[m] as u64;
            for j in start..start + len {
                let t = (z * a[j + len] as u64 % q64) as u32;
                a[j + len] = if a[j] >= t { a[j] - t } else { a[j] + q - t };
                let s = a[j] + t;
                a[j] = if s >= q { s - q } else { s };
            }
            start += 2 * len;
        }
        len >>= 1;
    }
}

pub fn intt(a: &mut [u32], q: u32, zetas: &[u32]) {
    let n = a.len();
    let q64 = q as u64;
    let mut m = n;
    let mut len = 1;
    while len < n {
        let mut start = 0;
        while start < n {
            m -= 1;
            let z = (q - zetas[m]) as u64;
            for j in start..start + len {
                let t = a[j];
                let u = a[j + len];
                let s = t + u;
                a[j] = if s >= q { s - q } else { s };
                let d = if t >= u { t - u } else { t + q - u };
                a[j + len] = (z * d as u64 % q64) as u32;
            }
            start += 2 * len;
        }
        len <<= 1;
    }
    let n_inv = pow_mod(n as u64, q64 - 2, q64);
    for x in a.iter_mut() {
        *x = (*x as u64 * n_inv % q64) as u32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn schoolbook(a: &[u32], b: &[u32], q: u32) -> Vec<u32> {
        let n = a.len();
        let q = q as u64;
        let mut r = alloc::vec![0u64; n];
        for i in 0..n {
            for j in 0..n {
                let p = a[i] as u64 * b[j] as u64 % q;
                if i + j < n {
                    r[i + j] = (r[i + j] + p) % q;
                } else {
                    r[i + j - n] = (r[i + j - n] + q - p) % q;
                }
            }
        }
        r.into_iter().map(|x| x as u32).collect()
    }

    fn check<const N: usize>(q: u32, psi: u32) {
        let z = zetas::<N>(q, psi);
        let mut seed = 12345u64;
        let mut rnd = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((seed >> 33) % q as u64) as u32
        };
        let a: Vec<u32> = (0..N).map(|_| rnd()).collect();
        let b: Vec<u32> = (0..N).map(|_| rnd()).collect();
        let want = schoolbook(&a, &b, q);
        let (mut fa, mut fb) = (a.clone(), b.clone());
        ntt(&mut fa, q, &z);
        ntt(&mut fb, q, &z);
        let mut c: Vec<u32> = fa.iter().zip(&fb).map(|(x, y)| (*x as u64 * *y as u64 % q as u64) as u32).collect();
        intt(&mut c, q, &z);
        assert_eq!(c, want);
        let mut rt = a.clone();
        ntt(&mut rt, q, &z);
        intt(&mut rt, q, &z);
        assert_eq!(rt, a);
    }

    #[test]
    fn mldsa_ntt_multiplies() {
        // FIPS 204 fixes zeta = 1753, a primitive 512th root of unity mod q.
        assert_eq!(pow_mod(1753, 256, 8380417), 8380416);
        check::<256>(8380417, 1753);
    }

    #[test]
    fn falcon_ntt_multiplies() {
        check::<512>(12289, find_psi(12289, 512));
    }
}
