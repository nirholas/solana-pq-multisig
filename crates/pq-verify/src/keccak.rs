//! Keccak-f[1600] and the SHAKE128 / SHAKE256 extendable-output functions
//! (FIPS 202). Solana's `sol_keccak256` syscall only offers Keccak-256 with
//! the pre-standard padding, so the sponge is implemented here.

const RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];
const ROTC: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const PILN: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

pub fn keccak_f1600(st: &mut [u64; 25]) {
    let mut bc = [0u64; 5];
    for rc in RC {
        // theta
        for i in 0..5 {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for i in 0..5 {
            let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
            st[i] ^= t;
            st[i + 5] ^= t;
            st[i + 10] ^= t;
            st[i + 15] ^= t;
            st[i + 20] ^= t;
        }
        // rho + pi
        let mut t = st[1];
        for i in 0..24 {
            let j = PILN[i];
            let tmp = st[j];
            st[j] = t.rotate_left(ROTC[i]);
            t = tmp;
        }
        // chi
        for j in [0usize, 5, 10, 15, 20] {
            bc.copy_from_slice(&st[j..j + 5]);
            for i in 0..5 {
                st[j + i] ^= (!bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }
        // iota
        st[0] ^= rc;
    }
}

/// An incremental SHAKE sponge. `RATE` is 168 for SHAKE128, 136 for SHAKE256.
#[derive(Clone)]
pub struct Shake<const RATE: usize> {
    st: [u64; 25],
    pos: usize,
    squeezing: bool,
}

pub type Shake128 = Shake<168>;
pub type Shake256 = Shake<136>;

impl<const RATE: usize> Default for Shake<RATE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const RATE: usize> Shake<RATE> {
    pub const fn new() -> Self {
        Self { st: [0; 25], pos: 0, squeezing: false }
    }

    #[inline(always)]
    fn xor_byte(&mut self, i: usize, b: u8) {
        self.st[i / 8] ^= (b as u64) << (8 * (i % 8));
    }

    pub fn absorb(&mut self, mut data: &[u8]) {
        debug_assert!(!self.squeezing);
        // Byte-wise until lane aligned, then whole lanes, then the tail.
        while !data.is_empty() {
            if self.pos % 8 == 0 && data.len() >= 8 && self.pos + 8 <= RATE {
                let mut lane = [0u8; 8];
                lane.copy_from_slice(&data[..8]);
                self.st[self.pos / 8] ^= u64::from_le_bytes(lane);
                self.pos += 8;
                data = &data[8..];
            } else {
                self.xor_byte(self.pos, data[0]);
                self.pos += 1;
                data = &data[1..];
            }
            if self.pos == RATE {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self) {
        self.xor_byte(self.pos, 0x1f);
        self.xor_byte(RATE - 1, 0x80);
        keccak_f1600(&mut self.st);
        self.pos = 0;
        self.squeezing = true;
    }

    pub fn squeeze(&mut self, out: &mut [u8]) {
        if !self.squeezing {
            self.finalize();
        }
        for b in out.iter_mut() {
            if self.pos == RATE {
                keccak_f1600(&mut self.st);
                self.pos = 0;
            }
            *b = (self.st[self.pos / 8] >> (8 * (self.pos % 8))) as u8;
            self.pos += 1;
        }
    }

    #[inline]
    pub fn squeeze_byte(&mut self) -> u8 {
        let mut b = [0u8; 1];
        self.squeeze(&mut b);
        b[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> alloc::string::String {
        use core::fmt::Write;
        let mut s = alloc::string::String::new();
        for x in b {
            write!(s, "{:02x}", x).unwrap();
        }
        s
    }

    #[test]
    fn shake_empty_vectors() {
        let mut o = [0u8; 32];
        Shake128::new().squeeze(&mut o);
        assert_eq!(hex(&o), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
        let mut o = [0u8; 64];
        Shake256::new().squeeze(&mut o);
        assert_eq!(
            hex(&o),
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
        );
    }

    #[test]
    fn shake_matches_sha3_crate_streaming() {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let data: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i * 7 + 3) as u8).collect();
        for split in [0usize, 1, 7, 135, 136, 137, 500, 1000] {
            let mut a = Shake256::new();
            a.absorb(&data[..split]);
            a.absorb(&data[split..]);
            let mut out_a = [0u8; 300];
            a.squeeze(&mut out_a[..13]);
            a.squeeze(&mut out_a[13..]);
            let mut b = sha3::Shake256::default();
            b.update(&data);
            let mut out_b = [0u8; 300];
            b.finalize_xof().read(&mut out_b);
            assert_eq!(out_a, out_b, "split {split}");
        }
    }
}
