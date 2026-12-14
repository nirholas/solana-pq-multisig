//! Post-quantum signature verification for constrained runtimes such as the
//! Solana sBPF VM: `no_std`, heap buffers instead of large stack arrays, and
//! key preparation split from verification so it can be stored on-chain.
//!
//! - [`falcon512`]: Falcon-512 (round 3 / PQClean encoding)
//! - [`mldsa44`]: ML-DSA-44 (FIPS 204)
//! - [`keccak`]: SHAKE128 / SHAKE256 (FIPS 202)
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod falcon512;
pub mod keccak;
pub mod mldsa44;
pub mod ntt;
