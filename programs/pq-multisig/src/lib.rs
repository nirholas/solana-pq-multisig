//! pq-multisig: a Solana multisig whose members sign with Ed25519,
//! Falcon-512 or ML-DSA-44. Post-quantum signatures are verified on-chain
//! by [`pq_verify`]. See `state` for the account layouts and instructions.
#![cfg_attr(target_os = "solana", no_std)]

extern crate alloc;

pub mod state;

#[cfg(target_os = "solana")]
mod processor;

#[cfg(target_os = "solana")]
mod entry {
    pinocchio::program_entrypoint!(crate::processor::process_instruction);
    pinocchio::default_allocator!();
    pinocchio::nostd_panic_handler!();
}
