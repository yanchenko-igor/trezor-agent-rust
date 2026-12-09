//! Core logic for trezor-agent-rust: SLIP-0013 derivation, identity parsing,
//! and OpenPGP keygrip computation.
//!
//! This crate is device-independent. It is the "gate" described in SPEC.md §10:
//! the derivation must reproduce the on-disk keys byte-for-byte before any
//! agent protocol work begins.

pub mod device;
pub mod gpg;
pub mod identity;
pub mod path;
pub mod slip13;
pub mod socket;
pub mod ssh;

pub use device::{Device, DeviceError};
pub use identity::{Identity, IdentityError};
pub use slip13::{DerivationPath, Slip13Error};
