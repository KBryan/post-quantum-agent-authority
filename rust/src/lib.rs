//! PQAA signer: RFC 8554 LMS, a crash-safe rollback-detecting key store, and the
//! PQAA EIP-712 digests. See `README.md` and `docs/protocol-spec.md`.
#![forbid(unsafe_code)]

pub mod claim_operational;
pub mod claim_recovery;
pub mod claim_tx;
#[cfg(feature = "crash-points")]
pub mod crash_points;
pub mod eip712;
pub mod frame;
pub mod keystore;
pub mod lean_recovery;
pub mod lms;
pub mod vectors;
pub mod vfs;
