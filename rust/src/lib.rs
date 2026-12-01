//! PQAA signer: RFC 8554 LMS, a crash-safe rollback-detecting key store, and the
//! PQAA EIP-712 digests. See `README.md` and `docs/protocol-spec.md`.
#![forbid(unsafe_code)]

pub mod lms;
