// LmsProofVerifier.yul for SHA-256/192 LMS (RFC 9858, M = N = 24). TEST-ONLY measurement code
// (specs/lms-sha256-192-measurement.md); everything below is as in LmsProofVerifier.yul except
// the LMS code (lms_mem_n24.yul), T1 (its high 24 bytes; the low 8 must be zero) and the length
// bound.
//
// LMS contract verifier for an EIP-8141 proof frame (proof frames, EIP-8141 7188434f and later).
//
// Research artifact for measuring LMS verification under proof frames on EELS. It is not audited.
// It runs in the pure context: no SLOAD, TXPARAM, CALLER or other context reads. It computes a
// function of its calldata only and succeeds if and only if the claim holds.
//
// Calldata: key (32) || msg (32) || proof, where proof = k0 (32) || T1 (32) || sig, and
//   k0  = u32 lmsType || u32 otsType || I (16) || 8 zero bytes (the storage word of PqaaFrameAccount)
//   T1  = the LMS root
//   sig = HSS signature, L = 1 (u32 Nspk = 0 || LMS signature)
//
// The claim (verifier, key, msg) holds if sig is a valid LMS signature of msg under (k0, T1) and
//   key = keccak256(keccak256(k0 || T1) || floor(q / K)),
// where q is the leaf the signature uses. The window index floor(q / K) is how the leaf is bound
// to the nonce: the verifier cannot read the nonce and the account cannot read the proof, so the
// account recomputes the key with its own nonce as the window index (PqaaProofAccount.yul). It
// holds the same rule as PqaaFrameAccount: q in [K * nonce, K * nonce + K).
object "LmsProofVerifierN24" {
    code {
        run()

        function run() {
            let K := 4 // one-time keys per transaction nonce; must match PqaaProofAccount

            if lt(calldatasize(), 128) { revert(0, 0) }
            let len := sub(calldatasize(), 128)
            if gt(len, 5440) { revert(0, 0) } // longest single-level N24 signature (H25, W1)

            let k0 := calldataload(64)
            let t1 := calldataload(96)
            let sig := 0x80
            calldatacopy(sig, 128, len)

            let ok, q := lms24_verify(
                shr(224, k0),
                and(shr(192, k0), 0xffffffff),
                and(shl(64, k0), not(sub(shl(128, 1), 1))),
                t1,
                sig,
                len,
                calldataload(32), // msg, the canonical signature hash when the frame's msg is zero
                add(sig, and(add(len, 63), not(31)))
            )
            if iszero(ok) { revert(0, 0) }

            mstore(0x00, k0)
            mstore(0x20, t1)
            mstore(0x00, keccak256(0x00, 0x40)) // pkHash
            mstore(0x20, div(q, K))             // window index
            if iszero(eq(keccak256(0x00, 0x40), calldataload(0))) { revert(0, 0) }
            stop()
        }

        //@include lms_mem_n24.yul
    }
}
