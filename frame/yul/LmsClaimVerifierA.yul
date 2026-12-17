// LMS contract verifier, design A on the EIP-8141 17e50434 claim format (EIPs PR #12931).
//
// Research artifact for specs/lms-direct-key-claim.md. It is not audited. It is LmsProofVerifier
// with the length-prefixed claim: the key is still keccak256(pkHash || window) and the public key
// still travels in the proof. It runs in the pure context and computes a function of its calldata.
//
// Calldata: k (1) || m (1) || key (k) || msg (m) || proof, where k = 32, 32 <= m <= 64 and
//   proof = k0 (32) || T1 (32) || sig, k0 = u32 lmsType || u32 otsType || I (16) || 8 zero bytes.
// The claim holds if sig is a valid LMS signature of msg under (k0, T1) and
//   key = keccak256(keccak256(k0 || T1) || floor(q / K)).
object "LmsClaimVerifierA" {
    code {
        run()

        function run() {
            let K := 4 // one-time keys per transaction nonce; must match PqaaClaimAccount

            if lt(calldatasize(), 2) { revert(0, 0) }
            let head := calldataload(0)
            if iszero(eq(byte(0, head), 32)) { revert(0, 0) } // k
            let m := byte(1, head)
            if lt(m, 32) { revert(0, 0) }
            if gt(m, 64) { revert(0, 0) }
            let proofOff := add(34, m)
            if lt(calldatasize(), add(proofOff, 64)) { revert(0, 0) }
            let len := sub(calldatasize(), add(proofOff, 64))
            if gt(len, 9328) { revert(0, 0) } // longest single-level signature (H25, W1)

            let msgPtr := 0x80 // [0x80, 0xc0): the message
            calldatacopy(msgPtr, 34, m)
            let k0 := calldataload(proofOff)
            let t1 := calldataload(add(proofOff, 32))
            let sig := 0xc0
            calldatacopy(sig, add(proofOff, 64), len)

            let ok, q := lms_verify_m(
                shr(224, k0),
                and(shr(192, k0), 0xffffffff),
                and(shl(64, k0), not(sub(shl(128, 1), 1))),
                t1,
                sig,
                len,
                msgPtr,
                m,
                add(sig, and(add(len, 63), not(31)))
            )
            if iszero(ok) { revert(0, 0) }

            mstore(0x00, k0)
            mstore(0x20, t1)
            mstore(0x00, keccak256(0x00, 0x40)) // pkHash
            mstore(0x20, div(q, K))             // window index
            if iszero(eq(keccak256(0x00, 0x40), calldataload(2))) { revert(0, 0) }
            stop()
        }

        //@include lms_mem_msg.yul
    }
}
