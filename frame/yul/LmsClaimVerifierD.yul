// LMS contract verifier, design D: the public key and window are the claim key (EIP-8141 17e50434).
//
// Research artifact for specs/lms-direct-key-claim.md. It is not audited. It runs in the pure
// context and computes a function of its calldata.
//
// Calldata: k (1) || m (1) || key (k) || msg (m) || sig, where k = 64, 32 <= m <= 64 and
//   key = u32 lmsType || u32 otsType || I (16) || T1 (32) || u64 window,
//   sig = HSS signature, L = 1 (u32 Nspk = 0 || LMS signature).
// The claim holds if sig is a valid LMS signature of msg under (lmsType, otsType, I, T1) for a
// leaf q with floor(q / K) = window. No hash binds the key: the account compares its 64 bytes with
// its stored public key and its own nonce (PqaaClaimAccount.yul), so q in [K * nonce, K * nonce + K).
object "LmsClaimVerifierD" {
    code {
        run()

        function run() {
            let K := 4 // one-time keys per transaction nonce; must match PqaaClaimAccount

            if lt(calldatasize(), 2) { revert(0, 0) }
            let head := calldataload(0)
            if iszero(eq(byte(0, head), 64)) { revert(0, 0) } // k
            let m := byte(1, head)
            if lt(m, 32) { revert(0, 0) }
            if gt(m, 64) { revert(0, 0) }
            let sigOff := add(66, m)
            if lt(calldatasize(), sigOff) { revert(0, 0) }
            let len := sub(calldatasize(), sigOff)
            if gt(len, 9328) { revert(0, 0) } // longest single-level signature (H25, W1)

            let msgPtr := 0x80 // [0x80, 0xc0): the message
            calldatacopy(msgPtr, 66, m)
            let sig := 0xc0
            calldatacopy(sig, sigOff, len)

            let ok, q := lms_verify_m(
                shr(224, calldataload(2)),                               // lmsType
                shr(224, calldataload(6)),                               // otsType
                and(calldataload(10), not(sub(shl(128, 1), 1))),         // I, high 16 bytes
                calldataload(26),                                        // T1
                sig,
                len,
                msgPtr,
                m,
                add(sig, and(add(len, 63), not(31)))
            )
            if iszero(ok) { revert(0, 0) }
            if iszero(eq(shr(192, calldataload(58)), div(q, K))) { revert(0, 0) } // window
            stop()
        }

        //@include lms_mem_msg.yul
    }
}
