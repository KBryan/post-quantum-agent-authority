// TEST ONLY: LmsClaimVerifierD for go-ethereum #36447, whose claims are key (32) || msg (32), with no lengths
// (geth/pqaa_claim_account_r_test.go). Like that client's own leanSPHINCS verifier, the claim key is the hash of
// the public key and the key travels in the proof.
//
// Calldata: key (32) || msg (32) || dkey (64) || sig, where key = keccak256(dkey) and dkey is design D's claim key,
//   u32 lmsType || u32 otsType || I (16) || T1 (32) || u64 window; sig = HSS signature, L = 1.
// The claim holds if key is the hash of dkey and sig is a valid LMS signature of msg under (lmsType, otsType, I, T1)
// for a leaf q with floor(q / K) = window.
object "LmsClaimVerifierDGeth" {
    code {
        run()

        function run() {
            let K := 4 // one-time keys per transaction nonce; must match PqaaClaimAccountR
            let sigOff := 128
            if lt(calldatasize(), sigOff) { revert(0, 0) }
            let len := sub(calldatasize(), sigOff)
            if gt(len, 9328) { revert(0, 0) } // longest single-level signature (H25, W1)

            calldatacopy(0x80, 64, 64)
            if iszero(eq(keccak256(0x80, 64), calldataload(0))) { revert(0, 0) }

            let msgPtr := 0x80 // [0x80, 0xa0): the message
            calldatacopy(msgPtr, 32, 32)
            let sig := 0xc0
            calldatacopy(sig, sigOff, len)

            let ok, q := lms_verify_m(
                shr(224, calldataload(64)),                              // lmsType
                shr(224, calldataload(68)),                              // otsType
                and(calldataload(72), not(sub(shl(128, 1), 1))),         // I, high 16 bytes
                calldataload(88),                                        // T1
                sig,
                len,
                msgPtr,
                32,
                add(sig, and(add(len, 63), not(31)))
            )
            if iszero(ok) { revert(0, 0) }
            if iszero(eq(shr(192, calldataload(120)), div(q, K))) { revert(0, 0) } // window
            stop()
        }

        //@include lms_mem_msg.yul
    }
}
