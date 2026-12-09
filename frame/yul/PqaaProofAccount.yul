// PQAA proof account: the EIP-8141 VERIFY path of an account whose authority is an LMS key,
// for proof frames (EIP-8141 7188434f and later).
//
// Research artifact for measuring LMS under proof frames on EELS. It is the PqaaFrameAccount
// check, moved: the LMS signature is verified by LmsProofVerifier in a proof frame, and this
// account only tests the claim. It has no execution path, grants or key rotation, and it is not
// audited.
//
// Storage:
//   slot 0: pkHash = keccak256(k0 || T1), see LmsProofVerifier.yul
//   slot 1: the LmsProofVerifier address
// Code constant K: one-time keys per transaction nonce (the verifier's K).
//
// A VERIFY frame targeting this account approves the frame's allowed scope if the transaction
// proves the claim (verifier, keccak256(pkHash || nonce), canonical signature hash). The verifier
// computes that key from the signature's leaf q as keccak256(pkHash || floor(q / K)), so the claim
// holds only for q in [K * nonce, K * nonce + K). As in PqaaFrameAccount, it approves only as the
// transaction's sender. Everything else reverts.
object "PqaaProofAccount" {
    code {
        // EIP-8141 instructions, which solc does not know.
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function hasclaim(verifier, key, msg) -> v { v := verbatim_3i_1o(hex"b4", verifier, key, msg) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        if iszero(eq(caller(), 0xaa)) { revert(0, 0) } // only the frame entry point
        let frame := txparam(0x0a) // current frame index
        if iszero(eq(frameparam(frame, 0x02), 1)) { revert(0, 0) } // mode must be VERIFY
        if iszero(eq(txparam(0x02), address())) { revert(0, 0) } // only for itself as sender

        mstore(0x00, sload(0))        // pkHash
        mstore(0x20, txparam(0x01))   // nonce, the window index
        if iszero(hasclaim(sload(1), keccak256(0x00, 0x40), txparam(0x08))) { revert(0, 0) }

        approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope
    }
}
