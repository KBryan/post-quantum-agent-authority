// PQAA claim account: the EIP-8141 VERIFY path of an LMS account on the 17e50434 claim format
// (EIPs PR #12931), for both claim designs of specs/lms-direct-key-claim.md.
//
// Research artifact for that study. It is PqaaProofAccount with HASCLAIM over a claim in memory.
// It has no execution path, grants or key rotation, and it is not audited.
//
// A 4-byte tail appended to the runtime code configures it: design (0 = A, 1 = D), m (32 or 40,
// the signature-hash length the claim's msg stands for), source (0 = storage, 1 = code), 0.
//   design A, storage: slot 0 pkHash = keccak256(k0 || T1), slot 1 verifier
//   design D, storage: slot 0 k0, slot 1 T1, slot 2 verifier
//   source code: the same words, in the same order, just before the tail
// k0 = u32 lmsType || u32 otsType || I (16) || 8 zero bytes, as in PqaaProofAccount.
//
// A VERIFY frame targeting this account approves the frame's allowed scope if the transaction
// proves, under the stored verifier, the claim
//   design A: 32 || m || keccak256(pkHash || nonce)      || sigHash[:m]
//   design D: 64 || m || k0[:24] || T1 || u64 nonce      || sigHash[:m]
// Each verifier holds its claim only for a leaf q with floor(q / K) = the window in the key, so q is
// in [K * nonce, K * nonce + K). It approves only as the transaction's sender. Everything else reverts.
object "PqaaClaimAccount" {
    code {
        // EIP-8141 instructions, which solc does not know.
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function hasclaim(verifier, off, len) -> v { v := verbatim_3i_1o(hex"b4", verifier, off, len) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        if iszero(eq(caller(), 0xaa)) { revert(0, 0) } // only the frame entry point
        let frame := txparam(0x0a) // current frame index
        if iszero(eq(frameparam(frame, 0x02), 1)) { revert(0, 0) } // mode must be VERIFY
        if iszero(eq(txparam(0x02), address())) { revert(0, 0) } // only for itself as sender

        let tail := sub(codesize(), 4)
        codecopy(0x00, tail, 4)
        let cfg := mload(0x00)
        let design := byte(0, cfg)
        let m := byte(1, cfg)
        let fromCode := byte(2, cfg)
        let words := add(2, design) // A: pkHash, verifier; D: k0, T1, verifier

        // word(i): the i-th configured word, from storage or from the code before the tail.
        function word(i, src, end, n) -> v {
            switch src
            case 0 { v := sload(i) }
            default {
                codecopy(0x00, add(sub(end, shl(5, n)), shl(5, i)), 32)
                v := mload(0x00)
            }
        }

        let claim := 0x100
        let klen := 32
        switch design
        case 0 {
            mstore(0x00, word(0, fromCode, tail, words))   // pkHash
            mstore(0x20, txparam(0x01))                     // nonce, the window index
            mstore(add(claim, 2), keccak256(0x00, 0x40))
        }
        default {
            klen := 64
            mstore(add(claim, 2), word(0, fromCode, tail, words))   // k0; its 8 zero bytes are overwritten
            mstore(add(claim, 26), word(1, fromCode, tail, words))  // T1
            mstore(add(claim, 58), shl(192, txparam(0x01)))          // u64 nonce, the window index
        }
        let verifier := word(sub(words, 1), fromCode, tail, words)
        mstore8(claim, klen)
        mstore8(add(claim, 1), m)
        let msgPtr := add(add(claim, 2), klen)
        mstore(msgPtr, txparam(0x08))                                // sigHash[0:32]
        if eq(m, 40) { mstore(add(msgPtr, 8), txparam(0x10)) }       // sigHash[8:40]; the 24 bytes agree
        if iszero(hasclaim(verifier, claim, add(add(2, klen), m))) { revert(0, 0) }

        approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope
    }
}
