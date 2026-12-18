// PQAA claim account, ported to EIP-8141 d2bd6d42 (EIPs #12958, merged 2026-12-17): the same
// account as PqaaClaimAccount.yul, except that the claim's msg is m zero bytes instead of the
// signature hash read with TXPARAM 0x08/0x10, which #12958 removed. Under #12958, HASCLAIM resolves
// a zero msg of exactly 32 or 40 bytes in the memory slice to that many leading bytes of the
// 40-byte signature hash, as a proof frame's claim is resolved. The claim tested is therefore the
// same as PqaaClaimAccount's, and no TXPARAM signature-hash read remains.
//
// Phase 9 research artifact (docs/phase9-progress.md). PqaaClaimAccount.yul is unchanged, so the
// 17e50434 results (frame/results/eels-claim-key-4209/) stay reproducible. Not audited.
//
// Configuration, storage layout and claim are as documented in PqaaClaimAccount.yul:
//   design A: 32 || m || keccak256(pkHash || nonce)      || 0^m   (resolved: sigHash40[:m])
//   design D: 64 || m || k0[:24] || T1 || u64 nonce      || 0^m   (resolved: sigHash40[:m])
object "PqaaClaimAccountZ" {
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
        mstore(msgPtr, 0)                                            // msg[0:32] = 0
        mstore(add(msgPtr, 32), 0)                                   // msg[32:40] = 0 (and the 24 bytes after it)
        if iszero(hasclaim(verifier, claim, add(add(2, klen), m))) { revert(0, 0) }

        approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope
    }
}
