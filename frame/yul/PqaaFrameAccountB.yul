// PQAA frame account, strategy B: the signature covers a fee-agnostic digest, and a fee cap.
//
// Research artifact, like PqaaFrameAccount.yul (strategy A), from which it differs only in what
// the LMS signature is verified over. It is not audited. Opcode numbers follow EELS
// eips/bogota/eip-8141 @ 52ca492. The digest is specified in frame/STRATEGY_B.md; the Python
// reference is frame/strategy_b.py and the Rust one rust/src/frame.rs (fee_agnostic_digest).
//
// Storage and K: as in PqaaFrameAccount.yul.
//
// A VERIFY frame targeting this account must carry exactly 32 bytes of data: `cap`, the most the
// payer may be charged, in wei. The account requires TXPARAM(0x04) (max_fee, a total in wei)
// <= cap, and verifies signature entry 0 (ARBITRARY, empty msg) over
//
//   D = keccak256(TAG, chainid, sender, nonce,
//                 F, F x [mode, flags, resolvedTarget, executionGasLimit, stateGasLimit, value,
//                         keccak256(data)],
//                 S, S x [scheme, resolvedSigner, msg, signatureLength],
//                 B, B x blobVersionedHash)
//
// each item one 32-byte word. D leaves out max_fee and max_priority_fee_per_gas, so the same
// signature (and leaf) serves every fee variant with max_fee <= cap. The cap itself is
// committed, as this frame's data. Version 2: an ARBITRARY entry has resolvedSigner 0 and its
// length; a protocol-validated entry (secp256k1, P256) its resolved signer and length 0, so a
// sponsor's entry can sit beside entry 0. Its signature bytes are not in D.
object "PqaaFrameAccountB" {
    code {
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function framedatacopy(memOff, dataOff, len, frameIndex) {
            verbatim_4i_0o(hex"b2", memOff, dataOff, len, frameIndex)
        }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function sigparam(sigIndex, param) -> v { v := verbatim_2i_1o(hex"b4", sigIndex, param) }
        function sigdatacopy(memOff, dataOff, len, sigIndex) { verbatim_4i_0o(hex"b5", memOff, dataOff, len, sigIndex) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        run()

        function run() {
            let K := 4

            if iszero(eq(caller(), 0xaa)) { revert(0, 0) } // only the frame entry point
            let frame := txparam(0x0a)
            if iszero(eq(frameparam(frame, 0x02), 1)) { revert(0, 0) } // mode must be VERIFY
            if iszero(eq(txparam(0x02), address())) { revert(0, 0) } // only for itself as sender (M1)

            // Fee cap: this frame's data is exactly one word, and max_fee may not exceed it.
            if iszero(eq(calldatasize(), 32)) { revert(0, 0) }
            if gt(txparam(0x04), calldataload(0)) { revert(0, 0) }

            // Signature entry 0: ARBITRARY (scheme 0), empty msg.
            if sigparam(0, 0x01) { revert(0, 0) }
            if sigparam(0, 0x02) { revert(0, 0) }
            let len := sigparam(0, 0x03)
            if gt(len, 9328) { revert(0, 0) } // longest single-level signature (H25, W1)
            refuse_arbitrary_entries() // S1, S1b: no ARBITRARY entry after entry 0

            let sig := 0x80
            sigdatacopy(sig, 0, len, 0)
            let scr := add(sig, and(add(len, 63), not(31)))

            let d := fee_agnostic_digest(scr)

            let k0 := sload(0)
            let ok, q := lms_verify(
                shr(224, k0),
                and(shr(192, k0), 0xffffffff),
                and(shl(64, k0), not(sub(shl(128, 1), 1))),
                sload(1),
                sig,
                len,
                d,
                scr
            )
            if iszero(ok) { revert(0, 0) }

            let lo := mul(K, txparam(0x01))
            if or(lt(q, lo), iszero(lt(q, add(lo, K)))) { revert(0, 0) }

            approve(0, 0, frameparam(frame, 0x06))
        }

        //@include fee_agnostic_digest.yul
        //@include unbound_entries.yul
        //@include lms_mem.yul
    }
}
