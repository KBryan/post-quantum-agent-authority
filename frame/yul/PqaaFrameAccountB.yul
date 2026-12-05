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
//                 S, S x [scheme, msg, signatureLength],
//                 B, B x blobVersionedHash)
//
// each item one 32-byte word. D leaves out max_fee and max_priority_fee_per_gas, so the same
// signature (and leaf) serves every fee variant with max_fee <= cap. The cap itself is
// committed, as this frame's data. Version 1 accepts only ARBITRARY signature entries: the
// resolved signer of a protocol-validated entry is not known until that entry is signed.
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

        // D, built at [p, ...) as consecutive words; frame data is hashed in scratch after it.
        function fee_agnostic_digest(p) -> d {
            let nf := txparam(0x09)
            let ns := txparam(0x0b)
            let nb := txparam(0x07)
            // keccak256("PQAA frame transaction, fee-agnostic digest, v1")
            mstore(p, 0x855c67c0f33cd462a37e8076832757fa7afee743a027bdb627ac36fe6c21c1f4)
            mstore(add(p, 0x20), chainid())
            mstore(add(p, 0x40), txparam(0x02))
            mstore(add(p, 0x60), txparam(0x01))
            mstore(add(p, 0x80), nf)
            let w := add(p, 0xa0)
            let tmp := add(w, shl(5, add(add(mul(7, nf), mul(3, ns)), add(2, nb))))
            for { let i := 0 } lt(i, nf) { i := add(i, 1) } {
                mstore(w, frameparam(i, 0x02))                  // mode
                mstore(add(w, 0x20), frameparam(i, 0x03))       // flags
                mstore(add(w, 0x40), frameparam(i, 0x00))       // resolved target
                mstore(add(w, 0x60), frameparam(i, 0x01))       // execution gas limit
                mstore(add(w, 0x80), frameparam(i, 0x09))       // state gas limit
                mstore(add(w, 0xa0), frameparam(i, 0x08))       // value
                let n := frameparam(i, 0x04)
                framedatacopy(tmp, 0, n, i)
                mstore(add(w, 0xc0), keccak256(tmp, n))         // keccak256(data)
                w := add(w, 0xe0)
            }
            mstore(w, ns)
            w := add(w, 0x20)
            for { let j := 0 } lt(j, ns) { j := add(j, 1) } {
                let scheme := sigparam(j, 0x01)
                if scheme { revert(0, 0) } // v1: ARBITRARY entries only
                mstore(w, scheme)
                mstore(add(w, 0x20), sigparam(j, 0x02))         // msg (0 if empty)
                mstore(add(w, 0x40), sigparam(j, 0x03))         // signature length
                w := add(w, 0x60)
            }
            mstore(w, nb)
            w := add(w, 0x20)
            for { let b := 0 } lt(b, nb) { b := add(b, 1) } {
                mstore(w, blobhash(b))
                w := add(w, 0x20)
            }
            d := keccak256(p, sub(w, p))
        }

        //@include lms_mem.yul
    }
}
