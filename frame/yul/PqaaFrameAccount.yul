// PQAA frame account: the EIP-8141 VERIFY path of an account whose authority is an LMS key.
//
// Research artifact for measuring a real frame transaction on EELS and Nethermind. It is not the
// PQAA account (contracts/src), it has no execution path, grants or key rotation, and it is not
// audited. Opcode numbers follow EELS eips/bogota/eip-8141 @ 52ca492 and Nethermind master.
//
// Storage:
//   slot 0: u32 lmsType || u32 otsType || I(16) || 8 zero bytes
//   slot 1: T1, the LMS root
// Code constant K: one-time keys per transaction nonce.
//
// A VERIFY frame targeting this account must carry signature entry 0 as ARBITRARY over the
// canonical signature hash (empty msg). The account verifies it, binds the leaf to the nonce
// (it rejects any q outside [K * nonce, K * nonce + K)) and APPROVEs the frame's allowed scope.
// It approves only as the transaction's sender: the nonce is the sender's, so as a payer for
// another sender its leaf range would be keyed to someone else's nonce, and senders at the
// same nonce would share its K leaves. Everything else reverts.
object "PqaaFrameAccount" {
    code {
        // EIP-8141 instructions, which solc does not know.
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function sigparam(sigIndex, param) -> v { v := verbatim_2i_1o(hex"b4", sigIndex, param) }
        function sigdatacopy(memOff, dataOff, len, sigIndex) { verbatim_4i_0o(hex"b5", memOff, dataOff, len, sigIndex) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        run()

        function run() {
            // Keys per nonce: up to K - 1 fee replacements per nonce, 2^h / K transactions per tree.
            let K := 4

            if iszero(eq(caller(), 0xaa)) { revert(0, 0) } // only the frame entry point
            let frame := txparam(0x0a) // current frame index
            if iszero(eq(frameparam(frame, 0x02), 1)) { revert(0, 0) } // mode must be VERIFY
            if iszero(eq(txparam(0x02), address())) { revert(0, 0) } // only for itself as sender

            // Signature entry 0: ARBITRARY (scheme 0), canonical hash (msg 0).
            if sigparam(0, 0x01) { revert(0, 0) }
            if sigparam(0, 0x02) { revert(0, 0) }
            let len := sigparam(0, 0x03)
            if gt(len, 9328) { revert(0, 0) } // longest single-level signature (H25, W1)
            refuse_unbound_entries() // S1: no rewritable entries after entry 0

            let sig := 0x80
            sigdatacopy(sig, 0, len, 0)

            let k0 := sload(0)
            let ok, q := lms_verify(
                shr(224, k0),
                and(shr(192, k0), 0xffffffff),
                and(shl(64, k0), not(sub(shl(128, 1), 1))),
                sload(1),
                sig,
                len,
                txparam(0x08), // canonical signature hash
                add(sig, and(add(len, 63), not(31)))
            )
            if iszero(ok) { revert(0, 0) }

            // Nonce binding. nonce < 2^64 (EELS NonceOverflowError), so K * nonce + K cannot overflow.
            let lo := mul(K, txparam(0x01))
            if or(lt(q, lo), iszero(lt(q, add(lo, K)))) { revert(0, 0) }

            approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope
        }

        //@include unbound_entries.yul
        //@include lms_mem.yul
    }
}
