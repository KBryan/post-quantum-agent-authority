// PQAA proof account, strategy B: the EIP-8141 VERIFY path of an LMS account on proof frames, whose
// claim is over a fee- and proof-limit-agnostic digest D, with a signed fee cap.
//
// Research artifact (specs/proof-frame-strategy-b.md), not audited. It is PqaaProofAccount with
// the claim's msg changed from the canonical signature hash to D (version 3,
// proof_fee_agnostic_digest.yul; Python reference frame/strategy_b_proof.py), the fee cap of
// PqaaFrameAccountB, and one rule on proof frames. Opcode numbers follow EIP-8141 2a8d5a46 and
// EELS forks/bogota.
//
// Storage and K: as in PqaaProofAccount.yul (slot 0 pkHash, slot 1 the LmsProofVerifier address).
//
// A VERIFY frame targeting this account must carry exactly 32 bytes of data, `cap`, and the account
// requires TXPARAM(0x04) (max_fee, a total in wei) <= cap. It approves the frame's allowed scope if:
//   - every proof frame targets the stored verifier or a protocol verifier (0x81a1, 0x81a3), and
//     exactly one targets the stored verifier. D cannot commit another proof frame's claim (no
//     frame can read proof data), so a contract verifier other than ours could let a relayer swap
//     a claim a later frame tests; this is the proof-frame counterpart of S1b;
//   - the transaction proves the claim (verifier, keccak256(pkHash || nonce), D). The verifier
//     binds keccak256(pkHash || floor(q / K)), so the claim holds only for q in
//     [K * nonce, K * nonce + K).
// D leaves out the fees and every proof frame's execution limit and claim, so one signature (and
// leaf) serves every fee variant with max_fee <= cap and every proof limit that covers it.
//
// Under EIP-8250 the account would also have to refuse non-empty nonce_keys (TXPARAM(0x0D), which
// halts on EIP-8141 alone). It cannot be upgraded, so an instance deployed before EIP-8250 must be
// retired first (docs/threat-model.md T16).
object "PqaaProofAccountB" {
    code {
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function framedatacopy(memOff, dataOff, len, frameIndex) {
            verbatim_4i_0o(hex"b2", memOff, dataOff, len, frameIndex)
        }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function hasclaim(verifier, key, msg) -> v { v := verbatim_3i_1o(hex"b4", verifier, key, msg) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        run()

        function run() {
            if iszero(eq(caller(), 0xaa)) { revert(0, 0) } // only the frame entry point
            let frame := txparam(0x0a) // current frame index
            if iszero(eq(frameparam(frame, 0x02), 1)) { revert(0, 0) } // mode must be VERIFY
            if iszero(eq(txparam(0x02), address())) { revert(0, 0) } // only for itself as sender

            // Fee cap: this frame's data is exactly one word, and max_fee may not exceed it.
            if iszero(eq(calldatasize(), 32)) { revert(0, 0) }
            if gt(txparam(0x04), calldataload(0)) { revert(0, 0) }

            // Proof frames: only the stored verifier (exactly once) or protocol verifiers.
            let verifier := sload(1)
            let ours := 0
            let nf := txparam(0x09)
            for { let i := 0 } lt(i, nf) { i := add(i, 1) } {
                if eq(frameparam(i, 0x02), 3) {
                    let t := frameparam(i, 0x00)
                    switch eq(t, verifier)
                    case 1 { ours := add(ours, 1) }
                    default {
                        if iszero(or(eq(t, 0x81a1), eq(t, 0x81a3))) { revert(0, 0) }
                    }
                }
            }
            if iszero(eq(ours, 1)) { revert(0, 0) }

            let d := proof_fee_agnostic_digest(0x80)

            mstore(0x00, sload(0))        // pkHash
            mstore(0x20, txparam(0x01))   // nonce, the window index
            if iszero(hasclaim(verifier, keccak256(0x00, 0x40), d)) { revert(0, 0) }

            approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope
        }

        //@include proof_fee_agnostic_digest.yul
    }
}
