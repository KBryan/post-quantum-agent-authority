// SigSponsor (frame/yul/SigSponsor.yul) for a P256 authoriser: a paymaster for EIP-8141 frame
// transactions that decides whom to pay for without reading state (frame/ROTATION.md, "Choosing
// a sponsor").
//
// In a payment-only VERIFY frame it approves payment if and only if signature entry 1 is a P256
// entry over the canonical signature hash whose resolved signer is AUTHORISER. The protocol
// validates P256 entries before any frame runs (EELS validate_signature: the signer is
// keccak256(qx || qy)[12:] and the signature verifies under (qx, qy)), and the canonical hash
// covers every frame, so the authoriser has signed this exact transaction, including its fees.
// The protocol's default VERIFY code accepts only secp256k1, so a P256 key pays through code.
//
// Research artifact, not audited. AUTHORISER is a test key (P256Signer(0xA11CE)).
object "P256Sponsor" {
    code {
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function sigparam(sigIndex, param) -> v { v := verbatim_2i_1o(hex"b4", sigIndex, param) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        let AUTHORISER := 0x589eeae089e3dff9d7f3c13e633435d253625ccc

        if iszero(eq(caller(), 0xaa)) { revert(0, 0) } // only the frame entry point
        if iszero(eq(frameparam(txparam(0x0a), 0x02), 1)) { revert(0, 0) } // a VERIFY frame
        // Signature entry 1 (SIGPARAM halts if there is none): P256 (scheme 2), canonical hash
        // (msg 0), signed by the authoriser.
        if iszero(eq(sigparam(1, 0x01), 2)) { revert(0, 0) }
        if sigparam(1, 0x02) { revert(0, 0) }
        if iszero(eq(sigparam(1, 0x00), AUTHORISER)) { revert(0, 0) }
        approve(0, 0, 1) // payment only
    }
}
