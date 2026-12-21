// PqaaClaimAccountR: PqaaFrameAccountR ported to EIP-8141 proof frames, with a rotation that any sender can submit
// (docs/sponsor-sent-rotation-lms-alternative.md). The operational key is LMS, tested as design D
// (LmsClaimVerifierD, K = 4 one-time keys per window); the recovery key is a protocol-verified key, meant to be
// leanSPHINCS, which its authors mark as not for production. Research, not audited, not for funds.
//
// Storage: 0 k0 = u32 lmsType || u32 otsType || I (16) || 8 zero bytes | 1 root T1 | 2 n0, the first nonce of the tree
//          keccak256(I || 6): 1 once the tree with identifier I has been retired
// Constructor arguments, 32 bytes each: LMS verifier, k0, T1, then recovery verifier, k, key0, key1. Payable.
// The verifiers and the recovery key are the 105-byte tail of the deployed code and never change. n0 starts at 0.
object "PqaaClaimAccountR" {
    code {
        let size := datasize("runtime")
        datacopy(0x200, dataoffset("runtime"), size)
        if iszero(eq(codesize(), add(datasize("PqaaClaimAccountR"), 224))) { revert(0, 0) }
        codecopy(0, datasize("PqaaClaimAccountR"), 224)
        function address_ok(v) { if or(iszero(v), shr(160, v)) { revert(0, 0) } }
        address_ok(mload(0))
        address_ok(mload(96))
        // The operational key: the same rules as rotate's (no tree is current or retired yet)
        let k0 := mload(32)
        let lmsType := shr(224, k0)
        let otsType := and(shr(192, k0), 0xffffffff)
        if or(lt(lmsType, 5), gt(lmsType, 9)) { revert(0, 0) }
        if or(lt(otsType, 1), gt(otsType, 4)) { revert(0, 0) }
        if and(k0, 0xffffffffffffffff) { revert(0, 0) }
        if iszero(mload(64)) { revert(0, 0) }
        // The recovery key: k of 32 to 64 bytes, zero after k, not zero
        let k := mload(128)
        if or(lt(k, 32), gt(k, 64)) { revert(0, 0) }
        if shl(shl(3, sub(k, 32)), mload(192)) { revert(0, 0) }
        if iszero(or(mload(160), mload(192))) { revert(0, 0) }
        sstore(0, k0)
        sstore(1, mload(64))
        let tail := add(0x200, size)
        mstore(tail, shl(96, mload(0)))
        mstore(add(tail, 20), shl(96, mload(96)))
        mstore8(add(tail, 40), k)
        mstore(add(tail, 41), mload(160))
        mstore(add(tail, 73), mload(192))
        return(0x200, add(size, 105))
    }
    object "runtime" {
        code {
            function hasclaim(verifier, off, len) -> v { v := verbatim_3i_1o(hex"b4", verifier, off, len) }
            //@include claim_account_r.yul
        }
    }
}
