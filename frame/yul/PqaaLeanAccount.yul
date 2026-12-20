// PqaaLeanAccount: an EIP-8141 account whose operational key any sender can rotate with the recovery key's signature
// (docs/sponsor-sent-rotation-design.md). Research, not audited, not for funds. Both keys are meant to be leanSPHINCS,
// which its authors mark as not for production.
//
// Storage: 0 key bytes 0-31 | 1 key bytes 32-63, zero-padded | 2 k (1 byte) || operational verifier (20) || epoch (8)
// Constructor arguments, 32 bytes each: verifier, k, key0, key1, then recovery verifier, k, key0, key1. Payable.
// The recovery key is the 85-byte tail of the deployed code and never changes.
object "PqaaLeanAccount" {
    code {
        let size := datasize("runtime")
        datacopy(0x200, dataoffset("runtime"), size)
        if iszero(eq(codesize(), add(datasize("PqaaLeanAccount"), 256))) { revert(0, 0) }
        codecopy(0, datasize("PqaaLeanAccount"), 256)
        function check(p) { // the same rules as rotate's
            let verifier := mload(p)
            let k := mload(add(p, 32))
            if or(iszero(verifier), shr(160, verifier)) { revert(0, 0) }
            if or(lt(k, 32), gt(k, 64)) { revert(0, 0) }
            if shl(shl(3, sub(k, 32)), mload(add(p, 96))) { revert(0, 0) }
            if iszero(or(mload(add(p, 64)), mload(add(p, 96)))) { revert(0, 0) }
        }
        check(0)
        check(128)
        if eq(keccak256(32, 96), keccak256(160, 96)) { revert(0, 0) } // not one key for both
        sstore(0, mload(64))
        if mload(96) { sstore(1, mload(96)) }
        sstore(2, or(or(shl(224, mload(32)), shl(64, mload(0))), 1)) // epoch 1
        let tail := add(0x200, size)
        mstore(tail, shl(96, mload(128)))
        mstore8(add(tail, 20), mload(160))
        mstore(add(tail, 21), mload(192))
        mstore(add(tail, 53), mload(224))
        return(0x200, add(size, 85))
    }
    object "runtime" {
        code {
            function proves(verifier, off, len) -> v { v := verbatim_3i_1o(hex"b4", verifier, off, len) }
            //@include lean_account.yul
        }
    }
}
