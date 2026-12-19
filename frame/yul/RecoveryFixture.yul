// TEST ONLY: prices a recovery transaction on the EIP-8141 cb3cde07 format. It is NOT a port of
// PqaaFrameAccountR and must not hold funds: it has no operational path, does not check the
// transaction's shape, the new key, a fee cap or a leaf floor, and its claim is fixed in its code.
// It makes the same five storage writes and the same size of event as R's rotate().
//
// Code tail: verifier (20 bytes) || claim (k || m || key || msg) || claim length (1 byte).
object "RecoveryFixture" {
    code {
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function hasclaim(verifier, off, len) -> v { v := verbatim_3i_1o(hex"b4", verifier, off, len) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        if eq(caller(), 0xaa) {
            let frame := txparam(0x0a)
            if iszero(eq(frameparam(frame, 0x02), 1)) { revert(0, 0) } // VERIFY only
            if iszero(eq(txparam(0x02), address())) { revert(0, 0) }
            codecopy(0x1f, sub(codesize(), 1), 1)
            let len := mload(0x00)
            codecopy(0x2c, sub(codesize(), add(21, len)), add(20, len)) // verifier ends at 0x40, claim follows
            if iszero(hasclaim(mload(0x20), 0x40, len)) { revert(0, 0) }
            approve(0, 0, frameparam(frame, 0x06))
        }
        if iszero(eq(caller(), address())) { revert(0, 0) }
        if iszero(eq(calldatasize(), 68)) { revert(0, 0) }
        let key := calldataload(4)
        let root := calldataload(36)
        let n0 := add(txparam(0x01), 1)
        mstore(0x00, shr(128, shl(64, sload(0)))) // the retired tree's I
        mstore(0x20, 6)
        sstore(keccak256(0x00, 0x40), 1)
        sstore(0, key)
        sstore(1, root)
        sstore(2, n0)
        sstore(5, 1)
        mstore(0x00, key)
        mstore(0x20, root)
        log3(0, 64, 0x2e65e6aca61aaf41446f6cae32875150d3cbef40597eaefa4a2e4d8783d1f654, n0, 1)
    }
}
