        // Shared body of PqaaLeanAccount and its go-ethereum variant. The object defines proves(verifier, off, len): the
        // transaction holds a proof of the claim at memory [off, off + len), where a zero msg stands for the signature hash.
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        // Requires a proof of the claim k || 32 || key || msg by `verifier`. k is 32 to 64. Uses memory 0x100 to 0x182.
        function require_proof(verifier, k, key0, key1, msg) {
            mstore8(0x100, k)
            mstore8(0x101, 32)
            mstore(0x102, key0)
            mstore(0x122, key1)
            mstore(add(0x102, k), msg) // over key1's zero padding
            if iszero(proves(verifier, 0x100, add(34, k))) { revert(0, 0) }
        }

        // TXPARAM and FRAMEPARAM halt outside a frame transaction, where no caller can be the entry point.
        if eq(caller(), 0xaa) {
            let frame := txparam(0x0a)
            if eq(frameparam(frame, 0x02), 1) { // VERIFY: the operational path
                if calldatasize() { revert(0, 0) }
                if iszero(eq(txparam(0x02), address())) { revert(0, 0) } // only its own transactions, never as a payer
                let s := sload(2)
                require_proof(and(shr(64, s), 0xffffffffffffffffffffffffffffffffffffffff), byte(3, s), sload(0), sload(1), 0)
                approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope
            }
        }

        if iszero(calldatasize()) { stop() } // plain ETH, also with a 2,300 gas stipend

        // rotate(address verifier, uint256 k, bytes32 key0, bytes32 key1, uint256 deadline), by anyone
        if callvalue() { revert(0, 0) }
        if iszero(eq(calldatasize(), 164)) { revert(0, 0) }
        if iszero(eq(shr(224, calldataload(0)), 0xd0d0ac55)) { revert(0, 0) }
        let verifier := calldataload(4)
        let k := calldataload(36)
        let key0 := calldataload(68)
        let key1 := calldataload(100)
        let deadline := calldataload(132)
        if gt(timestamp(), deadline) { revert(0, 0) }

        if or(lt(k, 32), gt(k, 64)) { revert(0, 0) }
        if shl(shl(3, sub(k, 32)), key1) { revert(0, 0) } // the bytes after k are zero
        if iszero(or(key0, key1)) { revert(0, 0) }
        if or(iszero(verifier), shr(160, verifier)) { revert(0, 0) }

        // The recovery key, from the code's tail: verifier (20 bytes) || k (1 byte) || key (64 bytes, zero-padded)
        mstore(0x00, 0)
        codecopy(0x0c, sub(codesize(), 85), 20)
        codecopy(0x3f, sub(codesize(), 65), 65)
        mstore8(0x20, 0)
        let recVerifier := mload(0x00)
        let recK := byte(0, mload(0x3f))
        let rec0 := mload(0x40)
        let rec1 := mload(0x60)
        if and(and(eq(k, recK), eq(key0, rec0)), eq(key1, rec1)) { revert(0, 0) } // not the recovery key

        let s := sload(2)
        let epoch := and(s, 0xffffffffffffffff)
        mstore(0x80, 0x5c0523b37477f39b0b51c2c7719567a8f4424a78c87455cbe97131c5287a4e51) // keccak256("PQAA PqaaLeanAccount rotate v1")
        mstore(0xa0, chainid())
        mstore(0xc0, address())
        mstore(0xe0, epoch) // one use per successful rotation
        mstore(0x100, verifier)
        mstore(0x120, k)
        mstore(0x140, key0)
        mstore(0x160, key1)
        mstore(0x180, deadline)
        let digest := keccak256(0x80, 0x120)
        if iszero(digest) { revert(0, 0) } // zero would stand for the signature hash
        require_proof(recVerifier, recK, rec0, rec1, digest)

        epoch := add(epoch, 1) // 8 bytes: cannot overflow in practice
        sstore(0, key0)
        sstore(1, key1)
        sstore(2, or(or(shl(224, k), shl(64, verifier)), epoch))
        mstore(0x00, verifier)
        mstore(0x20, k)
        mstore(0x40, key0)
        mstore(0x60, key1)
        // Rotated(uint256 indexed epoch, address verifier, uint256 k, bytes32 key0, bytes32 key1)
        log2(0, 128, 0x78ffd9e3dcbac17a06aa2fe023fd6d04661b29e7ebfcf8c4ea0f6d55cba7858c, epoch)
