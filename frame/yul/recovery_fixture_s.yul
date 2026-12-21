        // Shared body of RecoveryFixtureS, RecoveryFixtureSGeth and RecoveryFixtureSWide. The object defines
        // proves(verifier, off, len): the transaction holds a proof of the claim at memory [off, off + len),
        // where a zero msg stands for the signature hash; and msg_at(len): where a 32-byte message goes in that
        // claim, which starts at 0x40.
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        // Requires a recovery proof of msg. Uses memory from 0x00.
        function require_recovery(msg) {
            mstore(0x00, 0)
            codecopy(0x1f, sub(codesize(), 1), 1)
            let len := mload(0x00)
            mstore(0x20, 0)
            codecopy(0x2c, sub(codesize(), add(21, len)), add(20, len)) // verifier ends at 0x40, claim follows
            mstore(msg_at(len), msg)
            if iszero(proves(mload(0x20), 0x40, len)) { revert(0, 0) }
        }

        let frame := txparam(0x0a)
        if eq(caller(), 0xaa) {
            // The earlier shape: the account is the sender and approves execution only.
            if iszero(eq(frameparam(frame, 0x02), 1)) { revert(0, 0) } // VERIFY only
            if iszero(eq(txparam(0x02), address())) { revert(0, 0) }
            require_recovery(0)
            approve(0, 0, frameparam(frame, 0x06))
        }

        if iszero(eq(calldatasize(), 100)) { revert(0, 0) }
        let key := calldataload(4)
        let root := calldataload(36)
        let n0 := calldataload(68) // no opcode reads the account's own nonce, so the recovery key signs it
        let count := sload(5)
        switch shr(224, calldataload(0))
        case 0x28d90978 { // rotateByTx(bytes32,bytes32,uint256): the recovery key signed this transaction
            // The proof is visible to every call in the transaction, so the arguments must be those of a
            // signed frame: this call is the SENDER frame itself, not a call made by another contract.
            if iszero(eq(frameparam(frame, 0x02), 2)) { revert(0, 0) }
            if iszero(eq(frameparam(frame, 0x00), address())) { revert(0, 0) }
            if iszero(eq(caller(), txparam(0x02))) { revert(0, 0) }
            require_recovery(0)
        }
        case 0x6bbc8d7c { // rotateByDigest(bytes32,bytes32,uint256): it signed these arguments; anyone may call
            mstore(0x00, 0xf42b4649a813d8ac4125d0d77389013460cd280ccf644ffc1f73538c261fb204) // domain tag
            mstore(0x20, chainid())
            mstore(0x40, address())
            mstore(0x60, count) // replay protection: one use per successful recovery
            mstore(0x80, key)
            mstore(0xa0, root)
            mstore(0xc0, n0)
            let digest := keccak256(0x00, 0xe0)
            if iszero(digest) { revert(0, 0) } // zero would stand for the signature hash
            require_recovery(digest)
        }
        default { revert(0, 0) }

        mstore(0x00, shr(128, shl(64, sload(0)))) // the retired tree's I
        mstore(0x20, 6)
        sstore(keccak256(0x00, 0x40), 1)
        sstore(0, key)
        sstore(1, root)
        sstore(2, n0)
        sstore(5, add(count, 1))
        mstore(0x00, key)
        mstore(0x20, root)
        log3(0, 64, 0x2e65e6aca61aaf41446f6cae32875150d3cbef40597eaefa4a2e4d8783d1f654, n0, add(count, 1))
