        // Runtime of PqaaClaimAccountR (docs/sponsor-sent-rotation-lms-alternative.md §3). The object defines
        // hasclaim(verifier, off, len): the transaction holds a proof of the claim at memory [off, off + len), where a zero
        // msg of 32 or 40 bytes stands for that many leading bytes of the signature hash.
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        // The code tail, 105 bytes: LMS verifier (20) || recovery verifier (20) || recovery k (1) || recovery key (64,
        // zero-padded). Uses memory 0x00 to 0xa0.
        function lms_verifier() -> v {
            mstore(0x00, 0)
            codecopy(0x0c, sub(codesize(), 105), 20)
            v := mload(0x00)
        }

        // TXPARAM and FRAMEPARAM halt outside a frame transaction, where no caller can be the entry point.
        if eq(caller(), 0xaa) {
            let frame := txparam(0x0a)
            if eq(frameparam(frame, 0x02), 1) { // VERIFY: the operational path, LMS design D
                if calldatasize() { revert(0, 0) }
                if iszero(eq(txparam(0x02), address())) { revert(0, 0) } // only its own transactions, never as a payer
                let n := txparam(0x01)
                let n0 := sload(2)
                if lt(n, n0) { revert(0, 0) } // before the tree's first window
                // Claim: 64 || 32 || k0[:24] || T1 || u64 (n - n0) || 32 zero bytes, the signature hash's first 32
                mstore(0x102, sload(0))  // k0; its 8 zero bytes are overwritten by T1
                mstore(0x11a, sload(1))  // T1
                mstore(0x13a, shl(192, sub(n, n0))) // the window
                mstore(0x142, 0)         // msg
                mstore8(0x100, 64)
                mstore8(0x101, 32)
                if iszero(hasclaim(lms_verifier(), 0x100, 98)) { revert(0, 0) }
                approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope
            }
        }

        if iszero(calldatasize()) { stop() } // plain ETH, also with a 2,300 gas stipend

        // rotate(bytes32 key, bytes32 root, uint256 n0, uint256 deadline), by anyone
        if callvalue() { revert(0, 0) }
        if iszero(eq(calldatasize(), 132)) { revert(0, 0) }
        if iszero(eq(shr(224, calldataload(0)), 0x62c4ca09)) { revert(0, 0) }
        let key := calldataload(4)
        let root := calldataload(36)
        let n0 := calldataload(68)
        let deadline := calldataload(100)
        if gt(timestamp(), deadline) { revert(0, 0) }

        // The new key, as R's check_new_key: lmsType 5..9 (H5..H25), otsType 1..4 (W1..W8), the low 8 bytes zero, a
        // non-zero root, and a tree that is neither the current one nor a retired one: a retired tree installed again
        // would reopen leaves it has already signed with, at new windows.
        let lmsType := shr(224, key)
        let otsType := and(shr(192, key), 0xffffffff)
        if or(lt(lmsType, 5), gt(lmsType, 9)) { revert(0, 0) }
        if or(lt(otsType, 1), gt(otsType, 4)) { revert(0, 0) }
        if and(key, 0xffffffffffffffff) { revert(0, 0) }
        if iszero(root) { revert(0, 0) }
        let mask := sub(shl(128, 1), 1)
        let id := and(shr(64, key), mask)
        let old := sload(0)
        let oldId := and(shr(64, old), mask)
        if eq(id, oldId) { revert(0, 0) }
        mstore(0x00, id)
        mstore(0x20, 6)
        if sload(keccak256(0x00, 0x40)) { revert(0, 0) }
        if shr(64, n0) { revert(0, 0) } // a u64 window base; the account cannot check it against its nonce

        // Drot = keccak256(TAG, chainid, account, slot 0, key, root, n0, deadline). Slot 0 never repeats, because a
        // retired tree cannot return, so one signature lands at most once.
        mstore(0x200, 0x130ed2f31fa510ee01396a759fd62f4a051d1e19323cb34b900fe142c88d770d) // keccak256("PQAA PqaaClaimAccountR rotate v1")
        mstore(0x220, chainid())
        mstore(0x240, address())
        mstore(0x260, old)
        mstore(0x280, key)
        mstore(0x2a0, root)
        mstore(0x2c0, n0)
        mstore(0x2e0, deadline)
        let digest := keccak256(0x200, 0x100)
        if iszero(digest) { revert(0, 0) } // zero would stand for the signature hash

        // The recovery key's proof of k || m || key || digest, where m is 40 for a 40-byte key (leanSPHINCS at
        // lean-sphincs 27c690a signs only 40-byte messages; the digest is padded with 8 zero bytes) and 32 otherwise.
        mstore(0x20, 0)
        codecopy(0x2c, sub(codesize(), 85), 20)
        mstore(0x40, 0)
        codecopy(0x5f, sub(codesize(), 65), 65)
        let recVerifier := mload(0x20)
        let recK := and(mload(0x40), 0xff)
        let m := add(32, mul(8, eq(recK, 40)))
        mstore(0x102, mload(0x60))
        mstore(0x122, mload(0x80))
        mstore(add(0x122, recK), 0) // the last 8 bytes of a 40-byte msg
        mstore(add(0x102, recK), digest) // over the key's zero padding
        mstore8(0x100, recK)
        mstore8(0x101, m)
        if iszero(hasclaim(recVerifier, 0x100, add(add(2, recK), m))) { revert(0, 0) }

        mstore(0x00, oldId)
        mstore(0x20, 6)
        sstore(keccak256(0x00, 0x40), 1) // the old tree is retired
        sstore(0, key)
        sstore(1, root)
        sstore(2, n0)
        mstore(0x00, key)
        mstore(0x20, root)
        // Rotated(uint256 indexed n0, bytes32 key, bytes32 root)
        log2(0, 64, 0x2b2386815c2fcd88526db92668d257c0a97f323d58e4a71a7e65709b5244495a, n0)
