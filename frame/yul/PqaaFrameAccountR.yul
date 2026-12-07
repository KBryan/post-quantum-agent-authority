// PQAA frame account with rotation: PqaaFrameAccount (strategy A) plus a recovery LMS tree that
// can replace the operational tree. Specified in frame/ROTATION.md.
//
// Research artifact, not audited. Opcode numbers follow EELS eips/bogota/eip-8141 @ 52ca492 and
// Nethermind master.
//
// Storage:
//   slot 0: operational key, u32 lmsType || u32 otsType || I(16) || 8 zero bytes
//   slot 1: operational root T1
//   slot 2: n0, the first nonce of the operational tree
//   slot 3: recovery key (same layout as slot 0)
//   slot 4: recovery root
//   slot 5: the recovery floor: the lowest recovery leaf still admissible
//   keccak256(I || 6): 1 once the operational tree with identifier I has been retired
// Code constant: K operational leaves per nonce.
//
// VERIFY frame (caller = entry point, mode VERIFY, this account is the sender), signature entry
// 0 ARBITRARY with an empty msg:
//   - frame data empty: the OPERATIONAL path. The signature must verify under slots 0/1, over the
//     canonical signature hash, with q in [K(n - n0), K(n - n0) + K), n the transaction nonce,
//     n >= n0. Every later entry must be bound (S1: no ARBITRARY entry with an empty msg).
//   - frame data = RECOVERY_TAG || cap (64 bytes): the RECOVERY path (G5 option 3,
//     docs/phase8-g5-option3-design.md). max_fee (TXPARAM 0x04) <= cap. The signature must verify
//     under slots 3/4 with q >= the recovery floor, over Drec (recovery_digest.yul): strategy
//     B's digest with its own tag and slot 0 in place of the nonce. So one recovery signature
//     serves every nonce and every fee up to the cap while slot 0 holds the key it retires, and a
//     lost race costs no recovery leaf (G5). Drec does not commit an ARBITRARY entry's bytes, so
//     every later entry must be protocol-validated (S1b). The transaction must be exactly
//       frame 0: this VERIFY frame,
//       [frame 1: a VERIFY frame on ANOTHER account, a sponsor paying for the rotation,]
//       last frame: a SENDER frame calling this account's rotate (68 bytes, value 0).
//     It also refuses a rotation whose rotate would fail (G5-R, docs/phase8-g5r-design.md):
//     the new key must pass rotate's own checks (check_new_key), and the rotate frame's gas
//     limits must cover rotate: execution gas >= rotate_exec_min(), state gas >= 97,920 per
//     slot rotate creates. So every rotation included changes slot 0 and cannot be replayed.
//     A recovery signature can therefore authorise a rotation and nothing else. The sponsor
//     slot keeps recovery possible when the account has no balance: a compromised operational
//     key can empty the account in one transaction, and the account cannot receive plain
//     transfers. The tag and the cap are signed: Drec covers every frame's data.
//   - anything else reverts. On success the frame APPROVEs its allowed scope.
// SENDER frame calling this account (caller = this account): only rotate(bytes32 key, bytes32
// root), and only if frame 0 is a VERIFY frame on this account carrying RECOVERY_TAG. A VERIFY
// frame that did not succeed invalidates the whole transaction, so frame 0 ran the recovery
// path: the recovery tree signed this transaction, including the new key, and the shape check
// there makes this frame the last one. rotate
// installs the new operational tree from nonce n + 1, where n is the rotation's own nonce, and
// raises the recovery floor past the recovery leaf this transaction used. Everything else
// reverts.
//
// The recovery leaves are not windowed: a compromised operational key can take the nonce of a
// pending rotation, so a fixed number of recovery leaves per rotation would let it exhaust them
// and lock recovery out for good. With a floor, a successful rotation retires every recovery leaf
// used so far, and its own signature cannot land twice; with Drec a lost race costs no leaf, and
// the new slot 0 refuses every other rotation signed against the retired tree.
object "PqaaFrameAccountR" {
    code {
        // EIP-8141 instructions, which solc does not know.
        function txparam(param) -> v { v := verbatim_1i_1o(hex"b0", param) }
        function framedataload(offset, frameIndex) -> v { v := verbatim_2i_1o(hex"b1", offset, frameIndex) }
        function framedatacopy(memOff, dataOff, len, frameIndex) {
            verbatim_4i_0o(hex"b2", memOff, dataOff, len, frameIndex)
        }
        function frameparam(frameIndex, param) -> v { v := verbatim_2i_1o(hex"b3", frameIndex, param) }
        function sigparam(sigIndex, param) -> v { v := verbatim_2i_1o(hex"b4", sigIndex, param) }
        function sigdatacopy(memOff, dataOff, len, sigIndex) { verbatim_4i_0o(hex"b5", memOff, dataOff, len, sigIndex) }
        function approve(off, len, scope) { verbatim_3i_0o(hex"aa", off, len, scope) }

        function recovery_tag() -> t { t := 0xfd6397c73cdc4ab602922da23a7cca58c8a754a8943f31271c8da756a354ab98 }

        if eq(caller(), address()) {
            rotate()
            stop()
        }
        verify()

        function verify() {
            let K := 4 // operational leaves per nonce

            if iszero(eq(caller(), 0xaa)) { revert(0, 0) } // only the frame entry point
            let frame := txparam(0x0a) // current frame index
            if iszero(eq(frameparam(frame, 0x02), 1)) { revert(0, 0) } // mode must be VERIFY
            if iszero(eq(txparam(0x02), address())) { revert(0, 0) } // only for itself as sender

            // Signature entry 0: ARBITRARY (scheme 0), empty msg.
            if sigparam(0, 0x01) { revert(0, 0) }
            if sigparam(0, 0x02) { revert(0, 0) }
            let len := sigparam(0, 0x03)
            if gt(len, 9328) { revert(0, 0) } // longest single-level signature (H25, W1)

            // Admissible leaves: [lo, hi).
            let keySlot := 0
            let lo := 0
            let hi := 0
            let recovery := 0
            switch calldatasize()
            case 0 {
                // Operational, over the canonical hash.
                refuse_unbound_entries() // S1: no rewritable entries after entry 0
                // The EVM's sub wraps, so n >= n0 is checked explicitly.
                let n := txparam(0x01)
                let n0 := sload(2)
                if lt(n, n0) { revert(0, 0) }
                lo := mul(K, sub(n, n0)) // n < 2^64 (EELS NonceOverflowError): no overflow
                hi := add(lo, K)
            }
            case 64 {
                // Recovery, over Drec: frame 0, only to authorise a rotation in the last frame,
                // with at most a sponsor's VERIFY frame in between.
                if iszero(eq(calldataload(0), recovery_tag())) { revert(0, 0) }
                if gt(txparam(0x04), calldataload(32)) { revert(0, 0) } // max_fee <= the signed cap
                refuse_arbitrary_entries() // S1b: Drec does not commit an ARBITRARY entry's bytes
                if frame { revert(0, 0) } // frame 0: nothing runs before it at the account's cost
                let last := sub(txparam(0x09), 1) // at least 1: this frame exists
                switch last
                case 1 {}
                case 2 {
                    // A sponsor: a VERIFY frame on another account. It runs as the entry point and
                    // can approve only payment (execution approval needs target = sender).
                    if iszero(eq(frameparam(1, 0x02), 1)) { revert(0, 0) } // VERIFY
                    if eq(frameparam(1, 0x00), address()) { revert(0, 0) } // on another account
                }
                default { revert(0, 0) }
                if iszero(eq(frameparam(last, 0x02), 2)) { revert(0, 0) } // SENDER
                if iszero(eq(frameparam(last, 0x00), address())) { revert(0, 0) } // calling this account
                if iszero(eq(frameparam(last, 0x04), 68)) { revert(0, 0) }
                if frameparam(last, 0x08) { revert(0, 0) } // value 0: a rotation moves no funds
                if iszero(eq(shr(224, framedataload(0, last)), 0xed296e9c)) { revert(0, 0) } // rotate
                // G5-R (docs/phase8-g5r-design.md): refuse a rotation whose rotate frame would
                // fail. Then every rotation included changes slot 0, which ends its epoch, and Drec
                // cannot be included again. VERIFY frames cannot write, so rotate sees this state.
                check_new_key(framedataload(4, last), framedataload(36, last))
                if lt(frameparam(last, 0x01), rotate_exec_min()) { revert(0, 0) } // execution gas
                // State gas (a frame's own pool only, EIP-8037): the retired-tree record, and n0
                // and the floor while they are still zero (rotate writes non-zero values).
                let newSlots := add(1, add(iszero(sload(2)), iszero(sload(5))))
                if lt(frameparam(last, 0x09), mul(newSlots, 97920)) { revert(0, 0) }
                keySlot := 3
                lo := sload(5) // the recovery floor
                hi := not(0)   // lms_verify bounds q by the tree
                recovery := 1
            }
            default { revert(0, 0) }

            let sig := 0x80
            sigdatacopy(sig, 0, len, 0)
            let scr := add(sig, and(add(len, 63), not(31)))
            let msg := txparam(0x08) // canonical signature hash
            if recovery { msg := recovery_digest(scr) }
            let k0 := sload(keySlot)
            let ok, q := lms_verify(
                shr(224, k0),
                and(shr(192, k0), 0xffffffff),
                and(shl(64, k0), not(sub(shl(128, 1), 1))),
                sload(add(keySlot, 1)),
                sig,
                len,
                msg,
                scr
            )
            if iszero(ok) { revert(0, 0) }
            if or(lt(q, lo), iszero(lt(q, hi))) { revert(0, 0) }

            approve(0, 0, frameparam(frame, 0x06)) // the frame's allowed scope
        }

        function retired_slot(id) -> s {
            mstore(0, id)
            mstore(32, 6)
            s := keccak256(0, 64)
        }

        // rotate's checks on the new key, shared with the recovery VERIFY so that the two cannot
        // drift (G5-R). Reverts unless rotate would accept the key.
        function check_new_key(key, root) {
            // The new key must be one this account can verify: lmsType 5..9 (H5..H25),
            // otsType 1..4 (W1..W8), the low 8 bytes zero, and a non-zero root.
            let lmsType := shr(224, key)
            let otsType := and(shr(192, key), 0xffffffff)
            if or(lt(lmsType, 5), gt(lmsType, 9)) { revert(0, 0) }
            if or(lt(otsType, 1), gt(otsType, 4)) { revert(0, 0) }
            if and(key, 0xffffffffffffffff) { revert(0, 0) }
            if iszero(root) { revert(0, 0) }
            // A new tree: its I differs from the current operational tree's, from every
            // retired one's and from the recovery tree's. A retired tree installed again would
            // reopen leaves it has already signed with, at new windows.
            let mask := sub(shl(128, 1), 1)
            let id := and(shr(64, key), mask)
            let oldId := and(shr(64, sload(0)), mask)
            if eq(id, oldId) { revert(0, 0) }
            if eq(id, and(shr(64, sload(3)), mask)) { revert(0, 0) }
            if sload(retired_slot(id)) { revert(0, 0) }
        }

        // The rotate frame's minimum execution gas limit (G5-R): rotate's measured worst case on
        // EELS 52ca492, rounded up (frame/ROTATION.md). Assumption A-GAS: the fork's gas schedule.
        function rotate_exec_min() -> g { g := 58000 }

        function rotate() {
            let frame := txparam(0x0a)
            if iszero(eq(frameparam(frame, 0x02), 2)) { revert(0, 0) } // a SENDER frame
            if iszero(frame) { revert(0, 0) }
            // Frame 0 ran the recovery path on this account (see the header). Its shape check
            // makes the rotate frame the last frame, so this is that frame: there is one rotate.
            if iszero(eq(frameparam(0, 0x02), 1)) { revert(0, 0) } // VERIFY
            if iszero(eq(frameparam(0, 0x00), address())) { revert(0, 0) }
            if iszero(eq(frameparam(0, 0x04), 64)) { revert(0, 0) } // RECOVERY_TAG || cap
            if iszero(eq(framedataload(0, 0), recovery_tag())) { revert(0, 0) }
            if iszero(eq(add(frame, 1), txparam(0x09))) { revert(0, 0) } // the last frame

            // rotate(bytes32 key, bytes32 root), exactly.
            if iszero(eq(calldatasize(), 68)) { revert(0, 0) }
            if iszero(eq(shr(224, calldataload(0)), 0xed296e9c)) { revert(0, 0) }
            let key := calldataload(4)
            let root := calldataload(36)

            check_new_key(key, root) // also checked by the recovery VERIFY (G5-R)
            let oldId := and(shr(64, sload(0)), sub(shl(128, 1), 1))
            sstore(retired_slot(oldId), 1)

            // The recovery leaf this transaction used: q of signature entry 0, which frame 0
            // verified (an HSS L = 1 signature: u32 Nspk = 0, then u32 q).
            sigdatacopy(0, 4, 4, 0)
            let floor := add(shr(224, mload(0)), 1)

            let n0 := add(txparam(0x01), 1) // the rotation consumes nonce n; the new tree starts at n + 1
            sstore(0, key)
            sstore(1, root)
            sstore(2, n0)
            sstore(5, floor)
            mstore(0, key)
            mstore(32, root)
            // Rotated(uint256 indexed n0, uint256 indexed recoveryFloor, bytes32 key, bytes32 root)
            log3(0, 64, 0x2e65e6aca61aaf41446f6cae32875150d3cbef40597eaefa4a2e4d8783d1f654, n0, floor)
        }

        //@include recovery_digest.yul

        //@include unbound_entries.yul
        //@include lms_mem.yul
    }
}
