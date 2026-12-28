object "GroupVerifier" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            // calldata = 32 (1 byte) || 40 (1 byte) || key (32 bytes) || msg (40 bytes) || size (2 bytes) || members ...
            let members := 76
            require(gt(calldatasize(), members))
            require(eq(shr(240, calldataload(0)), 0x2028))
            // Outside of a proof frame, HASCLAIM would read a zero message as the hash of the transaction.
            require(calldataload(34))

            let size := shr(240, calldataload(74))
            let end := add(members, size)
            require(iszero(gt(end, calldatasize())))
            calldatacopy(0, members, size)
            require(eq(keccak256(0, size), calldataload(2)))

            // ... || signatures. Without them, the members have signed in proof frames.
            let signature := end
            let inline := gt(calldatasize(), end)

            let threshold := byte(0, calldataload(members))
            require(threshold)
            let signed := 0
            let last := 0
            for { let at := add(members, 1) } lt(at, end) {} {
                // signer = verifier (20 bytes) || k (1 byte) || m (1 byte) || key (k bytes)
                let head := calldataload(at)
                let verifier := shr(96, head)
                let k := byte(20, head)
                let m := byte(21, head)
                require(or(eq(m, 32), eq(m, 40)))
                let next := add(at, add(22, k))
                require(iszero(gt(next, end)))

                // The hashes are in ascending order, so no signer is in the list twice and counted twice.
                calldatacopy(0, at, add(22, k))
                let id := keccak256(0, add(22, k))
                require(gt(id, last))
                last := id

                // The claim of the member, k || m || key || msg, directly after the 20 bytes of its verifier.
                calldatacopy(add(22, k), 34, m)
                let length := add(add(2, k), m)

                switch inline
                case 0 {
                    // HASCLAIM(verifier, offset, length), instruction 0xb4 of EIP-8141.
                    signed := add(signed, verbatim_3i_1o(hex"b4", verifier, 20, length))
                }
                default {
                    // length (3 bytes) || signature. A member with an empty signature did not sign.
                    require(iszero(gt(add(signature, 3), calldatasize())))
                    let n := shr(232, calldataload(signature))
                    let from := add(signature, 3)
                    signature := add(from, n)
                    require(iszero(gt(signature, calldatasize())))
                    if n {
                        calldatacopy(add(20, length), from, n)
                        let ok := staticcall(gas(), verifier, 20, add(length, n), 0, 32)
                        // Success alone is not enough, because a call to an address without code succeeds.
                        ok := and(ok, and(eq(returndatasize(), 32), eq(mload(0), 1)))
                        signed := add(signed, ok)
                    }
                }
                at := next
            }
            require(eq(signature, calldatasize()))
            require(iszero(lt(signed, threshold)))

            mstore(0, 1)
            return(0, 32)

            function require(condition) {
                if iszero(condition) { revert(0, 0) }
            }
        }
    }
}
