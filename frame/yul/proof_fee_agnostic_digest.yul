        // Strategy B's digest for proof frames, version 3 (specs/proof-frame-strategy-b.md; Python
        // reference frame/strategy_b_proof.py). Needs txparam, frameparam and framedatacopy.
        // D, built at [p, ...) as consecutive words; non-proof frame data is hashed in scratch after it.
        //
        //   D = keccak256(TAG_V3, chainid, sender, nonce,
        //                 F, F x [mode, flags, resolvedTarget, executionGas*, stateGas, value, dataWord],
        //                 B, B x blobVersionedHash)
        //   non-proof frame: executionGas* = limits.execution, dataWord = keccak256(data)
        //   proof frame:     executionGas* = 0,               dataWord = len(data)
        //
        // A proof frame's data cannot be read (EIP-8141), and its execution limit is left out on
        // purpose: a wallet can declare the exact gas its signature needs after signing.
        function proof_fee_agnostic_digest(p) -> d {
            let nf := txparam(0x09)
            let nb := txparam(0x07)
            // keccak256("PQAA frame transaction, fee-agnostic digest, v3 (proof frames)")
            mstore(p, 0x11154eae8bf24c2bd2b68359836d0e032e4a5ea20c25e4c87f9a3bb3b976d9fd)
            mstore(add(p, 0x20), chainid())
            mstore(add(p, 0x40), txparam(0x02))
            mstore(add(p, 0x60), txparam(0x01))
            mstore(add(p, 0x80), nf)
            let w := add(p, 0xa0)
            let tmp := add(w, shl(5, add(mul(7, nf), add(1, nb))))
            for { let i := 0 } lt(i, nf) { i := add(i, 1) } {
                let mode := frameparam(i, 0x02)
                mstore(w, mode)
                mstore(add(w, 0x20), frameparam(i, 0x03))       // flags
                mstore(add(w, 0x40), frameparam(i, 0x00))       // resolved target
                mstore(add(w, 0x80), frameparam(i, 0x09))       // state gas limit
                mstore(add(w, 0xa0), frameparam(i, 0x08))       // value
                let n := frameparam(i, 0x04)                    // data length
                switch eq(mode, 3)
                case 1 {                                        // PROOF: data unreadable
                    mstore(add(w, 0x60), 0)                     // execution limit left out
                    mstore(add(w, 0xc0), n)                     // data length
                }
                default {
                    mstore(add(w, 0x60), frameparam(i, 0x01))   // execution gas limit
                    framedatacopy(tmp, 0, n, i)
                    mstore(add(w, 0xc0), keccak256(tmp, n))     // keccak256(data)
                }
                w := add(w, 0xe0)
            }
            mstore(w, nb)
            w := add(w, 0x20)
            for { let b := 0 } lt(b, nb) { b := add(b, 1) } {
                mstore(w, blobhash(b))
                w := add(w, 0x20)
            }
            d := keccak256(p, sub(w, p))
        }
