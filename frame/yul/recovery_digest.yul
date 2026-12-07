        // The recovery digest Drec (G5 option 3, docs/phase8-g5-option3-design.md, reference
        // frame/recovery_digest.py), used by the recovery paths of PqaaFrameAccountR and RB. It is
        // strategy B's D (fee_agnostic_digest.yul), word for word, except the tag and the fourth
        // word: slot 0, the operational key the rotation retires, in place of the nonce. The nonce
        // and the fees are not in it; the cap is, in frame 0's data (RECOVERY_TAG || cap). A
        // separate copy, so that PqaaFrameAccountB's bytecode and gas stay as recorded.
        // Needs txparam, frameparam, framedatacopy and sigparam.
        function recovery_digest(p) -> d {
            let nf := txparam(0x09)
            let ns := txparam(0x0b)
            let nb := txparam(0x07)
            // keccak256("PQAA frame transaction, recovery digest, v1")
            mstore(p, 0x6dfd765b925805b878d13e1d906fea08906eb28a4f4540b59761182b8c655c07)
            mstore(add(p, 0x20), chainid())
            mstore(add(p, 0x40), txparam(0x02))
            mstore(add(p, 0x60), sload(0)) // the operational key being retired, in place of the nonce
            mstore(add(p, 0x80), nf)
            let w := add(p, 0xa0)
            let tmp := add(w, shl(5, add(add(mul(7, nf), mul(4, ns)), add(2, nb))))
            for { let i := 0 } lt(i, nf) { i := add(i, 1) } {
                mstore(w, frameparam(i, 0x02))                  // mode
                mstore(add(w, 0x20), frameparam(i, 0x03))       // flags
                mstore(add(w, 0x40), frameparam(i, 0x00))       // resolved target
                mstore(add(w, 0x60), frameparam(i, 0x01))       // execution gas limit
                mstore(add(w, 0x80), frameparam(i, 0x09))       // state gas limit
                mstore(add(w, 0xa0), frameparam(i, 0x08))       // value
                let n := frameparam(i, 0x04)
                framedatacopy(tmp, 0, n, i)
                mstore(add(w, 0xc0), keccak256(tmp, n))         // keccak256(data)
                w := add(w, 0xe0)
            }
            mstore(w, ns)
            w := add(w, 0x20)
            // Per entry, the words SIGPARAM can read for its scheme: an ARBITRARY entry has no
            // resolved signer, a protocol-validated one (secp256k1, P256) no readable length.
            for { let j := 0 } lt(j, ns) { j := add(j, 1) } {
                let scheme := sigparam(j, 0x01)
                mstore(w, scheme)
                switch scheme
                case 0 {
                    mstore(add(w, 0x20), 0)                     // no resolved signer
                    mstore(add(w, 0x60), sigparam(j, 0x03))     // signature length
                }
                default {
                    mstore(add(w, 0x20), sigparam(j, 0x00))     // resolved signer
                    mstore(add(w, 0x60), 0)                     // length fixed by the scheme
                }
                mstore(add(w, 0x40), sigparam(j, 0x02))         // msg (0 if empty)
                w := add(w, 0x80)
            }
            mstore(w, nb)
            w := add(w, 0x20)
            for { let b := 0 } lt(b, nb) { b := add(b, 1) } {
                mstore(w, blobhash(b))
                w := add(w, 0x20)
            }
            d := keccak256(p, sub(w, p))
        }
