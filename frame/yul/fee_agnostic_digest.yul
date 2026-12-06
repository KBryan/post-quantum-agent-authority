        // Strategy B's fee-agnostic digest D (frame/STRATEGY_B.md), shared by PqaaFrameAccountB and
        // PqaaFrameAccountRB. Needs txparam, frameparam, framedatacopy and sigparam.
        // D, built at [p, ...) as consecutive words; frame data is hashed in scratch after it.
        function fee_agnostic_digest(p) -> d {
            let nf := txparam(0x09)
            let ns := txparam(0x0b)
            let nb := txparam(0x07)
            // keccak256("PQAA frame transaction, fee-agnostic digest, v2")
            mstore(p, 0x95caa9381f0bc128f571b14ea4950dd3437e9649e2b8990b0b50b7fd91294d12)
            mstore(add(p, 0x20), chainid())
            mstore(add(p, 0x40), txparam(0x02))
            mstore(add(p, 0x60), txparam(0x01))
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
