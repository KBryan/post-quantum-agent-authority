        // S1 (docs/phase5-review-findings.md): refuse every signature entry after entry 0 that is
        // ARBITRARY (scheme 0) with an empty msg (SIGPARAM msg 0; an explicit msg is never all zeros,
        // EELS validate_signature). EIP-8141 does not validate ARBITRARY entries, and the canonical
        // signature hash replaces the bytes of an empty-msg entry by their length, so nothing commits
        // them: anyone could rewrite them. Entry 0 is the account's own LMS signature, verified by the
        // caller. Protocol-validated entries (secp256k1, P256) are bound to their signer and pass.
        // Needs txparam and sigparam.
        function refuse_unbound_entries() {
            let ns := txparam(0x0b) // signature count
            for { let j := 1 } lt(j, ns) { j := add(j, 1) } {
                if iszero(or(sigparam(j, 0x01), sigparam(j, 0x02))) { revert(0, 0) }
            }
        }

        // S1b: under D (strategy B, and RB's operational path) an explicit-msg ARBITRARY entry's bytes
        // are not committed either (D holds its scheme, msg and length). PqaaFrameAccountB and RB
        // therefore refuse every ARBITRARY entry after entry 0, whatever its msg.
        function refuse_arbitrary_entries() {
            let ns := txparam(0x0b) // signature count
            for { let j := 1 } lt(j, ns) { j := add(j, 1) } {
                if iszero(sigparam(j, 0x01)) { revert(0, 0) }
            }
        }
