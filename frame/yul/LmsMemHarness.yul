// Test harness for lms_mem.yul, so that Foundry can fuzz it against LmsVerifier.sol.
// calldata: HSS public key (60 bytes) || message (32 bytes) || HSS signature
// returns:  abi.encode(bool ok, uint256 q)
object "LmsMemHarness" {
    code {
        run()

        function run() {
            mstore(0x00, 0)
            mstore(0x20, 0)
            if lt(calldatasize(), 92) { return(0x00, 0x40) }
            let ok := 0
            let q := 0
            if eq(shr(224, calldataload(0)), 1) {
                let len := sub(calldatasize(), 92)
                let sig := 0x80
                calldatacopy(sig, 92, len)
                ok, q := lms_verify(
                    shr(224, calldataload(4)),
                    shr(224, calldataload(8)),
                    and(calldataload(12), not(sub(shl(128, 1), 1))),
                    calldataload(28),
                    sig,
                    len,
                    calldataload(60),
                    add(sig, and(add(len, 63), not(31)))
                )
            }
            mstore(0x00, ok)
            mstore(0x20, q)
            return(0x00, 0x40)
        }

        //@include lms_mem.yul
    }
}
