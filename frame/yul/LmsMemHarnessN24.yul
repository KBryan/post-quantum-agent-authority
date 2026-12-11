// Test harness for lms_mem_n24.yul, so that Foundry can fuzz it against LmsVerifierN24.sol.
// calldata: HSS public key (52 bytes) || message (32 bytes) || HSS signature
// returns:  abi.encode(bool ok, uint256 q)
object "LmsMemHarnessN24" {
    code {
        run()

        function run() {
            mstore(0x00, 0)
            mstore(0x20, 0)
            if lt(calldatasize(), 84) { return(0x00, 0x40) }
            let ok := 0
            let q := 0
            if eq(shr(224, calldataload(0)), 1) {
                let len := sub(calldatasize(), 84)
                let sig := 0x80
                calldatacopy(sig, 84, len)
                ok, q := lms24_verify(
                    shr(224, calldataload(4)),
                    shr(224, calldataload(8)),
                    and(calldataload(12), not(sub(shl(128, 1), 1))),
                    and(calldataload(28), not(0xffffffffffffffff)),
                    sig,
                    len,
                    calldataload(52),
                    add(sig, and(add(len, 63), not(31)))
                )
            }
            mstore(0x00, ok)
            mstore(0x20, q)
            return(0x00, 0x40)
        }

        //@include lms_mem_n24.yul
    }
}
