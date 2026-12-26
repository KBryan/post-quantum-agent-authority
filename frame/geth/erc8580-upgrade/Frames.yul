// Gives Solidity the EIP-8141 and EIP-7843 instructions that it does not know. The first byte selects one.
object "Frames" {
    code { datacopy(0, dataoffset("runtime"), datasize("runtime")) return(0, datasize("runtime")) }
    object "runtime" {
        code {
            switch byte(0, calldataload(0))
            case 0 { // HASCLAIM: verifier (20 bytes) || claim
                let n := sub(calldatasize(), 21)
                calldatacopy(32, 21, n)
                mstore(0, verbatim_3i_1o(hex"b4", shr(96, calldataload(1)), 32, n))
            }
            case 1 { // FRAMEPARAM: frame index || parameter
                mstore(0, verbatim_2i_1o(hex"b3", calldataload(1), calldataload(33)))
            }
            case 2 { // FRAMEDATACOPY: frame index || length
                let n := calldataload(33)
                verbatim_4i_0o(hex"b2", 0, 0, n, calldataload(1))
                return(0, n)
            }
            case 3 { mstore(0, verbatim_0i_1o(hex"4b")) } // SLOTNUM
            default { revert(0, 0) }
            return(0, 32)
        }
    }
}
