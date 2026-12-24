object "ClaimReader" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            if lt(calldatasize(), 20) { revert(0, 0) }
            let length := sub(calldatasize(), 20)
            calldatacopy(32, 20, length)
            // HASCLAIM(verifier, offset, length), instruction 0xb4 of EIP-8141.
            mstore(0, verbatim_3i_1o(hex"b4", shr(96, calldataload(0)), 32, length))
            return(0, 32)
        }
    }
}
