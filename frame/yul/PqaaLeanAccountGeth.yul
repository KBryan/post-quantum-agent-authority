// TEST ONLY: PqaaLeanAccount's runtime for go-ethereum #36447, whose HASCLAIM takes (verifier, key, msg) as words and a
// zero msg literally. Its leanSPHINCS claim key is the 32-byte hash of the public key, so k is 32 here.
object "PqaaLeanAccountGeth" {
    code {
        function proves(verifier, off, len) -> v {
            let msg := mload(add(off, 34))
            if iszero(msg) { msg := txparam(0x08) }
            v := verbatim_3i_1o(hex"b4", verifier, mload(add(off, 2)), msg)
        }
        //@include lean_account.yul
    }
}
