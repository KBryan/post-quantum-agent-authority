// TEST ONLY: PqaaClaimAccountR's runtime for go-ethereum #36447, whose HASCLAIM takes (verifier, key, msg) as words
// and a zero msg literally (geth/pqaa_claim_account_r_test.go). A claim key longer than 32 bytes is tested as its
// keccak256 hash: the 64-byte LMS key at LmsClaimVerifierDGeth. The leanSPHINCS recovery key is the 32-byte hash of
// the public key, so k is 32 here.
object "PqaaClaimAccountRGeth" {
    code {
        function hasclaim(verifier, off, len) -> v {
            let k := byte(0, mload(off))
            let key := mload(add(off, 2))
            if gt(k, 32) { key := keccak256(add(off, 2), k) }
            let msg := mload(add(add(off, 2), k))
            if iszero(msg) { msg := txparam(0x08) }
            v := verbatim_3i_1o(hex"b4", verifier, key, msg)
        }
        //@include claim_account_r.yul
    }
}
