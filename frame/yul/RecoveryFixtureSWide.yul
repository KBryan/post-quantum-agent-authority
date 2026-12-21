// TEST ONLY: must not hold funds. RecoveryFixtureS for leanSPHINCS at lean-sphincs 27c690a (EIPs #12845 @ 1d62dd5e,
// EIP-8141 master 9d3f9505), where a leanSPHINCS claim's msg is 40 bytes and a secp256k1 claim's stays 32. A 32-byte
// message (rotateByDigest's digest) fills the msg's first 32 bytes and the rest stays zero, as the 27c690a signer
// pads it; a zero msg still stands for the signature hash.
//
// Code tail: verifier (20 bytes) || claim (k || m || key || m zero bytes) || claim length (1 byte).
object "RecoveryFixtureSWide" {
    code {
        function proves(verifier, off, len) -> v { v := verbatim_3i_1o(hex"b4", verifier, off, len) }
        function msg_at(len) -> p { p := sub(add(0x40, len), shr(248, mload(0x41))) } // the claim's msg; m is at 0x41
        //@include recovery_fixture_s.yul
    }
}
