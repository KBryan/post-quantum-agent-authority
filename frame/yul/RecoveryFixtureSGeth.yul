// TEST ONLY: must not hold funds. Recovery of a drained account when the sponsor is the transaction's sender
// (sponsor_sender.py, geth/pqaa_sponsor_sender_test.go). Like RecoveryFixture it makes R's five storage
// writes but is not a port of PqaaFrameAccountR: it has no operational path, does not check the new key or a
// fee cap, and its recovery claim is fixed in its code.
// Variant for go-ethereum #36447, whose HASCLAIM takes (verifier, key, msg) as words and a zero msg literally.
//
// Code tail: verifier (20 bytes) || claim (k || m || key || 32 zero bytes) || claim length (1 byte).
object "RecoveryFixtureSGeth" {
    code {
        function proves(verifier, off, len) -> v {
            let msg := mload(add(off, 34))
            if iszero(msg) { msg := txparam(0x08) }
            v := verbatim_3i_1o(hex"b4", verifier, mload(add(off, 2)), msg)
        }
        function msg_at(len) -> p { p := add(0x20, len) } // the claim's last 32 bytes
        //@include recovery_fixture_s.yul
    }
}
