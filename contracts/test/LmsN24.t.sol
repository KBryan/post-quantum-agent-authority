// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsVerifierN24} from "./utils/LmsVerifierN24.sol";
import {LmsHarness} from "./utils/LmsHarness.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

/// @dev Exposes the test-only N24 verifier over calldata.
contract LmsN24Harness {
    function verify(bytes calldata pub, bytes calldata sig, bytes calldata message)
        external
        view
        returns (bool ok, uint256 q)
    {
        return LmsVerifierN24.verify(pub, sig, message);
    }
}

/// SHA-256/192 LMS (RFC 9858), test-only verifier: specs/lms-sha256-192-measurement.md, ticket 2.
/// Vectors come from three sources: RFC 9858 Appendix A, frame/lms.py and hbs-lms 0.1.1
/// (frame/lms_n24_vectors.py and rust/tests/lms_n24.rs cross-check them against each other).
contract LmsN24Test is Test {
    LmsN24Harness n24;
    LmsHarness n32;
    string py;
    string hbs;

    uint256 constant PY_VECTORS = 24;
    uint256 constant HBS_VECTORS = 12;

    function setUp() public {
        n24 = new LmsN24Harness();
        n32 = new LmsHarness();
        py = vm.readFile("test/vectors/lms-n24-python.json");
        hbs = vm.readFile("test/vectors/lms-n24-hbs.json");
    }

    function _vec(string memory j, string memory list, uint256 i)
        internal
        pure
        returns (bytes memory pub, bytes memory msg_, bytes memory sig)
    {
        string memory k = string.concat(".", list, "[", vm.toString(i), "]");
        pub = vm.parseJsonBytes(j, string.concat(k, ".pub"));
        msg_ = vm.parseJsonBytes(j, string.concat(k, ".msg"));
        sig = vm.parseJsonBytes(j, string.concat(k, ".sig"));
    }

    function _flip(bytes memory b, uint256 i, uint256 bit) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        c[i] = bytes1(uint8(c[i]) ^ uint8(1 << (bit % 8)));
    }

    function _put32(bytes memory b, uint256 at, uint32 v) internal pure returns (bytes memory c) {
        c = bytes.concat(b);
        for (uint256 k; k < 4; ++k) {
            c[at + k] = bytes1(uint8(v >> (8 * (3 - k))));
        }
    }

    // ---------------------------------------------------------------- known answers (AC3)

    function test_rfc9858_A1_H5_W8() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "rfc9858", 0);
        (bool ok, uint256 q) = n24.verify(pub, sig, m);
        assertTrue(ok);
        assertEq(q, 5);
    }

    function test_rfc9858_A4_H20_W4() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "rfc9858", 1);
        (bool ok, uint256 q) = n24.verify(pub, sig, m);
        assertTrue(ok);
        assertEq(q, 100);
    }

    function test_python_vectors() public view {
        for (uint256 i; i < PY_VECTORS; ++i) {
            (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", i);
            (bool ok, uint256 q) = n24.verify(pub, sig, m);
            assertTrue(ok, vm.toString(i));
            string memory k = string.concat(".vectors[", vm.toString(i), "].q");
            assertEq(q, vm.parseJsonUint(py, k));
        }
    }

    function test_hbs_lms_vectors() public view {
        for (uint256 i; i < HBS_VECTORS; ++i) {
            (bytes memory pub, bytes memory m, bytes memory sig) = _vec(hbs, "vectors", i);
            (bool ok,) = n24.verify(pub, sig, m);
            assertTrue(ok, vm.toString(i));
        }
    }

    /// The vector files hold exactly the counts above, so a regenerated file cannot shrink
    /// silently.
    function test_vector_counts() public view {
        vm.parseJsonBytes(py, string.concat(".vectors[", vm.toString(PY_VECTORS - 1), "].sig"));
        vm.parseJsonBytes(hbs, string.concat(".vectors[", vm.toString(HBS_VECTORS - 1), "].sig"));
        assertFalse(vm.keyExistsJson(py, string.concat(".vectors[", vm.toString(PY_VECTORS), "]")));
        assertFalse(vm.keyExistsJson(hbs, string.concat(".vectors[", vm.toString(HBS_VECTORS), "]")));
    }

    // ---------------------------------------------------------------- refusals (Contract)

    /// Every one-bit flip of the signature, public key or message of every Python vector is
    /// refused without reverting (I3).
    function testFuzz_bitflip_refused(uint256 vec, uint256 where, uint8 bit, uint8 target) public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", vec % PY_VECTORS);
        uint256 t = target % 3;
        if (t == 0) sig = _flip(sig, where % sig.length, bit);
        else if (t == 1) pub = _flip(pub, where % pub.length, bit);
        else m = _flip(m, where % m.length, bit);
        (bool ok,) = n24.verify(pub, sig, m);
        assertFalse(ok);
    }

    /// Every byte of the RFC 9858 A.1 signature, flipped in turn, is refused.
    function test_rfc9858_A1_every_byte_refused() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "rfc9858", 0);
        for (uint256 i; i < sig.length; ++i) {
            (bool ok,) = n24.verify(pub, _flip(sig, i, i), m);
            assertFalse(ok, vm.toString(i));
        }
    }

    function test_length_off_by_one_refused() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", 4);
        (bool ok,) = n24.verify(pub, bytes.concat(sig, hex"00"), m);
        assertFalse(ok);
        bytes memory s = bytes.concat(sig);
        assembly { mstore(s, sub(mload(s), 1)) }
        (ok,) = n24.verify(pub, s, m);
        assertFalse(ok);
        (ok,) = n24.verify(pub, "", m);
        assertFalse(ok);
    }

    /// The signature's LM-OTS type must equal the key's: an N24/W4 key with an N24/W2 type in
    /// the signature is refused.
    function test_ots_type_mismatch_refused() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", 4); // H5/W4
        assertEq(vm.parseJsonUint(py, ".vectors[4].otsType"), 7);
        (bool ok,) = n24.verify(pub, _put32(sig, 8, 6), m);
        assertFalse(ok);
        // Same change in key and signature: lengths no longer match.
        (ok,) = n24.verify(_put32(pub, 8, 6), _put32(sig, 8, 6), m);
        assertFalse(ok);
    }

    /// The signature's LMS type must equal the key's: an H5 key with the H10 type is refused.
    function test_lms_type_mismatch_refused() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", 4); // H5/W4
        uint256 typeOff = 4 + 8 + 24 * 52;
        (bool ok,) = n24.verify(pub, _put32(sig, typeOff, 11), m);
        assertFalse(ok);
    }

    /// q >= 2^h is refused (H5: q = 32).
    function test_q_out_of_range_refused() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", 4);
        (bool ok,) = n24.verify(pub, _put32(sig, 4, 32), m);
        assertFalse(ok);
        (ok,) = n24.verify(pub, _put32(sig, 4, type(uint32).max), m);
        assertFalse(ok);
    }

    function test_hss_levels_refused() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", 4);
        (bool ok,) = n24.verify(_put32(pub, 0, 2), sig, m); // L = 2 is not supported
        assertFalse(ok);
        (ok,) = n24.verify(pub, _put32(sig, 0, 1), m); // Nspk must be 0
        assertFalse(ok);
    }

    /// I5: the N24 verifier refuses N32 type codes, and LmsVerifier refuses N24 ones, without
    /// reverting.
    function test_cross_width_refused() public view {
        // N24 vector relabelled with N32 codes (LMS H5 = 5, LM-OTS W4 = 3).
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", 4);
        bytes memory relabelled = _put32(_put32(sig, 8, 3), 4 + 8 + 24 * 52, 5);
        (bool ok,) = n24.verify(_put32(_put32(pub, 4, 5), 8, 3), relabelled, m);
        assertFalse(ok);

        // N24 vectors (52-byte keys) through the production N32 verifier.
        (ok,) = n32.verifyHss(pub, sig, m);
        assertFalse(ok);
        (bytes memory pubA1, bytes memory mA1, bytes memory sigA1) = _vec(py, "rfc9858", 0);
        (ok,) = n32.verifyHss(pubA1, sigA1, mA1);
        assertFalse(ok);

        // A valid N32 signature through the N24 verifier.
        LmsTestSigner.Key memory k = LmsTestSigner.keygen(keccak256("n32"), bytes16(keccak256("id")), 5, 3);
        bytes memory m32 = "n32 message";
        bytes memory sig32 = LmsTestSigner.sign(k, 3, m32);
        bytes memory pub32 = LmsTestSigner.publicKey(k);
        (ok,) = n32.verifyHss(pub32, sig32, m32);
        assertTrue(ok, "control: N32 signature valid under LmsVerifier");
        (ok,) = n24.verify(pub32, sig32, m32);
        assertFalse(ok);
    }

    /// Messages of every length around the 8 bytes that overlap C's zero padding in the Q buffer.
    function test_message_lengths() public view {
        (bytes memory pub, bytes memory m, bytes memory sig) = _vec(py, "vectors", 4);
        (bool ok,) = n24.verify(pub, sig, m);
        assertTrue(ok);
        for (uint256 len; len < 40; ++len) {
            if (len == m.length) continue;
            bytes memory other = new bytes(len);
            for (uint256 i; i < len && i < m.length; ++i) {
                other[i] = m[i];
            }
            (ok,) = n24.verify(pub, sig, other);
            assertFalse(ok, vm.toString(len));
        }
    }
}
