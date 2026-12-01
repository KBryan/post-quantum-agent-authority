// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsHarness} from "./utils/LmsHarness.sol";

/// RFC 8554 Appendix F known-answer tests (HSS, L = 2).
contract LmsRfcVectorsTest is Test {
    LmsHarness h;
    bytes pub1;
    bytes msg1;
    bytes sig1;
    bytes pub2;
    bytes msg2;
    bytes sig2;

    function setUp() public {
        h = new LmsHarness();
        string memory j = vm.readFile("test/vectors/rfc8554.json");
        pub1 = vm.parseJsonBytes(j, ".tc1_pub");
        msg1 = vm.parseJsonBytes(j, ".tc1_msg");
        sig1 = vm.parseJsonBytes(j, ".tc1_sig");
        pub2 = vm.parseJsonBytes(j, ".tc2_pub");
        msg2 = vm.parseJsonBytes(j, ".tc2_msg");
        sig2 = vm.parseJsonBytes(j, ".tc2_sig");
    }

    function test_rfc_tc1_valid() public view {
        (bool ok, uint256 idx) = h.verifyHss(pub1, sig1, msg1);
        assertTrue(ok);
        // q0 = 5 (H5 top), q1 = 10 (H5 bottom) => index = 5*32 + 10
        assertEq(idx, (5 << 5) | 10);
    }

    function test_rfc_tc2_valid() public view {
        (bool ok, uint256 idx) = h.verifyHss(pub2, sig2, msg2);
        assertTrue(ok);
        assertEq(idx >> 5, 3); // top-level q = 3
    }

    function test_rfc_wrong_message_rejected() public view {
        (bool ok,) = h.verifyHss(pub1, sig1, msg2);
        assertFalse(ok);
        (ok,) = h.verifyHss(pub2, sig2, msg1);
        assertFalse(ok);
    }

    function test_rfc_cross_key_rejected() public view {
        (bool ok,) = h.verifyHss(pub2, sig1, msg1);
        assertFalse(ok);
    }

    function test_rfc_trailing_byte_rejected() public view {
        (bool ok,) = h.verifyHss(pub1, bytes.concat(sig1, hex"00"), msg1);
        assertFalse(ok);
    }

    function test_rfc_truncated_rejected() public view {
        bytes memory s = sig1;
        assembly { mstore(s, sub(mload(s), 1)) }
        (bool ok,) = h.verifyHss(pub1, s, msg1);
        assertFalse(ok);
    }

    /// Every single-bit flip in the signature, public key or message must be rejected.
    function testFuzz_rfc_bitflip_rejected(uint256 where, uint8 bit, uint8 target) public view {
        bytes memory p = pub2;
        bytes memory s = sig2;
        bytes memory m = msg2;
        bytes memory t = target % 3 == 0 ? s : (target % 3 == 1 ? p : m);
        uint256 i = where % t.length;
        t[i] = bytes1(uint8(t[i]) ^ uint8(1 << (bit % 8)));
        (bool ok,) = h.verifyHss(p, s, m);
        assertFalse(ok);
    }

    function test_gas_rfc_tc2() public {
        uint256 g = gasleft();
        h.verifyHss(pub2, sig2, msg2);
        emit log_named_uint("gas HSS L=2 (H10/W4 + H5/W8), RFC TC2", g - gasleft());
    }
}
