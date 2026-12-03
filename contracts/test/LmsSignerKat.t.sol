// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";
import {LmsHarness} from "./utils/LmsHarness.sol";

/// Validates the test-only signer against RFC 8554 Test Case 2, whose private seeds are published.
contract LmsSignerKatTest is Test {
    using LmsTestSigner for LmsTestSigner.Key;

    bytes32 constant SEED_TOP = 0x558b8966c48ae9cb898b423c83443aae014a72f1b1ab5cc85cf1d892903b5439;
    bytes16 constant I_TOP = 0xd08fabd4a2091ff0a8cb4ed834e74534;
    bytes32 constant SEED_BOTTOM = 0xa1c4696e2608035a886100d05cd99945eb3370731884a8235e2fb3d4d71f2547;
    bytes16 constant I_BOTTOM = 0x215f83b7ccb9acbcd08db97b0d04dc2b;

    bytes pub2;
    bytes msg2;
    bytes sig2;

    function setUp() public {
        string memory j = vm.readFile("test/vectors/rfc8554.json");
        pub2 = vm.parseJsonBytes(j, ".tc2_pub");
        msg2 = vm.parseJsonBytes(j, ".tc2_msg");
        sig2 = vm.parseJsonBytes(j, ".tc2_sig");
    }

    function _slice(bytes memory b, uint256 from, uint256 to) internal pure returns (bytes memory out) {
        out = new bytes(to - from);
        for (uint256 i; i < out.length; ++i) {
            out[i] = b[from + i];
        }
    }

    /// Bottom tree (H5/W8): reproduce its public key and the final LMS signature byte for byte.
    function test_kat_rfc_tc2_bottom_level_exact() public view {
        LmsTestSigner.Key memory k = LmsTestSigner.keygen(SEED_BOTTOM, I_BOTTOM, 5, 4);
        // HSS sig layout: u32 Nspk(4) | top LMS sig (2508) | bottom pub (56) | bottom LMS sig (1292)
        assertEq(k.lmsPublicKey(), _slice(sig2, 2512, 2568), "bottom public key");
        bytes memory rfcBottomSig = _slice(sig2, 2568, 3860);
        uint256 q = uint32(bytes4(_slice(rfcBottomSig, 0, 4)));
        bytes32 c = bytes32(_slice(rfcBottomSig, 8, 40));
        assertEq(k.signLms(q, msg2, c, k.authPath(q)), rfcBottomSig, "bottom signature");
    }

    /// Top tree (H10/W4): reproduce the published HSS public key.
    function test_kat_rfc_tc2_top_level_public_key() public view {
        LmsTestSigner.Key memory k = LmsTestSigner.keygen(SEED_TOP, I_TOP, 6, 3);
        // RFC public key = u32 L(=2) || top LMS public key; ours is the same LMS key with L = 1.
        assertEq(k.lmsPublicKey(), _slice(pub2, 4, 60), "top public key");
    }

    /// Signer output round-trips through the verifier for every Winternitz parameter.
    function test_sign_verify_roundtrip_all_w() public {
        LmsHarness h = new LmsHarness();
        for (uint32 ots = 1; ots <= 4; ++ots) {
            LmsTestSigner.Key memory k = LmsTestSigner.keygen(keccak256(abi.encode(ots)), bytes16(uint128(ots)), 5, ots);
            bytes32 d = keccak256("pqaa");
            bytes memory s = k.signDigest(7, d);
            (bool ok, uint256 q) = h.verifySingleLevel(k.publicKey(), s, d);
            assertTrue(ok);
            assertEq(q, 7);
            (ok,) = h.verifySingleLevel(k.publicKey(), s, keccak256("other"));
            assertFalse(ok);
        }
    }
}
