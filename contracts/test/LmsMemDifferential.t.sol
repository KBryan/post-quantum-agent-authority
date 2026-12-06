// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsHarness} from "./utils/LmsHarness.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

/// Differential tests: frame/yul/lms_mem.yul (the LMS code of the EIP-8141 frame account, which
/// reads the signature from memory) against src/LmsVerifier.sol, over single-level keys and
/// 32-byte messages. Both must return the same (ok, q) on every input.
///
/// The Yul build is read from test/vectors/lms-mem-harness.hex, written by frame/build.py.
/// Harness calldata: HSS public key (60) || message (32) || HSS signature.
contract LmsMemDifferentialTest is Test {
    LmsHarness internal h;
    address internal yul = address(0x1A5E11);

    function setUp() public {
        h = new LmsHarness();
        string memory hexCode = vm.readFile("test/vectors/lms-mem-harness.hex");
        vm.etch(yul, vm.parseBytes(string.concat("0x", vm.trim(hexCode))));
    }

    function _yul(bytes memory pub, bytes32 m, bytes memory sig) internal view returns (bool ok, uint256 q) {
        (bool success, bytes memory ret) = yul.staticcall(bytes.concat(pub, m, sig));
        assertTrue(success, "harness reverted");
        (ok, q) = abi.decode(ret, (bool, uint256));
    }

    function _agree(bytes memory pub, bytes memory sig, bytes32 m) internal view returns (bool ok) {
        uint256 q;
        (ok, q) = _yul(pub, m, sig);
        (bool okSol, uint256 qSol) = h.verifyHss(pub, sig, abi.encodePacked(m));
        assertEq(ok, okSol, "ok differs");
        assertEq(q, qSol, "q differs");
    }

    function _signed(uint256 seed, uint32 lt, uint32 ot, uint256 q, bytes32 m)
        internal
        view
        returns (bytes memory pub, bytes memory sig)
    {
        (LmsTestSigner.Key memory k, bytes32[] memory path) = LmsTestSigner.syntheticKey(
            keccak256(abi.encode(seed)), bytes16(keccak256(abi.encode(seed, "id"))), lt, ot, q
        );
        pub = LmsTestSigner.publicKey(k);
        sig = abi.encodePacked(
            uint32(0), LmsTestSigner.signLms(k, q, abi.encodePacked(m), LmsTestSigner.randomiser(k, q), path)
        );
    }

    /// The RFC 8554 Appendix F test case 2 child key does not apply (its message is not 32 bytes),
    /// so valid signatures come from LmsTestSigner across all 20 parameter sets.
    function testFuzz_valid_agree(uint256 seed, uint8 ltRaw, uint8 otRaw, uint32 qRaw, bytes32 m) public view {
        uint32 lt = uint32(bound(ltRaw, 5, 9));
        uint32 ot = uint32(bound(otRaw, 1, 4));
        uint256 q = bound(qRaw, 0, (uint256(1) << (5 * (lt - 4))) - 1);
        (bytes memory pub, bytes memory sig) = _signed(seed, lt, ot, q, m);
        assertTrue(_agree(pub, sig, m), "valid signature rejected");
    }

    function testFuzz_sig_bitflip_agree(uint256 seed, uint8 ltRaw, uint8 otRaw, uint256 where, uint8 bit) public view {
        uint32 lt = uint32(bound(ltRaw, 5, 9));
        uint32 ot = uint32(bound(otRaw, 1, 4));
        bytes32 m = keccak256(abi.encode(seed, "m"));
        (bytes memory pub, bytes memory sig) = _signed(seed, lt, ot, 0, m);
        uint256 i = bound(where, 0, sig.length - 1);
        sig[i] = bytes1(uint8(sig[i]) ^ uint8(1 << (bit % 8)));
        _agree(pub, sig, m);
    }

    function testFuzz_pub_bitflip_agree(uint256 seed, uint8 otRaw, uint256 where, uint8 bit) public view {
        uint32 ot = uint32(bound(otRaw, 1, 4));
        bytes32 m = keccak256(abi.encode(seed, "m"));
        (bytes memory pub, bytes memory sig) = _signed(seed, 5, ot, 0, m);
        uint256 i = bound(where, 0, pub.length - 1);
        pub[i] = bytes1(uint8(pub[i]) ^ uint8(1 << (bit % 8)));
        _agree(pub, sig, m);
    }

    function testFuzz_wrong_message_agree(uint256 seed, uint8 otRaw, bytes32 other) public view {
        uint32 ot = uint32(bound(otRaw, 1, 4));
        bytes32 m = keccak256(abi.encode(seed, "m"));
        vm.assume(other != m);
        (bytes memory pub, bytes memory sig) = _signed(seed, 5, ot, 0, m);
        assertFalse(_agree(pub, sig, other));
    }

    function testFuzz_length_agree(uint256 seed, uint8 otRaw, uint256 cut, bytes memory extra) public view {
        uint32 ot = uint32(bound(otRaw, 1, 4));
        bytes32 m = keccak256(abi.encode(seed, "m"));
        (bytes memory pub, bytes memory sig) = _signed(seed, 5, ot, 0, m);
        uint256 n = bound(cut, 0, sig.length);
        bytes memory shortSig = new bytes(n);
        for (uint256 i; i < n; ++i) {
            shortSig[i] = sig[i];
        }
        _agree(pub, shortSig, m);
        _agree(pub, bytes.concat(sig, extra), m);
    }

    function testFuzz_arbitrary_agree(bytes28 a, bytes32 b, bytes32 m, bytes memory sig) public view {
        _agree(abi.encodePacked(a, b), sig, m);
    }

    /// Arbitrary bytes under a well-formed public key header, so the length and type checks run.
    function testFuzz_arbitrary_wellformed_pub_agree(
        uint8 ltRaw,
        uint8 otRaw,
        bytes32 root,
        bytes32 m,
        bytes memory sig
    ) public view {
        uint32 lt = uint32(bound(ltRaw, 4, 10));
        uint32 ot = uint32(bound(otRaw, 0, 5));
        bytes memory pub = abi.encodePacked(uint32(1), lt, ot, bytes16(root), root);
        _agree(pub, sig, m);
    }
}
