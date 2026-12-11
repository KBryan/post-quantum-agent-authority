// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsN24Harness} from "./utils/LmsN24Harness.sol";
import {LmsTestSignerN24} from "./utils/LmsTestSignerN24.sol";

/// Differential tests: frame/yul/lms_mem_n24.yul (the LMS code of LmsProofVerifierN24, reading
/// the signature from memory) against test/utils/LmsVerifierN24.sol, over L = 1 keys and 32-byte
/// messages. Both must return the same (ok, q) on every input. Test-only:
/// specs/lms-sha256-192-measurement.md, ticket 3. Mirrors LmsMemDifferential.t.sol.
///
/// The Yul build is read from test/vectors/lms-mem-harness-n24.hex, written by frame/build.py.
/// Harness calldata: HSS public key (52) || message (32) || HSS signature.
contract LmsMemN24DifferentialTest is Test {
    LmsN24Harness internal h;
    address internal yul = address(0x1A5E24);
    string internal py;

    function setUp() public {
        h = new LmsN24Harness();
        string memory hexCode = vm.readFile("test/vectors/lms-mem-harness-n24.hex");
        vm.etch(yul, vm.parseBytes(string.concat("0x", vm.trim(hexCode))));
        py = vm.readFile("test/vectors/lms-n24-python.json");
    }

    function _yul(bytes memory pub, bytes32 m, bytes memory sig) internal view returns (bool ok, uint256 q) {
        (bool success, bytes memory ret) = yul.staticcall(bytes.concat(pub, m, sig));
        assertTrue(success, "harness reverted");
        (ok, q) = abi.decode(ret, (bool, uint256));
    }

    function _agree(bytes memory pub, bytes memory sig, bytes32 m) internal view returns (bool ok) {
        uint256 q;
        (ok, q) = _yul(pub, m, sig);
        (bool okSol, uint256 qSol) = h.verify(pub, sig, abi.encodePacked(m));
        assertEq(ok, okSol, "ok differs");
        assertEq(q, qSol, "q differs");
    }

    function _signed(uint256 seed, uint32 lt, uint32 ot, uint256 q, bytes32 m)
        internal
        view
        returns (bytes memory pub, bytes memory sig)
    {
        LmsTestSignerN24.Signed memory s = LmsTestSignerN24.sign(
            bytes24(keccak256(abi.encode(seed))),
            bytes16(keccak256(abi.encode(seed, "id"))),
            lt,
            ot,
            q,
            abi.encodePacked(m)
        );
        (pub, sig) = (s.pub, s.sig);
    }

    /// The 24 Python vectors (32-byte messages, H5 and H10 x W2, W4, W8) verify in both.
    function test_python_vectors_agree() public view {
        for (uint256 i; i < 24; ++i) {
            string memory k = string.concat(".vectors[", vm.toString(i), "]");
            bytes memory m = vm.parseJsonBytes(py, string.concat(k, ".msg"));
            assertEq(m.length, 32);
            bool ok = _agree(
                vm.parseJsonBytes(py, string.concat(k, ".pub")),
                vm.parseJsonBytes(py, string.concat(k, ".sig")),
                bytes32(m)
            );
            assertTrue(ok, vm.toString(i));
        }
    }

    /// Synthetic signatures across H5-H25 x W1-W8, every q.
    function testFuzz_valid_agree(uint256 seed, uint8 ltRaw, uint8 otRaw, uint32 qRaw, bytes32 m) public view {
        uint32 lt = uint32(bound(ltRaw, 10, 14));
        uint32 ot = uint32(bound(otRaw, 6, 8)); // W1 is out of scope (no independent check)
        uint256 q = bound(qRaw, 0, (uint256(1) << (5 * (lt - 9))) - 1);
        (bytes memory pub, bytes memory sig) = _signed(seed, lt, ot, q, m);
        assertTrue(_agree(pub, sig, m), "valid signature rejected");
    }

    function testFuzz_sig_bitflip_agree(uint256 seed, uint8 ltRaw, uint8 otRaw, uint256 where, uint8 bit) public view {
        uint32 lt = uint32(bound(ltRaw, 10, 14));
        uint32 ot = uint32(bound(otRaw, 6, 8));
        bytes32 m = keccak256(abi.encode(seed, "m"));
        (bytes memory pub, bytes memory sig) = _signed(seed, lt, ot, 0, m);
        uint256 i = bound(where, 0, sig.length - 1);
        sig[i] = bytes1(uint8(sig[i]) ^ uint8(1 << (bit % 8)));
        assertFalse(_agree(pub, sig, m));
    }

    function testFuzz_pub_bitflip_agree(uint256 seed, uint8 otRaw, uint256 where, uint8 bit) public view {
        uint32 ot = uint32(bound(otRaw, 6, 8));
        bytes32 m = keccak256(abi.encode(seed, "m"));
        (bytes memory pub, bytes memory sig) = _signed(seed, 10, ot, 0, m);
        uint256 i = bound(where, 0, pub.length - 1);
        pub[i] = bytes1(uint8(pub[i]) ^ uint8(1 << (bit % 8)));
        assertFalse(_agree(pub, sig, m));
    }

    function testFuzz_wrong_message_agree(uint256 seed, uint8 otRaw, bytes32 other) public view {
        uint32 ot = uint32(bound(otRaw, 6, 8));
        bytes32 m = keccak256(abi.encode(seed, "m"));
        vm.assume(other != m);
        (bytes memory pub, bytes memory sig) = _signed(seed, 10, ot, 0, m);
        assertFalse(_agree(pub, sig, other));
    }

    function testFuzz_length_agree(uint256 seed, uint8 otRaw, uint256 cut, bytes memory extra) public view {
        uint32 ot = uint32(bound(otRaw, 6, 8));
        bytes32 m = keccak256(abi.encode(seed, "m"));
        (bytes memory pub, bytes memory sig) = _signed(seed, 10, ot, 0, m);
        uint256 n = bound(cut, 0, sig.length);
        bytes memory shortSig = new bytes(n);
        for (uint256 i; i < n; ++i) {
            shortSig[i] = sig[i];
        }
        _agree(pub, shortSig, m);
        _agree(pub, bytes.concat(sig, extra), m);
    }

    function testFuzz_arbitrary_agree(bytes20 a, bytes32 b, bytes32 m, bytes memory sig) public view {
        _agree(abi.encodePacked(a, b), sig, m);
    }

    /// Arbitrary bytes under a well-formed header (N24 and N32 codes around the edges).
    function testFuzz_arbitrary_wellformed_pub_agree(
        uint8 ltRaw,
        uint8 otRaw,
        bytes32 root,
        bytes32 m,
        bytes memory sig
    ) public view {
        uint32 lt = uint32(bound(ltRaw, 4, 15));
        uint32 ot = uint32(bound(otRaw, 0, 9));
        bytes memory pub = abi.encodePacked(uint32(1), lt, ot, bytes16(root), bytes24(root));
        _agree(pub, sig, m);
    }
}
