// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsHarness} from "./utils/LmsHarness.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

/// Differential tests: src/LmsVerifier.sol (assembly) against LmsVerifierReference (the
/// pre-assembly Solidity verifier). Both must return the same (ok, index) on every input.
///
/// Valid signatures come from LmsTestSigner, whose digit and checksum code is independent of both
/// verifiers. A valid signature over a random message only verifies if every one of the p digits
/// and the checksum are extracted correctly, so random messages across all 20 parameter sets
/// exercise the new digit, checksum, chain and Merkle code paths.
contract LmsDifferentialTest is Test {
    LmsHarness internal h;

    function setUp() public {
        h = new LmsHarness();
    }

    function _signed(uint256 seed, uint32 lt, uint32 ot, uint256 q, bytes memory message)
        internal
        view
        returns (bytes memory pub, bytes memory sig)
    {
        (LmsTestSigner.Key memory k, bytes32[] memory path) =
            LmsTestSigner.syntheticKey(keccak256(abi.encode(seed)), bytes16(keccak256(abi.encode(seed, "id"))), lt, ot, q);
        pub = LmsTestSigner.publicKey(k);
        sig = abi.encodePacked(uint32(0), LmsTestSigner.signLms(k, q, message, LmsTestSigner.randomiser(k, q), path));
    }

    function _agree(bytes memory pub, bytes memory sig, bytes memory message) internal view returns (bool ok) {
        uint256 idx;
        (ok, idx) = h.verifyHss(pub, sig, message);
        (bool okRef, uint256 idxRef) = h.referenceVerifyHss(pub, sig, message);
        assertEq(ok, okRef, "ok differs");
        assertEq(idx, idxRef, "index differs");
    }

    /// Valid signatures verify under both, with the same leaf index, for every parameter set.
    function testFuzz_valid_agree(uint256 seed, uint8 ltRaw, uint8 otRaw, uint32 qRaw, bytes memory message)
        public
        view
    {
        uint32 lt = uint32(bound(ltRaw, 5, 9));
        uint32 ot = uint32(bound(otRaw, 1, 4));
        uint256 q = bound(qRaw, 0, (uint256(1) << (5 * (lt - 4))) - 1);
        (bytes memory pub, bytes memory sig) = _signed(seed, lt, ot, q, message);
        assertTrue(_agree(pub, sig, message), "valid signature rejected");
    }

    /// Any single-bit flip in the signature: both verifiers give the same answer.
    function testFuzz_sig_bitflip_agree(uint256 seed, uint8 ltRaw, uint8 otRaw, uint256 where, uint8 bit)
        public
        view
    {
        uint32 lt = uint32(bound(ltRaw, 5, 9));
        uint32 ot = uint32(bound(otRaw, 1, 4));
        bytes memory message = abi.encodePacked(keccak256(abi.encode(seed, "m")));
        (bytes memory pub, bytes memory sig) = _signed(seed, lt, ot, 0, message);
        uint256 i = bound(where, 0, sig.length - 1);
        sig[i] = bytes1(uint8(sig[i]) ^ uint8(1 << (bit % 8)));
        _agree(pub, sig, message);
    }

    /// Any single-bit flip in the public key: both verifiers give the same answer.
    function testFuzz_pub_bitflip_agree(uint256 seed, uint8 otRaw, uint256 where, uint8 bit) public view {
        uint32 ot = uint32(bound(otRaw, 1, 4));
        bytes memory message = abi.encodePacked(keccak256(abi.encode(seed, "m")));
        (bytes memory pub, bytes memory sig) = _signed(seed, 5, ot, 0, message);
        uint256 i = bound(where, 0, pub.length - 1);
        pub[i] = bytes1(uint8(pub[i]) ^ uint8(1 << (bit % 8)));
        _agree(pub, sig, message);
    }

    /// A different message under a valid signature: both reject.
    function testFuzz_wrong_message_agree(uint256 seed, uint8 otRaw, bytes memory other) public view {
        uint32 ot = uint32(bound(otRaw, 1, 4));
        bytes memory message = abi.encodePacked(keccak256(abi.encode(seed, "m")));
        vm.assume(keccak256(other) != keccak256(message));
        (bytes memory pub, bytes memory sig) = _signed(seed, 5, ot, 0, message);
        assertFalse(_agree(pub, sig, other));
    }

    /// Truncated or extended signatures: both give the same answer.
    function testFuzz_length_agree(uint256 seed, uint8 otRaw, uint256 cut, bytes memory extra) public view {
        uint32 ot = uint32(bound(otRaw, 1, 4));
        bytes memory message = abi.encodePacked(keccak256(abi.encode(seed, "m")));
        (bytes memory pub, bytes memory sig) = _signed(seed, 5, ot, 0, message);
        uint256 n = bound(cut, 0, sig.length);
        bytes memory shortSig = new bytes(n);
        for (uint256 i; i < n; ++i) {
            shortSig[i] = sig[i];
        }
        _agree(pub, shortSig, message);
        _agree(pub, bytes.concat(sig, extra), message);
    }

    /// Arbitrary bytes: both give the same answer (almost always a rejection).
    function testFuzz_arbitrary_agree(bytes memory pub, bytes memory sig, bytes memory message) public view {
        _agree(pub, sig, message);
    }
}
