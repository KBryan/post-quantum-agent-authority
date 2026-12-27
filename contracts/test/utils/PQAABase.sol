// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PQAuthorityAccount} from "../../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./LmsTestSigner.sol";
import {MerkleHelper} from "./MerkleHelper.sol";

/// Shared fixtures: real LMS keys (H5/W4, 32 leaves) produced by the test-only signer.
abstract contract PQAABase is Test {
    using LmsTestSigner for LmsTestSigner.Key;

    uint32 constant LMS_H5 = 5;
    uint32 constant OTS_W4 = 3;

    PQAuthorityAccount account;
    LmsTestSigner.Key master;

    // ── keys ──
    function _key(string memory label) internal view returns (LmsTestSigner.Key memory) {
        return LmsTestSigner.keygen(keccak256(bytes(label)), bytes16(keccak256(abi.encode(label, "I"))), LMS_H5, OTS_W4);
    }

    function _keyId(LmsTestSigner.Key memory k) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(uint8(1), k.publicKey()));
    }

    function _auth(LmsTestSigner.Key memory k, uint256 q, bytes32 structHash, bytes32[][] memory proofs)
        internal
        view
        returns (PQAuthorityAccount.Auth memory a)
    {
        a.publicKey = k.publicKey();
        a.signature = k.signDigest(q, _digest(structHash));
        a.proofs = proofs;
    }

    /// EIP-712 digest computed without calling the account (independent check of its domain).
    function _digest(bytes32 structHash) internal view returns (bytes32) {
        bytes32 dom = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("PQAA"),
                keccak256("1"),
                block.chainid,
                address(account)
            )
        );
        return keccak256(abi.encodePacked(hex"1901", dom, structHash));
    }

    function _noProofs() internal pure returns (bytes32[][] memory) {
        return new bytes32[][](0);
    }

    // ── struct hashes, written independently of the contract so typehash mistakes surface ──
    function _execHash(PQAuthorityAccount.ExecuteRequest memory r) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(
                    "Execute(uint256 grantId,uint256 nonce,address target,uint256 value,bytes data,uint256 callGas,uint64 deadline)"
                ),
                r.grantId,
                r.nonce,
                r.target,
                r.value,
                keccak256(r.data),
                r.callGas,
                r.deadline
            )
        );
    }

    function _approveHash(PQAuthorityAccount.ApproveRequest memory r) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(
                    "ApproveTyped(uint256 grantId,uint256 nonce,bytes32 domainSeparator,bytes32 typeHash,bytes encodedData,uint64 approvalExpiry,uint64 deadline)"
                ),
                r.grantId,
                r.nonce,
                r.domainSeparator,
                r.typeHash,
                keccak256(r.encodedData),
                r.approvalExpiry,
                r.deadline
            )
        );
    }

    function _grantHash(PQAuthorityAccount.GrantRequest memory r) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256(
                    "Grant(uint256 grantId,uint256 nonce,bytes32 delegateKeyId,bytes32 scopeRoot,uint256 maxValuePerCall,uint256 valueBudget,uint32 maxUses,uint64 validAfter,uint64 validUntil,uint64 deadline)"
                ),
                r.grantId,
                r.nonce,
                r.delegateKeyId,
                r.scopeRoot,
                r.maxValuePerCall,
                r.valueBudget,
                r.maxUses,
                r.validAfter,
                r.validUntil,
                r.deadline
            )
        );
    }

    function _revokeHash(uint256 grantId, uint256 nonce, uint256 target, uint64 deadline)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                keccak256("Revoke(uint256 grantId,uint256 nonce,uint256 targetGrantId,uint64 deadline)"),
                grantId,
                nonce,
                target,
                deadline
            )
        );
    }

    function _rotateHash(uint256 nonce, bytes32 newKeyId, uint64 deadline) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("Rotate(uint256 grantId,uint256 nonce,bytes32 newKeyId,uint64 deadline)"),
                uint256(0),
                nonce,
                newKeyId,
                deadline
            )
        );
    }

    // ── scope items (spec section 5) ──
    function _callItem(address target, bytes4 selector) internal pure returns (bytes32) {
        return _leaf(abi.encode(keccak256("pqaa.scope.call"), target, selector));
    }

    function _transferItem(address target) internal pure returns (bytes32) {
        return _leaf(abi.encode(keccak256("pqaa.scope.transfer"), target));
    }

    function _approveItem(bytes32 domainSep, bytes32 typeHash) internal pure returns (bytes32) {
        return _leaf(abi.encode(keccak256("pqaa.scope.approve"), domainSep, typeHash));
    }

    function _delegateItem() internal pure returns (bytes32) {
        return _leaf(abi.encode(keccak256("pqaa.scope.delegate")));
    }

    function _leaf(bytes memory item) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(item)));
    }

    function _scope(bytes32[] memory items) internal pure returns (bytes32 root_) {
        return MerkleHelper.root(items);
    }

    function _proof(bytes32[] memory items, uint256 i) internal pure returns (bytes32[] memory) {
        return MerkleHelper.proof(items, i);
    }

    // ── high-level helpers ──
    function _exec(
        LmsTestSigner.Key memory k,
        uint256 grantId,
        uint256 nonce,
        address target,
        uint256 value,
        bytes memory data,
        bytes32[][] memory proofs
    ) internal returns (bool ok) {
        PQAuthorityAccount.ExecuteRequest memory r = PQAuthorityAccount.ExecuteRequest({
            grantId: grantId,
            nonce: nonce,
            target: target,
            value: value,
            data: data,
            callGas: 500_000, // Amsterdam charges about 110,000 for each new storage slot
            deadline: uint64(block.timestamp + 1 hours)
        });
        (ok,) = account.execute(r, _auth(k, nonce, _execHash(r), proofs));
    }

    /// Builds the signed request first, then arms expectRevert, so only the account call is checked.
    function _execExpect(
        LmsTestSigner.Key memory k,
        uint256 grantId,
        uint256 nonce,
        address target,
        uint256 value,
        bytes memory data,
        bytes32[][] memory proofs,
        bytes4 err
    ) internal {
        PQAuthorityAccount.ExecuteRequest memory r = PQAuthorityAccount.ExecuteRequest({
            grantId: grantId,
            nonce: nonce,
            target: target,
            value: value,
            data: data,
            callGas: 200_000,
            deadline: uint64(block.timestamp + 1 hours)
        });
        PQAuthorityAccount.Auth memory a = _auth(k, nonce, _execHash(r), proofs);
        vm.expectRevert(err);
        account.execute(r, a);
    }

    function _grantExpect(
        LmsTestSigner.Key memory signer,
        PQAuthorityAccount.GrantRequest memory r,
        bytes32[][] memory proofs,
        bytes4 err
    ) internal {
        PQAuthorityAccount.Auth memory a = _auth(signer, r.nonce, _grantHash(r), proofs);
        vm.expectRevert(err);
        account.grant(r, a);
    }

    function _grantReq(
        uint256 parent,
        uint256 nonce,
        bytes32 keyId,
        bytes32 scopeRoot,
        uint256 perCall,
        uint256 budget,
        uint32 uses
    ) internal view returns (PQAuthorityAccount.GrantRequest memory) {
        return PQAuthorityAccount.GrantRequest({
            grantId: parent,
            nonce: nonce,
            delegateKeyId: keyId,
            scopeRoot: scopeRoot,
            maxValuePerCall: perCall,
            valueBudget: budget,
            maxUses: uses,
            validAfter: uint64(block.timestamp),
            validUntil: uint64(block.timestamp + 1 days),
            deadline: uint64(block.timestamp + 1 hours)
        });
    }

    function _grant(
        LmsTestSigner.Key memory signer,
        PQAuthorityAccount.GrantRequest memory r,
        bytes32[][] memory proofs
    ) internal returns (uint256) {
        return account.grant(r, _auth(signer, r.nonce, _grantHash(r), proofs));
    }

    function _single(bytes32[] memory p) internal pure returns (bytes32[][] memory out) {
        out = new bytes32[][](1);
        out[0] = p;
    }

    function _pair(bytes32[] memory a, bytes32[] memory b) internal pure returns (bytes32[][] memory out) {
        out = new bytes32[][](2);
        out[0] = a;
        out[1] = b;
    }
}
