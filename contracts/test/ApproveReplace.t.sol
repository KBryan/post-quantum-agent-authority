// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

/// approveTyped on a digest that already has a valid approval (spec 6.3): allowed through the
/// approval's own grant or a grant above it (the master is above every grant), refused with
/// AlreadyApproved for anyone else. A refused request reverts and consumes nothing.
///
/// Grants: gA (master -> agent), c (gA -> sub), gB (master -> agent2, a sibling of gA).
contract ApproveReplaceTest is PQAABase {
    using LmsTestSigner for LmsTestSigner.Key;

    bytes4 constant MAGIC = 0x1626ba7e;
    bytes4 constant NO = 0xffffffff;
    bytes32 constant DOM = keccak256("counterparty-domain");
    bytes32 constant TH = keccak256("Msg(uint256 x)");

    LmsTestSigner.Key agent;
    LmsTestSigner.Key sub;
    LmsTestSigner.Key agent2;
    bytes32[] itemsA; // [approve, delegate]; agent leaf 0 creates c
    bytes32[] itemsC; // [approve]
    uint256 gA;
    uint256 c;
    uint256 gB;
    uint256 masterLeaf = 10;

    function setUp() public {
        master = _key("master");
        agent = _key("agent");
        sub = _key("sub");
        agent2 = _key("agent2");
        account = new PQAuthorityAccount(_keyId(master));

        itemsA.push(_approveItem(DOM, TH));
        itemsA.push(_delegateItem());
        itemsC.push(_approveItem(DOM, TH));
        gA = _grant(master, _grantReq(0, 0, _keyId(agent), _scope(itemsA), 0, 0, 10), _noProofs());
        c = _grant(agent, _grantReq(gA, 0, _keyId(sub), _scope(itemsC), 0, 0, 10), _single(_proof(itemsA, 1)));
        gB = _grant(master, _grantReq(0, 1, _keyId(agent2), _scope(itemsC), 0, 0, 10), _noProofs());
    }

    // ───────── helpers ─────────

    function _req(uint256 gid, uint256 leaf, uint64 expiry)
        internal
        view
        returns (PQAuthorityAccount.ApproveRequest memory)
    {
        return PQAuthorityAccount.ApproveRequest({
            grantId: gid,
            nonce: leaf,
            domainSeparator: DOM,
            typeHash: TH,
            encodedData: abi.encode(uint256(42)),
            approvalExpiry: expiry,
            deadline: uint64(block.timestamp + 1 hours)
        });
    }

    function _proofsFor(uint256 gid) internal view returns (bytes32[][] memory) {
        if (gid == 0) return _noProofs();
        if (gid == c) return _pair(_proof(itemsC, 0), _proof(itemsA, 0));
        if (gid == gA) return _single(_proof(itemsA, 0));
        return _single(_proof(itemsC, 0)); // gB
    }

    function _keyFor(uint256 gid) internal view returns (LmsTestSigner.Key memory) {
        if (gid == 0) return master;
        if (gid == gA) return agent;
        if (gid == c) return sub;
        return agent2;
    }

    function _approve(uint256 gid, uint256 leaf, uint64 expiry) internal returns (bytes32) {
        PQAuthorityAccount.ApproveRequest memory r = _req(gid, leaf, expiry);
        return account.approveTyped(r, _auth(_keyFor(gid), leaf, _approveHash(r), _proofsFor(gid)));
    }

    function _approveRefused(uint256 gid, uint256 leaf, uint64 expiry) internal {
        PQAuthorityAccount.ApproveRequest memory r = _req(gid, leaf, expiry);
        PQAuthorityAccount.Auth memory a = _auth(_keyFor(gid), leaf, _approveHash(r), _proofsFor(gid));
        vm.expectRevert(PQAuthorityAccount.AlreadyApproved.selector);
        account.approveTyped(r, a);
        assertFalse(account.isNonceUsed(_keyId(_keyFor(gid)), leaf), "refused request consumed a leaf");
    }

    function _revoke(uint256 target) internal {
        uint256 q = masterLeaf++;
        uint64 dl = uint64(block.timestamp + 1 hours);
        account.revoke(0, q, target, dl, _auth(master, q, _revokeHash(0, q, target, dl), _noProofs()));
    }

    function _in(uint256 secs) internal view returns (uint64) {
        return uint64(block.timestamp + secs);
    }

    // ───────── replace through the same grant ─────────

    function test_owner_extends_own_approval() public {
        bytes32 d = _approve(gA, 1, _in(1 hours));
        _approve(gA, 2, _in(3 hours));
        assertTrue(account.isNonceUsed(_keyId(agent), 1), "replacement consumes its leaf");
        assertEq(account.getApproval(d).expiry, _in(3 hours));
        vm.warp(block.timestamp + 2 hours);
        assertEq(account.isValidSignature(d, ""), MAGIC, "valid past the first expiry");
    }

    function test_owner_shortens_own_approval() public {
        bytes32 d = _approve(gA, 1, _in(3 hours));
        _approve(gA, 2, _in(10 minutes));
        vm.warp(block.timestamp + 20 minutes);
        assertEq(account.isValidSignature(d, ""), NO, "shortened approval has expired");
    }

    // ───────── replace through a grant above ─────────

    function test_parent_replaces_child_approval_and_takes_it_over() public {
        bytes32 d = _approve(c, 0, _in(1 hours));
        _approve(gA, 1, _in(2 hours));
        assertEq(account.getApproval(d).grantId, gA);
        _revoke(c);
        assertEq(account.isValidSignature(d, ""), MAGIC, "no longer depends on the child");
        _revoke(gA);
        assertEq(account.isValidSignature(d, ""), NO, "depends on the parent");
    }

    function test_master_replaces_delegate_approval() public {
        bytes32 d = _approve(gA, 1, _in(1 hours));
        _approve(0, masterLeaf++, _in(2 hours));
        assertEq(account.getApproval(d).grantId, 0);
        _revoke(gA);
        assertEq(account.isValidSignature(d, ""), MAGIC, "master approval survives revoking gA");
    }

    // ───────── refused: not at or above the approval's grant ─────────

    function test_sibling_cannot_replace() public {
        bytes32 d = _approve(gA, 1, _in(3 hours));
        _approveRefused(gB, 0, _in(10 minutes));
        assertEq(account.getApproval(d).grantId, gA);
        assertEq(account.getApproval(d).expiry, _in(3 hours));
    }

    function test_child_cannot_replace_parent_approval() public {
        bytes32 d = _approve(gA, 1, _in(3 hours));
        _approveRefused(c, 0, _in(10 minutes));
        assertEq(account.getApproval(d).grantId, gA);
    }

    function test_delegate_cannot_replace_master_approval() public {
        bytes32 d = _approve(0, masterLeaf++, _in(3 hours));
        _approveRefused(gA, 1, _in(10 minutes));
        _approveRefused(c, 0, _in(10 minutes));
        assertEq(account.getApproval(d).grantId, 0);
    }

    // ───────── unchanged: an approval that is no longer valid can be replaced by anyone in scope ─────────

    function test_revoked_approval_replaceable_by_sibling() public {
        bytes32 d = _approve(gA, 1, _in(3 hours));
        _revoke(gA);
        assertEq(account.isValidSignature(d, ""), NO);
        _approve(gB, 0, _in(1 hours));
        assertEq(account.getApproval(d).grantId, gB);
        assertEq(account.isValidSignature(d, ""), MAGIC);
    }

    function test_expired_approval_replaceable_by_sibling() public {
        bytes32 d = _approve(gA, 1, _in(1 hours));
        vm.warp(block.timestamp + 2 hours);
        assertEq(account.isValidSignature(d, ""), NO);
        _approve(gB, 0, _in(1 hours));
        assertEq(account.getApproval(d).grantId, gB);
        assertEq(account.isValidSignature(d, ""), MAGIC);
    }
}
