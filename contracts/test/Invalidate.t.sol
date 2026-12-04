// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

contract Till {
    function pay() external payable {}
}

/// invalidate (spec 6.3): a key, signing with a fresh leaf, marks other leaves of its own as used,
/// so that an operation already signed with one of them but not yet included can never land.
///
/// Grant: g (master -> agent), scope [call till.pay].
contract InvalidateTest is PQAABase {
    using LmsTestSigner for LmsTestSigner.Key;

    event LeafInvalidated(bytes32 indexed keyId, uint256 indexed nonce);

    LmsTestSigner.Key agent;
    Till till;
    bytes32[] items;
    uint256 g;

    function setUp() public {
        master = _key("master");
        agent = _key("agent");
        account = new PQAuthorityAccount(_keyId(master));
        vm.deal(address(account), 10 ether);
        till = new Till();
        items.push(_callItem(address(till), Till.pay.selector));
        g = _grant(master, _grantReq(0, 20, _keyId(agent), _scope(items), 1 ether, 5 ether, 10), _noProofs());
    }

    // ───────── helpers ─────────

    /// Written independently of the contract so that a typehash mistake surfaces.
    function _invalidateHash(uint256 gid, uint256 nonce, uint256[] memory targets, uint64 dl)
        internal
        pure
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                keccak256("Invalidate(uint256 grantId,uint256 nonce,uint256[] targetNonces,uint64 deadline)"),
                gid,
                nonce,
                keccak256(abi.encodePacked(targets)),
                dl
            )
        );
    }

    function _invalidate(LmsTestSigner.Key memory k, uint256 gid, uint256 leaf, uint256[] memory targets) internal {
        uint64 dl = uint64(block.timestamp + 1 hours);
        account.invalidate(gid, leaf, targets, dl, _auth(k, leaf, _invalidateHash(gid, leaf, targets, dl), _noProofs()));
    }

    function _one(uint256 n) internal pure returns (uint256[] memory a) {
        a = new uint256[](1);
        a[0] = n;
    }

    /// A signed payment to the till that has not been submitted yet.
    function _pending(LmsTestSigner.Key memory k, uint256 gid, uint256 leaf)
        internal
        view
        returns (PQAuthorityAccount.ExecuteRequest memory r, PQAuthorityAccount.Auth memory a)
    {
        r = PQAuthorityAccount.ExecuteRequest({
            grantId: gid,
            nonce: leaf,
            target: address(till),
            value: 1 ether,
            data: abi.encodeCall(Till.pay, ()),
            callGas: 50_000,
            deadline: uint64(block.timestamp + 1 days)
        });
        a = _auth(k, leaf, _execHash(r), gid == 0 ? _noProofs() : _single(_proof(items, 0)));
    }

    // ───────── cancelling ─────────

    function test_master_cancels_pending_execute() public {
        (PQAuthorityAccount.ExecuteRequest memory r, PQAuthorityAccount.Auth memory a) = _pending(master, 0, 3);
        vm.expectEmit(address(account));
        emit LeafInvalidated(_keyId(master), 3);
        _invalidate(master, 0, 4, _one(3));
        assertTrue(account.isNonceUsed(_keyId(master), 3));
        assertTrue(account.isNonceUsed(_keyId(master), 4));
        vm.expectRevert(PQAuthorityAccount.NonceUsed.selector);
        account.execute(r, a);
        assertEq(address(till).balance, 0);
    }

    function test_delegate_cancels_own_pending_execute_and_consumes_no_use() public {
        (PQAuthorityAccount.ExecuteRequest memory r, PQAuthorityAccount.Auth memory a) = _pending(agent, g, 0);
        _invalidate(agent, g, 1, _one(0));
        assertEq(account.getGrant(g).usesLeft, 10);
        vm.expectRevert(PQAuthorityAccount.NonceUsed.selector);
        account.execute(r, a);
        assertEq(address(till).balance, 0);
    }

    function test_several_leaves_in_one_call() public {
        uint256[] memory t = new uint256[](3);
        (t[0], t[1], t[2]) = (5, 300, 7);
        _invalidate(master, 0, 0, t);
        for (uint256 i; i < 3; ++i) {
            assertTrue(account.isNonceUsed(_keyId(master), t[i]));
        }
        assertFalse(account.isNonceUsed(_keyId(master), 6));
    }

    /// The authoriser need not be live: a revoked grant's key can still burn its own leaves.
    function test_revoked_grant_key_can_still_invalidate() public {
        (PQAuthorityAccount.ExecuteRequest memory r, PQAuthorityAccount.Auth memory a) = _pending(agent, g, 0);
        uint64 dl = uint64(block.timestamp + 1 hours);
        account.revoke(0, 30, g, dl, _auth(master, 30, _revokeHash(0, 30, g, dl), _noProofs()));
        _invalidate(agent, g, 1, _one(0));
        vm.expectRevert(PQAuthorityAccount.NonceUsed.selector);
        account.execute(r, a);
    }

    // ───────── limits ─────────

    /// A key invalidates only its own leaves: the master burning its leaf 0 leaves the agent's leaf 0
    /// untouched, and the agent's pending operation still lands (liveness P9 is unaffected).
    function test_only_the_signing_keys_leaves_are_burnt() public {
        (PQAuthorityAccount.ExecuteRequest memory r, PQAuthorityAccount.Auth memory a) = _pending(agent, g, 0);
        _invalidate(master, 0, 1, _one(0));
        assertTrue(account.isNonceUsed(_keyId(master), 0));
        assertFalse(account.isNonceUsed(_keyId(agent), 0));
        (bool ok,) = account.execute(r, a);
        assertTrue(ok);
        assertEq(address(till).balance, 1 ether);
    }

    function test_signing_with_another_key_is_refused() public {
        uint64 dl = uint64(block.timestamp + 1 hours);
        uint256[] memory t = _one(0);
        PQAuthorityAccount.Auth memory a = _auth(agent, 1, _invalidateHash(0, 1, t, dl), _noProofs());
        vm.expectRevert(PQAuthorityAccount.WrongKey.selector);
        account.invalidate(0, 1, t, dl, a);
    }

    /// The cancel lost the race: the operation landed first. The invalidation still lands, and only
    /// the leaves it newly burnt are reported.
    function test_already_used_leaf_is_skipped() public {
        (PQAuthorityAccount.ExecuteRequest memory r, PQAuthorityAccount.Auth memory a) = _pending(master, 0, 0);
        account.execute(r, a);
        uint256[] memory t = new uint256[](2);
        (t[0], t[1]) = (0, 5);
        vm.recordLogs();
        _invalidate(master, 0, 1, t);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 sig = keccak256("LeafInvalidated(bytes32,uint256)");
        uint256 burnt;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].topics[0] == sig) {
                assertEq(uint256(logs[i].topics[2]), 5);
                ++burnt;
            }
        }
        assertEq(burnt, 1);
    }

    function test_empty_list_is_refused_and_consumes_nothing() public {
        uint64 dl = uint64(block.timestamp + 1 hours);
        uint256[] memory t = new uint256[](0);
        PQAuthorityAccount.Auth memory a = _auth(master, 0, _invalidateHash(0, 0, t, dl), _noProofs());
        vm.expectRevert(PQAuthorityAccount.InvalidParameters.selector);
        account.invalidate(0, 0, t, dl, a);
        assertFalse(account.isNonceUsed(_keyId(master), 0));
    }

    /// A relayer cannot change which leaves are burnt.
    function test_target_list_is_signed() public {
        uint64 dl = uint64(block.timestamp + 1 hours);
        PQAuthorityAccount.Auth memory a = _auth(master, 0, _invalidateHash(0, 0, _one(3), dl), _noProofs());
        vm.expectRevert(PQAuthorityAccount.BadSignature.selector);
        account.invalidate(0, 0, _one(9), dl, a);
    }

    function test_replay_is_refused() public {
        uint64 dl = uint64(block.timestamp + 1 hours);
        uint256[] memory t = _one(3);
        PQAuthorityAccount.Auth memory a = _auth(master, 0, _invalidateHash(0, 0, t, dl), _noProofs());
        account.invalidate(0, 0, t, dl, a);
        vm.expectRevert(PQAuthorityAccount.NonceUsed.selector);
        account.invalidate(0, 0, t, dl, a);
    }

    function test_expired_is_refused() public {
        uint64 dl = uint64(block.timestamp + 1 hours);
        uint256[] memory t = _one(3);
        PQAuthorityAccount.Auth memory a = _auth(master, 0, _invalidateHash(0, 0, t, dl), _noProofs());
        vm.warp(dl + 1);
        vm.expectRevert(PQAuthorityAccount.Expired.selector);
        account.invalidate(0, 0, t, dl, a);
    }
}
