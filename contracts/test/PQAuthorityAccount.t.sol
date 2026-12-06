// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

contract Sink {
    uint256 public calls;

    function ping(uint256) external payable {
        calls++;
    }

    function fail() external pure {
        revert("nope");
    }

    function burn() external pure {
        while (true) {}
    }
}

/// Stands in for any contract whose fallback acts on calldata (a proxy, a router, a wallet).
contract FallbackActor {
    bytes public lastData;

    receive() external payable {}

    fallback() external payable {
        lastData = msg.data;
    }
}

/// Unit tests for spec sections 6.1–6.4. Property IDs (P1–P9) refer to spec section 8.
contract PQAuthorityAccountTest is PQAABase {
    using LmsTestSigner for LmsTestSigner.Key;

    LmsTestSigner.Key agent;
    LmsTestSigner.Key sub;
    Sink sink;
    address payable bob = payable(address(0xB0B));

    function setUp() public {
        master = _key("master");
        agent = _key("agent");
        sub = _key("sub");
        account = new PQAuthorityAccount(_keyId(master));
        sink = new Sink();
        vm.deal(address(account), 100 ether);
    }

    // ───────── master path ─────────

    function test_master_execute_transfers_value() public {
        assertTrue(_exec(master, 0, 0, bob, 1 ether, "", _noProofs()));
        assertEq(bob.balance, 1 ether);
        assertTrue(account.isNonceUsed(_keyId(master), 0));
    }

    /// P2/P3: the same signed operation cannot be accepted twice.
    function test_replay_rejected() public {
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 3, bob, 1 ether, "");
        PQAuthorityAccount.Auth memory a = _auth(master, 3, _execHash(r), _noProofs());
        account.execute(r, a);
        vm.expectRevert(PQAuthorityAccount.NonceUsed.selector);
        account.execute(r, a);
    }

    /// nonce must equal the LMS leaf index q (spec 6.1 step 4).
    function test_nonce_must_equal_leaf() public {
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 4, bob, 1, "");
        PQAuthorityAccount.Auth memory a = _auth(master, 5, _execHash(r), _noProofs()); // signed at leaf 5
        vm.expectRevert(PQAuthorityAccount.BadSignature.selector);
        account.execute(r, a);
    }

    /// P2: even if the signer leaks two signatures from one leaf (key reuse), the account accepts at most one.
    function test_leaked_leaf_accepts_at_most_one() public {
        PQAuthorityAccount.ExecuteRequest memory r1 = _req(0, 7, bob, 1 ether, "");
        PQAuthorityAccount.ExecuteRequest memory r2 = _req(0, 7, bob, 2 ether, "");
        PQAuthorityAccount.Auth memory a1 = _auth(master, 7, _execHash(r1), _noProofs());
        PQAuthorityAccount.Auth memory a2 = _auth(master, 7, _execHash(r2), _noProofs());
        account.execute(r2, a2);
        vm.expectRevert(PQAuthorityAccount.NonceUsed.selector);
        account.execute(r1, a1);
        assertEq(bob.balance, 2 ether);
    }

    function test_deadline_enforced() public {
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 0, bob, 1, "");
        PQAuthorityAccount.Auth memory a = _auth(master, 0, _execHash(r), _noProofs());
        vm.warp(r.deadline + 1);
        vm.expectRevert(PQAuthorityAccount.Expired.selector);
        account.execute(r, a);
    }

    function test_wrong_key_rejected() public {
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 0, bob, 1, "");
        PQAuthorityAccount.Auth memory a = _auth(agent, 0, _execHash(r), _noProofs());
        vm.expectRevert(PQAuthorityAccount.WrongKey.selector);
        account.execute(r, a);
    }

    /// P3: a signature for one account is useless on another account with the same key (domain binding).
    function test_cross_account_replay_rejected() public {
        PQAuthorityAccount other = new PQAuthorityAccount(_keyId(master));
        vm.deal(address(other), 10 ether);
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 9, bob, 1 ether, "");
        PQAuthorityAccount.Auth memory a = _auth(master, 9, _execHash(r), _noProofs()); // domain = account
        vm.expectRevert(PQAuthorityAccount.BadSignature.selector);
        other.execute(r, a);
    }

    /// P3: cross-chain replay fails because chainId is in the EIP-712 domain.
    function test_cross_chain_replay_rejected() public {
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 10, bob, 1 ether, "");
        PQAuthorityAccount.Auth memory a = _auth(master, 10, _execHash(r), _noProofs());
        vm.chainId(block.chainid + 1);
        vm.expectRevert(PQAuthorityAccount.BadSignature.selector);
        account.execute(r, a);
    }

    /// P8: inner-call failure consumes the leaf (no retry with the same authority) but moves no value.
    function test_inner_failure_consumes_leaf_not_value() public {
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 11, address(sink), 0, abi.encodeCall(Sink.fail, ()));
        (bool ok,) = account.execute(r, _auth(master, 11, _execHash(r), _noProofs()));
        assertFalse(ok);
        assertTrue(account.isNonceUsed(_keyId(master), 11));
    }

    /// Compromised relayer: under-funding the inner call must revert the whole tx (nothing consumed).
    function test_relayer_cannot_burn_leaf_with_low_gas() public {
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 12, address(sink), 0, abi.encodeCall(Sink.ping, (1)));
        r.callGas = 1_000_000;
        PQAuthorityAccount.Auth memory a = _auth(master, 12, _execHash(r), _noProofs());
        (bool ok,) = address(account).call{gas: 900_000}(abi.encodeCall(PQAuthorityAccount.execute, (r, a)));
        assertFalse(ok);
        assertFalse(account.isNonceUsed(_keyId(master), 12));
        (ok,) = account.execute(r, a); // a well-funded submission still works
        assertTrue(ok);
    }

    // ───────── grants (bounded authority) ─────────

    function _agentGrant(uint256 perCall, uint256 budget, uint32 uses)
        internal
        returns (uint256 id, bytes32[] memory items)
    {
        items = new bytes32[](3);
        items[0] = _callItem(address(sink), Sink.ping.selector);
        items[1] = _transferItem(bob);
        items[2] = _delegateItem();
        id = _grant(master, _grantReq(0, 20, _keyId(agent), _scope(items), perCall, budget, uses), _noProofs());
    }

    function test_grant_in_scope_executes() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 10);
        assertTrue(
            _exec(agent, g, 0, address(sink), 0.5 ether, abi.encodeCall(Sink.ping, (1)), _single(_proof(items, 0)))
        );
        assertEq(sink.calls(), 1);
        PQAuthorityAccount.Grant memory gr = account.getGrant(g);
        assertEq(gr.valueBudget, 4.5 ether);
        assertEq(gr.usesLeft, 9);
    }

    function test_grant_out_of_scope_rejected() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 10);
        // proof for `ping` does not authorise `fail`
        _execExpect(
            agent,
            g,
            0,
            address(sink),
            0,
            abi.encodeCall(Sink.fail, ()),
            _single(_proof(items, 0)),
            PQAuthorityAccount.OutOfScope.selector
        );
    }

    /// P4: per-call and cumulative value limits.
    function test_value_bounds() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 1.5 ether, 10);
        _execExpect(
            agent, g, 0, bob, 1.1 ether, "", _single(_proof(items, 1)), PQAuthorityAccount.ValueExceeded.selector
        );
        assertTrue(_exec(agent, g, 1, bob, 1 ether, "", _single(_proof(items, 1))));
        _execExpect(
            agent, g, 2, bob, 0.6 ether, "", _single(_proof(items, 1)), PQAuthorityAccount.ValueExceeded.selector
        );
        assertTrue(_exec(agent, g, 3, bob, 0.5 ether, "", _single(_proof(items, 1))));
        assertEq(bob.balance, 1.5 ether);
    }

    /// P4: use limits.
    function test_use_bounds() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 2);
        assertTrue(_exec(agent, g, 0, bob, 1, "", _single(_proof(items, 1))));
        assertTrue(_exec(agent, g, 1, bob, 1, "", _single(_proof(items, 1))));
        _execExpect(agent, g, 2, bob, 1, "", _single(_proof(items, 1)), PQAuthorityAccount.UsesExhausted.selector);
    }

    function test_validity_window() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 10);
        vm.warp(block.timestamp + 1 days + 1);
        _execExpect(agent, g, 0, bob, 1, "", _single(_proof(items, 1)), PQAuthorityAccount.OutsideWindow.selector);
    }

    /// Failed inner call refunds value budget but still consumes a use.
    function test_failed_call_refunds_budget() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 10);
        // `ping` is payable; make it fail by sending more than the account holds.
        vm.deal(address(account), 0.1 ether);
        assertFalse(
            _exec(agent, g, 0, address(sink), 0.5 ether, abi.encodeCall(Sink.ping, (1)), _single(_proof(items, 0)))
        );
        PQAuthorityAccount.Grant memory gr = account.getGrant(g);
        assertEq(gr.valueBudget, 5 ether);
        assertEq(gr.usesLeft, 9);
    }

    // ───────── delegation chains ─────────

    function _subGrant(
        uint256 parent,
        bytes32[] memory parentItems,
        bytes32[] memory subItems,
        uint256 perCall,
        uint256 budget
    ) internal returns (uint256) {
        return _grant(
            agent,
            _grantReq(parent, 1, _keyId(sub), _scope(subItems), perCall, budget, 100),
            _single(_proof(parentItems, 2))
        );
    }

    /// P6: a child cannot act outside its parent's scope, even if its own scope says it may.
    function test_monotonic_scope() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 10);
        bytes32[] memory subItems = new bytes32[](2);
        subItems[0] = _transferItem(bob);
        subItems[1] = _callItem(address(sink), Sink.fail.selector); // parent never had this
        uint256 c = _subGrant(g, items, subItems, 100 ether, 100 ether);
        bytes32[][] memory proofs = _pair(_proof(subItems, 1), _proof(items, 0));
        _execExpect(
            sub, c, 0, address(sink), 0, abi.encodeCall(Sink.fail, ()), proofs, PQAuthorityAccount.OutOfScope.selector
        );
    }

    /// P4/P6: a child's spending counts against every ancestor; a generous child limit does not help.
    function test_monotonic_budget() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 1 ether, 10);
        bytes32[] memory subItems = new bytes32[](1);
        subItems[0] = _transferItem(bob);
        uint256 c = _subGrant(g, items, subItems, 100 ether, 100 ether);
        bytes32[][] memory proofs = _pair(_proof(subItems, 0), _proof(items, 1));
        assertTrue(_exec(sub, c, 0, bob, 0.6 ether, "", proofs));
        _execExpect(sub, c, 1, bob, 0.6 ether, "", proofs, PQAuthorityAccount.ValueExceeded.selector);
        assertEq(account.getGrant(g).valueBudget, 0.4 ether);
    }

    function test_subdelegation_requires_delegate_item() public {
        bytes32[] memory items = new bytes32[](1);
        items[0] = _transferItem(bob);
        uint256 g = _grant(master, _grantReq(0, 21, _keyId(agent), _scope(items), 1 ether, 1 ether, 10), _noProofs());
        _grantExpect(
            agent,
            _grantReq(g, 0, _keyId(sub), _scope(items), 1, 1, 1),
            _single(_proof(items, 0)),
            PQAuthorityAccount.OutOfScope.selector
        );
    }

    function test_depth_limit() public {
        bytes32[] memory items = new bytes32[](1);
        items[0] = _delegateItem();
        bytes32 root_ = _scope(items);
        uint256 parent = _grant(master, _grantReq(0, 22, _keyId(agent), root_, 0, 0, 100), _noProofs());
        bytes32[][] memory proofs = _single(_proof(items, 0));
        for (uint256 d = 2; d <= 4; ++d) {
            parent = _grant(agent, _grantReq(parent, d, _keyId(agent), root_, 0, 0, 100), proofs);
            proofs = _extend(proofs, _proof(items, 0));
        }
        _grantExpect(
            agent,
            _grantReq(parent, 10, _keyId(agent), root_, 0, 0, 100),
            proofs,
            PQAuthorityAccount.DepthExceeded.selector
        );
    }

    /// Spec section 5: permission to send value to a target does not cover calldata whose selector
    /// is 0x00000000, which would reach the target's fallback with arbitrary arguments.
    function test_transfer_item_does_not_cover_zero_selector_calldata() public {
        FallbackActor x = new FallbackActor();
        bytes32[] memory items = new bytes32[](2);
        items[0] = _transferItem(address(x));
        items[1] = _delegateItem();
        uint256 g = _grant(master, _grantReq(0, 23, _keyId(agent), _scope(items), 1 ether, 1 ether, 10), _noProofs());
        bytes memory payload = abi.encodePacked(bytes4(0), abi.encode(address(0xBAD), type(uint256).max));
        _execExpect(
            agent, g, 0, address(x), 0, payload, _single(_proof(items, 0)), PQAuthorityAccount.OutOfScope.selector
        );
        _execExpect(
            agent, g, 0, address(x), 0, hex"00000000", _single(_proof(items, 0)), PQAuthorityAccount.OutOfScope.selector
        );
        assertTrue(_exec(agent, g, 0, address(x), 0.1 ether, "", _single(_proof(items, 0))));
        assertEq(address(x).balance, 0.1 ether);
        assertEq(x.lastData().length, 0);
    }

    /// The converse: a call item for selector 0x00000000 covers that calldata, not a plain transfer.
    function test_zero_selector_call_item_does_not_cover_transfer() public {
        FallbackActor x = new FallbackActor();
        bytes32[] memory items = new bytes32[](2);
        items[0] = _callItem(address(x), bytes4(0));
        items[1] = _delegateItem();
        uint256 g = _grant(master, _grantReq(0, 24, _keyId(agent), _scope(items), 1 ether, 1 ether, 10), _noProofs());
        _execExpect(
            agent, g, 0, address(x), 0.1 ether, "", _single(_proof(items, 0)), PQAuthorityAccount.OutOfScope.selector
        );
        bytes memory payload = abi.encodePacked(bytes4(0), uint256(42));
        assertTrue(_exec(agent, g, 0, address(x), 0, payload, _single(_proof(items, 0))));
        assertEq(x.lastData(), payload);
    }

    // ───────── revocation and rotation ─────────

    /// P5: revoking an ancestor disables the whole subtree immediately.
    function test_revoke_parent_kills_child() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 10);
        bytes32[] memory subItems = new bytes32[](1);
        subItems[0] = _transferItem(bob);
        uint256 c = _subGrant(g, items, subItems, 1 ether, 1 ether);
        uint64 dl = uint64(block.timestamp + 1 hours);
        account.revoke(0, 30, g, dl, _auth(master, 30, _revokeHash(0, 30, g, dl), _noProofs()));
        _execExpect(
            sub, c, 0, bob, 1, "", _pair(_proof(subItems, 0), _proof(items, 1)), PQAuthorityAccount.Revoked.selector
        );
        assertFalse(account.isLive(c));
    }

    function test_child_cannot_revoke_parent() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 10);
        bytes32[] memory subItems = new bytes32[](1);
        subItems[0] = _transferItem(bob);
        uint256 c = _subGrant(g, items, subItems, 1 ether, 1 ether);
        uint64 dl = uint64(block.timestamp + 1 hours);
        PQAuthorityAccount.Auth memory a = _auth(sub, 0, _revokeHash(c, 0, g, dl), _noProofs());
        vm.expectRevert(PQAuthorityAccount.NotAncestor.selector);
        account.revoke(c, 0, g, dl, a);
    }

    function test_rotation_invalidates_old_master_and_grants() public {
        (uint256 g, bytes32[] memory items) = _agentGrant(1 ether, 5 ether, 10);
        LmsTestSigner.Key memory m2 = _key("master-2");
        uint64 dl = uint64(block.timestamp + 1 hours);
        account.rotate(0, 31, _keyId(m2), dl, _auth(master, 31, _rotateHash(31, _keyId(m2), dl), _noProofs()));
        assertEq(account.epoch(), 1);
        _execExpect(master, 0, 0, bob, 1, "", _noProofs(), PQAuthorityAccount.WrongKey.selector);
        _execExpect(agent, g, 0, bob, 1, "", _single(_proof(items, 1)), PQAuthorityAccount.StaleEpoch.selector);
        assertTrue(_exec(m2, 0, 0, bob, 1, "", _noProofs()));
    }

    // ───────── ERC-1271 bind-then-verify ─────────

    function test_typed_approval_and_1271() public {
        bytes32 dom = keccak256("some-domain");
        bytes32 th = keccak256("Msg(uint256 x)");
        bytes32[] memory items = new bytes32[](1);
        items[0] = _approveItem(dom, th);
        uint256 g = _grant(master, _grantReq(0, 23, _keyId(agent), _scope(items), 0, 0, 10), _noProofs());
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: g,
            nonce: 0,
            domainSeparator: dom,
            typeHash: th,
            encodedData: abi.encode(uint256(42)),
            approvalExpiry: uint64(block.timestamp + 1 hours),
            deadline: uint64(block.timestamp + 1 hours)
        });
        bytes32 d = account.approveTyped(r, _auth(agent, 0, _approveHash(r), _single(_proof(items, 0))));
        assertEq(d, keccak256(abi.encodePacked(hex"1901", dom, keccak256(abi.encode(th, uint256(42))))));
        assertEq(account.isValidSignature(d, ""), bytes4(0x1626ba7e));
        assertEq(account.isValidSignature(keccak256("other"), ""), bytes4(0xffffffff));

        // P5: revoking the grant withdraws the standing approval.
        uint64 dl = uint64(block.timestamp + 1 hours);
        account.revoke(0, 24, g, dl, _auth(master, 24, _revokeHash(0, 24, g, dl), _noProofs()));
        assertEq(account.isValidSignature(d, ""), bytes4(0xffffffff));
    }

    function test_approval_wrong_type_rejected() public {
        bytes32 dom = keccak256("some-domain");
        bytes32[] memory items = new bytes32[](1);
        items[0] = _approveItem(dom, keccak256("Msg(uint256 x)"));
        uint256 g = _grant(master, _grantReq(0, 25, _keyId(agent), _scope(items), 0, 0, 10), _noProofs());
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: g,
            nonce: 0,
            domainSeparator: dom,
            typeHash: keccak256("PermitTransferFrom(...)"),
            encodedData: "",
            approvalExpiry: uint64(block.timestamp + 1 hours),
            deadline: uint64(block.timestamp + 1 hours)
        });
        PQAuthorityAccount.Auth memory a = _auth(agent, 0, _approveHash(r), _single(_proof(items, 0)));
        vm.expectRevert(PQAuthorityAccount.OutOfScope.selector);
        account.approveTyped(r, a);
    }

    // ───────── P7 / malformed input ─────────

    /// Any bit flip in the signature or public key is rejected and consumes nothing.
    function testFuzz_tampered_auth_rejected(uint256 where, uint8 bit, bool inKey) public {
        PQAuthorityAccount.ExecuteRequest memory r = _req(0, 1, bob, 1, "");
        PQAuthorityAccount.Auth memory a = _auth(master, 1, _execHash(r), _noProofs());
        bytes memory t = inKey ? a.publicKey : a.signature;
        uint256 i = where % t.length;
        t[i] = bytes1(uint8(t[i]) ^ uint8(1 << (bit % 8)));
        vm.expectRevert();
        account.execute(r, a);
        assertFalse(account.isNonceUsed(_keyId(master), 1));
    }

    // ───────── helpers ─────────

    function _req(uint256 g, uint256 nonce, address target, uint256 value, bytes memory data)
        internal
        view
        returns (PQAuthorityAccount.ExecuteRequest memory)
    {
        return PQAuthorityAccount.ExecuteRequest({
            grantId: g,
            nonce: nonce,
            target: target,
            value: value,
            data: data,
            callGas: 200_000,
            deadline: uint64(block.timestamp + 1 hours)
        });
    }

    function _extend(bytes32[][] memory a, bytes32[] memory p) internal pure returns (bytes32[][] memory out) {
        out = new bytes32[][](a.length + 1);
        for (uint256 i; i < a.length; ++i) {
            out[i] = a[i];
        }
        out[a.length] = p;
    }
}
