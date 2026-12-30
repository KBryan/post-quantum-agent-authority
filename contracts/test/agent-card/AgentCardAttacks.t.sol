// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {AgentCardBase, TestToken} from "./AgentCardBase.sol";
import {PQAuthorityAccount} from "../../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "../utils/LmsTestSigner.sol";

/// The attacks of specs/agent-spending-card.md, through a real PQAuthorityAccount and LMS signatures.
/// Whoever holds a key here signs whatever they like with it.
abstract contract AgentCardAttacks is AgentCardBase {
    using LmsTestSigner for LmsTestSigner.Key;

    LmsTestSigner.Key agent;
    LmsTestSigner.Key freezer;
    TestToken token;
    address card;
    uint256 agentGrant;
    uint256 freezeGrant;
    uint256 leaf; // the agent key's next leaf

    uint256 constant ON_CARD = 200e6;
    uint256 constant IN_ACCOUNT = 1_000e6;

    function _impl() internal pure virtual returns (Impl);

    function setUp() public {
        vm.warp(T0);
        master = _key("master");
        agent = _key("agent");
        freezer = _key("freezer");
        account = new PQAuthorityAccount(_keyId(master));
        token = new TestToken();
        card = _deploy(_impl(), _config(address(account), address(token)));
        agentGrant = _grantFor(0, agent, _paySel(_impl()));
        freezeGrant = _grantFor(1, freezer, _freezeSel(_impl()));

        // The owner funds the card with a signed transfer; the account keeps more tokens and ether.
        token.mint(address(account), ON_CARD + IN_ACCOUNT);
        vm.deal(address(account), 10 ether);
        assertTrue(_run(master, 0, 2, address(token), abi.encodeCall(TestToken.transfer, (card, ON_CARD))));
    }

    /// A grant for one function of the card: a one-item scope, so its root is the item and its proof empty.
    function _grantFor(uint256 q, LmsTestSigner.Key memory k, bytes4 selector) internal returns (uint256) {
        PQAuthorityAccount.GrantRequest memory r = _grantReq(0, q, _keyId(k), _callItem(card, selector), 0, 0, 32);
        r.validUntil = uint64(T0 + LIFE);
        return _grant(master, r, _noProofs());
    }

    function _proofFor(uint256 grantId) internal pure returns (bytes32[][] memory) {
        return grantId == 0 ? _noProofs() : _single(new bytes32[](0));
    }

    function _request(uint256 grantId, uint256 q, address target, bytes memory data)
        internal
        view
        returns (PQAuthorityAccount.ExecuteRequest memory)
    {
        return PQAuthorityAccount.ExecuteRequest({
            grantId: grantId,
            nonce: q,
            target: target,
            value: 0,
            data: data,
            callGas: 1_500_000, // a payment writes several new storage slots, which cost more at Amsterdam
            deadline: uint64(block.timestamp + 10 minutes)
        });
    }

    /// Signs with `k` and submits. Returns whether the inner call succeeded.
    function _run(LmsTestSigner.Key memory k, uint256 grantId, uint256 q, address target, bytes memory data)
        internal
        returns (bool ok)
    {
        PQAuthorityAccount.ExecuteRequest memory r = _request(grantId, q, target, data);
        PQAuthorityAccount.Auth memory a = _auth(k, q, _execHash(r), _proofFor(grantId));
        vm.prank(address(0x4E1A)); // anyone may submit
        (ok,) = account.execute(r, a);
    }

    function _runExpect(
        LmsTestSigner.Key memory k,
        uint256 grantId,
        uint256 q,
        address target,
        bytes memory data,
        bytes4 err
    ) internal {
        PQAuthorityAccount.ExecuteRequest memory r = _request(grantId, q, target, data);
        PQAuthorityAccount.Auth memory a = _auth(k, q, _execHash(r), _proofFor(grantId));
        vm.expectRevert(err);
        account.execute(r, a);
    }

    function _agentPays(address payee, uint256 amount, bytes32 ref) internal returns (bool) {
        return _run(agent, agentGrant, leaf++, card, _payData(_impl(), payee, amount, ref));
    }

    function test_normal_payment() public {
        assertTrue(_agentPays(SHOP, 4e6, "inv-1"));
        assertEq(token.balanceOf(SHOP), 4e6);
        assertEq(token.balanceOf(card), ON_CARD - 4e6);
    }

    /// A thief with the agent's key, or an agent that was tricked, pays as much as it can until frozen.
    function test_attack_stolen_agent_key_is_capped_then_frozen() public {
        assertFalse(_agentPays(THIEF, 1, "a"));
        assertFalse(_agentPays(SHOP, ON_CARD, "b"));
        for (uint256 i; i < 12; ++i) {
            _agentPays(SHOP, PER_PAYMENT, bytes32(i)); // the last two are over the limit
        }
        assertEq(token.balanceOf(SHOP), PER_PERIOD);

        assertTrue(_run(freezer, freezeGrant, 0, card, abi.encodePacked(_freezeSel(_impl()))));
        vm.warp(T0 + PERIOD); // a new period would have allowed more
        assertFalse(_agentPays(SHOP, 1, "c"));

        assertEq(token.balanceOf(SHOP), PER_PERIOD);
        assertEq(token.balanceOf(THIEF), 0);
        assertEq(token.balanceOf(card), ON_CARD - PER_PERIOD);
        assertEq(token.balanceOf(address(account)), IN_ACCOUNT);
    }

    function test_attack_replay() public {
        PQAuthorityAccount.ExecuteRequest memory r =
            _request(agentGrant, 0, card, _payData(_impl(), SHOP, 1e6, "inv-1"));
        PQAuthorityAccount.Auth memory a = _auth(agent, 0, _execHash(r), _proofFor(agentGrant));
        (bool ok,) = account.execute(r, a);
        assertTrue(ok);
        vm.expectRevert(PQAuthorityAccount.NonceUsed.selector);
        account.execute(r, a);
        assertEq(token.balanceOf(SHOP), 1e6);
    }

    /// The agent signs the same invoice again with a fresh leaf.
    function test_attack_invoice_twice() public {
        assertTrue(_agentPays(SHOP, 1e6, "inv-1"));
        assertFalse(_agentPays(SHOP, 1e6, "inv-1"));
        assertEq(token.balanceOf(SHOP), 1e6);
    }

    function test_attack_agent_key_leaves_its_scope() public {
        bytes4 out = PQAuthorityAccount.OutOfScope.selector;
        _runExpect(agent, agentGrant, 0, card, abi.encodePacked(_closeSel(_impl())), out);
        _runExpect(agent, agentGrant, 1, card, abi.encodePacked(_freezeSel(_impl())), out);
        _runExpect(agent, agentGrant, 2, address(token), abi.encodeCall(TestToken.transfer, (THIEF, 1)), out);
        _runExpect(agent, agentGrant, 3, address(token), abi.encodeCall(TestToken.approve, (THIEF, 1)), out);
        _runExpect(agent, agentGrant, 4, address(account), abi.encodePacked(PQAuthorityAccount.rotate.selector), out);

        // Its own grant to another key, wider than the one it has.
        PQAuthorityAccount.GrantRequest memory g =
            _grantReq(agentGrant, 5, _keyId(agent), _callItem(card, _closeSel(_impl())), 1 ether, 1 ether, 32);
        _grantExpect(agent, g, _single(new bytes32[](0)), out);
    }

    /// Ether of the account, sent along with an otherwise good payment.
    function test_attack_agent_key_sends_ether() public {
        PQAuthorityAccount.ExecuteRequest memory r = _request(agentGrant, 0, card, _payData(_impl(), SHOP, 1, "a"));
        r.value = 1;
        PQAuthorityAccount.Auth memory a = _auth(agent, 0, _execHash(r), _proofFor(agentGrant));
        vm.expectRevert(PQAuthorityAccount.ValueExceeded.selector);
        account.execute(r, a);
    }

    /// The agent key signs, but claims the master's authority or the freeze grant.
    function test_attack_agent_key_poses_as_another() public {
        bytes memory close = abi.encodePacked(_closeSel(_impl()));
        _runExpect(agent, 0, 0, card, close, PQAuthorityAccount.WrongKey.selector);
        _runExpect(agent, freezeGrant, 1, card, close, PQAuthorityAccount.WrongKey.selector);
    }

    function test_attack_stolen_freeze_key_moves_nothing() public {
        bytes4 out = PQAuthorityAccount.OutOfScope.selector;
        _runExpect(freezer, freezeGrant, 0, card, _payData(_impl(), SHOP, 1, "a"), out);
        _runExpect(freezer, freezeGrant, 1, card, abi.encodePacked(_closeSel(_impl())), out);
        assertTrue(_run(freezer, freezeGrant, 2, card, abi.encodePacked(_freezeSel(_impl()))));
        assertFalse(_agentPays(SHOP, 1, "a"));
        assertEq(token.balanceOf(card), ON_CARD);
        // The owner gets everything back.
        assertTrue(_run(master, 0, 3, card, abi.encodePacked(_closeSel(_impl()))));
        assertEq(token.balanceOf(address(account)), IN_ACCOUNT + ON_CARD);
    }

    /// Calling the card without the account.
    function test_attack_direct_calls() public {
        vm.startPrank(THIEF);
        (bool ok,) = card.call(_payData(_impl(), SHOP, 1, "a"));
        assertFalse(ok);
        (ok,) = card.call(abi.encodePacked(_closeSel(_impl())));
        assertFalse(ok);
        (ok,) = card.call(abi.encodePacked(_freezeSel(_impl())));
        assertFalse(ok);
        vm.stopPrank();
        assertTrue(_agentPays(SHOP, 1, "a"));
    }

    function test_owner_revokes_the_agent() public {
        uint64 deadline = uint64(block.timestamp + 10 minutes);
        account.revoke(
            0, 3, agentGrant, deadline, _auth(master, 3, _revokeHash(0, 3, agentGrant, deadline), _noProofs())
        );
        _runExpect(agent, agentGrant, 0, card, _payData(_impl(), SHOP, 1, "a"), PQAuthorityAccount.Revoked.selector);
    }

    /// Reports gas with an H5/W4 key. A taller tree adds one hash per level to the signature check.
    function test_gas_of_a_payment() public {
        assertTrue(_agentPays(SHOP, 1e6, "warm-up"));
        PQAuthorityAccount.ExecuteRequest memory r =
            _request(agentGrant, leaf, card, _payData(_impl(), SHOP, 1e6, "inv-1"));
        PQAuthorityAccount.Auth memory a = _auth(agent, leaf, _execHash(r), _proofFor(agentGrant));
        uint256 g = gasleft();
        (bool ok,) = account.execute(r, a);
        emit log_named_uint("execute + pay, gas without intrinsic and calldata", g - gasleft());
        assertTrue(ok);
        vm.prank(address(account));
        g = gasleft();
        (ok,) = card.call(_payData(_impl(), SHOP, 1e6, "inv-2"));
        emit log_named_uint("pay alone", g - gasleft());
        assertTrue(ok);
    }
}

contract AgentCardAttacksSolidityTest is AgentCardAttacks {
    function _impl() internal pure override returns (Impl) {
        return Impl.SOLIDITY;
    }
}

contract AgentCardAttacksVerumTest is AgentCardAttacks {
    function _impl() internal pure override returns (Impl) {
        return Impl.VERUM;
    }
}
