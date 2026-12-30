// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {AgentCardBase, TestToken} from "./AgentCardBase.sol";
import {AgentCardSigned} from "./AgentCardSigned.sol";
import {AgentCard} from "../../src/AgentCard.sol";
import {PQAuthorityAccount} from "../../src/PQAuthorityAccount.sol";

/// Submits many signed payments in one transaction. Anyone may submit, so a thief can use this.
contract Drainer {
    function run(
        PQAuthorityAccount account,
        PQAuthorityAccount.ExecuteRequest[] calldata r,
        PQAuthorityAccount.Auth[] calldata a
    ) external returns (uint256 paid) {
        for (uint256 i; i < r.length; ++i) {
            (bool ok,) = account.execute(r[i], a[i]);
            if (ok) ++paid;
        }
    }
}

/// A thief with the agent's key against the freeze (docs/agent-card-freeze-race.md).
abstract contract AgentCardFreezeRace is AgentCardSigned {
    function _signed(uint256 n)
        internal
        returns (PQAuthorityAccount.ExecuteRequest[] memory r, PQAuthorityAccount.Auth[] memory a)
    {
        r = new PQAuthorityAccount.ExecuteRequest[](n);
        a = new PQAuthorityAccount.Auth[](n);
        for (uint256 i; i < n; ++i) {
            r[i] = _request(agentGrant, leaf, card, _payData(_impl(), SHOP, PER_PAYMENT, bytes32(leaf)));
            a[i] = _auth(agent, leaf, _execHash(r[i]), _proofFor(agentGrant));
            ++leaf;
        }
    }

    /// The freeze, signed now with the freeze key's leaf `q` and usable until `deadline`.
    function _signedFreeze(uint256 q, uint256 deadline)
        internal
        view
        returns (PQAuthorityAccount.ExecuteRequest memory r, PQAuthorityAccount.Auth memory a)
    {
        r = _request(freezeGrant, q, card, abi.encodePacked(_freezeSel(_impl())));
        r.deadline = uint64(deadline);
        a = _auth(freezer, q, _execHash(r), _proofFor(freezeGrant));
    }

    function _frozen() internal returns (bool f) {
        uint256 snap = vm.snapshotState();
        vm.prank(address(account));
        (bool ok,) = card.call(_payData(_impl(), SHOP, 1, "probe"));
        f = !ok;
        vm.revertToState(snap);
    }

    /// One transaction takes the whole period limit, so no freeze can come in between.
    function test_race_one_transaction_takes_the_period_limit() public {
        (PQAuthorityAccount.ExecuteRequest[] memory r, PQAuthorityAccount.Auth[] memory a) = _signed(11);
        Drainer d = new Drainer();
        uint256 g = gasleft();
        uint256 paid = d.run(account, r, a);
        emit log_named_uint("gas of the draining transaction, without intrinsic and calldata", g - gasleft());
        assertEq(paid, 10); // the 11th is over the limit
        assertEq(token.balanceOf(SHOP), PER_PERIOD);
    }

    /// Two transactions a second apart, around the end of a period, take two limits. A freeze between them saves one.
    function test_race_around_a_period_boundary() public {
        Drainer d = new Drainer();
        vm.warp(T0 + PERIOD - 1);
        (PQAuthorityAccount.ExecuteRequest[] memory r, PQAuthorityAccount.Auth[] memory a) = _signed(10);
        assertEq(d.run(account, r, a), 10);
        (r, a) = _signed(10);
        vm.warp(T0 + PERIOD);

        uint256 snap = vm.snapshotState();
        assertEq(d.run(account, r, a), 10);
        assertEq(token.balanceOf(SHOP), 2 * PER_PERIOD);
        vm.revertToState(snap);

        (PQAuthorityAccount.ExecuteRequest memory fr, PQAuthorityAccount.Auth memory fa) =
            _signedFreeze(0, block.timestamp);
        account.execute(fr, fa);
        assertEq(d.run(account, r, a), 0);
        assertEq(token.balanceOf(SHOP), PER_PERIOD);
    }

    /// In one block, exactly the payments ordered before the freeze are paid.
    function testFuzz_race_only_the_order_counts(uint256 at) public {
        at = bound(at, 0, 10);
        (PQAuthorityAccount.ExecuteRequest[] memory r, PQAuthorityAccount.Auth[] memory a) = _signed(10);
        (PQAuthorityAccount.ExecuteRequest memory fr, PQAuthorityAccount.Auth memory fa) =
            _signedFreeze(0, block.timestamp);
        for (uint256 i; i < 10; ++i) {
            if (i == at) account.execute(fr, fa);
            (bool ok,) = account.execute(r[i], a[i]);
            assertEq(ok, i < at);
        }
        assertEq(token.balanceOf(SHOP), at * PER_PAYMENT);
    }

    /// The thief sees the signed freeze and submits it first with a gas limit meant to waste it.
    /// Either nothing happens, and the freeze can be sent again, or the card is frozen.
    function testFuzz_race_a_relayer_cannot_waste_the_freeze(uint256 gas_) public {
        gas_ = bound(gas_, 21_000, 3_000_000);
        (PQAuthorityAccount.ExecuteRequest memory fr, PQAuthorityAccount.Auth memory fa) =
            _signedFreeze(0, block.timestamp);
        try account.execute{gas: gas_}(fr, fa) returns (bool ok, bytes memory) {
            assertTrue(ok);
            assertTrue(_frozen());
        } catch {
            assertFalse(_frozen());
            assertFalse(account.isNonceUsed(_keyId(freezer), 0));
            (bool ok,) = account.execute(fr, fa);
            assertTrue(ok);
            assertTrue(_frozen());
        }
    }

    /// A freeze signed when the card is made works until the card expires, whoever sends it.
    function test_race_freeze_signed_in_advance() public {
        (PQAuthorityAccount.ExecuteRequest memory fr, PQAuthorityAccount.Auth memory fa) =
            _signedFreeze(0, T0 + LIFE - 1);
        for (uint256 i; i < 3; ++i) {
            assertTrue(_agentPays(SHOP, PER_PAYMENT, bytes32(i)));
        }
        vm.warp(T0 + LIFE - 1);
        assertFalse(_frozen());
        vm.prank(address(0xCAFE));
        (bool ok,) = account.execute(fr, fa);
        assertTrue(ok);
        assertFalse(_agentPays(SHOP, 1, "late"));
        vm.expectRevert(PQAuthorityAccount.NonceUsed.selector);
        account.execute(fr, fa);
    }

    /// The agent's key can neither revoke the freeze grant nor use up the freeze key's leaves.
    function test_race_agent_key_cannot_disarm_the_freeze() public {
        (PQAuthorityAccount.ExecuteRequest memory fr, PQAuthorityAccount.Auth memory fa) =
            _signedFreeze(0, block.timestamp);
        uint64 dl = uint64(block.timestamp);
        PQAuthorityAccount.Auth memory a = _auth(agent, 0, _revokeHash(agentGrant, 0, freezeGrant, dl), _noProofs());
        vm.expectRevert(PQAuthorityAccount.NotAncestor.selector);
        account.revoke(agentGrant, 0, freezeGrant, dl, a);

        uint256[] memory leaves = new uint256[](1);
        bytes32 h = keccak256(
            abi.encode(account.INVALIDATE_TYPEHASH(), agentGrant, uint256(1), keccak256(abi.encodePacked(leaves)), dl)
        );
        account.invalidate(agentGrant, 1, leaves, dl, _auth(agent, 1, h, _noProofs()));
        assertTrue(account.isNonceUsed(_keyId(agent), 0)); // only its own leaf
        assertFalse(account.isNonceUsed(_keyId(freezer), 0));
        (bool ok,) = account.execute(fr, fa);
        assertTrue(ok);
        assertTrue(_frozen());
    }
}

/// What a thief gets who drains every period it can reach until the freeze lands. Calls the card
/// as the account, without signatures: a run needs more payments than an H5 key has leaves.
abstract contract AgentCardLoss is AgentCardBase {
    function _impl() internal pure virtual returns (Impl);

    function testFuzz_loss_is_one_limit_for_each_period_reached(uint256 theft, uint256 delay, bool daily) public {
        vm.warp(T0);
        TestToken token = new TestToken();
        AgentCard.Config memory c = _config(address(this), address(token));
        if (daily) (c.period, c.maxPerPeriod) = (1 days, 8e6);
        address card = _deploy(_impl(), c);
        token.mint(card, TOTAL);
        theft = bound(theft, 0, LIFE - 1); // seconds after the card's start
        uint256 freeze = bound(delay, 1, LIFE) + theft; // the first second at which nothing is paid
        if (freeze > LIFE) freeze = LIFE;

        uint256 ref;
        for (uint256 t = theft; t < freeze; t = (t / c.period + 1) * c.period) {
            vm.warp(T0 + t);
            uint256 amount = c.maxPerPayment;
            while (amount != 0) {
                (bool ok,) = card.call(_payData(_impl(), SHOP, amount, bytes32(ref++)));
                if (!ok) amount = amount == c.maxPerPayment ? c.maxPerPeriod % c.maxPerPayment : 0;
                else if (amount != c.maxPerPayment) amount = 0;
            }
        }
        vm.warp(T0 + freeze);
        (bool frozen,) = card.call(abi.encodePacked(_freezeSel(_impl())));
        assertTrue(frozen);
        (bool late,) = card.call(_payData(_impl(), SHOP, 1, "late"));
        assertFalse(late);

        uint256 periods = (freeze - 1) / c.period - theft / c.period + 1;
        uint256 want = periods * c.maxPerPeriod;
        assertEq(token.balanceOf(SHOP), want < TOTAL ? want : TOTAL);
    }
}

contract AgentCardFreezeRaceSolidityTest is AgentCardFreezeRace {
    function _impl() internal pure override returns (Impl) {
        return Impl.SOLIDITY;
    }
}

contract AgentCardFreezeRaceVerumTest is AgentCardFreezeRace {
    function _impl() internal pure override returns (Impl) {
        return Impl.VERUM;
    }
}

contract AgentCardLossSolidityTest is AgentCardLoss {
    function _impl() internal pure override returns (Impl) {
        return Impl.SOLIDITY;
    }
}

contract AgentCardLossVerumTest is AgentCardLoss {
    function _impl() internal pure override returns (Impl) {
        return Impl.VERUM;
    }
}
