// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {AgentCard} from "../../src/AgentCard.sol";
import {AgentCardBase, TestToken} from "./AgentCardBase.sol";

/// Returns false and moves nothing.
contract FalseToken is TestToken {
    function transfer(address, uint256) external pure override returns (bool) {
        return false;
    }
}

/// Moves tokens but returns nothing, as USDT does.
contract SilentToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function transfer(address to, uint256 v) external {
        balanceOf[msg.sender] -= v;
        balanceOf[to] += v;
    }

    /// The Verum card moves an amount of 0 from the account in every call.
    function transferFrom(address, address, uint256 v) external pure {
        require(v == 0);
    }
}

/// Refuses transfers of 0, as a few old tokens do.
contract NoZeroToken is TestToken {
    function transferFrom(address, address, uint256 v) external pure override returns (bool) {
        require(v != 0, "zero");
        return true;
    }
}

/// Is the card's account as well as its token, so that its nested call passes the caller check.
contract ReentrantToken is TestToken {
    bytes nested;
    bool public nestedOk;

    function arm(bytes calldata data) external {
        nested = data;
    }

    function act(address card, bytes calldata data) external returns (bool ok) {
        (ok,) = card.call(data);
    }

    function transfer(address to, uint256 v) external override returns (bool) {
        bytes memory data = nested;
        if (data.length != 0) {
            delete nested;
            (nestedOk,) = msg.sender.call(data);
        }
        _move(msg.sender, to, v);
        return true;
    }
}

/// Each rule at its limit and one above. `owner` stands for the account; the signed path is in
/// AgentCardAttacks.t.sol.
abstract contract AgentCardRules is AgentCardBase {
    address constant OWNER = address(0xACC);
    TestToken token;
    address card;
    uint256 refs;

    function _impl() internal pure virtual returns (Impl);

    function setUp() public {
        vm.warp(T0);
        token = new TestToken();
        card = _deploy(_impl(), _config(OWNER, address(token)));
        token.mint(card, 1_000e6);
    }

    function _call(address who, bytes memory data) internal returns (bool ok) {
        vm.prank(who);
        (ok,) = card.call(data);
    }

    function _pay(address payee, uint256 amount) internal returns (bool) {
        return _call(OWNER, _payData(_impl(), payee, amount, bytes32(++refs)));
    }

    function _freeze() internal returns (bool) {
        return _call(OWNER, abi.encodePacked(_freezeSel(_impl())));
    }

    function _close() internal returns (bool) {
        return _call(OWNER, abi.encodePacked(_closeSel(_impl())));
    }

    /// Spends the whole limit of the current period.
    function _fillPeriod() internal {
        for (uint256 i; i < PER_PERIOD / PER_PAYMENT; ++i) {
            assertTrue(_pay(SHOP, PER_PAYMENT));
        }
    }

    function test_pays_listed_payees() public {
        assertTrue(_pay(SHOP, 1e6) && _pay(DATA, 2e6) && _pay(API, 3e6));
        assertEq(token.balanceOf(SHOP), 1e6);
        assertEq(token.balanceOf(DATA), 2e6);
        assertEq(token.balanceOf(API), 3e6);
        assertEq(token.balanceOf(card), 994e6);
    }

    function test_unlisted_payee_refused() public {
        assertFalse(_pay(THIEF, 1));
        assertFalse(_pay(OWNER, 1));
        assertFalse(_pay(card, 1));
    }

    function test_only_the_account_acts() public {
        address[3] memory others = [THIEF, SHOP, address(this)];
        for (uint256 i; i < others.length; ++i) {
            assertFalse(_call(others[i], _payData(_impl(), SHOP, 1, "x")));
            assertFalse(_call(others[i], abi.encodePacked(_freezeSel(_impl()))));
            assertFalse(_call(others[i], abi.encodePacked(_closeSel(_impl()))));
        }
        assertTrue(_pay(SHOP, 1)); // nothing above froze it
    }

    function test_payment_limit() public {
        assertFalse(_pay(SHOP, 0));
        assertFalse(_pay(SHOP, PER_PAYMENT + 1));
        assertFalse(_pay(SHOP, type(uint256).max));
        assertTrue(_pay(SHOP, PER_PAYMENT));
    }

    function test_period_limit() public {
        _fillPeriod();
        assertFalse(_pay(SHOP, 1));
        vm.warp(T0 + PERIOD - 1);
        assertFalse(_pay(SHOP, 1)); // the last second of the period
        vm.warp(T0 + PERIOD);
        _fillPeriod(); // a whole new limit: twice the limit around the boundary, as the spec says
        assertFalse(_pay(SHOP, 1));
    }

    /// One unit below the limit leaves exactly one unit.
    function test_period_limit_is_exact() public {
        for (uint256 i; i < 9; ++i) {
            assertTrue(_pay(SHOP, PER_PAYMENT));
        }
        assertTrue(_pay(SHOP, PER_PAYMENT - 1));
        assertFalse(_pay(SHOP, 2));
        assertTrue(_pay(SHOP, 1));
        assertFalse(_pay(SHOP, 1));
    }

    /// An idle period does not add to a later one.
    function test_unused_limit_does_not_carry_over() public {
        vm.warp(T0 + 2 * PERIOD);
        _fillPeriod();
        assertFalse(_pay(SHOP, 1));
    }

    function test_total_limit() public {
        for (uint256 p; p < 4; ++p) {
            vm.warp(T0 + p * PERIOD);
            _fillPeriod();
        }
        vm.warp(T0 + 4 * PERIOD); // day 28: a new period, before expiry
        assertFalse(_pay(SHOP, 1));
        assertEq(token.balanceOf(SHOP), TOTAL);
    }

    function test_expiry() public {
        vm.warp(T0 + LIFE - 1);
        assertTrue(_pay(SHOP, 1));
        vm.warp(T0 + LIFE);
        assertFalse(_pay(SHOP, 1));
        assertTrue(_close()); // the owner still gets the rest
        assertEq(token.balanceOf(OWNER), 1_000e6 - 1);
    }

    function test_invoice_paid_once() public {
        assertTrue(_call(OWNER, _payData(_impl(), SHOP, 1e6, "inv-1")));
        assertFalse(_call(OWNER, _payData(_impl(), SHOP, 1e6, "inv-1")));
        assertFalse(_call(OWNER, _payData(_impl(), SHOP, 2e6, "inv-1")));
        assertTrue(_call(OWNER, _payData(_impl(), DATA, 1e6, "inv-1"))); // another payee's invoice
        vm.warp(T0 + PERIOD);
        assertFalse(_call(OWNER, _payData(_impl(), SHOP, 1e6, "inv-1")));
    }

    /// A refused payment uses up neither its invoice nor any limit.
    function test_refused_payment_changes_nothing() public {
        assertFalse(_call(OWNER, _payData(_impl(), SHOP, PER_PAYMENT + 1, "inv-1")));
        assertTrue(_call(OWNER, _payData(_impl(), SHOP, PER_PAYMENT, "inv-1")));
    }

    function test_not_more_than_the_balance() public {
        address c = _deploy(_impl(), _config(OWNER, address(token)));
        token.mint(c, 3);
        card = c;
        assertFalse(_pay(SHOP, 4));
        assertTrue(_pay(SHOP, 3));
        assertFalse(_pay(SHOP, 1));
        token.mint(c, 1); // a plain transfer tops it up
        assertTrue(_pay(SHOP, 1));
    }

    function test_freeze_is_final_and_moves_nothing() public {
        assertTrue(_freeze());
        assertFalse(_pay(SHOP, 1));
        assertEq(token.balanceOf(card), 1_000e6);
        assertTrue(_freeze());
        assertFalse(_pay(SHOP, 1));
        vm.warp(T0 + PERIOD);
        assertFalse(_pay(SHOP, 1));
        assertTrue(_close());
        assertEq(token.balanceOf(OWNER), 1_000e6);
    }

    function test_close_freezes_and_returns_everything() public {
        assertTrue(_pay(SHOP, 1e6));
        assertTrue(_close());
        assertEq(token.balanceOf(OWNER), 999e6);
        assertEq(token.balanceOf(card), 0);
        token.mint(card, 7);
        assertFalse(_pay(SHOP, 1));
        assertTrue(_close()); // tokens that arrive later are not lost
        assertEq(token.balanceOf(OWNER), 999e6 + 7);
    }

    function test_ether_refused() public {
        vm.deal(OWNER, 1 ether);
        vm.startPrank(OWNER);
        (bool ok,) = card.call{value: 1}(_payData(_impl(), SHOP, 1, "x"));
        assertFalse(ok);
        (ok,) = card.call{value: 1}("");
        assertFalse(ok);
        vm.stopPrank();
    }

    // ───────── tokens ─────────

    function test_token_that_returns_false() public {
        FalseToken t = new FalseToken();
        card = _deploy(_impl(), _config(OWNER, address(t)));
        t.mint(card, 10e6);
        assertFalse(_call(OWNER, _payData(_impl(), SHOP, 1e6, "inv-1")));
        assertFalse(_close());
    }

    function test_token_that_returns_nothing() public {
        SilentToken t = new SilentToken();
        card = _deploy(_impl(), _config(OWNER, address(t)));
        t.mint(card, 10e6);
        assertTrue(_pay(SHOP, 1e6));
        assertTrue(_close());
        assertEq(t.balanceOf(OWNER), 9e6);
    }

    /// The token calls back into the card in the middle of a payment, as the account.
    function test_reentry_cannot_pass_a_limit() public {
        ReentrantToken t = new ReentrantToken();
        AgentCard.Config memory c = _config(address(t), address(t));
        c.maxPerPayment = 10;
        c.maxPerPeriod = 10;
        c.maxTotal = 10;
        card = _deploy(_impl(), c);
        t.mint(card, 100);

        t.arm(_payData(_impl(), DATA, 10, "b"));
        assertTrue(t.act(card, _payData(_impl(), SHOP, 10, "a")));
        assertFalse(t.nestedOk());
        assertEq(t.balanceOf(DATA), 0);
        assertEq(t.balanceOf(card), 90);
    }

    function test_reentry_cannot_pay_an_invoice_twice() public {
        ReentrantToken t = new ReentrantToken();
        card = _deploy(_impl(), _config(address(t), address(t)));
        t.mint(card, 100);
        t.arm(_payData(_impl(), SHOP, 10, "a"));
        assertTrue(t.act(card, _payData(_impl(), SHOP, 10, "a")));
        assertFalse(t.nestedOk());
        assertEq(t.balanceOf(SHOP), 10);
    }

    // ───────── constructor ─────────

    function deployExt(AgentCard.Config memory c) external returns (address) {
        return _deploy(_impl(), c);
    }

    function _refused(AgentCard.Config memory c) internal {
        try this.deployExt(c) {
            fail();
        } catch {}
    }

    function test_bad_configs_refused() public {
        AgentCard.Config memory c = _config(OWNER, address(token));
        this.deployExt(c); // the baseline is good

        c.maxPerPayment = 0;
        _refused(c);
        c = _config(OWNER, address(token));
        c.maxPerPayment = c.maxPerPeriod + 1;
        _refused(c);
        c = _config(OWNER, address(token));
        c.maxPerPeriod = c.maxTotal + 1;
        _refused(c);
        c = _config(OWNER, address(token));
        c.period = 0;
        _refused(c);
        c = _config(OWNER, address(token));
        c.expiry = block.timestamp;
        _refused(c);
    }
}

contract AgentCardRulesSolidityTest is AgentCardRules {
    function _impl() internal pure override returns (Impl) {
        return Impl.SOLIDITY;
    }

    function test_solidity_config_checks() public {
        AgentCard.Config memory c = _config(address(0), address(token));
        _refused(c);
        c = _config(OWNER, address(token));
        c.payees[1] = address(0);
        _refused(c);
        c.payees = new address[](0);
        _refused(c);
        c.payees = new address[](17);
        for (uint256 i; i < 17; ++i) {
            c.payees[i] = SHOP;
        }
        _refused(c);
    }

    function test_errors() public {
        vm.startPrank(OWNER);
        AgentCard a = AgentCard(card);
        vm.expectRevert(AgentCard.NotPayee.selector);
        a.pay(THIEF, 1, "a");
        vm.expectRevert(AgentCard.BadAmount.selector);
        a.pay(SHOP, PER_PAYMENT + 1, "a");
        a.pay(SHOP, 1, "a");
        vm.expectRevert(AgentCard.AlreadyPaid.selector);
        a.pay(SHOP, 1, "a");
        a.freeze();
        vm.expectRevert(AgentCard.CardFrozen.selector);
        a.pay(SHOP, 1, "b");
        vm.stopPrank();
        vm.expectRevert(AgentCard.NotAccount.selector);
        a.close();
    }
}

contract AgentCardRulesVerumTest is AgentCardRules {
    function _impl() internal pure override returns (Impl) {
        return Impl.VERUM;
    }

    /// KNOWN DIFFERENCE. Every call of the Verum card, `close` too, first moves an amount of 0 from the
    /// account. A token that refuses that locks the card's money, so such a token must not be used.
    function test_verum_token_that_refuses_zero_locks_the_card() public {
        NoZeroToken t = new NoZeroToken();
        card = _deploy(_impl(), _config(OWNER, address(t)));
        t.mint(card, 10);
        assertFalse(_pay(SHOP, 1));
        assertFalse(_freeze());
        assertFalse(_close());
    }
}
