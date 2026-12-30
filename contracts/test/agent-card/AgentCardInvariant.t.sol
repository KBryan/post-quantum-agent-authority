// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {AgentCard} from "../../src/AgentCard.sol";
import {AgentCardBase, TestToken} from "./AgentCardBase.sol";

/// Sends the same random calls to both implementations. Keeps its own record of every payment, which
/// knows nothing of how the cards count, and compares the two answers.
contract CardHandler is AgentCardBase {
    uint256 constant CARDS = 2;
    TestToken[CARDS] public tokens;
    address[CARDS] public cards;

    uint256 public deployed;
    uint256 public deposited;
    uint256 public paid;
    uint256 public returned;
    mapping(uint256 window => uint256) public paidIn;
    uint256 public worstWindow;
    mapping(bytes32 invoice => uint256) public timesPaid;
    uint256 public payments;
    bool public ended;

    bool public differ;
    bool public badPayment;

    constructor() {
        deployed = block.timestamp;
        for (uint256 i; i < CARDS; ++i) {
            tokens[i] = new TestToken();
            AgentCard.Config memory c = _config(address(this), address(tokens[i]));
            // Small limits, so that random payments reach all of them.
            c.maxPerPayment = 10;
            c.maxPerPeriod = 25;
            c.maxTotal = 60;
            c.period = 1 days;
            c.expiry = block.timestamp + 6 days;
            cards[i] = _deploy(Impl(i), c);
        }
        fund(80);
    }

    function payee(uint256 i) public pure returns (address) {
        return i == 0 ? SHOP : i == 1 ? DATA : i == 2 ? API : THIEF;
    }

    function fund(uint256 amount) public {
        amount = bound(amount, 0, 80);
        for (uint256 i; i < CARDS; ++i) {
            tokens[i].mint(cards[i], amount);
        }
        deposited += amount;
    }

    function wait_(uint256 t) external {
        vm.warp(block.timestamp + bound(t, 0, 1 days));
    }

    function pay(uint256 who, uint256 amount, uint256 ref) external {
        address to = payee(bound(who, 0, 3));
        amount = bound(amount, 0, 11);
        bytes32 r = bytes32(bound(ref, 0, 20));
        bool[CARDS] memory ok;
        for (uint256 i; i < CARDS; ++i) {
            (ok[i],) = cards[i].call(_payData(Impl(i), to, amount, r));
        }
        if (ok[0] != ok[1]) differ = true;
        if (!ok[0] && !ok[1]) return;

        if (to == THIEF || amount == 0 || amount > 10 || ended || block.timestamp >= deployed + 6 days) {
            badPayment = true;
        }
        bytes32 invoice = keccak256(abi.encode(to, r));
        if (++timesPaid[invoice] > 1) badPayment = true;
        paid += amount;
        payments++;
        uint256 w = (block.timestamp - deployed) / 1 days;
        paidIn[w] += amount;
        if (paidIn[w] > worstWindow) worstWindow = paidIn[w];
    }

    /// Rare, or most runs would end at once.
    function stop(uint256 dice) external {
        dice = bound(dice, 0, 19);
        if (dice > 1) return;
        ended = true;
        uint256 left = tokens[0].balanceOf(cards[0]);
        for (uint256 i; i < CARDS; ++i) {
            (bool ok,) = cards[i].call(abi.encodePacked(dice == 0 ? _freezeSel(Impl(i)) : _closeSel(Impl(i))));
            if (!ok) differ = true;
        }
        if (dice == 1) returned += left;
    }
}

contract AgentCardInvariantTest is AgentCardBase {
    CardHandler h;

    function setUp() public {
        vm.warp(T0);
        h = new CardHandler();
        targetContract(address(h));
        bytes4[] memory s = new bytes4[](5);
        s[0] = CardHandler.pay.selector;
        s[1] = CardHandler.pay.selector; // twice as likely
        s[2] = CardHandler.wait_.selector;
        s[3] = CardHandler.fund.selector;
        s[4] = CardHandler.stop.selector;
        targetSelector(FuzzSelector({addr: address(h), selectors: s}));
    }

    function invariant_limits_and_agreement() public view {
        assertFalse(h.differ(), "the two versions disagree");
        assertFalse(h.badPayment(), "a payment that no rule allows");
        assertLe(h.paid(), 60, "total");
        assertLe(h.worstWindow(), 25, "period");
        for (uint256 i; i < 2; ++i) {
            TestToken t = h.tokens(i);
            uint256 toPayees = t.balanceOf(SHOP) + t.balanceOf(DATA) + t.balanceOf(API);
            assertEq(toPayees, h.paid(), "only payments reach payees");
            assertEq(t.balanceOf(THIEF), 0, "nobody else is paid");
            assertEq(t.balanceOf(address(h)), h.returned(), "the account gets only what a close returns");
            assertEq(t.balanceOf(h.cards(i)), h.deposited() - h.paid() - h.returned(), "nothing is lost");
        }
    }
}
