// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {AgentCardBase, TestToken} from "./AgentCardBase.sol";
import {AgentCardBatchPrototype as Batch} from "./AgentCardBatchPrototype.sol";
import {AgentCard} from "../../src/AgentCard.sol";

/// A batch must pay exactly what the same payments pay one by one, or nothing.
contract AgentCardBatchTest is AgentCardBase {
    TestToken token;
    Batch card;
    AgentCard one;

    function setUp() public {
        vm.warp(T0);
        token = new TestToken();
        card = new Batch(_config(address(this), address(token)));
        one = new AgentCard(_config(address(this), address(token)));
        token.mint(address(card), 1_000e6);
        token.mint(address(one), 1_000e6);
    }

    function _p(uint256 n, uint256 amount) internal pure returns (Batch.Payment[] memory p) {
        p = new Batch.Payment[](n);
        for (uint256 i; i < n; ++i) {
            p[i] = Batch.Payment(SHOP, amount, bytes32(i));
        }
    }

    function _v(Batch.Payment[] memory p) internal pure returns (Batch.Invoice[] memory v) {
        v = new Batch.Invoice[](p.length);
        for (uint256 i; i < p.length; ++i) {
            v[i] = Batch.Invoice(p[i].amount, p[i].ref);
        }
    }

    /// Both batch calls must refuse `p` for `err` and leave the card as it was.
    function _refused(Batch.Payment[] memory p, bytes4 err) internal {
        uint256 total = card.total();
        uint256 held = token.balanceOf(address(card));
        vm.expectRevert(err);
        card.payMany(p);
        vm.expectRevert(err);
        card.payInvoices(p.length == 0 ? SHOP : p[p.length - 1].payee, _v(p));
        assertEq(card.total(), total);
        assertEq(token.balanceOf(address(card)), held);
    }

    function test_batch_refusals() public {
        _refused(_p(0, 1), AgentCard.BadAmount.selector);
        _refused(_p(11, PER_PAYMENT), AgentCard.PeriodLimit.selector);

        Batch.Payment[] memory p = _p(3, 1e6);
        p[2].payee = THIEF;
        _refused(p, AgentCard.NotPayee.selector);

        p = _p(3, 1e6);
        p[2].amount = PER_PAYMENT + 1;
        _refused(p, AgentCard.BadAmount.selector);
        p[2].amount = 0;
        _refused(p, AgentCard.BadAmount.selector);

        p = _p(3, 1e6);
        p[2].ref = p[0].ref; // the same invoice twice in one batch
        _refused(p, AgentCard.AlreadyPaid.selector);

        card.pay(SHOP, 1e6, bytes32(uint256(1))); // paid before the batch
        _refused(_p(3, 1e6), AgentCard.AlreadyPaid.selector);
    }

    function test_batch_total_expiry_freeze_and_caller() public {
        for (uint256 i; i < 4; ++i) {
            vm.warp(T0 + i * PERIOD);
            Batch.Payment[] memory p = _p(10, PER_PAYMENT);
            for (uint256 j; j < 10; ++j) {
                p[j].ref = keccak256(abi.encode(i, j));
            }
            card.payMany(p);
        }
        vm.warp(T0 + 4 * PERIOD); // a new period, but the total is spent
        _refused(_p(1, 1), AgentCard.TotalLimit.selector);

        vm.warp(T0 + LIFE);
        _refused(_p(1, 1), AgentCard.CardExpired.selector);
        card.freeze();
        _refused(_p(1, 1), AgentCard.CardFrozen.selector);

        vm.startPrank(THIEF);
        _refused(_p(1, 1), AgentCard.NotAccount.selector);
    }

    function testFuzz_batch_equals_one_by_one(uint256 seed, uint256 n, bool invoices, uint256 warp) public {
        n = bound(n, 1, 14);
        vm.warp(T0 + bound(warp, 0, LIFE - 1));
        address[4] memory who = [SHOP, DATA, API, THIEF];
        Batch.Payment[] memory p = new Batch.Payment[](n);
        for (uint256 i; i < n; ++i) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            // Mostly good payments, so that whole batches often pass; refs repeat now and then.
            address payee = invoices ? who[seed % 3] : who[r % 32 == 0 ? 3 : r % 3];
            p[i] = Batch.Payment(payee, (r >> 8) % (PER_PAYMENT + PER_PAYMENT / 50), bytes32((r >> 64) % 200));
        }
        uint256 snap = vm.snapshotState();
        bool all = true;
        for (uint256 i; i < n && all; ++i) {
            try one.pay(p[i].payee, p[i].amount, p[i].ref) {}
            catch {
                all = false;
            }
        }
        uint256[5] memory want = _view(one, who);
        vm.revertToState(snap);

        bool ok;
        if (invoices) (ok,) = address(card).call(abi.encodeCall(Batch.payInvoices, (p[0].payee, _v(p))));
        else (ok,) = address(card).call(abi.encodeCall(Batch.payMany, (p)));
        assertEq(ok, all);
        uint256[5] memory got = _view(card, who);
        for (uint256 i; i < 5; ++i) {
            assertEq(got[i], all ? want[i] : 0);
        }
    }

    function _view(AgentCard c, address[4] memory who) internal view returns (uint256[5] memory v) {
        for (uint256 i; i < 4; ++i) {
            v[i] = token.balanceOf(who[i]);
        }
        v[4] = c.total();
    }
}
