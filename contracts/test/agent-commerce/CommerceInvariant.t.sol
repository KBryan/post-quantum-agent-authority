// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {CoordinationPayload} from "../../external/agent-commerce/erc8448/interfaces/IERC8001.sol";
import {Terms} from "../../external/agent-commerce/erc8448/interfaces/IOrderAmendments.sol";
import {AgentOrderAmendments} from "../../external/agent-commerce/erc8448/AgentOrderAmendments.sol";
import {ICommercePolicy} from "../../extensions/agent-commerce/CommerceDesk.sol";
import {CommerceWorld, IPolicyOwner} from "./CommerceWorld.sol";

/// Random sequences through the desk, the two coordinators, the token and the Verum policy together.
contract CommerceHandler is CommerceWorld {
    bytes32[] ids;
    mapping(bytes32 => bytes32) intentOf;
    mapping(bytes32 => CoordinationPayload) payloadOf;
    uint256 public applied;
    uint256 public notApplied;
    uint256 public settled;

    function _verum() internal pure override returns (bool) {
        return true;
    }

    function start() external {
        _world();
    }

    function open(uint256 price) external {
        try this.tryOpen(price % 160 + 1) returns (bytes32 id) {
            ids.push(id);
        } catch {}
        vm.stopPrank();
    }

    function tryOpen(uint256 price) external returns (bytes32) {
        return _order(price);
    }

    function _pick(uint256 s) internal view returns (bytes32) {
        return ids.length == 0 ? bytes32(0) : ids[s % ids.length];
    }

    function amend(uint256 s, uint256 up, bool bothAccept) external {
        bytes32 id = _pick(s);
        if (id == 0) return;
        try this.tryAmend(id, up % 160, bothAccept) {} catch {}
    }

    function tryAmend(bytes32 id, uint256 up, bool bothAccept) external {
        Terms memory t = _terms(policy.Mandate_order(id).price + up);
        (,,,,,, Terms memory now_,) = orders.getAmendmentState(id);
        t.scopeHash = keccak256(abi.encode(now_.scopeHash));
        CoordinationPayload memory p = _amendmentPayload(id, t, SOON);
        vm.prank(agent);
        intentOf[id] = desk.proposeAmendment(id, t, SOON, _path(aNode));
        payloadOf[id] = p;
        if (bothAccept) _accept(address(orders), intentOf[id], providerAKey, SOON);
    }

    function execute(uint256 s) external {
        bytes32 id = _pick(s);
        try orders.executeCoordination(intentOf[id], payloadOf[id], "") returns (bool ok, bytes memory) {
            ok ? ++applied : ++notApplied;
        } catch {}
    }

    function reconcile(uint256 s) external {
        try desk.reconcile(_pick(s)) {} catch {}
    }

    function withdrawAmendment(uint256 s) external {
        vm.prank(agent);
        try desk.withdrawAmendment(_pick(s)) {} catch {}
    }

    function finish(uint256 s, bool deliver) external {
        bytes32 id = _pick(s);
        if (deliver) {
            try this.tryDeliver(id) {} catch {}
        }
        vm.prank(agent);
        try desk.settle(id, "result") {
            ++settled;
        } catch {}
    }

    function tryDeliver(bytes32 id) external {
        _deliver(id, "result");
    }

    function refund(uint256 s) external {
        vm.prank(agent);
        try desk.refund(_pick(s)) {} catch {}
    }

    function ownerActs(uint256 s) external {
        vm.startPrank(owner);
        if (s % 8 == 0) {
            try desk.freeze() {} catch {}
        } else if (s % 8 < 5) {
            try IPolicyOwner(address(policy)).Owner_unfreeze() {} catch {}
        } else if (s % 8 == 5) {
            uint256 all = token.balanceOf(address(desk));
            desk.withdraw(all); // the desk is without money, and the mandate still has a budget
        } else {
            uint256 mine = token.balanceOf(owner);
            token.transfer(address(desk), mine);
        }
        desk.syncAllowance();
        vm.stopPrank();
    }

    function pass(uint256 s) external {
        vm.warp(block.timestamp + s % 3 hours);
    }

    function check() external view {
        ICommercePolicy.Book memory b = policy.Mandate_book();
        assertLe(b.reserved + b.settled, 500, "P1");
        uint256 escrow;
        uint256 pending;
        uint256 waiting;
        for (uint256 i; i < ids.length; ++i) {
            bytes32 id = ids[i];
            (AgentOrderAmendments.OrderStatus s, uint256 e,) = orders.getOrder(id);
            (address buyer, address provider,, uint64 revision,,, Terms memory t,) = orders.getAmendmentState(id);
            assertTrue(buyer == address(desk) && provider == providerA, "P6");
            escrow += e;
            ICommercePolicy.Order memory o = policy.Mandate_order(id);
            assertEq(o.stage == 1, s < AgentOrderAmendments.OrderStatus.Cancelled, "both records end together");
            if (o.pending > 0) pending += o.pending - 1;
            if (revision != o.revision) {
                assertTrue(o.pending > 0 && revision == o.revision + 1, "P4: applied, and not yet reconciled");
                waiting += o.pending - 1;
            } else {
                assertEq(o.price, t.totalPrice, "the two records have one price");
            }
        }
        assertEq(desk.pendingSupplements(), pending, "pending supplements");
        assertEq(b.reserved, escrow + pending - waiting, "reserved = escrow + what may still be collected");
        assertEq(token.balanceOf(address(orders)), escrow, "escrow");
        assertEq(
            token.balanceOf(address(desk)) + escrow + token.balanceOf(providerA) + token.balanceOf(owner),
            1_000,
            "money"
        );
        assertLe(token.balanceOf(providerA), 500, "never paid more than a month's budget");
    }
}

contract CommerceInvariantTest is CommerceWorld {
    CommerceHandler h;

    function _verum() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        h = new CommerceHandler();
        h.start();
        bytes4[] memory f = new bytes4[](10);
        f[0] = h.open.selector;
        f[1] = h.amend.selector;
        f[2] = h.amend.selector;
        f[3] = h.execute.selector;
        f[4] = h.reconcile.selector;
        f[5] = h.withdrawAmendment.selector;
        f[6] = h.finish.selector;
        f[7] = h.refund.selector;
        f[8] = h.ownerActs.selector;
        f[9] = h.pass.selector;
        targetSelector(FuzzSelector(address(h), f));
        targetContract(address(h));
    }

    function invariant_the_three_records_agree() public view {
        h.check();
    }

    /// The handler swallows refusals, so show that its steps do succeed.
    function test_the_handler_reaches_every_outcome() public {
        h.open(99);
        h.amend(0, 120, true);
        h.execute(0);
        h.check(); // applied and not reconciled
        h.reconcile(0);
        h.ownerActs(5);
        h.amend(0, 10, true);
        h.execute(0);
        h.check();
        h.reconcile(0);
        h.finish(0, true);
        h.check();
        assertTrue(h.applied() == 1 && h.notApplied() == 1 && h.settled() == 1);
    }
}
