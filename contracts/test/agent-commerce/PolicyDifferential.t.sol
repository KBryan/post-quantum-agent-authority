// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ICommercePolicy} from "../../extensions/agent-commerce/CommerceDesk.sol";
import {CommerceWorld, IPolicyOwner} from "./CommerceWorld.sol";

/// The same calls go to the Solidity that Verum emits and to the policy written by hand. They must agree on every answer, and the
/// rules about money must hold after each call. This also tests what the verifier does not: that the right order is changed.
contract PolicyDifferentialTest is CommerceWorld {
    address a;
    address b;
    address constant DESK = address(0xDE5C);
    address constant SHOP = address(0x5401);

    function _verum() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        vm.warp(T0);
        a = _deployPolicy(true, owner, DESK, AI);
        b = _deployPolicy(false, owner, DESK, AI);
        _both(owner, abi.encodeCall(IPolicyOwner.Owner_approveMerchant, (SHOP)));
    }

    function _both(address from, bytes memory data) internal returns (bool ok) {
        vm.prank(from);
        (bool x, bytes memory r) = a.call(data);
        vm.prank(from);
        (bool y, bytes memory s) = b.call(data);
        assertEq(x, y, "one accepts and the other refuses");
        // A Verum function without an answer returns `false`, so only `Desk_amend` has one to compare.
        if (x && bytes4(data) == ICommercePolicy.Desk_amend.selector) assertEq(r, s, "the supplement");
        return x;
    }

    function testFuzz_same_answers(uint256[40] calldata seeds) public {
        for (uint256 i; i < seeds.length; ++i) {
            uint256 s = seeds[i];
            bytes32 id = bytes32(1 + (s >> 8) % 4);
            ICommercePolicy.Order memory o = ICommercePolicy(b).Mandate_order(id);
            // Mostly calls that fit the state, and sometimes ones that do not
            uint256 n = (s >> 16) % 8 == 0 ? (s >> 24) % 400 : 0;
            uint256 amount = (s >> 40) % 170;
            address from = (s >> 64) % 16 == 0 ? address(uint160(s >> 70)) : DESK;
            bytes memory data;
            uint256 op = (s >> 128) % 32;
            if (op < 9) {
                op = 0;
                data = abi.encodeCall(
                    ICommercePolicy.Desk_open, (id, n == 7 ? DESK : SHOP, n == 9 ? bytes32("gpu") : AI, amount)
                );
            } else if (op < 16) {
                op = 1;
                data = abi.encodeCall(ICommercePolicy.Desk_amend, (id, o.revision, o.price + n, o.price + amount));
            } else if (op < 20) {
                op = 2;
                data = abi.encodeCall(
                    ICommercePolicy.Desk_applied,
                    (id, o.revision + 1, o.price + (o.pending == 0 ? 0 : o.pending - 1) + n)
                );
            } else if (op < 23) {
                op = 3;
                data = abi.encodeCall(ICommercePolicy.Desk_failed, (id, o.revision + n, o.price));
            } else if (op < 26) {
                op = 4;
                data = abi.encodeCall(ICommercePolicy.Desk_settle, (id, o.price + n, s >> 255 == 1));
            } else if (op < 28) {
                op = 5;
                data = abi.encodeCall(ICommercePolicy.Desk_refund, (id, o.price + n));
            } else if (op == 28) {
                op = 6;
                data = abi.encodeCall(ICommercePolicy.Desk_freeze, ());
            } else if (op == 29) {
                op = 7;
                from = from == DESK ? owner : from;
                data = abi.encodeCall(IPolicyOwner.Owner_unfreeze, ());
            } else if (op == 30) {
                op = 8;
                from = from == DESK ? owner : from;
                data = s >> 255 == 1
                    ? abi.encodeCall(IPolicyOwner.Owner_approveMerchant, (SHOP))
                    : abi.encodeCall(IPolicyOwner.Owner_removeMerchant, (SHOP));
            } else {
                op = 9;
                vm.warp(block.timestamp + (s >> 200) % 20 days);
                continue;
            }
            _both(from, data);
            _same(id);
        }
    }

    function _same(bytes32 id) internal view {
        ICommercePolicy.Book memory x = ICommercePolicy(a).Mandate_book();
        assertEq(abi.encode(x), abi.encode(ICommercePolicy(b).Mandate_book()), "book");
        assertEq(
            abi.encode(ICommercePolicy(a).Mandate_order(id)), abi.encode(ICommercePolicy(b).Mandate_order(id)), "order"
        );
        assertLe(x.reserved + x.settled, 500, "P1");
        uint256 sum;
        for (uint256 i = 1; i <= 4; ++i) {
            ICommercePolicy.Order memory o = ICommercePolicy(a).Mandate_order(bytes32(i));
            if (o.stage == 1) sum += o.price + (o.pending == 0 ? 0 : o.pending - 1);
        }
        assertEq(sum, x.reserved, "what the open orders hold");
    }
}
