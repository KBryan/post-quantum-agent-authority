// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {
    AcceptanceAttestation,
    CoordinationPayload,
    IAgentCoordination,
    Status
} from "../../external/agent-commerce/erc8448/interfaces/IERC8001.sol";
import {Terms, IOrderAmendments} from "../../external/agent-commerce/erc8448/interfaces/IOrderAmendments.sol";
import {AgentOrderAmendments} from "../../external/agent-commerce/erc8448/AgentOrderAmendments.sol";
import {TrustAttestation, TrustLevel, TrustPath} from "../../external/agent-commerce/erc8107/ITrustRegistry.sol";
import {CommerceDesk, ICommercePolicy} from "../../extensions/agent-commerce/CommerceDesk.sol";
import {AgentCard} from "../../src/AgentCard.sol";
import {AgentCardBase, TestToken} from "../agent-card/AgentCardBase.sol";
import {AgentCoordination as PublishedCoordination} from "../../external/erc8001/contracts/AgentCoordination.sol";
import {CommerceWorld, IPolicyOwner} from "./CommerceWorld.sol";

/// The mandate's scenarios, with the Verum policy and with the one written by hand. Numbers of tests follow the mission's list
/// in research/ens-native-commerce/requirements.md.
abstract contract CommerceScenarios is CommerceWorld {
    function setUp() public virtual {
        _world();
    }

    // ── identity and trust ──

    function test_eligible_provider_and_unendorsed_provider() public {
        assertTrue(desk.isTrusted(providerA, _path(aNode)));
        assertFalse(desk.isTrusted(providerB, _path(bNode)), "no endorsement");
        assertFalse(desk.isTrusted(providerB, _path(aNode)), "the name is not theirs");
        vm.prank(agent);
        vm.expectRevert(abi.encodeWithSelector(CommerceDesk.NotTrusted.selector, providerB));
        desk.proposeOrder(providerB, AI, _terms(100), SOON, _path(bNode));
    }

    function test_trust_expires() public {
        vm.warp(T0 + 90 days - 1);
        assertTrue(desk.isTrusted(providerA, _path(aNode)));
        vm.warp(T0 + 90 days);
        assertFalse(desk.isTrusted(providerA, _path(aNode)));
    }

    function test_trust_is_asked_again_before_funding_and_before_an_amendment_but_not_at_settlement() public {
        bytes32 id = _order(100);
        (bytes32 second, CoordinationPayload memory p) = _propose(50);
        _accept(address(coordinator), second, providerAKey, SOON);
        vm.prank(validator);
        registry.revokeTrust(validatorNode, aNode, AI, 0);

        vm.startPrank(agent);
        vm.expectRevert(abi.encodeWithSelector(CommerceDesk.NotTrusted.selector, providerA));
        desk.openOrder(second, p, _path(aNode));
        vm.expectRevert(abi.encodeWithSelector(CommerceDesk.NotTrusted.selector, providerA));
        desk.proposeAmendment(id, _terms(120), SOON, _path(aNode));
        vm.stopPrank();
        _reconciled(id, 100, 0, 100);
        _deliver(id, "result");
        vm.prank(agent);
        desk.settle(id, "result");
        _reconciled(id, 0, 100, 0);
    }

    function test_only_a_path_through_the_validator_counts() public {
        // The owner endorses B directly. The gate still wants the validator in the middle.
        TrustPath memory direct;
        direct.nodes = new bytes32[](2);
        (direct.nodes[0], direct.nodes[1]) = (treasuryNode, bNode);
        _ownerEndorses(bNode);
        assertFalse(desk.isTrusted(providerB, direct));
        // And an endorsement by an endorsed provider does not reach B: the path would be too long.
        TrustAttestation memory t = TrustAttestation(aNode, bNode, TrustLevel.Full, AI, 0, 1);
        registry.setTrust(t, _sign(providerAKey, registry.hashAttestation(t)));
        TrustPath memory far;
        far.nodes = new bytes32[](4);
        (far.nodes[0], far.nodes[1], far.nodes[2], far.nodes[3]) = (treasuryNode, validatorNode, aNode, bNode);
        assertFalse(desk.isTrusted(providerB, far));
    }

    function _ownerEndorses(bytes32 to) internal virtual {
        (, uint256 k) = makeAddrAndKey("treasury.3ei.eth");
        TrustAttestation memory t = _attestation(treasuryNode, to, 0, 2);
        registry.setTrust(t, _sign(k, registry.hashAttestation(t)));
    }

    /// The limitation that ERC-8107 states: the registry does not see that a name was registered again.
    function test_registration_continuity_is_not_checked_onchain() public {
        vm.prank(validator);
        registry.revokeTrust(validatorNode, aNode, AI, 0);
        _endorse(aNode, 0, 2); // without the expiry that ERC-8107 recommends
        uint256 label = uint256(keccak256("provider"));
        vm.warp(registrar.nameExpires(label) + registrar.GRACE_PERIOD() + 1);
        address stranger = makeAddr("the next registrant");
        registrar.register(label, stranger, 365 days);
        assertTrue(desk.isTrusted(providerA, _path(aNode)), "only the logs show it: see identity.py");
    }

    // ── the whole story ──

    /// Foundry deploys larger contracts in tests without a word; a chain does not (EIP-170).
    function test_everything_fits_on_a_chain() public view {
        address[5] memory all =
            [address(policy), address(desk), address(orders), address(coordinator), address(registry)];
        for (uint256 i; i < all.length; ++i) {
            assertLe(all[i].code.length, 24_576);
        }
    }

    function test_the_scenario() public {
        (bytes32 id, CoordinationPayload memory p) = _propose(100);
        (Status status,,,,) = orders.getCoordinationStatus(id);
        assertEq(uint8(status), uint8(Status.None), "the order contract knows nothing of the initial agreement");
        vm.prank(agent);
        vm.expectRevert(CommerceDesk.NotReady.selector); // the provider has not accepted
        desk.openOrder(id, p, _path(aNode));
        assertEq(_available(), 500, "a proposal reserves nothing");

        _accept(address(coordinator), id, providerAKey, SOON);
        assertEq(_available(), 500, "a Ready agreement reserves nothing");
        vm.prank(agent);
        desk.openOrder(id, p, _path(aNode));
        bytes32 termsHash = orders.hashTerms(_terms(100));
        vm.prank(providerA);
        orders.agreeOrder(id, termsHash);
        _reconciled(id, 100, 0, 100);
        assertEq(_available(), 400);

        (bytes32 intent, CoordinationPayload memory a) = _amend(id, _terms(220));
        _reconciled(id, 220, 0, 100); // reserved, and still at the desk
        (bool success,) = orders.executeCoordination(intent, a, ""); // anyone may
        assertTrue(success);
        desk.reconcile(id);
        _reconciled(id, 220, 0, 220);
        assertEq(_available(), 280);
        (address buyer, address provider, address asset, uint64 revision,,, Terms memory t,) =
            orders.getAmendmentState(id);
        assertEq(revision, 1);
        assertEq(t.totalPrice, 220);
        assertTrue(buyer == address(desk) && provider == providerA && asset == address(token));
        assertEq(token.allowance(address(desk), address(orders)), 0);

        _deliver(id, "result");
        vm.prank(agent);
        vm.expectRevert(CommerceDesk.WrongDelivery.selector);
        desk.settle(id, "another result");
        vm.prank(agent);
        desk.settle(id, "result");
        _reconciled(id, 0, 220, 0);
        assertEq(_available(), 280, "the escrow is not counted again");
        assertEq(token.balanceOf(providerA), 220);

        vm.startPrank(agent);
        vm.expectRevert();
        desk.settle(id, "result");
        vm.expectRevert();
        desk.refund(id);
        vm.stopPrank();
    }

    function test_a_deadline_may_be_extended_and_a_zero_supplement_calls_no_token() public {
        bytes32 id = _order(100);
        Terms memory t = _terms(100);
        t.scopeHash = "more, for the same price";
        t.deadline += 10 days;
        (bytes32 intent, CoordinationPayload memory p) = _amend(id, t);
        bytes memory code = address(token).code;
        vm.etch(address(token), hex"fe"); // any call to the token fails now
        (bool success,) = orders.executeCoordination(intent, p, "");
        vm.etch(address(token), code);
        assertTrue(success);
        desk.reconcile(id);
        _reconciled(id, 100, 0, 100);
        assertEq(policy.Mandate_order(id).revision, 1);
    }

    // ── refusals ──

    function test_outside_the_mandate() public {
        vm.startPrank(owner);
        IPolicyOwner(address(policy)).Owner_removeMerchant(providerA);
        vm.stopPrank();
        (bytes32 id, CoordinationPayload memory p) = _propose(100);
        _accept(address(coordinator), id, providerAKey, SOON);
        vm.prank(agent);
        vm.expectRevert(); // trusted, but not approved by the owner
        desk.openOrder(id, p, _path(aNode));
        (Status status,,,,) = coordinator.getCoordinationStatus(id);
        assertEq(uint8(status), uint8(Status.Ready), "a refusal does not use up the agreement");
        vm.prank(owner);
        IPolicyOwner(address(policy)).Owner_approveMerchant(providerA);
        vm.prank(agent);
        desk.openOrder(id, p, _path(aNode));

        _refusedOrder(151); // over the limit for a payment
        bytes32 two = _order(150);
        bytes32 three = _order(150);
        assertEq(_available(), 100);
        _refusedOrder(101); // over the available budget
        bytes32 termsHash = orders.hashTerms(_terms(100));
        vm.prank(providerA);
        orders.agreeOrder(id, termsHash);
        _refusedAmendment(id, 251); // a supplement over the limit for a payment
        _refusedAmendment(two, 251); // over the available budget
        _refusedAmendment(three, 301); // over the limit for an order
        assertEq(_available(), 100);
        assertEq(token.balanceOf(address(orders)), 400);
    }

    function _refusedOrder(uint256 price) internal {
        (bytes32 id, CoordinationPayload memory p) = _propose(price);
        _accept(address(coordinator), id, providerAKey, SOON);
        vm.prank(agent);
        vm.expectRevert();
        desk.openOrder(id, p, _path(aNode));
        vm.expectRevert(abi.encodeWithSelector(IOrderAmendments.UnknownOrder.selector, id));
        orders.getOrder(id);
    }

    function _refusedAmendment(bytes32 id, uint256 price) internal {
        vm.prank(agent);
        vm.expectRevert();
        desk.proposeAmendment(id, _terms(price), SOON, _path(aNode));
        assertEq(desk.amendment(id), 0);
    }

    function test_another_service_is_refused() public {
        Terms memory t = _terms(100);
        CoordinationPayload memory p = desk.orderPayload(providerA, "gpu-rental", t, block.timestamp);
        vm.prank(agent);
        bytes32 id = desk.proposeOrder(providerA, "gpu-rental", t, SOON, _path(aNode));
        _accept(address(coordinator), id, providerAKey, SOON);
        vm.prank(agent);
        vm.expectRevert();
        desk.openOrder(id, p, _path(aNode));
    }

    function test_the_initial_agreement_expires_or_is_executed_by_somebody_else() public {
        (bytes32 a, CoordinationPayload memory p) = _propose(100);
        _accept(address(coordinator), a, providerAKey, SOON);
        (bytes32 b, CoordinationPayload memory q) = _propose(50);
        _accept(address(coordinator), b, providerAKey, SOON);
        (bool success,) = coordinator.executeCoordination(a, p, ""); // a successful coordination, and no order yet
        assertTrue(success);
        vm.expectRevert(abi.encodeWithSelector(IOrderAmendments.UnknownOrder.selector, a));
        orders.getOrder(a);
        vm.startPrank(agent);
        vm.expectRevert(CommerceDesk.NotProposed.selector); // not the payload that was agreed
        desk.openOrder(a, q, _path(aNode));
        desk.openOrder(a, p, _path(aNode));
        vm.expectRevert(CommerceDesk.NotProposed.selector); // funded once
        desk.openOrder(a, p, _path(aNode));
        coordinator.executeCoordination(b, q, "");
        vm.warp(SOON); // executed in time, and too late to fund
        vm.expectRevert(CommerceDesk.NotReady.selector);
        desk.openOrder(b, q, _path(aNode));
        vm.stopPrank();
    }

    // ── failed amendments and the retry ──

    /// The desk has the budget but not the money: consent is used up, and nothing else changes.
    function test_failed_application_and_retry() public {
        bytes32 id = _order(100);
        vm.prank(owner);
        desk.withdraw(850); // 50 left
        (bytes32 intent, CoordinationPayload memory p) = _amend(id, _terms(220));
        vm.expectRevert(CommerceDesk.StillOpen.selector);
        desk.reconcile(id);
        (bool success,) = orders.executeCoordination(intent, p, "");
        assertFalse(success);
        (Status status,,,,) = orders.getCoordinationStatus(intent);
        assertEq(uint8(status), uint8(Status.Executed), "Executed is not applied");
        (,,, uint64 revision,, uint256 nonce, Terms memory t,) = orders.getAmendmentState(id);
        assertTrue(revision == 0 && nonce == 0 && t.totalPrice == 100);
        desk.reconcile(id);
        assertEq(_available(), 400, "the supplement is free again");

        vm.prank(owner);
        token.transfer(address(desk), 850);
        vm.expectRevert(IAgentCoordination.ERC8001_NotReady.selector); // the old consent is gone
        orders.executeCoordination(intent, p, "");
        vm.warp(block.timestamp + 1);
        (bytes32 again, CoordinationPayload memory q) = _amend(id, _terms(220));
        assertTrue(again != intent);
        (success,) = orders.executeCoordination(again, q, "");
        assertTrue(success);
        desk.reconcile(id);
        _reconciled(id, 220, 0, 220);
    }

    function test_amendment_expires() public {
        bytes32 id = _order(100);
        (bytes32 intent, CoordinationPayload memory p) = _amend(id, _terms(220));
        vm.warp(SOON - 1);
        vm.expectRevert(CommerceDesk.StillOpen.selector);
        desk.reconcile(id);
        vm.warp(SOON);
        vm.expectRevert(IAgentCoordination.ERC8001_ExpiredIntent.selector);
        orders.executeCoordination(intent, p, "");
        desk.reconcile(id);
        _reconciled(id, 100, 0, 100);
    }

    function test_either_side_withdraws_a_pending_amendment() public {
        bytes32 id = _order(100);
        (bytes32 intent, CoordinationPayload memory p) = _amend(id, _terms(220));
        vm.prank(agent);
        desk.withdrawAmendment(id);
        _reconciled(id, 100, 0, 100);
        (bool success,) = orders.executeCoordination(intent, p, "");
        assertFalse(success, "a stale nonce");
        _reconciled(id, 100, 0, 100);

        vm.warp(block.timestamp + 1);
        (intent, p) = _amend(id, _terms(220));
        vm.prank(providerA);
        orders.invalidateAmendments(id);
        desk.reconcile(id);
        (success,) = orders.executeCoordination(intent, p, "");
        assertFalse(success);
        _reconciled(id, 100, 0, 100);
        vm.expectRevert(CommerceDesk.NothingPending.selector);
        desk.reconcile(id);
    }

    function test_withdrawing_after_it_was_applied_changes_nothing() public {
        bytes32 id = _order(100);
        (bytes32 intent, CoordinationPayload memory p) = _amend(id, _terms(220));
        orders.executeCoordination(intent, p, "");
        vm.prank(agent);
        desk.withdrawAmendment(id);
        _reconciled(id, 220, 0, 220);
    }

    function test_cancelled_offer_and_passed_deadline_give_the_money_back() public {
        (bytes32 id, CoordinationPayload memory p) = _propose(100);
        _accept(address(coordinator), id, providerAKey, SOON);
        vm.startPrank(agent);
        desk.openOrder(id, p, _path(aNode)); // the provider never calls agreeOrder
        desk.refund(id);
        vm.stopPrank();
        _reconciled(id, 0, 0, 0);

        bytes32 two = _order(150);
        vm.startPrank(agent);
        vm.expectRevert(); // before the deadline the provider may still deliver
        desk.refund(two);
        vm.warp(T0 + MONTH);
        desk.refund(two);
        vm.stopPrank();
        _reconciled(two, 0, 0, 0);
        assertEq(_available(), 500);
    }

    // ── the owner ──

    /// Both have accepted, and ERC-8448 asks nobody again. The allowance is the place where the owner can still say no.
    function test_freeze_between_acceptance_and_execution() public {
        bytes32 id = _order(100);
        (bytes32 intent, CoordinationPayload memory p) = _amend(id, _terms(220));
        vm.prank(owner);
        desk.freeze();
        (bool success,) = orders.executeCoordination(intent, p, "");
        assertFalse(success);
        desk.reconcile(id);
        _reconciled(id, 100, 0, 100);
        vm.startPrank(agent);
        vm.expectRevert();
        desk.proposeAmendment(id, _terms(120), SOON, _path(aNode));
        vm.stopPrank();
        _deliver(id, "result");
        vm.prank(agent);
        vm.expectRevert(); // frozen: the owner decides
        desk.settle(id, "result");
        vm.prank(owner);
        desk.settle(id, "result");
        _reconciled(id, 0, 100, 0);
    }

    function test_unfreeze_gives_the_allowance_back_and_revoke_is_final() public {
        bytes32 id = _order(100);
        (bytes32 intent, CoordinationPayload memory p) = _amend(id, _terms(220));
        vm.startPrank(owner);
        desk.freeze();
        desk.syncAllowance();
        assertEq(token.allowance(address(desk), address(orders)), 0);
        IPolicyOwner(address(policy)).Owner_unfreeze();
        desk.syncAllowance();
        assertEq(token.allowance(address(desk), address(orders)), 120);
        vm.stopPrank();
        (bool success,) = orders.executeCoordination(intent, p, "");
        assertTrue(success);
        desk.reconcile(id);
        vm.startPrank(owner);
        desk.revoke();
        vm.expectRevert();
        IPolicyOwner(address(policy)).Owner_unfreeze();
        vm.stopPrank();
        _refusedAmendment(id, 230);
    }

    function test_nobody_else_may_act() public {
        bytes32 id = _order(100);
        _deliver(id, "result");
        for (uint256 i; i < 2; ++i) {
            vm.startPrank(i == 0 ? makeAddr("thief") : providerA);
            vm.expectRevert(CommerceDesk.NotAllowed.selector);
            desk.settle(id, "result"); // the provider does not accept its own delivery
            vm.expectRevert(CommerceDesk.NotAllowed.selector);
            desk.refund(id);
            vm.stopPrank();
        }
        address[3] memory who = [makeAddr("thief"), providerA, owner];
        for (uint256 i; i < 3; ++i) {
            vm.startPrank(who[i]);
            vm.expectRevert(CommerceDesk.NotAllowed.selector);
            desk.proposeOrder(providerA, AI, _terms(1), SOON, _path(aNode));
            vm.expectRevert(CommerceDesk.NotAllowed.selector);
            desk.proposeAmendment(id, _terms(120), SOON, _path(aNode));
            vm.expectRevert();
            policy.Desk_open("x", providerA, AI, 1);
            vm.stopPrank();
        }
        vm.startPrank(agent);
        vm.expectRevert(CommerceDesk.NotAllowed.selector);
        desk.freeze();
        vm.expectRevert(CommerceDesk.NotAllowed.selector);
        desk.withdraw(1);
        vm.expectRevert();
        IPolicyOwner(address(policy)).Owner_approveMerchant(agent);
        vm.expectRevert();
        token.transferFrom(address(desk), agent, 1);
        vm.stopPrank();
    }

    function test_the_desk_has_no_standing_approval() public {
        this.proposeAndAsk();
    }

    /// One call, so one transaction also where Foundry isolates calls: the desk clears its consent and does not wait for the end.
    function proposeAndAsk() external {
        (bytes32 id,) = _propose(100);
        AcceptanceAttestation memory a = AcceptanceAttestation(id, address(desk), 0, SOON, 0, "");
        bytes32 acceptance = _digestAt(address(coordinator), orders.getAcceptanceHash(a));
        assertEq(desk.isValidSignature(_digestAt(address(coordinator), id), ""), bytes4(0xffffffff));
        assertEq(desk.isValidSignature(acceptance, ""), bytes4(0xffffffff));
        assertEq(desk.isValidSignature(0, ""), bytes4(0xffffffff));
    }

    /// ERC-8001 says that the domain's name MUST be "ERC-8001". Its published reference still has "ERC-8001-Core" (corrected in the
    /// open ERCs#2258), so it refuses what this desk signs.
    function test_the_published_erc8001_reference_has_another_domain() public {
        PublishedCoordination published = new PublishedCoordination();
        CommerceDesk.Config memory c = _config();
        c.coordinator = IAgentCoordination(address(published));
        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        c.policy = ICommercePolicy(_policy(predicted, AI));
        CommerceDesk other = new CommerceDesk(c);
        vm.prank(agent);
        vm.expectRevert("Bad intent signature");
        other.proposeOrder(providerA, AI, _terms(100), SOON, _path(aNode));
        assertTrue(published.DOMAIN_SEPARATOR() != _separatorAt(address(published)));
    }

    /// AgentCard holds money and pays listed payees. It has no allowance and no ERC-1271, so it cannot be the buyer of ERC-8448.
    /// It can fund the desk, and then both mandates count.
    function test_agent_card_cannot_be_the_buyer_but_can_fund_the_desk() public {
        AgentCard.Config memory c;
        c.account = owner;
        c.token = desk.asset();
        c.payees = new address[](1);
        c.payees[0] = address(desk);
        (c.maxPerPayment, c.maxPerPeriod, c.period, c.maxTotal, c.expiry) = (200, 200, MONTH, 500, T0 + 60 days);
        AgentCard card = new AgentCard(c);
        token.mint(address(card), 500);
        (bool ok,) =
            address(card).staticcall(abi.encodeWithSignature("isValidSignature(bytes32,bytes)", bytes32(0), ""));
        assertFalse(ok);
        (ok,) = address(card).call(abi.encodeWithSignature("approve(address,uint256)", address(orders), 1));
        assertFalse(ok);
        vm.startPrank(owner);
        card.pay(address(desk), 200, "top-up");
        vm.expectRevert(AgentCard.NotPayee.selector);
        card.pay(address(orders), 1, "escrow");
        vm.stopPrank();
        assertEq(token.balanceOf(address(desk)), 1_200);
    }
}

contract CommerceVerumTest is CommerceScenarios {
    function _verum() internal pure override returns (bool) {
        return true;
    }
}

contract CommerceReferenceTest is CommerceScenarios {
    function _verum() internal pure override returns (bool) {
        return false;
    }
}
