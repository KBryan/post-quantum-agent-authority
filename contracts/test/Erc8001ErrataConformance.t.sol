// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {AgentCoordination} from "../errata/erc8001/AgentCoordination.sol";
import {IAgentCoordination, Status} from "../errata/erc8001/IAgentCoordination.sol";

contract NoopDelegate2 {}

/// Evidence for docs/erc-8001-errata.md. Each test asserts that the UNMODIFIED ERC-8001 reference
/// implementation (ethereum/ERCs commit d4ede02, assets/erc-8001) deviates from the Final specification text.
/// Every test PASSES today because it asserts the deviation; when the reference is fixed, it should flip.
/// The corrected reference implementation (contracts/errata/erc8001) satisfies the Final spec text in
/// every case where the unmodified one deviates (see Erc8001Deviations.t.sol). E2 and E6 depend on an
/// author decision and are tested here in their current (unchanged) form.
contract Erc8001ErrataConformanceTest is Test {
    AgentCoordination core;
    uint256 aliceKey = 0xA11CE;
    uint256 bobKey = 0xB0B;
    address alice;
    address bob;
    address relayer = address(0xBEEF);

    function setUp() public {
        vm.warp(1_800_000_000);
        core = new AgentCoordination();
        alice = vm.addr(aliceKey);
        bob = vm.addr(bobKey);
    }

    // ───────── helpers ─────────

    function _parts() internal view returns (address[] memory p) {
        p = new address[](2);
        (p[0], p[1]) = alice < bob ? (alice, bob) : (bob, alice);
    }

    function _payload() internal view returns (IAgentCoordination.CoordinationPayload memory) {
        return
            IAgentCoordination.CoordinationPayload(
                keccak256("v1"), keccak256("T"), "data", bytes32(0), 1_800_000_000, ""
            );
    }

    function _intent(uint64 expiry) internal view returns (IAgentCoordination.AgentIntent memory it) {
        it = IAgentCoordination.AgentIntent({
            payloadHash: core.getPayloadHash(_payload()),
            expiry: expiry,
            nonce: 1,
            agentId: alice,
            coordinationType: keccak256("T"),
            coordinationValue: 0,
            participants: _parts()
        });
    }

    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _propose(uint64 expiry) internal returns (bytes32 ih) {
        IAgentCoordination.AgentIntent memory it = _intent(expiry);
        ih = core.getIntentHash(it);
        core.proposeCoordination(it, _sign(aliceKey, core.getTypedDataDigest(ih)), _payload());
    }

    function _accept(bytes32 ih, uint256 key, uint64 expiry) internal {
        IAgentCoordination.AcceptanceAttestation memory a =
            IAgentCoordination.AcceptanceAttestation(ih, vm.addr(key), 0, expiry, bytes32(0), "");
        a.signature = _sign(key, core.getTypedDataDigest(core.getAcceptanceHash(a)));
        vm.prank(vm.addr(key));
        core.acceptCoordination(ih, a);
    }

    function _status(bytes32 ih) internal view returns (Status s) {
        (s,,,,) = core.getCoordinationStatus(ih);
    }

    // ───────── E1: EIP-712 domain name ─────────

    /// Spec §EIP-712 Domain: "MUST use {name: "ERC-8001", version: "1", chainId, verifyingContract}".
    /// Reference uses "ERC-8001-Core": a wallet that follows the spec produces signatures it rejects.
    function test_E1_spec_domain_accepted() public {
        bytes32 specDomain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("ERC-8001"),
                keccak256("1"),
                block.chainid,
                address(core)
            )
        );
        assertEq(specDomain, core.getDomainSeparator());
        (, string memory name,,,,,) = core.eip712Domain();
        assertEq(name, "ERC-8001");
        IAgentCoordination.AgentIntent memory it = _intent(uint64(block.timestamp + 1 hours));
        bytes memory sig = _sign(aliceKey, keccak256(abi.encodePacked(hex"1901", specDomain, core.getIntentHash(it))));
        core.proposeCoordination(it, sig, _payload());
    }

    // ───────── E2: acceptCoordination caller check ─────────

    /// Spec §acceptCoordination: "MUST revert if ... the caller is not listed as a participant".
    /// Reference checks attestation.participant only; a non-participant relayer succeeds.
    function test_E2_non_participant_caller_can_accept() public {
        bytes32 ih = _propose(uint64(block.timestamp + 1 hours));
        IAgentCoordination.AcceptanceAttestation memory a =
            IAgentCoordination.AcceptanceAttestation(ih, bob, 0, uint64(block.timestamp + 1 hours), bytes32(0), "");
        a.signature = _sign(bobKey, core.getTypedDataDigest(core.getAcceptanceHash(a)));
        vm.prank(relayer); // not a participant
        core.acceptCoordination(ih, a); // does not revert
        assertTrue(core.hasAccepted(ih, bob));
    }

    // ───────── E3: Expired status is never reported ─────────

    /// Spec §getCoordinationStatus: "MUST return ... Expired if the intent has expired and was not
    /// executed or cancelled". Reference returns the stored status, so it keeps reporting Proposed/Ready.
    function test_E3_status_expired_after_expiry() public {
        bytes32 ih = _propose(uint64(block.timestamp + 1 hours));
        vm.warp(block.timestamp + 2 hours);
        assertEq(uint8(_status(ih)), uint8(Status.Expired));
    }

    function test_E3b_ready_becomes_expired() public {
        uint64 exp = uint64(block.timestamp + 1 hours);
        bytes32 ih = _propose(exp);
        _accept(ih, aliceKey, exp);
        _accept(ih, bobKey, exp);
        assertEq(uint8(_status(ih)), uint8(Status.Ready));
        vm.warp(exp);
        assertEq(uint8(_status(ih)), uint8(Status.Expired));
    }

    // ───────── E4: expiry boundary (timestamp == expiry) ─────────

    /// Spec uses "expiry <= block.timestamp" as expired (propose, execute, attestation.expiry).
    /// Reference treats timestamp == expiry as still valid in accept and execute.
    function test_E4_accept_at_intent_expiry_reverts() public {
        uint64 exp = uint64(block.timestamp + 1 hours);
        bytes32 ih = _propose(exp);
        vm.warp(exp);
        IAgentCoordination.AcceptanceAttestation memory a =
            IAgentCoordination.AcceptanceAttestation(ih, bob, 0, exp + 1 hours, bytes32(0), "");
        a.signature = _sign(bobKey, core.getTypedDataDigest(core.getAcceptanceHash(a)));
        vm.prank(bob);
        vm.expectRevert(bytes("Intent expired"));
        core.acceptCoordination(ih, a);
    }

    function test_E4b_execute_at_intent_expiry_reverts() public {
        uint64 exp = uint64(block.timestamp + 1 hours);
        bytes32 ih = _propose(exp);
        _accept(ih, aliceKey, exp + 1 hours);
        _accept(ih, bobKey, exp + 1 hours);
        vm.warp(exp);
        IAgentCoordination.CoordinationPayload memory pl = _payload();
        vm.expectRevert(bytes("Intent expired"));
        core.executeCoordination(ih, pl, "");
    }

    function test_E4c_execute_at_acceptance_expiry_reverts() public {
        uint64 exp = uint64(block.timestamp + 2 hours);
        bytes32 ih = _propose(exp);
        uint64 accExp = uint64(block.timestamp + 1 hours);
        _accept(ih, aliceKey, accExp);
        _accept(ih, bobKey, exp);
        vm.warp(accExp);
        IAgentCoordination.CoordinationPayload memory pl = _payload();
        vm.expectRevert(bytes("Acceptance expired"));
        core.executeCoordination(ih, pl, "");
        vm.warp(accExp - 1);
        (bool ok,) = core.executeCoordination(ih, pl, "");
        assertTrue(ok);
    }

    // ───────── E5: cancel after expiry ─────────

    /// Spec §cancelCoordination: "On success: ... status MUST be Cancelled."
    /// Reference sets Expired when anyone cancels after expiry.
    function test_E5_cancel_after_expiry_sets_cancelled() public {
        bytes32 ih = _propose(uint64(block.timestamp + 1 hours));
        vm.prank(relayer);
        vm.expectRevert(bytes("Not authorised"));
        core.cancelCoordination(ih, "too early");
        vm.warp(block.timestamp + 1 hours);
        vm.prank(relayer);
        core.cancelCoordination(ih, "cleanup");
        assertEq(uint8(_status(ih)), uint8(Status.Cancelled));
    }

    // ───────── E6: lapsed acceptance, status undefined by spec ─────────

    /// All participants accepted, the intent is live, one acceptance has lapsed. The spec's status
    /// function has no case for this (Proposed needs "not all accepted", Ready needs "expiries not
    /// elapsed", Expired needs "intent expired"). Reference reports Ready while execute reverts.
    function test_E6_ready_with_lapsed_acceptance() public {
        uint64 exp = uint64(block.timestamp + 2 hours);
        bytes32 ih = _propose(exp);
        _accept(ih, aliceKey, uint64(block.timestamp + 1 hours));
        _accept(ih, bobKey, exp);
        vm.warp(block.timestamp + 90 minutes);
        assertEq(uint8(_status(ih)), uint8(Status.Ready));
        IAgentCoordination.CoordinationPayload memory pl = _payload();
        vm.expectRevert(bytes("Acceptance expired"));
        core.executeCoordination(ih, pl, "");
    }

    // ───────── E7: EIP-7702 EOAs ─────────

    /// Spec: "compatible with EOA and contract wallets via ECDSA and ERC-1271". The reference routes any
    /// address with code to ERC-1271, so an EIP-7702-delegated EOA's valid ECDSA signature is rejected
    /// unless its delegate implements ERC-1271.
    function test_E7_eip7702_eoa_ecdsa_accepted() public {
        NoopDelegate2 impl = new NoopDelegate2();
        vm.signAndAttachDelegation(address(impl), aliceKey);
        assertEq(alice.code.length, 23);
        IAgentCoordination.AgentIntent memory it = _intent(uint64(block.timestamp + 1 hours));
        bytes memory sig = _sign(aliceKey, core.getTypedDataDigest(core.getIntentHash(it)));
        core.proposeCoordination(it, sig, _payload());
    }
}
