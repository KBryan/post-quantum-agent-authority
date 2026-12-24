// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";
import {RelayedAgentCoordination} from "../extensions/erc8001-relayed/RelayedAgentCoordination.sol";
import {IERC8001RelayedAcceptance} from "../extensions/erc8001-relayed/IERC8001RelayedAcceptance.sol";
import {IAgentCoordination, Status} from "../extensions/erc8001-relayed/IAgentCoordination.sol";

/// The flow of `Erc8001IntegrationTest` on a coordinator that enforces ERC-8001's caller rule and offers the
/// relayed-acceptance extension: three post-quantum agents, one relayer without authority, no ECDSA key.
/// Also the rules of the extension itself.
contract Erc8001RelayedAcceptanceTest is PQAABase {
    using LmsTestSigner for LmsTestSigner.Key;

    bytes32 constant INTENT_TYPEHASH = keccak256(
        "AgentIntent(bytes32 payloadHash,uint64 expiry,uint64 nonce,address agentId,bytes32 coordinationType,uint256 coordinationValue,address[] participants)"
    );
    bytes32 constant ACCEPT_TYPEHASH = keccak256(
        "AcceptanceAttestation(bytes32 intentHash,address participant,uint64 nonce,uint64 expiry,bytes32 conditionsHash)"
    );

    struct Agent {
        PQAuthorityAccount acct;
        LmsTestSigner.Key masterKey;
        LmsTestSigner.Key agentKey;
        uint256 grantId;
        bytes32[] items;
        uint256 nextAgentLeaf;
    }

    RelayedAgentCoordination coord;
    Agent[3] agents;
    address relayer = address(0xBEEF);

    function setUp() public {
        coord = new RelayedAgentCoordination();
        bytes32 dom = coord.getDomainSeparator();
        for (uint256 i; i < 3; ++i) {
            Agent storage a = agents[i];
            a.masterKey = _key(string.concat("master-", vm.toString(i)));
            a.agentKey = _key(string.concat("agent-", vm.toString(i)));
            a.acct = new PQAuthorityAccount(_keyId(a.masterKey));
            a.items.push(_approveItem(dom, INTENT_TYPEHASH));
            a.items.push(_approveItem(dom, ACCEPT_TYPEHASH));
            account = a.acct;
            a.grantId =
                _grant(a.masterKey, _grantReq(0, 0, _keyId(a.agentKey), _scope(a.items), 0, 0, 100), _noProofs());
        }
    }

    function _sortedParticipants() internal view returns (address[] memory ps) {
        ps = new address[](3);
        for (uint256 i; i < 3; ++i) {
            ps[i] = address(agents[i].acct);
        }
        for (uint256 i; i < 3; ++i) {
            for (uint256 j = i + 1; j < 3; ++j) {
                if (ps[j] < ps[i]) (ps[i], ps[j]) = (ps[j], ps[i]);
            }
        }
    }

    function _approve(Agent storage a, bytes32 typeHash, bytes memory encodedData, uint256 itemIndex)
        internal
        returns (bytes32)
    {
        return _approve(a, typeHash, encodedData, itemIndex, uint64(block.timestamp + 1 hours));
    }

    function _approve(
        Agent storage a,
        bytes32 typeHash,
        bytes memory encodedData,
        uint256 itemIndex,
        uint64 approvalExpiry
    ) internal returns (bytes32) {
        account = a.acct;
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: a.grantId,
            nonce: a.nextAgentLeaf,
            domainSeparator: coord.getDomainSeparator(),
            typeHash: typeHash,
            encodedData: encodedData,
            approvalExpiry: approvalExpiry,
            deadline: uint64(block.timestamp + 10 minutes)
        });
        PQAuthorityAccount.Auth memory auth =
            _auth(a.agentKey, a.nextAgentLeaf, _approveHash(r), _single(_proof(a.items, itemIndex)));
        a.nextAgentLeaf++;
        vm.prank(relayer);
        return a.acct.approveTyped(r, auth);
    }

    function _intent()
        internal
        view
        returns (IAgentCoordination.AgentIntent memory it, IAgentCoordination.CoordinationPayload memory pl)
    {
        pl = IAgentCoordination.CoordinationPayload({
            version: keccak256("v1"),
            coordinationType: keccak256("PQAA_DEMO_V1"),
            coordinationData: abi.encode("split the harvest 40/30/30"),
            conditionsHash: bytes32(0),
            timestamp: block.timestamp,
            metadata: ""
        });
        it = IAgentCoordination.AgentIntent({
            payloadHash: coord.getPayloadHash(pl),
            expiry: uint64(block.timestamp + 1 hours),
            nonce: 1,
            agentId: address(agents[0].acct),
            coordinationType: pl.coordinationType,
            coordinationValue: 0,
            participants: _sortedParticipants()
        });
    }

    function _intentEncoded(IAgentCoordination.AgentIntent memory it) internal pure returns (bytes memory) {
        return abi.encode(
            it.payloadHash,
            it.expiry,
            it.nonce,
            it.agentId,
            it.coordinationType,
            it.coordinationValue,
            keccak256(abi.encodePacked(it.participants))
        );
    }

    function _acceptance(bytes32 intentHash, address participant)
        internal
        view
        returns (IAgentCoordination.AcceptanceAttestation memory)
    {
        return IAgentCoordination.AcceptanceAttestation({
            intentHash: intentHash,
            participant: participant,
            nonce: 0,
            expiry: uint64(block.timestamp + 30 minutes),
            conditionsHash: bytes32(0),
            signature: "" // ERC-1271 standing approval; no signature bytes needed
        });
    }

    function _acceptEncoded(IAgentCoordination.AcceptanceAttestation memory at) internal pure returns (bytes memory) {
        return abi.encode(at.intentHash, at.participant, at.nonce, at.expiry, at.conditionsHash);
    }

    function _propose() internal returns (bytes32 intentHash, IAgentCoordination.CoordinationPayload memory pl) {
        IAgentCoordination.AgentIntent memory it;
        (it, pl) = _intent();
        _approve(agents[0], INTENT_TYPEHASH, _intentEncoded(it), 0);
        vm.prank(relayer);
        intentHash = coord.proposeCoordination(it, "", pl);
    }

    /// An acceptance that agent `i` has approved.
    function _approved(uint256 i, bytes32 intentHash)
        internal
        returns (IAgentCoordination.AcceptanceAttestation memory at)
    {
        at = _acceptance(intentHash, address(agents[i].acct));
        _approve(agents[i], ACCEPT_TYPEHASH, _acceptEncoded(at), 1);
    }

    function _acceptedCount(bytes32 intentHash) internal view returns (uint256) {
        (,,, address[] memory acceptedBy,) = coord.getCoordinationStatus(intentHash);
        return acceptedBy.length;
    }

    function _relay(bytes32 intentHash, IAgentCoordination.AcceptanceAttestation memory at) internal returns (bool) {
        vm.prank(relayer);
        return coord.acceptCoordinationFor(intentHash, at);
    }

    function test_three_pq_agents_coordinate_through_a_relayer() public {
        (bytes32 ih, IAgentCoordination.CoordinationPayload memory pl) = _propose();
        assertEq(_acceptedCount(ih), 0, "proposing is not accepting");
        for (uint256 i; i < 3; ++i) {
            IAgentCoordination.AcceptanceAttestation memory at = _approved(i, ih);
            vm.expectEmit(true, true, false, true, address(coord));
            emit IAgentCoordination.CoordinationAccepted(ih, at.participant, coord.getAcceptanceHash(at), i + 1, 3);
            assertEq(_relay(ih, at), i == 2, "true only for the last acceptance");
        }
        (Status st,,,,) = coord.getCoordinationStatus(ih);
        assertEq(uint8(st), uint8(Status.Ready));
        vm.prank(relayer);
        (bool ok,) = coord.executeCoordination(ih, pl, "");
        assertTrue(ok);
    }

    /// The base function keeps ERC-8001's rule: the caller must be a participant.
    function test_base_function_still_refuses_the_relayer() public {
        (bytes32 ih,) = _propose();
        IAgentCoordination.AcceptanceAttestation memory at = _approved(1, ih);
        vm.prank(relayer);
        vm.expectRevert(bytes("Caller not participant"));
        coord.acceptCoordination(ih, at);
        assertFalse(_relay(ih, at)); // the refused attestation was not consumed
        assertEq(_acceptedCount(ih), 1);
    }

    function test_revoked_agent_cannot_accept_through_a_relayer() public {
        (bytes32 ih,) = _propose();
        IAgentCoordination.AcceptanceAttestation memory at = _approved(1, ih);
        account = agents[1].acct;
        uint256 g = agents[1].grantId;
        uint64 dl = uint64(block.timestamp + 1 hours);
        agents[1].acct.revoke(0, 1, g, dl, _auth(agents[1].masterKey, 1, _revokeHash(0, 1, g, dl), _noProofs()));
        vm.expectRevert(bytes("Bad acceptance signature"));
        _relay(ih, at);
    }

    /// A relayer cannot change what was signed, or accept without a signature.
    function test_relayer_cannot_alter_or_invent_an_acceptance() public {
        (bytes32 ih,) = _propose();
        IAgentCoordination.AcceptanceAttestation memory at = _acceptance(ih, address(agents[1].acct));
        vm.expectRevert(bytes("Bad acceptance signature"));
        _relay(ih, at); // nothing approved yet
        at = _approved(1, ih);
        at.expiry += 1;
        vm.expectRevert(bytes("Bad acceptance signature"));
        _relay(ih, at);
    }

    /// Validly signed by somebody the intent does not list.
    function test_relayed_outsider_is_refused() public {
        (bytes32 ih,) = _propose();
        (address outsider, uint256 key) = makeAddrAndKey("outsider");
        IAgentCoordination.AcceptanceAttestation memory at = _acceptance(ih, outsider);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, coord.getTypedDataDigest(coord.getAcceptanceHash(at)));
        at.signature = abi.encodePacked(r, s, v);
        vm.expectRevert(bytes("Not participant"));
        _relay(ih, at);
    }

    /// The two functions share one record, so an acceptance counts once.
    function test_an_acceptance_counts_once_across_both_functions() public {
        (bytes32 ih,) = _propose();
        IAgentCoordination.AcceptanceAttestation memory at = _approved(1, ih);
        _relay(ih, at);
        vm.expectRevert(bytes("Already accepted"));
        _relay(ih, at);
        vm.prank(address(agents[1].acct));
        vm.expectRevert(bytes("Already accepted"));
        coord.acceptCoordination(ih, at);
        assertEq(_acceptedCount(ih), 1);
    }

    function test_relayed_acceptance_respects_expiry_and_intent() public {
        (bytes32 ih,) = _propose();
        IAgentCoordination.AcceptanceAttestation memory at = _approved(1, ih);
        vm.expectRevert(bytes("Unknown intent"));
        _relay(bytes32(uint256(1)), at);
        uint256 start = block.timestamp;
        vm.warp(at.expiry);
        vm.expectRevert(bytes("Acceptance expired"));
        _relay(ih, at);
        vm.warp(start + 1 hours);
        vm.expectRevert(bytes("Intent expired"));
        _relay(ih, at);
    }

    /// An acceptance of `ih` by agent 1 that expires `ttl` seconds from now.
    function _shortLived(bytes32 ih, uint256 ttl)
        internal
        view
        returns (IAgentCoordination.AcceptanceAttestation memory at)
    {
        at = _acceptance(ih, address(agents[1].acct));
        at.expiry = uint64(block.timestamp + ttl);
    }

    /// Anybody without a role: neither a participant nor the relayer the signer chose.
    function _outsiderSubmits(bytes32 ih, IAgentCoordination.AcceptanceAttestation memory at) internal {
        vm.prank(address(0xBAD));
        coord.acceptCoordinationFor(ih, at);
    }

    /// Agent 1 signs an attestation that expires in 5 minutes, a relayer withholds it, and agent 1 signs one that
    /// expires in 30. An outsider submits the old one first: it is final, so the renewal is refused, and the intent
    /// expires with the old one.
    function test_an_older_attestation_blocks_its_renewal() public {
        (bytes32 ih, IAgentCoordination.CoordinationPayload memory pl) = _propose();
        IAgentCoordination.AcceptanceAttestation memory old = _shortLived(ih, 5 minutes);
        _approve(agents[1], ACCEPT_TYPEHASH, _acceptEncoded(old), 1);
        IAgentCoordination.AcceptanceAttestation memory renewed = _approved(1, ih);
        assertGt(renewed.expiry, old.expiry);

        _outsiderSubmits(ih, old);
        vm.expectRevert(bytes("Already accepted"));
        _relay(ih, renewed);
        // Submitting it oneself does not help either.
        vm.prank(address(agents[1].acct));
        vm.expectRevert(bytes("Already accepted"));
        coord.acceptCoordination(ih, renewed);

        IAgentCoordination.AcceptanceAttestation memory at0 = _approved(0, ih);
        IAgentCoordination.AcceptanceAttestation memory at2 = _approved(2, ih);
        _relay(ih, at0);
        assertTrue(_relay(ih, at2));
        (Status st,,,,) = coord.getCoordinationStatus(ih);
        assertEq(uint8(st), uint8(Status.Ready));

        vm.warp(old.expiry); // the renewal and the intent have 25 minutes or more left
        (st,,,,) = coord.getCoordinationStatus(ih);
        assertEq(uint8(st), uint8(Status.Expired));
        vm.expectRevert(bytes("Acceptance expired"));
        coord.executeCoordination(ih, pl, "");
    }

    /// With one participant the old attestation makes the intent Ready, so the renewal meets the status check first.
    function test_an_older_attestation_blocks_its_renewal_with_one_participant() public {
        (IAgentCoordination.AgentIntent memory it, IAgentCoordination.CoordinationPayload memory pl) = _intent();
        it.agentId = address(agents[1].acct);
        it.participants = new address[](1);
        it.participants[0] = it.agentId;
        _approve(agents[1], INTENT_TYPEHASH, _intentEncoded(it), 0);
        bytes32 ih = coord.proposeCoordination(it, "", pl);
        IAgentCoordination.AcceptanceAttestation memory old = _shortLived(ih, 5 minutes);
        _approve(agents[1], ACCEPT_TYPEHASH, _acceptEncoded(old), 1);
        IAgentCoordination.AcceptanceAttestation memory renewed = _approved(1, ih);
        _outsiderSubmits(ih, old);
        vm.expectRevert(bytes("Not proposed"));
        _relay(ih, renewed);
    }

    /// `PQAuthorityAccount` can withdraw an attestation nobody has submitted by revoking the grant that approved it.
    /// The grant can approve nothing afterwards, so here the master approves the renewal.
    function test_withdrawing_by_revocation_lets_the_renewal_in() public {
        (bytes32 ih,) = _propose();
        IAgentCoordination.AcceptanceAttestation memory old = _shortLived(ih, 5 minutes);
        _approve(agents[1], ACCEPT_TYPEHASH, _acceptEncoded(old), 1);
        Agent storage a = agents[1];
        account = a.acct;
        uint64 dl = uint64(block.timestamp + 10 minutes);
        a.acct.revoke(0, 1, a.grantId, dl, _auth(a.masterKey, 1, _revokeHash(0, 1, a.grantId, dl), _noProofs()));

        IAgentCoordination.AcceptanceAttestation memory renewed = _acceptance(ih, address(a.acct));
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: 0,
            nonce: 2,
            domainSeparator: coord.getDomainSeparator(),
            typeHash: ACCEPT_TYPEHASH,
            encodedData: _acceptEncoded(renewed),
            approvalExpiry: uint64(block.timestamp + 1 hours),
            deadline: dl
        });
        a.acct.approveTyped(r, _auth(a.masterKey, 2, _approveHash(r), _noProofs()));

        vm.expectRevert(bytes("Bad acceptance signature"));
        _outsiderSubmits(ih, old);
        _relay(ih, renewed);
        assertEq(_acceptedCount(ih), 1);
    }

    /// The same agent can instead replace the approval by one that ends now. `approveTyped` needs an expiry after the
    /// current block's time, and the approval is valid up to and including it: until then an outsider can still
    /// submit the old attestation.
    function test_withdrawing_by_a_short_approval_works_only_once_it_has_passed() public {
        (bytes32 ih,) = _propose();
        IAgentCoordination.AcceptanceAttestation memory old = _shortLived(ih, 5 minutes);
        _approve(agents[1], ACCEPT_TYPEHASH, _acceptEncoded(old), 1);
        IAgentCoordination.AcceptanceAttestation memory renewed = _approved(1, ih);
        uint256 start = block.timestamp;
        _approve(agents[1], ACCEPT_TYPEHASH, _acceptEncoded(old), 1, uint64(start + 1));

        uint256 snap = vm.snapshotState();
        vm.warp(start + 1);
        _outsiderSubmits(ih, old); // still valid, and it blocks the renewal
        vm.expectRevert(bytes("Already accepted"));
        _relay(ih, renewed);
        vm.revertToState(snap);

        vm.warp(start + 2);
        vm.expectRevert(bytes("Bad acceptance signature"));
        _outsiderSubmits(ih, old);
        _relay(ih, renewed);
        assertEq(_acceptedCount(ih), 1);
    }

    /// Too late: once the old attestation is recorded, revoking its grant does not let the renewal in.
    function test_withdrawing_after_submission_does_not_help() public {
        (bytes32 ih,) = _propose();
        IAgentCoordination.AcceptanceAttestation memory old = _shortLived(ih, 5 minutes);
        _approve(agents[1], ACCEPT_TYPEHASH, _acceptEncoded(old), 1);
        _outsiderSubmits(ih, old);
        Agent storage a = agents[1];
        account = a.acct;
        uint64 dl = uint64(block.timestamp + 10 minutes);
        a.acct.revoke(0, 1, a.grantId, dl, _auth(a.masterKey, 1, _revokeHash(0, 1, a.grantId, dl), _noProofs()));
        assertEq(_acceptedCount(ih), 1);
        IAgentCoordination.AcceptanceAttestation memory renewed = _acceptance(ih, address(a.acct));
        vm.expectRevert(bytes("Already accepted"));
        _relay(ih, renewed);
    }

    function test_interface_detection() public view {
        assertEq(type(IERC8001RelayedAcceptance).interfaceId, IERC8001RelayedAcceptance.acceptCoordinationFor.selector);
        assertTrue(coord.supportsInterface(type(IERC8001RelayedAcceptance).interfaceId));
        assertTrue(coord.supportsInterface(0x01ffc9a7));
        assertFalse(coord.supportsInterface(0xffffffff));
    }
}
