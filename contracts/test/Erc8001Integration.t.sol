// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";
import {AgentCoordination} from "../external/erc8001/contracts/AgentCoordination.sol";
import {IAgentCoordination, Status} from "../external/erc8001/contracts/IAgentCoordination.sol";

/// End-to-end: three post-quantum agents coordinate through the UNMODIFIED ERC-8001 reference
/// implementation. Each agent is a PQAuthorityAccount whose master key delegates a narrowly scoped
/// agent key. The agent key may only approve ERC-8001 intents and acceptances for this one coordination
/// contract. A relayer with no authority submits every transaction. No ECDSA key holds authority anywhere.
contract Erc8001IntegrationTest is PQAABase {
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

    AgentCoordination coord;
    Agent[3] agents;
    address relayer = address(0xBEEF);

    function setUp() public {
        coord = new AgentCoordination();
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
        account = a.acct;
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: a.grantId,
            nonce: a.nextAgentLeaf,
            domainSeparator: coord.getDomainSeparator(),
            typeHash: typeHash,
            encodedData: encodedData,
            approvalExpiry: uint64(block.timestamp + 1 hours),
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

    function test_three_pq_agents_coordinate_via_erc8001() public {
        (IAgentCoordination.AgentIntent memory it, IAgentCoordination.CoordinationPayload memory pl) = _intent();

        // 1. Proposer's agent key approves the intent; the relayer proposes with an empty signature.
        bytes32 d = _approve(agents[0], INTENT_TYPEHASH, _intentEncoded(it), 0);
        assertEq(d, coord.getTypedDataDigest(coord.getIntentHash(it)), "digest must match ERC-8001");
        vm.prank(relayer);
        bytes32 intentHash = coord.proposeCoordination(it, "", pl);

        // 2. Every participant's agent key approves its acceptance; the relayer submits it.
        for (uint256 i; i < 3; ++i) {
            IAgentCoordination.AcceptanceAttestation memory at = _acceptance(intentHash, address(agents[i].acct));
            _approve(agents[i], ACCEPT_TYPEHASH, _acceptEncoded(at), 1);
            vm.prank(relayer);
            coord.acceptCoordination(intentHash, at);
        }
        (Status st,,,,) = coord.getCoordinationStatus(intentHash);
        assertEq(uint8(st), uint8(Status.Ready));

        // 3. Execute.
        vm.prank(relayer);
        (bool ok,) = coord.executeCoordination(intentHash, pl, "");
        assertTrue(ok);
        (st,,,,) = coord.getCoordinationStatus(intentHash);
        assertEq(uint8(st), uint8(Status.Executed));
    }

    /// P5 across standards: revoking an agent's grant withdraws its pending ERC-8001 acceptance.
    function test_revoked_agent_cannot_accept() public {
        (IAgentCoordination.AgentIntent memory it, IAgentCoordination.CoordinationPayload memory pl) = _intent();
        _approve(agents[0], INTENT_TYPEHASH, _intentEncoded(it), 0);
        bytes32 intentHash = coord.proposeCoordination(it, "", pl);

        IAgentCoordination.AcceptanceAttestation memory at = _acceptance(intentHash, address(agents[1].acct));
        _approve(agents[1], ACCEPT_TYPEHASH, _acceptEncoded(at), 1);

        // Agent 1's master revokes the agent grant before the relayer submits the acceptance.
        account = agents[1].acct;
        uint256 g = agents[1].grantId;
        uint64 dl = uint64(block.timestamp + 1 hours);
        agents[1].acct.revoke(0, 1, g, dl, _auth(agents[1].masterKey, 1, _revokeHash(0, 1, g, dl), _noProofs()));

        vm.expectRevert(bytes("Bad acceptance signature"));
        coord.acceptCoordination(intentHash, at);
    }

    /// The agent key cannot approve an ERC-8001 message for a different coordination contract.
    function test_agent_scope_is_bound_to_one_contract() public {
        AgentCoordination other = new AgentCoordination();
        Agent storage a = agents[0];
        account = a.acct;
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: a.grantId,
            nonce: 5,
            domainSeparator: other.getDomainSeparator(),
            typeHash: INTENT_TYPEHASH,
            encodedData: "",
            approvalExpiry: uint64(block.timestamp + 1 hours),
            deadline: uint64(block.timestamp + 10 minutes)
        });
        PQAuthorityAccount.Auth memory auth = _auth(a.agentKey, 5, _approveHash(r), _single(_proof(a.items, 0)));
        vm.expectRevert(PQAuthorityAccount.OutOfScope.selector);
        a.acct.approveTyped(r, auth);
    }

    function test_gas_profile() public {
        (IAgentCoordination.AgentIntent memory it, IAgentCoordination.CoordinationPayload memory pl) = _intent();
        uint256 g0 = gasleft();
        _approve(agents[0], INTENT_TYPEHASH, _intentEncoded(it), 0);
        uint256 approveGas = g0 - gasleft();
        g0 = gasleft();
        bytes32 intentHash = coord.proposeCoordination(it, "", pl);
        uint256 proposeGas = g0 - gasleft();
        IAgentCoordination.AcceptanceAttestation memory at = _acceptance(intentHash, address(agents[0].acct));
        _approve(agents[0], ACCEPT_TYPEHASH, _acceptEncoded(at), 1);
        g0 = gasleft();
        coord.acceptCoordination(intentHash, at);
        uint256 acceptGas = g0 - gasleft();
        emit log_named_uint("approveTyped incl. test-signer cost (not comparable; see bench)", approveGas);
        emit log_named_uint("proposeCoordination via ERC-1271 standing approval", proposeGas);
        emit log_named_uint("acceptCoordination via ERC-1271 standing approval", acceptGas);
    }
}
