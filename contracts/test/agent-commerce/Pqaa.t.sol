// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {PQAuthorityAccount} from "../../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "../utils/LmsTestSigner.sol";
import {
    AcceptanceAttestation,
    CoordinationPayload,
    Status
} from "../../external/agent-commerce/erc8448/interfaces/IERC8001.sol";
import {AgentOrderAmendments} from "../../external/agent-commerce/erc8448/AgentOrderAmendments.sol";
import {TrustAttestation} from "../../external/agent-commerce/erc8107/ITrustRegistry.sol";
import {CommerceDesk} from "../../extensions/agent-commerce/CommerceDesk.sol";
import {TestToken} from "../agent-card/AgentCardBase.sol";
import {CommerceWorld} from "./CommerceWorld.sol";

/// The same story with real LMS signatures. The owner and the agent are PQAuthorityAccounts; the agent's key has a grant for five
/// functions of the desk. The owner's endorsement of the validator is an ERC-1271 approval, and so are the acceptances of a provider
/// that uses such an account too.
contract CommercePqaaTest is CommerceWorld {
    using LmsTestSigner for LmsTestSigner.Key;

    LmsTestSigner.Key ownerKey;
    LmsTestSigner.Key agentMaster;
    LmsTestSigner.Key agentKey;
    LmsTestSigner.Key providerMaster;
    PQAuthorityAccount treasury;
    PQAuthorityAccount purchasing;
    PQAuthorityAccount provider;
    bytes32[] scope;
    uint256 leaf;
    uint256 providerLeaf;
    bytes32 pqNode;

    function _verum() internal pure override returns (bool) {
        return true;
    }

    function setUp() public {
        vm.warp(T0);
        ownerKey = _key("owner");
        agentMaster = _key("agent's master");
        agentKey = _key("agent");
        providerMaster = _key("provider");
        treasury = new PQAuthorityAccount(_keyId(ownerKey));
        purchasing = new PQAuthorityAccount(_keyId(agentMaster));
        provider = new PQAuthorityAccount(_keyId(providerMaster));
        owner = address(treasury);
        agent = address(purchasing);
        _world();
        pqNode = _name(_node(_node(0, "eth"), "provider"), "inference-pq", address(provider), address(provider));
        _endorse(pqNode, uint64(T0 + 90 days), 2);
        assertTrue(
            _run(
                treasury,
                ownerKey,
                0,
                1,
                address(policy),
                abi.encodeWithSignature("Owner_approveMerchant(address)", provider)
            )
        );

        bytes4[5] memory f = [
            CommerceDesk.proposeOrder.selector,
            CommerceDesk.openOrder.selector,
            CommerceDesk.proposeAmendment.selector,
            CommerceDesk.reconcile.selector,
            CommerceDesk.settle.selector
        ];
        for (uint256 i; i < 5; ++i) {
            scope.push(_callItem(address(desk), f[i]));
        }
        account = purchasing;
        PQAuthorityAccount.GrantRequest memory r = _grantReq(0, 0, _keyId(agentKey), _scope(scope), 0, 0, 32);
        r.validUntil = uint64(T0 + 60 days);
        _grant(agentMaster, r, _noProofs());
    }

    /// The owner's account approves the EIP-712 message of ERC-8107, and the registry asks it by ERC-1271.
    function _ownerTrustSignature() internal override returns (bytes memory) {
        TrustAttestation memory t = _attestation(treasuryNode, validatorNode, 0, 1);
        bytes memory fields = abi.encode(t.trustorNode, t.trusteeNode, uint8(t.level), t.scope, t.expiry, t.nonce);
        bytes32 separator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("TrustRegistry"),
                keccak256("1"),
                block.chainid,
                address(registry)
            )
        );
        bytes32 digest = _approve(treasury, ownerKey, 0, separator, registry.TRUST_ATTESTATION_TYPEHASH(), fields);
        assertEq(digest, registry.hashAttestation(t));
        return "";
    }

    function _approve(
        PQAuthorityAccount who,
        LmsTestSigner.Key memory k,
        uint256 q,
        bytes32 separator,
        bytes32 typeHash,
        bytes memory fields
    ) internal returns (bytes32) {
        account = who;
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest(
            0, q, separator, typeHash, fields, uint64(block.timestamp + 1 hours), uint64(block.timestamp + 1 hours)
        );
        return who.approveTyped(r, _auth(k, q, _approveHash(r), _noProofs()));
    }

    function _run(
        PQAuthorityAccount who,
        LmsTestSigner.Key memory k,
        uint256 grantId,
        uint256 q,
        address target,
        bytes memory data
    ) internal returns (bool ok) {
        account = who;
        PQAuthorityAccount.ExecuteRequest memory r = PQAuthorityAccount.ExecuteRequest(
            grantId, q, target, 0, data, 6_000_000, uint64(block.timestamp + 1 hours)
        );
        bytes32[][] memory proofs = _noProofs();
        if (grantId != 0) {
            bytes32 item = _callItem(target, bytes4(data));
            for (uint256 i; i < scope.length; ++i) {
                if (scope[i] == item) proofs = _single(_proof(scope, i));
            }
            if (proofs.length == 0) proofs = _single(_proof(scope, 0));
        }
        (ok,) = who.execute(r, _auth(k, q, _execHash(r), proofs));
    }

    function _agentRuns(bytes memory data) internal returns (bool) {
        return _run(purchasing, agentKey, 1, leaf++, address(desk), data);
    }

    function _pqAccept(address at, bytes32 intentHash) internal {
        bytes memory fields = abi.encode(intentHash, address(provider), uint64(0), SOON, bytes32(0));
        _approve(
            provider,
            providerMaster,
            providerLeaf++,
            _separatorAt(at),
            keccak256(
                "AcceptanceAttestation(bytes32 intentHash,address participant,uint64 nonce,uint64 expiry,bytes32 conditionsHash)"
            ),
            fields
        );
        AcceptanceAttestation memory a = AcceptanceAttestation(intentHash, address(provider), 0, SOON, 0, "");
        assertTrue(
            _run(
                provider,
                providerMaster,
                0,
                providerLeaf++,
                at,
                abi.encodeCall(coordinator.acceptCoordination, (intentHash, a))
            )
        );
    }

    function test_the_scenario_with_post_quantum_keys() public {
        address p = address(provider);
        CoordinationPayload memory first = desk.orderPayload(p, AI, _terms(100), block.timestamp);
        vm.recordLogs();
        assertTrue(_agentRuns(abi.encodeCall(desk.proposeOrder, (p, AI, _terms(100), SOON, _path(pqNode)))));
        bytes32 id = _lastIntent(address(coordinator));
        _pqAccept(address(coordinator), id);
        assertTrue(_agentRuns(abi.encodeCall(desk.openOrder, (id, first, _path(pqNode)))));
        bytes memory agree = abi.encodeCall(orders.agreeOrder, (id, orders.hashTerms(_terms(100))));
        assertTrue(_run(provider, providerMaster, 0, providerLeaf++, address(orders), agree));
        assertEq(_available(), 400);

        CoordinationPayload memory second = _amendmentPayload(id, _terms(220), SOON);
        assertTrue(_agentRuns(abi.encodeCall(desk.proposeAmendment, (id, _terms(220), SOON, _path(pqNode)))));
        bytes32 intent = _lastIntent(address(orders));
        assertEq(intent, desk.amendment(id));
        _pqAccept(address(orders), intent);
        (bool success,) = orders.executeCoordination(intent, second, "");
        assertTrue(success);
        assertTrue(_agentRuns(abi.encodeCall(desk.reconcile, (id))));
        assertEq(_available(), 280);

        (,,, uint64 revision, bytes32 termsHash,,,) = orders.getAmendmentState(id);
        bytes memory submit = abi.encodeCall(orders.submitWork, (id, revision, termsHash, "result"));
        assertTrue(_run(provider, providerMaster, 0, providerLeaf++, address(orders), submit));
        assertTrue(_agentRuns(abi.encodeCall(desk.settle, (id, "result"))));
        assertEq(token.balanceOf(p), 220);
        assertEq(_available(), 280);
    }

    function _lastIntent(address at) internal returns (bytes32 id) {
        Vm.Log[] memory l = vm.getRecordedLogs();
        for (uint256 i; i < l.length; ++i) {
            if (
                l[i].emitter == at
                    && l[i].topics[0] == keccak256("CoordinationProposed(bytes32,address,bytes32,uint256,uint256)")
            ) {
                id = l[i].topics[1];
            }
        }
    }

    /// The agent's key has no grant for the owner's functions, for the token or for the account's own approvals.
    function test_the_agents_key_is_bounded_by_its_grant() public {
        vm.expectRevert(PQAuthorityAccount.OutOfScope.selector);
        this.agentCalls(address(token), abi.encodeCall(TestToken.transfer, (agent, 1)));
        vm.expectRevert(PQAuthorityAccount.OutOfScope.selector);
        this.agentCalls(address(desk), abi.encodeCall(desk.withdraw, (1)));
        vm.expectRevert(PQAuthorityAccount.OutOfScope.selector);
        this.agentCalls(address(orders), abi.encodeCall(orders.invalidateAmendments, (bytes32(0))));
        // Inside its scope the mandate still decides: the account's transaction lands, and the desk refuses.
        assertFalse(_agentRuns(abi.encodeCall(desk.proposeOrder, (providerB, AI, _terms(100), SOON, _path(bNode)))));
    }

    function agentCalls(address target, bytes memory data) external {
        _run(purchasing, agentKey, 1, leaf, target, data);
    }

    function test_the_owner_freezes_with_a_post_quantum_key() public {
        assertTrue(_run(treasury, ownerKey, 0, 2, address(desk), abi.encodeCall(desk.freeze, ())));
        assertEq(policy.Mandate_book().status, 1);
        assertTrue(_run(treasury, ownerKey, 0, 3, address(policy), abi.encodeWithSignature("Owner_unfreeze()")));
        assertEq(policy.Mandate_book().status, 0);
    }
}
