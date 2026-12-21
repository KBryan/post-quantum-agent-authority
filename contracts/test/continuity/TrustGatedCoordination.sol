// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// TEST-ONLY application policy for the authority continuity study
// (docs/research/pq-authority-continuity/integrated-coordination.md). It is NOT part of
// ERC-8001 or ERC-8107. It uses the extension hook the ERC-8001 reference provides,
// `_executeInternal`, to apply an ERC-8107 identity gate to every participant in the
// executing transaction, which is where ERC-8107 asks a coordinator to evaluate trust.
// A failed gate reverts, so the intent stays Ready and no consent is consumed.

import {AgentCoordination} from "../../external/erc8001/contracts/AgentCoordination.sol";
import {ITrustRegistry, ValidationParams, TrustPath} from "../../external/erc8107/contracts/ITrustRegistry.sol";

contract TrustGatedCoordination is AgentCoordination {
    bytes32 public constant GATE_TYPE = keccak256("PQAA.continuity.trust-gated");

    ITrustRegistry public immutable registry;

    error GateRejected(address participant);

    constructor(ITrustRegistry registry_, bytes32 gatekeeperNode, ValidationParams memory params) {
        registry = registry_;
        registry_.setIdentityGate(GATE_TYPE, gatekeeperNode, params);
    }

    /// executionData = abi.encode(bytes32[][] paths), one path per participant, in the
    /// participants' canonical order.
    function _executeInternal(
        bytes32,
        CoordinationPayload calldata payload,
        bytes calldata executionData,
        CoordinationState storage state
    ) internal view override returns (bool success, bytes memory result) {
        bytes32[][] memory paths = abi.decode(executionData, (bytes32[][]));
        address[] storage ps = state.participants;
        require(paths.length == ps.length, "one path per participant");
        for (uint256 i; i < ps.length; ++i) {
            if (!registry.validateParticipantAddress(address(this), GATE_TYPE, ps[i], TrustPath(paths[i]))) {
                revert GateRejected(ps[i]);
            }
        }
        return (true, payload.coordinationData);
    }
}
