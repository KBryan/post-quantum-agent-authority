// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// TEST ONLY. The vendored ERC-8001 reference with a switch where ERC-8107 trust would be asked in the executing transaction.
// The switch is a stub: contracts/test/continuity/TrustGatedCoordination.sol asks the real registry, outside a reveal.
import {AgentCoordination} from "external/erc8001/contracts/AgentCoordination.sol";

contract GatedCoordination is AgentCoordination {
    bool public trusted = true;

    function revokeTrust() external {
        trusted = false;
    }

    function _executeInternal(bytes32, CoordinationPayload calldata payload, bytes calldata, CoordinationState storage)
        internal
        view
        override
        returns (bool, bytes memory)
    {
        require(trusted, "Gate rejected");
        return (true, payload.coordinationData);
    }
}
