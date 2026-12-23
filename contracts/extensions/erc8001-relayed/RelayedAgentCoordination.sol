// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.26;

import {AgentCoordination} from "./AgentCoordination.sol";
import {IERC8001RelayedAcceptance} from "./IERC8001RelayedAcceptance.sol";

/// ERC-8001 coordinator with relayed acceptance. `acceptCoordination` keeps its caller check.
contract RelayedAgentCoordination is AgentCoordination, IERC8001RelayedAcceptance {
    /// @inheritdoc IERC8001RelayedAcceptance
    function acceptCoordinationFor(bytes32 intentHash, AcceptanceAttestation calldata attestation)
        external
        nonReentrant
        returns (bool allAccepted)
    {
        // The signer stands in for the caller; the signer's own membership and signature are still checked
        return _accept(intentHash, attestation, attestation.participant);
    }

    /// ERC-165
    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 || interfaceId == type(IERC8001RelayedAcceptance).interfaceId;
    }
}
