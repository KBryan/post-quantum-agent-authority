// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.26;

import {IAgentCoordination} from "./IAgentCoordination.sol";

/// Optional extension of ERC-8001. The ERC-165 identifier is the selector of its only function.
interface IERC8001RelayedAcceptance {
    /// Records the acceptance of `attestation.participant`. Any caller may submit it.
    function acceptCoordinationFor(bytes32 intentHash, IAgentCoordination.AcceptanceAttestation calldata attestation)
        external
        returns (bool allAccepted);
}
