// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.30;

// TEST-ONLY. A small ERC-1271 account whose authority changes, and a coordinator that applies an authority model and a
// trust policy, chosen independently. Nothing here is a proposal, and nothing here is part of ERC-8001, ERC-8107 or ERC-8580.

import {AgentCoordination} from "external/erc8001/contracts/AgentCoordination.sol";
import {ITrustRegistry, ValidationParams, TrustPath, TrustLevel} from "external/erc8107/contracts/ITrustRegistry.sol";

/// One signer, a guardian that can freeze the account and install another signer, and a counter of all these changes.
contract EpochWallet {
    address public signer;
    address public immutable guardian;
    uint64 public authorityEpoch;

    event AuthorityChanged(uint64 indexed epoch, address signer);

    constructor(address signer_, address guardian_) {
        signer = signer_;
        guardian = guardian_;
    }

    /// Rotation by the signer; freeze (signer 0) and recovery by the guardian.
    function setSigner(address next) external {
        require(msg.sender == guardian || (msg.sender == signer && next != address(0)), "not allowed");
        signer = next;
        emit AuthorityChanged(++authorityEpoch, next);
    }

    function isValidSignature(bytes32 hash, bytes calldata s) external view returns (bytes4) {
        address by = ecrecover(hash, uint8(s[64]), bytes32(s[:32]), bytes32(s[32:64]));
        return by != address(0) && by == signer ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

enum Authority { Snapshot, Live, Epoch }

/// The published reference with a policy in its execution hook. Interface, typed data and storage are unchanged.
///  - Live: each participant signs again at execution. The fresh signatures are in executionData.
///  - Epoch: coordinationData, which every participant's acceptance commits to, names each account's epoch.
///  - trust: the ERC-8107 gate, evaluated in the executing transaction. The paths are in executionData.
/// A refusal reverts, so the intent stays Ready.
contract PolicyCoordinator is AgentCoordination {
    bytes32 public constant GATE = keccak256("temporal-authority.test");
    bytes32 public constant EXECUTE = keccak256("temporal-authority.execute");
    Authority public immutable authority;
    ITrustRegistry public immutable registry; // zero: no trust policy

    constructor(Authority authority_, ITrustRegistry registry_, bytes32 gatekeeper) {
        authority = authority_;
        registry = registry_;
        if (address(registry_) != address(0)) {
            registry_.setIdentityGate(GATE, gatekeeper, ValidationParams(1, TrustLevel.Full, bytes32(0), true, new bytes32[](0)));
        }
    }

    function executeDigest(bytes32 intentHash) public view returns (bytes32) {
        return getTypedDataDigest(keccak256(abi.encode(EXECUTE, intentHash)));
    }

    function _executeInternal(
        bytes32 intentHash,
        CoordinationPayload calldata payload,
        bytes calldata executionData,
        CoordinationState storage state
    ) internal view override returns (bool, bytes memory) {
        address[] memory ps = state.participants;
        if (authority == Authority.Live) {
            (bytes[] memory fresh,) = abi.decode(executionData, (bytes[], bytes32[][]));
            for (uint256 i; i < ps.length; ++i) require(_isValidSig(ps[i], executeDigest(intentHash), fresh[i]), "authority: live");
        } else if (authority == Authority.Epoch) {
            uint64[] memory epochs = abi.decode(payload.coordinationData, (uint64[]));
            for (uint256 i; i < ps.length; ++i) {
                // An account with no code has one key for ever, so its epoch is constant.
                uint64 now_ = ps[i].code.length == 0 ? 0 : EpochWallet(ps[i]).authorityEpoch();
                require(now_ == epochs[i], "authority: epoch");
            }
        }
        if (address(registry) != address(0)) {
            (, bytes32[][] memory paths) = abi.decode(executionData, (bytes[], bytes32[][]));
            for (uint256 i; i < ps.length; ++i) {
                require(registry.validateParticipantAddress(address(this), GATE, ps[i], TrustPath(paths[i])), "trust");
            }
        }
        return (true, payload.coordinationData);
    }
}
