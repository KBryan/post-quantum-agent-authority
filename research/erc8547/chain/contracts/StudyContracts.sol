// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.30;

// TEST-ONLY contracts for research/erc8547. None of these is part of any ERC. They run on a local Anvil chain.

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {AgentCoordination} from "erc8001/AgentCoordination.sol";
import {ITrustRegistry, ValidationParams, TrustPath} from "erc8107/ITrustRegistry.sol";

contract StudyToken is ERC20("Study", "STDY") {
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}

/// Records a digest for the sender: the ERC-8373 "anchoring contract".
contract DigestAnchor {
    event Anchored(address indexed by, bytes32 indexed digest);

    function anchor(bytes32 digest) external {
        emit Anchored(msg.sender, digest);
    }
}

/// IAgentLogAnchor of ERC-8547 (eeee9afd), "Anchor contract".
contract LogAnchor is EIP712("StudyLogAnchor", "1") {
    event DayAnchored(uint32 indexed day, bytes32 root, uint32 agents, address[] validators);

    bytes32 private constant TYPEHASH = keccak256("AnchorDay(uint32 day,bytes32 root,uint32 agents)");
    uint256 public immutable quorum;
    mapping(address => bool) public isValidator;
    mapping(uint32 => bytes32) public rootOf;
    mapping(uint32 => uint64) public anchoredAt;

    constructor(address[] memory validators, uint256 quorum_) {
        for (uint256 i; i < validators.length; ++i) isValidator[validators[i]] = true;
        quorum = quorum_;
    }

    function anchorDay(uint32 day, bytes32 root, uint32 agents, bytes[] calldata signatures) external {
        require(block.timestamp >= (uint256(day) + 1) * 1 days, "day not finished");
        require(rootOf[day] == 0 && root != 0, "anchored");
        bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(TYPEHASH, day, root, agents)));
        address[] memory seen = new address[](signatures.length);
        uint256 n;
        for (uint256 i; i < signatures.length; ++i) {
            (address who, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, signatures[i]);
            if (err != ECDSA.RecoverError.NoError || !isValidator[who]) continue;
            bool dup;
            for (uint256 j; j < n; ++j) if (seen[j] == who) dup = true;
            if (!dup) seen[n++] = who;
        }
        require(n >= quorum, "quorum");
        assembly ("memory-safe") {
            mstore(seen, n)
        }
        rootOf[day] = root;
        anchoredAt[day] = uint64(block.timestamp);
        emit DayAnchored(day, root, agents, seen);
    }
}

interface IENSOwner {
    function owner(bytes32 node) external view returns (address);
}

/// Address records, writable by the ENS registry owner of the node. Like the public resolver, a record outlives
/// a change of the node's owner until somebody overwrites it.
contract StudyResolver {
    event AddrChanged(bytes32 indexed node, address a);

    IENSOwner public immutable ens;
    mapping(bytes32 => address) public addr;

    constructor(IENSOwner ens_) {
        ens = ens_;
    }

    function setAddr(bytes32 node, address a) external {
        require(ens.owner(node) == msg.sender, "not owner");
        addr[node] = a;
        emit AddrChanged(node, a);
    }
}

/// ERC-8001 reference with a transfer in its execution hook. coordinationData = abi.encode(token, to, amount), or
/// empty for a coordination that moves nothing. The tokens come from the proposer's allowance.
/// It applies no trust policy: that is what an ERC-8001 deployment does unless it adds one.
contract PayingCoordination is AgentCoordination {
    function _executeInternal(
        bytes32,
        CoordinationPayload calldata payload,
        bytes calldata executionData,
        CoordinationState storage state
    ) internal virtual override returns (bool success, bytes memory result) {
        _gate(executionData, state);
        if (payload.coordinationData.length != 0) {
            (address token, address to, uint256 amount) =
                abi.decode(payload.coordinationData, (address, address, uint256));
            require(IERC20(token).transferFrom(state.proposer, to, amount), "transfer");
        }
        return (true, "");
    }

    function _gate(bytes calldata, CoordinationState storage) internal view virtual {}
}

/// The same with an ERC-8107 identity gate evaluated for every participant in the executing transaction.
contract GatedPayingCoordination is PayingCoordination {
    bytes32 public constant GATE_TYPE = keccak256("erc8547-study.payment");
    ITrustRegistry public immutable registry;

    error GateRejected(address participant);

    constructor(ITrustRegistry registry_, bytes32 gatekeeperNode, ValidationParams memory params) {
        registry = registry_;
        registry_.setIdentityGate(GATE_TYPE, gatekeeperNode, params);
    }

    function _gate(bytes calldata executionData, CoordinationState storage state) internal view override {
        bytes32[][] memory paths = abi.decode(executionData, (bytes32[][]));
        address[] storage ps = state.participants;
        require(paths.length == ps.length, "paths");
        for (uint256 i; i < ps.length; ++i) {
            if (!registry.validateParticipantAddress(address(this), GATE_TYPE, ps[i], TrustPath(paths[i]))) {
                revert GateRejected(ps[i]);
            }
        }
    }
}

/// Minimal ERC-1271 account behind an ERC-1967 proxy: replaceable owner key, guardian recovery, replaceable code.
contract SmartAccount {
    event OwnerChanged(address indexed owner);
    event Upgraded(address indexed implementation);

    bytes32 private constant IMPL = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;
    address public owner;
    address public guardian;
    uint256 public nonce;

    function init(address owner_, address guardian_) external {
        require(owner == address(0), "init");
        owner = owner_;
        guardian = guardian_;
        emit OwnerChanged(owner_);
    }

    function isValidSignature(bytes32 hash, bytes calldata sig) external view virtual returns (bytes4) {
        (address who, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, sig);
        return err == ECDSA.RecoverError.NoError && who == owner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }

    function execute(address target, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == owner, "not owner");
        return _call(target, data);
    }

    /// Anyone may submit and pay the fee: a sponsored operation.
    function executeWithSig(address target, bytes calldata data, bytes calldata sig) external returns (bytes memory) {
        bytes32 h = keccak256(abi.encode(block.chainid, address(this), nonce++, target, data));
        require(ECDSA.recover(h, sig) == owner, "bad sig");
        return _call(target, data);
    }

    function rotate(address owner_) external {
        require(msg.sender == owner || msg.sender == guardian, "not owner or guardian");
        owner = owner_;
        emit OwnerChanged(owner_);
    }

    function upgradeTo(address implementation) external {
        require(msg.sender == owner, "not owner");
        assembly {
            sstore(IMPL, implementation)
        }
        emit Upgraded(implementation);
    }

    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function _call(address target, bytes calldata data) private returns (bytes memory) {
        (bool ok, bytes memory ret) = target.call(data);
        require(ok, "call failed");
        return ret;
    }
}

/// A later implementation that accepts no signature at all.
contract SmartAccountV2 is SmartAccount {
    function isValidSignature(bytes32, bytes calldata) external pure override returns (bytes4) {
        return 0xffffffff;
    }
}

contract AccountProxy {
    bytes32 private constant IMPL = 0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc;

    constructor(address implementation) {
        assembly {
            sstore(IMPL, implementation)
        }
    }

    fallback() external payable {
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), sload(IMPL), 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch ok
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
