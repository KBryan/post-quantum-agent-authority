// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgentCoordination} from "../../external/agent-commerce/erc8001/AgentCoordination.sol";
import {
    AcceptanceAttestation,
    AgentIntent,
    CoordinationPayload,
    IAgentCoordination,
    Status
} from "../../external/agent-commerce/erc8448/interfaces/IERC8001.sol";
import {AmendmentData, Terms} from "../../external/agent-commerce/erc8448/interfaces/IOrderAmendments.sol";
import {AgentOrderAmendments} from "../../external/agent-commerce/erc8448/AgentOrderAmendments.sol";
import {
    ITrustRegistry,
    TrustAttestation,
    TrustLevel,
    TrustPath,
    ValidationParams
} from "../../external/agent-commerce/erc8107/ITrustRegistry.sol";
import {TrustRegistry} from "../../external/agent-commerce/erc8107/TrustRegistry.sol";
import {CommerceDesk, ICommercePolicy} from "../../extensions/agent-commerce/CommerceDesk.sol";
import {CommercePolicyReference} from "../../extensions/agent-commerce/CommercePolicyReference.sol";
import {TestToken} from "../agent-card/AgentCardBase.sol";
import {PQAABase} from "../utils/PQAABase.sol";

interface IPolicyOwner {
    function Owner_approveMerchant(address m) external returns (bool);
    function Owner_removeMerchant(address m) external returns (bool);
    function Owner_unfreeze() external returns (bool);
}

interface IEns {
    function setSubnodeOwner(bytes32 node, bytes32 label, address owner) external returns (bytes32);
    function setResolver(bytes32 node, address resolver) external;
    function setOwner(bytes32 node, address owner) external;
    function owner(bytes32 node) external view returns (address);
}

interface IRegistrar {
    function addController(address c) external;
    function register(uint256 id, address owner, uint256 duration) external returns (uint256);
    function nameExpires(uint256 id) external view returns (uint256);
    function GRACE_PERIOD() external view returns (uint256);
}

interface IResolver {
    function setAddr(bytes32 node, address a) external;
    function setText(bytes32 node, string calldata key, string calldata value) external;
    function text(bytes32 node, string calldata key) external view returns (string memory);
}

/// Everything in one local chain: ENS's own compiled contracts, the ERC references, the desk and the mandate.
/// Synthetic: nobody owns these names, and the .eth registrar takes registrations from this test without a price.
abstract contract CommerceWorld is PQAABase {
    uint256 constant T0 = 1_800_000_000;
    uint256 constant MONTH = 30 days;
    bytes32 constant AI = keccak256("ai-inference");

    IEns ens;
    IRegistrar registrar;
    IResolver resolver;
    TrustRegistry registry;
    IAgentCoordination coordinator; // the reference of ERC-8001, corrected by ERCs#2258
    AgentOrderAmendments orders;
    TestToken token;
    ICommercePolicy policy;
    CommerceDesk desk;

    address admin = makeAddr("3ei.eth admin");
    address owner = makeAddr("treasury.3ei.eth");
    address agent = makeAddr("purchasing agent");
    address validator;
    uint256 validatorKey;
    address providerA;
    uint256 providerAKey;
    address providerB;
    uint256 providerBKey;

    bytes32 treasuryNode;
    bytes32 purchasingNode;
    bytes32 validatorNode;
    bytes32 aNode;
    bytes32 bNode;

    function _verum() internal view virtual returns (bool);

    function _world() internal {
        vm.warp(T0);
        (validator, validatorKey) = makeAddrAndKey("validator.3ei.eth");
        (providerA, providerAKey) = makeAddrAndKey("inference-a.provider.eth");
        (providerB, providerBKey) = makeAddrAndKey("inference-b.provider.eth");

        _ens();
        registry = new TrustRegistry(address(ens), address(0), 50_000);
        coordinator = IAgentCoordination(address(new AgentCoordination()));
        orders = new AgentOrderAmendments();
        token = new TestToken();

        address predicted = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        policy = ICommercePolicy(_policy(predicted, AI));
        desk = new CommerceDesk(_config());
        require(address(desk) == predicted, "the desk's address");

        bytes32 org = _register("3ei", admin);
        bytes32 providers = _register("provider", admin);
        treasuryNode = _name(org, "treasury", owner, owner);
        purchasingNode = _name(org, "purchasing", owner, address(desk)); // the name of the buyer: the participant of ERC-8001
        validatorNode = _name(org, "validator", validator, validator);
        aNode = _name(providers, "inference-a", providerA, providerA);
        bNode = _name(providers, "inference-b", providerB, providerB);

        vm.startPrank(owner);
        registry.setTrust(_attestation(treasuryNode, validatorNode, 0, 1), _ownerTrustSignature());
        IPolicyOwner(address(policy)).Owner_approveMerchant(providerA);
        IPolicyOwner(address(policy)).Owner_approveMerchant(providerB);
        vm.stopPrank();
        _endorse(aNode, uint64(T0 + 90 days), 1);
        token.mint(address(desk), 1_000);
    }

    /// The owner is a plain account here. `Pqaa.t.sol` replaces it by a PQAuthorityAccount.
    function _ownerTrustSignature() internal virtual returns (bytes memory) {
        (address a, uint256 k) = makeAddrAndKey("treasury.3ei.eth");
        require(a == owner, "the owner's key");
        return _sign(k, registry.hashAttestation(_attestation(treasuryNode, validatorNode, 0, 1)));
    }

    // ── the mandate ──
    function _policy(address desk_, bytes32 category) internal returns (address) {
        return _deployPolicy(_verum(), owner, desk_, category);
    }

    function _deployPolicy(bool verum, address owner_, address desk_, bytes32 category) internal returns (address) {
        uint256 end = block.timestamp + 365 days;
        if (verum) {
            // Loaded as an artifact, which GeneratedPolicy.t.sol makes, so that a change elsewhere does not compile it again.
            return deployCode(
                "CommercePolicy.main.sol:ReachContract",
                abi.encode(0, owner_, desk_, category, 500, 150, 300, MONTH, end)
            );
        }
        return address(
            new CommercePolicyReference(
                CommercePolicyReference.Config(owner_, desk_, category, 500, 150, 300, MONTH, end)
            )
        );
    }

    function _config() internal view returns (CommerceDesk.Config memory c) {
        c.owner = owner;
        c.agent = agent;
        c.asset = IERC20(address(token));
        c.coordinator = coordinator;
        c.orders = orders;
        c.registry = registry;
        c.policy = policy;
        c.gatekeeper = _node(_node(_node(0, "eth"), "3ei"), "treasury");
        c.trust.maxPathLength = 2;
        c.trust.minEdgeTrust = TrustLevel.Full;
        c.trust.scope = AI;
        c.trust.enforceExpiry = true;
        c.trust.requiredAnchors = new bytes32[](1); // the owner's validator must be in the middle
        c.trust.requiredAnchors[0] = _node(_node(_node(0, "eth"), "3ei"), "validator");
    }

    // ── ENS ──
    function _ens() internal {
        ens = IEns(_artifact("ENSRegistry", ""));
        bytes32 eth = _node(0, "eth");
        registrar = IRegistrar(_artifact("BaseRegistrarImplementation", abi.encode(ens, eth)));
        ens.setSubnodeOwner(0, keccak256("eth"), address(registrar));
        registrar.addController(address(this));
        address reverse = _artifact("ReverseRegistrar", abi.encode(ens)); // PublicResolver's constructor calls it
        ens.setSubnodeOwner(0, keccak256("reverse"), address(this));
        ens.setSubnodeOwner(_node(0, "reverse"), keccak256("addr"), reverse);
        resolver = IResolver(_artifact("PublicResolver", abi.encode(ens, address(0), address(0), address(0))));
    }

    function _artifact(string memory name, bytes memory args) internal returns (address a) {
        string memory json = vm.readFile(string.concat("external/agent-commerce/ens/", name, ".json"));
        bytes memory code = bytes.concat(vm.parseJsonBytes(json, ".bytecode"), args);
        assembly ("memory-safe") {
            a := create(0, add(code, 32), mload(code))
        }
        require(a != address(0), name);
    }

    function _node(bytes32 parent, string memory label) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(parent, keccak256(bytes(label))));
    }

    function _register(string memory label, address to) internal returns (bytes32) {
        registrar.register(uint256(keccak256(bytes(label))), to, 365 days);
        return _node(_node(0, "eth"), label);
    }

    function _name(bytes32 parent, string memory label, address controller, address target)
        internal
        returns (bytes32 n)
    {
        vm.startPrank(admin);
        n = ens.setSubnodeOwner(parent, keccak256(bytes(label)), admin);
        ens.setResolver(n, address(resolver));
        resolver.setAddr(n, target);
        ens.setOwner(n, controller);
        vm.stopPrank();
    }

    // ── ERC-8107 ──
    function _attestation(bytes32 from, bytes32 to, uint64 expiry, uint64 nonce)
        internal
        pure
        returns (TrustAttestation memory)
    {
        return TrustAttestation(from, to, TrustLevel.Full, AI, expiry, nonce);
    }

    function _endorse(bytes32 to, uint64 expiry, uint64 nonce) internal {
        TrustAttestation memory t = _attestation(validatorNode, to, expiry, nonce);
        registry.setTrust(t, _sign(validatorKey, registry.hashAttestation(t)));
    }

    function _path(bytes32 to) internal view returns (TrustPath memory p) {
        p.nodes = new bytes32[](3);
        (p.nodes[0], p.nodes[1], p.nodes[2]) = (treasuryNode, validatorNode, to);
    }

    // ── the two sides of an order ──
    function _sign(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _terms(uint256 price) internal pure returns (Terms memory) {
        return Terms(
            keccak256(abi.encode("scope", price)), keccak256(abi.encode("acceptance", price)), price, uint64(T0 + MONTH)
        );
    }

    function _digestAt(address at, bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", _separatorAt(at), structHash));
    }

    function _separatorAt(address at) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("ERC-8001"),
                keccak256("1"),
                block.chainid,
                at
            )
        );
    }

    /// The provider accepts an intent at either coordinator.
    function _accept(address at, bytes32 intentHash, uint256 key, uint64 expiry) internal {
        AcceptanceAttestation memory a = AcceptanceAttestation(intentHash, vm.addr(key), 0, expiry, 0, "");
        a.signature = _sign(key, _digestAt(at, orders.getAcceptanceHash(a)));
        vm.prank(a.participant);
        IAgentCoordination(at).acceptCoordination(intentHash, a);
    }

    uint64 constant SOON = uint64(T0 + 1 days);

    /// From the proposal to an agreed and funded order.
    function _order(uint256 price) internal returns (bytes32 id) {
        CoordinationPayload memory p;
        (id, p) = _propose(price);
        _accept(address(coordinator), id, providerAKey, SOON);
        vm.prank(agent);
        desk.openOrder(id, p, _path(aNode));
        bytes32 termsHash = orders.hashTerms(_terms(price));
        vm.prank(providerA);
        orders.agreeOrder(id, termsHash);
    }

    function _propose(uint256 price) internal returns (bytes32 id, CoordinationPayload memory p) {
        p = desk.orderPayload(providerA, AI, _terms(price), block.timestamp);
        vm.prank(agent);
        id = desk.proposeOrder(providerA, AI, _terms(price), SOON, _path(aNode));
    }

    /// The desk's payload for an amendment to `t`, rebuilt from the order contract's public state.
    function _amendmentPayload(bytes32 id, Terms memory t, uint64 until)
        internal
        view
        returns (CoordinationPayload memory p)
    {
        (,,, uint64 revision, bytes32 termsHash, uint256 nonce,,) = orders.getAmendmentState(id);
        p.version = orders.ORDER_AMENDMENT_PAYLOAD_V1();
        p.coordinationType = orders.ORDER_AMENDMENT_V1();
        p.coordinationData =
            abi.encode(AmendmentData(address(orders), id, revision, termsHash, nonce, orders.hashTerms(t), t, until));
        p.timestamp = block.timestamp;
    }

    /// An amendment that both have accepted, ready for anyone to execute.
    function _amend(bytes32 id, Terms memory t) internal returns (bytes32 intent, CoordinationPayload memory p) {
        p = _amendmentPayload(id, t, SOON);
        vm.prank(agent);
        intent = desk.proposeAmendment(id, t, SOON, _path(aNode));
        _accept(address(orders), intent, providerAKey, SOON);
    }

    function _deliver(bytes32 id, bytes32 result) internal {
        (,,, uint64 revision, bytes32 termsHash,,,) = orders.getAmendmentState(id);
        vm.prank(providerA);
        orders.submitWork(id, revision, termsHash, result);
    }

    // ── what must hold ──
    function _available() internal view returns (uint256) {
        ICommercePolicy.Book memory b = policy.Mandate_book();
        return 500 - b.reserved - b.settled;
    }

    /// The three records of the same money: the mandate, the order contract and the token.
    function _reconciled(bytes32 id, uint256 reserved, uint256 settled, uint256 escrow) internal view {
        ICommercePolicy.Book memory b = policy.Mandate_book();
        assertEq(b.reserved, reserved, "reserved");
        assertEq(b.settled, settled, "settled");
        (, uint256 escrowed,) = orders.getOrder(id);
        assertEq(escrowed, escrow, "escrowed");
        assertEq(token.balanceOf(address(orders)), escrow, "held by the order contract");
        assertEq(token.balanceOf(address(desk)) + token.balanceOf(address(orders)) + token.balanceOf(providerA), 1_000);
    }
}
