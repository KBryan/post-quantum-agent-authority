// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {
    AcceptanceAttestation,
    AgentIntent,
    CoordinationPayload,
    IAgentCoordination,
    Status
} from "../../external/agent-commerce/erc8448/interfaces/IERC8001.sol";
import {AmendmentData, Terms} from "../../external/agent-commerce/erc8448/interfaces/IOrderAmendments.sol";
import {AgentOrderAmendments} from "../../external/agent-commerce/erc8448/AgentOrderAmendments.sol";
import {ITrustRegistry, TrustPath, ValidationParams} from "../../external/agent-commerce/erc8107/ITrustRegistry.sol";

/// The mandate, written in Verum (contracts/verum/agent-commerce/CommercePolicy.verum). Every rule about money is there.
/// The `bool`s mean nothing: a Verum function without an answer returns `false`. A refusal reverts.
interface ICommercePolicy {
    struct Order {
        address merchant;
        uint256 price;
        uint256 revision;
        uint256 pending; // the supplement of a pending amendment, plus one; 0 if there is none
        uint256 stage;
    }

    struct Book {
        uint256 reserved;
        uint256 settled;
        uint256 period;
        uint256 status; // 0 active, 1 frozen, 2 revoked
    }

    function Desk_freeze() external returns (bool);
    function Desk_revoke() external returns (bool);
    function Desk_open(bytes32 id, address merchant, bytes32 service, uint256 price) external returns (bool);
    function Desk_amend(bytes32 id, uint256 revision, uint256 oldPrice, uint256 newPrice) external returns (uint256);
    function Desk_applied(bytes32 id, uint256 revision, uint256 newPrice) external returns (bool);
    function Desk_failed(bytes32 id, uint256 revision, uint256 oldPrice) external returns (bool);
    function Desk_settle(bytes32 id, uint256 amount, bool byOwner) external returns (bool);
    function Desk_refund(bytes32 id, uint256 amount) external returns (bool);
    function Mandate_desk() external view returns (address);
    function Mandate_owner() external view returns (address);
    function Mandate_expiry() external view returns (uint256);
    function Mandate_order(bytes32 id) external view returns (Order memory);
    function Mandate_book() external view returns (Book memory);
}

/// @title CommerceDesk
/// @notice The buyer of research/ens-native-commerce. It holds the money, is the participant of ERC-8001 and ERC-8448, and does only
///         what its agent asks for and the mandate allows. RESEARCH PROTOTYPE, NOT AUDITED.
/// @dev An adapter, because Verum has no ERC-1271 (its views have prefixed names) and PQAuthorityAccount grants cannot limit an amount.
///      Neither `owner` nor `agent` signs for the desk: it consents in the call that they make, and only to what that call builds.
contract CommerceDesk {
    using SafeERC20 for IERC20;

    bytes32 public constant SERVICE_ORDER_V1 = keccak256("pqaa.commerce.SERVICE_ORDER_V1");
    bytes32 public constant ORDER_AMENDMENT_V1 = keccak256("ORDER_AMENDMENT_V1");
    bytes32 public constant ORDER_AMENDMENT_PAYLOAD_V1 = keccak256("ORDER_AMENDMENT_PAYLOAD_V1");
    bytes32 internal constant ACCEPTANCE_TYPEHASH = keccak256(
        "AcceptanceAttestation(bytes32 intentHash,address participant,uint64 nonce,uint64 expiry,bytes32 conditionsHash)"
    );

    struct Config {
        address owner;
        address agent;
        IERC20 asset;
        IAgentCoordination coordinator; // plain ERC-8001, for the initial agreement
        AgentOrderAmendments orders; // the combined ERC-8001/ERC-8448 coordinator and order contract
        ITrustRegistry registry;
        ICommercePolicy policy;
        bytes32 gatekeeper; // the ENS name from which trust starts
        ValidationParams trust;
    }

    /// What both parties agree to at first. It is the `coordinationData` of a SERVICE_ORDER_V1 payload.
    struct ServiceOrder {
        address orderContract;
        address buyer;
        address provider;
        address paymentAsset;
        bytes32 service;
        Terms terms;
    }

    address public immutable owner;
    address public immutable agent;
    IERC20 public immutable asset;
    IAgentCoordination public immutable coordinator;
    AgentOrderAmendments public immutable orders;
    ITrustRegistry public immutable registry;
    ICommercePolicy public immutable policy;

    mapping(bytes32 intentHash => bytes32 payloadHash) public proposed; // initial agreements that this desk proposed
    mapping(bytes32 orderId => bytes32 intentHash) public amendment; // the pending amendment of an order
    mapping(bytes32 orderId => uint256 nonce) public amendmentNonce; // the order's amendment nonce in the pending amendment
    uint256 public pendingSupplements; // what the order contract may still collect, when nothing is frozen

    bytes32 private transient _consent; // the one digest for which isValidSignature says yes, during one call
    bool private transient _entered;

    event OrderProposed(bytes32 indexed intentHash, address indexed provider, uint256 price);
    event OrderOpened(bytes32 indexed orderId, address indexed provider, uint256 price);
    event AmendmentProposed(bytes32 indexed orderId, bytes32 indexed intentHash, uint256 supplement);
    event AmendmentReconciled(bytes32 indexed orderId, bytes32 indexed intentHash, bool applied);
    event OrderClosed(bytes32 indexed orderId, bool settled, uint256 amount);

    error NotAllowed();
    error WrongPolicy();
    error NotTrusted(address provider);
    error NotProposed();
    error NotReady();
    error StillOpen();
    error NothingPending();
    error OutlivesMandate();
    error WrongDelivery();

    modifier only(bool allowed) {
        if (!allowed || _entered) revert NotAllowed();
        _entered = true;
        _;
        _entered = false;
    }

    constructor(Config memory c) {
        if (c.policy.Mandate_desk() != address(this) || c.policy.Mandate_owner() != c.owner || c.agent == c.owner) {
            revert WrongPolicy();
        }
        owner = c.owner;
        agent = c.agent;
        asset = c.asset;
        coordinator = c.coordinator;
        orders = c.orders;
        registry = c.registry;
        policy = c.policy;
        // ERC-8107 keys a gate by the caller. The desk is the only user of this one, and nobody can change it later.
        c.registry.setIdentityGate(SERVICE_ORDER_V1, c.gatekeeper, c.trust);
    }

    // ───────────────────────────── the initial agreement: ERC-8001 ─────────────────────────────

    /// @notice Propose an order and accept it for the buyer. No money is reserved or moved: the provider has not agreed yet.
    /// @dev The intent hash becomes the order id.
    function proposeOrder(
        address provider,
        bytes32 service,
        Terms calldata terms,
        uint64 expiry,
        TrustPath calldata path
    ) external only(msg.sender == agent) returns (bytes32 intentHash) {
        _requireTrust(provider, path);
        CoordinationPayload memory p = orderPayload(provider, service, terms, block.timestamp);
        intentHash = _proposeAndAccept(coordinator, SERVICE_ORDER_V1, provider, expiry, p);
        proposed[intentHash] = keccak256(abi.encode(p));
        emit OrderProposed(intentHash, provider, terms.totalPrice);
    }

    /// @notice Turn an agreement that both accepted into a funded order.
    /// @dev Anyone can execute a Ready intent, so an intent that is Executed already is fine: this desk funds each one once.
    function openOrder(bytes32 intentHash, CoordinationPayload calldata p, TrustPath calldata path)
        external
        only(msg.sender == agent)
    {
        if (proposed[intentHash] == 0 || proposed[intentHash] != keccak256(abi.encode(p))) {
            revert NotProposed();
        }
        delete proposed[intentHash];
        (Status status,,,, uint256 expiry) = coordinator.getCoordinationStatus(intentHash);
        if (status == Status.Ready) coordinator.executeCoordination(intentHash, p, "");
        else if (status != Status.Executed) revert NotReady();
        if (block.timestamp >= expiry) revert NotReady();

        ServiceOrder memory o = abi.decode(p.coordinationData, (ServiceOrder));
        _requireTrust(o.provider, path);
        policy.Desk_open(intentHash, o.provider, o.service, o.terms.totalPrice);
        asset.forceApprove(address(orders), o.terms.totalPrice);
        orders.createOrder(intentHash, o.provider, address(asset), o.terms);
        _syncAllowance();
        emit OrderOpened(intentHash, o.provider, o.terms.totalPrice);
    }

    // ───────────────────────────── amendments: ERC-8448 ─────────────────────────────

    /// @notice Reserve the supplement, propose the amendment and accept it for the buyer.
    /// @dev One at a time for each order. `validUntil` is also the expiry of the intent and of the acceptance, and never
    ///      later than the mandate's: after it nothing can be collected.
    function proposeAmendment(bytes32 orderId, Terms calldata terms, uint64 validUntil, TrustPath calldata path)
        external
        only(msg.sender == agent)
        returns (bytes32 intentHash)
    {
        (, address provider,, uint64 revision, bytes32 termsHash, uint256 nonce, Terms memory current, bool eligible) =
            orders.getAmendmentState(orderId);
        if (!eligible) revert NotReady();
        if (validUntil > policy.Mandate_expiry()) revert OutlivesMandate();
        _requireTrust(provider, path);
        uint256 supplement = policy.Desk_amend(orderId, revision, current.totalPrice, terms.totalPrice);
        CoordinationPayload memory p = CoordinationPayload({
            version: ORDER_AMENDMENT_PAYLOAD_V1,
            coordinationType: ORDER_AMENDMENT_V1,
            coordinationData: abi.encode(
                AmendmentData(
                    address(orders), orderId, revision, termsHash, nonce, orders.hashTerms(terms), terms, validUntil
                )
            ),
            conditionsHash: 0,
            timestamp: block.timestamp,
            metadata: ""
        });
        intentHash = _proposeAndAccept(orders, ORDER_AMENDMENT_V1, provider, validUntil, p);
        amendment[orderId] = intentHash;
        amendmentNonce[orderId] = nonce;
        pendingSupplements += supplement;
        _syncAllowance();
        emit AmendmentProposed(orderId, intentHash, supplement);
    }

    /// @notice Withdraw a pending amendment, whoever has accepted it. It uses ERC-8448's own invalidation.
    function withdrawAmendment(bytes32 orderId) external only(msg.sender == agent || msg.sender == owner) {
        if (amendment[orderId] == 0) revert NothingPending();
        (,,, uint64 revision,,,, bool eligible) = orders.getAmendmentState(orderId);
        if (eligible && revision == policy.Mandate_order(orderId).revision) orders.invalidateAmendments(orderId);
        _reconcile(orderId);
    }

    /// @notice Bring the books in line with what the order contract says. Anyone may call it: it only reads the truth.
    function reconcile(bytes32 orderId) external only(true) {
        _reconcile(orderId);
    }

    function _reconcile(bytes32 orderId) internal {
        bytes32 intentHash = amendment[orderId];
        if (intentHash == 0) revert NothingPending();
        ICommercePolicy.Order memory o = policy.Mandate_order(orderId);
        (,,, uint64 revision,, uint256 nonce, Terms memory terms, bool eligible) = orders.getAmendmentState(orderId);
        // The desk consents to one amendment at a time, so a new revision can only come from this one.
        bool applied = revision != o.revision;
        if (!applied) {
            (Status status,,,,) = orders.getCoordinationStatus(intentHash);
            // Each of these is for good: the intent has ended, the order can no longer be amended, or the nonce it signed is old.
            bool dead = status == Status.Executed || status == Status.Cancelled || status == Status.Expired || !eligible
                || nonce != amendmentNonce[orderId];
            if (!dead) revert StillOpen();
        }
        delete amendment[orderId];
        pendingSupplements -= o.pending - 1;
        if (applied) policy.Desk_applied(orderId, revision, terms.totalPrice);
        else policy.Desk_failed(orderId, revision, terms.totalPrice);
        _syncAllowance();
        emit AmendmentReconciled(orderId, intentHash, applied);
    }

    // ───────────────────────────── the end of an order ─────────────────────────────

    /// @notice Accept the delivery `resultHash` and pay for it from the escrow. When the mandate is frozen or revoked, only the owner may.
    /// @dev Trust is not asked again: the provider has delivered what was agreed while it was trusted.
    function settle(bytes32 orderId, bytes32 resultHash) external only(msg.sender == agent || msg.sender == owner) {
        if (amendment[orderId] != 0) _reconcile(orderId); // submitted work has ended any amendment
        (, uint256 escrowed, bytes32 delivered) = orders.getOrder(orderId);
        if (resultHash == 0 || delivered != resultHash) revert WrongDelivery();
        policy.Desk_settle(orderId, escrowed, msg.sender == owner);
        orders.acceptAndPay(orderId);
        emit OrderClosed(orderId, true, escrowed);
    }

    /// @notice Take the money back: of an offer that the provider has not agreed to, or of an order whose deadline passed without a delivery.
    function refund(bytes32 orderId) external only(msg.sender == agent || msg.sender == owner) {
        if (amendment[orderId] != 0) _reconcile(orderId);
        (AgentOrderAmendments.OrderStatus status, uint256 escrowed,) = orders.getOrder(orderId);
        policy.Desk_refund(orderId, escrowed);
        if (status == AgentOrderAmendments.OrderStatus.Offered) orders.cancelOrder(orderId);
        else orders.refundAfterDeadline(orderId);
        emit OrderClosed(orderId, false, escrowed);
    }

    // ───────────────────────────── the owner ─────────────────────────────

    /// @notice Stop new commitments and take the allowance away, so that an amendment that both accepted cannot collect a supplement.
    /// @dev The owner unfreezes at the policy itself (`Owner_unfreeze`); then anyone may call `syncAllowance`.
    function freeze() external only(msg.sender == owner) {
        policy.Desk_freeze();
        _syncAllowance();
    }

    /// @notice As `freeze`, for good.
    function revoke() external only(msg.sender == owner) {
        policy.Desk_revoke();
        _syncAllowance();
    }

    function withdraw(uint256 amount) external only(msg.sender == owner) {
        asset.safeTransfer(owner, amount);
    }

    function syncAllowance() external only(true) {
        _syncAllowance();
    }

    // ───────────────────────────── views ─────────────────────────────

    /// @notice ERC-1271. Yes only while the desk itself proposes or accepts, and only for that digest: there is no standing approval.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return hash != 0 && hash == _consent ? this.isValidSignature.selector : bytes4(0xffffffff);
    }

    /// @notice Whether ERC-8107 admits `provider` now, by this path. It does not know whether a name was registered again.
    function isTrusted(address provider, TrustPath calldata path) public view returns (bool) {
        return registry.validateParticipantAddress(address(this), SERVICE_ORDER_V1, provider, path);
    }

    function orderPayload(address provider, bytes32 service, Terms calldata terms, uint256 timestamp)
        public
        view
        returns (CoordinationPayload memory p)
    {
        p.version = keccak256("pqaa.commerce.SERVICE_ORDER_PAYLOAD_V1");
        p.coordinationType = SERVICE_ORDER_V1;
        p.coordinationData =
            abi.encode(ServiceOrder(address(orders), address(this), provider, address(asset), service, terms));
        p.timestamp = timestamp;
    }

    // ───────────────────────────── internals ─────────────────────────────

    function _requireTrust(address provider, TrustPath calldata path) internal view {
        if (!isTrusted(provider, path)) revert NotTrusted(provider);
    }

    /// @dev The order contract may collect the pending supplements and nothing else. ERC-8448 asks for no signature again when it
    ///      executes, so this allowance is where the mandate still has a say.
    function _syncAllowance() internal {
        asset.forceApprove(address(orders), policy.Mandate_book().status == 0 ? pendingSupplements : 0);
    }

    function _proposeAndAccept(
        IAgentCoordination c,
        bytes32 coordinationType,
        address provider,
        uint64 expiry,
        CoordinationPayload memory p
    ) internal returns (bytes32 intentHash) {
        AgentIntent memory i;
        i.payloadHash = keccak256(
            abi.encode(p.version, p.coordinationType, p.coordinationData, p.conditionsHash, p.timestamp, p.metadata)
        );
        i.expiry = expiry;
        i.nonce = c.getAgentNonce(address(this)) + 1;
        i.agentId = address(this);
        i.coordinationType = coordinationType;
        i.participants = new address[](2);
        (i.participants[0], i.participants[1]) =
            address(this) < provider ? (address(this), provider) : (provider, address(this));
        bytes32 separator = _domainSeparator(address(c));
        intentHash = orders.getIntentHash(i); // the same pure function of ERC-8001 for both coordinators

        _consent = keccak256(abi.encodePacked(hex"1901", separator, intentHash));
        c.proposeCoordination(i, "", p);
        AcceptanceAttestation memory a = AcceptanceAttestation(intentHash, address(this), 0, expiry, 0, "");
        _consent = keccak256(
            abi.encodePacked(
                hex"1901",
                separator,
                keccak256(abi.encode(ACCEPTANCE_TYPEHASH, intentHash, address(this), uint64(0), expiry, bytes32(0)))
            )
        );
        c.acceptCoordination(intentHash, a);
        _consent = 0;
    }

    function _domainSeparator(address c) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("ERC-8001"),
                keccak256("1"),
                block.chainid,
                c
            )
        );
    }
}
