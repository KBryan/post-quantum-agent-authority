// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {ICommercePolicy} from "./CommerceDesk.sol";

/// @title CommercePolicyReference
/// @notice The rules of CommercePolicy.verum, written by hand in Solidity. It is only a check: the tests send the same calls to
///         both and fail if they disagree. The Verum source is the authoritative one.
contract CommercePolicyReference is ICommercePolicy {
    struct Config {
        address owner;
        address desk;
        bytes32 category;
        uint256 budget;
        uint256 maxPayment;
        uint256 maxOrder;
        uint256 period;
        uint256 expiry;
    }

    uint256 constant OPEN = 1;
    uint256 constant SETTLED = 2;
    uint256 constant REFUNDED = 3;

    address public immutable Mandate_owner;
    address public immutable Mandate_desk;
    bytes32 immutable category;
    uint256 public immutable Mandate_budget;
    uint256 public immutable Mandate_maxPayment;
    uint256 public immutable Mandate_maxOrder;
    uint256 immutable period;
    uint256 public immutable Mandate_expiry;
    uint256 immutable start;

    mapping(address => bool) public Mandate_merchant;
    mapping(bytes32 => Order) private _orders;
    Book private _book;

    modifier by(address who) {
        require(msg.sender == who, "not allowed");
        _;
    }

    constructor(Config memory c) {
        require(c.maxPayment > 0 && c.maxPayment <= c.maxOrder, "a payment fits in an order");
        require(c.maxOrder <= c.budget && c.budget < type(uint256).max, "an order fits in the budget");
        require(c.period > 0 && c.owner != c.desk && block.timestamp < c.expiry, "bad mandate");
        Mandate_owner = c.owner;
        Mandate_desk = c.desk;
        category = c.category;
        Mandate_budget = c.budget;
        Mandate_maxPayment = c.maxPayment;
        Mandate_maxOrder = c.maxOrder;
        period = c.period;
        Mandate_expiry = c.expiry;
        start = block.timestamp;
    }

    function Mandate_order(bytes32 id) external view returns (Order memory o) {
        o = _orders[id];
        if (o.stage == 0) o.merchant = Mandate_desk; // what the Verum version says about an unknown order
    }

    function Mandate_book() external view returns (Book memory) {
        return _book;
    }

    function Owner_approveMerchant(address m) external by(Mandate_owner) returns (bool) {
        return Mandate_merchant[m] = true;
    }

    function Owner_removeMerchant(address m) external by(Mandate_owner) returns (bool) {
        delete Mandate_merchant[m];
        return true;
    }

    function Owner_unfreeze() external by(Mandate_owner) returns (bool) {
        require(_book.status == 1, "not frozen");
        _book.status = 0;
        return true;
    }

    function Desk_freeze() external by(Mandate_desk) returns (bool) {
        require(_book.status == 0, "not active");
        _book.status = 1;
        return true;
    }

    function Desk_revoke() external by(Mandate_desk) returns (bool) {
        require(_book.status != 2, "revoked before");
        _book.status = 2;
        return true;
    }

    function Desk_open(bytes32 id, address merchant, bytes32 service, uint256 price)
        external
        by(Mandate_desk)
        returns (bool)
    {
        require(service == category && price > 0 && _orders[id].stage == 0, "bad order");
        _reserve(merchant, price);
        _orders[id] = Order(merchant, price, 0, 0, OPEN);
        return true;
    }

    function Desk_amend(bytes32 id, uint256 revision, uint256 oldPrice, uint256 newPrice)
        external
        by(Mandate_desk)
        returns (uint256 supplement)
    {
        Order storage o = _orders[id];
        require(o.stage == OPEN && o.pending == 0 && o.revision == revision && o.price == oldPrice, "bad amendment");
        require(newPrice <= Mandate_maxOrder, "over the limit for an order");
        supplement = newPrice - oldPrice;
        _reserve(o.merchant, supplement);
        o.pending = supplement + 1;
    }

    function Desk_applied(bytes32 id, uint256 revision, uint256 newPrice) external by(Mandate_desk) returns (bool) {
        Order storage o = _orders[id];
        require(o.stage == OPEN && o.pending > 0, "no amendment is pending");
        require(revision == o.revision + 1 && newPrice == o.price + o.pending - 1, "not what was agreed");
        (o.revision, o.price, o.pending) = (revision, newPrice, 0);
        return true;
    }

    function Desk_failed(bytes32 id, uint256 revision, uint256 oldPrice) external by(Mandate_desk) returns (bool) {
        Order storage o = _orders[id];
        require(o.stage == OPEN && o.pending > 0, "no amendment is pending");
        require(revision == o.revision && oldPrice == o.price, "the order has changed");
        _book.reserved -= o.pending - 1;
        o.pending = 0;
        return true;
    }

    function Desk_settle(bytes32 id, uint256 amount, bool byOwner) external by(Mandate_desk) returns (bool) {
        require(_book.status == 0 || byOwner, "only the owner settles now");
        _close(id, amount, SETTLED);
        _roll();
        _book.settled += amount;
        return true;
    }

    function Desk_refund(bytes32 id, uint256 amount) external by(Mandate_desk) returns (bool) {
        _close(id, amount, REFUNDED);
        return true;
    }

    function _reserve(address merchant, uint256 amount) internal {
        require(_book.status == 0 && block.timestamp < Mandate_expiry, "the mandate is not active");
        require(Mandate_merchant[merchant], "not an approved merchant");
        require(amount <= Mandate_maxPayment, "over the limit for a payment");
        _roll();
        require(amount <= Mandate_budget - _book.reserved - _book.settled, "over the available budget");
        _book.reserved += amount;
    }

    function _close(bytes32 id, uint256 amount, uint256 stage) internal {
        Order storage o = _orders[id];
        require(o.stage == OPEN && o.pending == 0 && o.price == amount, "the order is not open");
        o.stage = stage;
        _book.reserved -= amount;
    }

    /// What was settled counts in its own period only.
    function _roll() internal {
        uint256 current = (block.timestamp - start) / period;
        if (current != _book.period) (_book.period, _book.settled) = (current, 0);
    }
}
