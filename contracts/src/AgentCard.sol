// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @title AgentCard
/// @notice A spending card for an agent (specs/agent-spending-card.md). It holds one token and pays
///         listed payees inside limits that nothing can change. RESEARCH PROTOTYPE, NOT AUDITED.
/// @dev Only `account` may act. It is meant to be a PQAuthorityAccount that gives the agent's key a
///      grant for `pay` alone, and another key a grant for `freeze` alone. Fund the card with a plain
///      token transfer. Tokens that take a fee or change balances on their own are not supported.
contract AgentCard {
    using SafeERC20 for IERC20;

    struct Config {
        address account;
        IERC20 token;
        address[] payees;
        uint256 maxPerPayment;
        uint256 maxPerPeriod;
        uint256 period; // seconds
        uint256 maxTotal;
        uint256 expiry; // a timestamp: the first second at which nothing is paid
    }

    uint256 public constant MAX_PAYEES = 16;

    address public immutable account;
    IERC20 public immutable token;
    uint256 public immutable maxPerPayment;
    uint256 public immutable maxPerPeriod;
    uint256 public immutable period;
    uint256 public immutable maxTotal;
    uint256 public immutable expiry;
    uint256 public immutable start;

    mapping(address payee => bool) public isPayee;
    mapping(address payee => mapping(bytes32 ref => bool)) public isPaid;
    uint256 public total; // paid since the start
    uint256 public inPeriod; // paid in the period `lastPeriod`
    uint64 public lastPeriod;
    bool public frozen;

    event Paid(address indexed payee, uint256 amount, bytes32 indexed ref);
    event Frozen();
    event Closed(uint256 amount);

    error InvalidConfig();
    error NotAccount();
    error CardFrozen();
    error CardExpired();
    error NotPayee();
    error BadAmount();
    error AlreadyPaid();
    error PeriodLimit();
    error TotalLimit();

    modifier onlyAccount() {
        if (msg.sender != account) revert NotAccount();
        _;
    }

    constructor(Config memory c) {
        if (
            c.account == address(0) || c.payees.length == 0 || c.payees.length > MAX_PAYEES || c.maxPerPayment == 0
                || c.maxPerPayment > c.maxPerPeriod || c.maxPerPeriod > c.maxTotal || c.maxTotal == type(uint256).max
                || c.period == 0 || c.expiry <= block.timestamp || c.expiry > type(uint64).max
        ) revert InvalidConfig();
        account = c.account;
        token = c.token;
        maxPerPayment = c.maxPerPayment;
        maxPerPeriod = c.maxPerPeriod;
        period = c.period;
        maxTotal = c.maxTotal;
        expiry = c.expiry;
        start = block.timestamp;
        for (uint256 i; i < c.payees.length; ++i) {
            if (c.payees[i] == address(0)) revert InvalidConfig();
            isPayee[c.payees[i]] = true;
        }
    }

    /// @notice Pay `amount` to a listed payee. `ref` names the invoice; each payee's `ref` is paid once.
    /// @dev Periods are fixed windows from `start`, so up to twice `maxPerPeriod` can be paid around a
    ///      boundary. All state is written before the token is called.
    function pay(address payee, uint256 amount, bytes32 ref) external onlyAccount {
        if (frozen) revert CardFrozen();
        if (block.timestamp >= expiry) revert CardExpired();
        if (!isPayee[payee]) revert NotPayee();
        if (amount == 0 || amount > maxPerPayment) revert BadAmount();
        if (isPaid[payee][ref]) revert AlreadyPaid();

        // forge-lint: disable-next-line(unsafe-typecast) — below `expiry`, which fits in 64 bits
        uint64 current = uint64((block.timestamp - start) / period);
        uint256 before = current == lastPeriod ? inPeriod : 0;
        if (amount > maxPerPeriod - before) revert PeriodLimit();
        if (amount > maxTotal - total) revert TotalLimit();

        isPaid[payee][ref] = true;
        lastPeriod = current;
        inPeriod = before + amount;
        total += amount;
        emit Paid(payee, amount, ref);
        token.safeTransfer(payee, amount);
    }

    /// @notice Stop payments for good.
    function freeze() external onlyAccount {
        frozen = true;
        emit Frozen();
    }

    /// @notice Freeze, and return the balance to the account. Works again for tokens that arrive later.
    function close() external onlyAccount {
        frozen = true;
        uint256 amount = token.balanceOf(address(this));
        emit Closed(amount);
        token.safeTransfer(account, amount);
    }
}
