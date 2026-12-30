// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {AgentCard} from "../../src/AgentCard.sol";

/// Two ways to pay several invoices with one signature, to measure what each saves
/// (docs/agent-card-cost.md). A prototype for that study, not part of the card.
/// Every rule of `pay` holds for each invoice, and one bad invoice refuses the whole batch.
contract AgentCardBatchPrototype is AgentCard {
    using SafeERC20 for IERC20;

    struct Payment {
        address payee;
        uint256 amount;
        bytes32 ref;
    }

    struct Invoice {
        uint256 amount;
        bytes32 ref;
    }

    constructor(Config memory c) AgentCard(c) {}

    /// Any listed payees, one token transfer for each payment.
    function payMany(Payment[] calldata p) external onlyAccount {
        uint256 sum;
        for (uint256 i; i < p.length; ++i) {
            _mark(p[i].payee, p[i].amount, p[i].ref);
            sum += p[i].amount;
        }
        _spend(sum);
        for (uint256 i; i < p.length; ++i) {
            token.safeTransfer(p[i].payee, p[i].amount);
        }
    }

    /// One payee, one token transfer for all its invoices.
    function payInvoices(address payee, Invoice[] calldata v) external onlyAccount {
        uint256 sum;
        for (uint256 i; i < v.length; ++i) {
            _mark(payee, v[i].amount, v[i].ref);
            sum += v[i].amount;
        }
        _spend(sum);
        token.safeTransfer(payee, sum);
    }

    function _mark(address payee, uint256 amount, bytes32 ref) private {
        if (!isPayee[payee]) revert NotPayee();
        if (amount == 0 || amount > maxPerPayment) revert BadAmount();
        if (isPaid[payee][ref]) revert AlreadyPaid();
        isPaid[payee][ref] = true;
        emit Paid(payee, amount, ref);
    }

    function _spend(uint256 sum) private {
        if (frozen) revert CardFrozen();
        if (block.timestamp >= expiry) revert CardExpired();
        if (sum == 0) revert BadAmount();
        // forge-lint: disable-next-line(unsafe-typecast) — below `expiry`, which fits in 64 bits
        uint64 current = uint64((block.timestamp - start) / period);
        uint256 before = current == lastPeriod ? inPeriod : 0;
        if (sum > maxPerPeriod - before) revert PeriodLimit();
        if (sum > maxTotal - total) revert TotalLimit();
        lastPeriod = current;
        inPeriod = before + sum;
        total += sum;
    }
}
