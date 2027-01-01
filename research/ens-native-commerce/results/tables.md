# Measured results

Written by `report.py` from the last run. Gas is `gasUsed` of receipts on a local anvil chain.

## Gas by phase

| Phase | plain accounts, Verum policy | plain accounts, Solidity policy | PQAuthorityAccounts, Verum policy | plain accounts, Verum, Amsterdam | PQAuthorityAccounts, Verum, Amsterdam |
|---|---|---|---|---|---|
| deployment | 25,317,192 | 20,857,946 | 35,779,380 | 177,567,602 | 251,653,010 |
| identity | 2,041,683 | 2,041,683 | 2,041,695 | 6,704,363 | 6,704,375 |
| trust | 169,182 | 169,182 | 472,906 | 510,062 | 962,729 |
| authority | 256,655 | 132,329 | 1,065,645 | 516,915 | 1,663,822 |
| order | 1,194,336 | 1,011,978 | 2,460,152 | 4,033,760 | 5,569,550 |
| amendment | 981,207 | 804,296 | 1,945,874 | 2,573,083 | 3,681,330 |
| settlement | 270,096 | 174,737 | 736,053 | 641,980 | 1,139,031 |
| **one amended order** | **2,445,639** | **1,991,011** | **5,142,079** | **7,248,823** | **10,389,911** |
| its transactions | 10 | 10 | 12 | 10 | 12 |
| its calldata, bytes | 3,432 | 3,432 | 36,976 | 3,432 | 36,976 |

Asking ERC-8107 whether A is trusted, alone (`eth_estimateGas`, intrinsic gas included): 81,634 (plain accounts, Verum policy), 76,847 (plain accounts, Verum, Amsterdam).

## Illustrative fees for one amended order

Assumed, not measured: ETH at $3,000, 5 gwei on L1, 0.01 gwei on an L2, 1 gwei for a blob's gas, no compression.

|  | L1 | L2 |
|---|---|---|
| plain accounts, Verum policy | $36.68 | $0.08 |
| plain accounts, Solidity policy | $29.87 | $0.07 |
| PQAuthorityAccounts, Verum policy | $77.13 | $0.27 |
| plain accounts, Verum, Amsterdam | $108.73 | $0.23 |
| PQAuthorityAccounts, Verum, Amsterdam | $155.85 | $0.42 |

## Steps: plain accounts, Verum policy

| Phase | Step | Gas | Calldata |
|---|---|---|---|
| trust | the owner endorses its validator | 84,557 | 356 |
| trust | the validator endorses A | 84,625 | 356 |
| authority | the owner approves a merchant | 106,304 | 36 |
| authority | the owner approves a merchant | 106,304 | 36 |
| authority | fund the desk with test tokens | 44,047 | 68 |
| order | propose the order, and accept it for the buyer | 374,491 | 420 |
| order | the provider accepts | 104,993 | 388 |
| order | execute the agreement and fund the order | 678,250 | 804 |
| order | the provider agrees at the order contract | 36,602 | 68 |
| amendment | propose the amendment, reserve 120, and accept it for the buyer | 562,956 | 388 |
| amendment | the provider accepts the amendment | 97,148 | 388 |
| amendment | anyone applies the amendment | 136,743 | 740 |
| amendment | bring the mandate in line | 184,360 | 36 |
| settlement | the provider submits its work | 60,139 | 132 |
| settlement | the agent accepts the work, and the escrow pays | 209,957 | 68 |

## Steps: plain accounts, Solidity policy

| Phase | Step | Gas | Calldata |
|---|---|---|---|
| trust | the owner endorses its validator | 84,557 | 356 |
| trust | the validator endorses A | 84,625 | 356 |
| authority | the owner approves a merchant | 44,141 | 36 |
| authority | the owner approves a merchant | 44,141 | 36 |
| authority | fund the desk with test tokens | 44,047 | 68 |
| order | propose the order, and accept it for the buyer | 374,491 | 420 |
| order | the provider accepts | 104,993 | 388 |
| order | execute the agreement and fund the order | 495,892 | 804 |
| order | the provider agrees at the order contract | 36,602 | 68 |
| amendment | propose the amendment, reserve 120, and accept it for the buyer | 467,966 | 388 |
| amendment | the provider accepts the amendment | 97,148 | 388 |
| amendment | anyone applies the amendment | 136,743 | 740 |
| amendment | bring the mandate in line | 102,439 | 36 |
| settlement | the provider submits its work | 60,139 | 132 |
| settlement | the agent accepts the work, and the escrow pays | 114,598 | 68 |

## Steps: PQAuthorityAccounts, Verum policy

| Phase | Step | Gas | Calldata |
|---|---|---|---|
| authority | grant the agent's key five functions of the desk | 344,460 | 2980 |
| trust | the owner endorses its validator (ERC-1271 approval) | 297,436 | 3140 |
| trust | the owner endorses its validator | 90,845 | 260 |
| trust | the validator endorses A | 84,625 | 356 |
| authority | the owner approves a merchant | 338,521 | 3012 |
| authority | the owner approves a merchant | 338,617 | 3012 |
| authority | fund the desk with test tokens | 44,047 | 68 |
| order | propose the order, and accept it for the buyer | 631,492 | 3556 |
| order | the provider accepts (ERC-1271 approval) | 296,767 | 3108 |
| order | the provider accepts | 336,263 | 3268 |
| order | execute the agreement and fund the order | 931,182 | 3940 |
| order | the provider agrees at the order contract | 264,448 | 3044 |
| amendment | propose the amendment, reserve 120, and accept it for the buyer | 807,182 | 3524 |
| amendment | the provider accepts the amendment (ERC-1271 approval) | 275,452 | 3108 |
| amendment | the provider accepts the amendment | 306,875 | 3268 |
| amendment | anyone applies the amendment | 136,743 | 740 |
| amendment | bring the mandate in line | 419,622 | 3172 |
| settlement | the provider submits its work | 283,709 | 3108 |
| settlement | the agent accepts the work, and the escrow pays | 452,344 | 3140 |

## TLC

| Configuration | Expected | Got | Generated | Distinct | Depth | Seconds |
|---|---|---|---|---|---|---|
| Safe_One | holds | holds | 14,882 | 5,830 | 26 | 1.0 |
| Safe_Two | holds | holds | 981,560 | 353,300 | 36 | 9.2 |
| Bug_NoBudgetCheck | BudgetConservation | BudgetConservation | 3,988 | 1,946 | 11 | 0.8 |
| Bug_NoTrustCheck | AuthorityRequirements | AuthorityRequirements | 230 | 109 | 5 | 0.6 |
| Bug_NoFreezeAllowance | AuthorityRequirements | AuthorityRequirements | 1,225 | 554 | 11 | 0.7 |
| Bug_NoRollback | MoneyConservation | MoneyConservation | 884 | 409 | 10 | 0.7 |
| Bug_EarlyRelease | NoDuplicateAccounting | NoDuplicateAccounting | 1,238 | 566 | 11 | 0.7 |
| Bug_DoubleSettle | UniqueSettlement | UniqueSettlement | 626 | 294 | 9 | 0.5 |
| Snapshot_Trust | AppliedWhileTrusted | AppliedWhileTrusted | 1,187 | 545 | 11 | 0.5 |
| Snapshot_Mandate | AppliedWhileActive | AppliedWhileActive | 1,192 | 547 | 11 | 0.5 |
| Can_Settle_Amended | NeverAmendedAndSettled | NeverAmendedAndSettled | 1,629 | 745 | 12 | 0.4 |
| Can_Retry | NeverRetried | NeverRetried | 3,087 | 1,396 | 14 | 0.5 |
| Live_Ends | holds | holds | 2,890 | 1,276 | 20 | 0.6 |
| Live_NoClock | EveryOrderEnds | EveryOrderEnds | 2,890 | 1,276 | 20 | 0.5 |

A run that finds its violation stops there, so its counts are not those of the whole state space.

## Rules removed from the Verum policy

| Rule | Noticed by |
|---|---|
| policy: over the budget | proof |
| policy: a payment over its limit | proof |
| policy: an unapproved merchant | proof |
| policy: a failed amendment stays reserved | proof |
| policy: not the next revision | proof |
| policy: the agent's desk approves merchants | native test |
| policy: refunds a settled order | native test |
| policy: the agent settles while frozen | native test |

## Rules removed from the Solidity

| Rule | Noticed by |
|---|---|
| desk: no trust check at funding | forge test |
| desk: no trust check at an amendment | forge test |
| desk: freeze leaves the allowance | forge test |
| desk: reconcile releases an open amendment | forge test |
| desk: anyone may settle | forge test |
| desk: anyone may propose | forge test |
| desk: the delivery is not compared | forge test |
| desk: a standing approval | forge test |
| desk: an agreement funds twice | forge test |
| desk: an expired agreement is funded | forge test |
| reference: what was settled never counts | forge test |
| reference: a settled period never ends | forge test |
