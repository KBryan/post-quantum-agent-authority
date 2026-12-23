# Gas and cost

EELS and the devnet clients charge 12,000 intrinsic gas for a frame transaction, EIP-8141's text 9,000. Subtract 3,000 per transaction for the text's figure.

| | Gas | Kind |
|---|---|---|
| Commit | 26,128 | measured, model |
| Reveal of the rotation | 357,344 | measured, model |
| **Hidden rotation, both blocks** | **383,472** | calculated |
| Public rotation, `SENDER` frame | 367,504 | measured, model |
| Public rotation, `DEFAULT` frame | 367,504 | measured, model **and three clients** |

Hiding costs 15,968 gas more, 4.3%. There are no estimates on this page.

## Inside the reveal

| | Gas | Kind |
|---|---|---|
| leanSPHINCS proof frame | 23,600 | measured |
| `rotate` | 39,631, or 42,531 if the account starts cold | measured |
| of which storage: three slots changed, two of them cold and one read first | 36,300 | calculated: 3 x (2,100 + 10,000) |
| Intrinsic cost | 123,774 | calculated, matches |
| **Calldata floor: what is charged** | **357,344** | calculated, matches |

**The floor decides the price.** The parts add up to 187,005, well under it. So a reveal that reverts costs the same (CR-15), and a larger gas limit
for `rotate` costs nothing. That matters for [findings.md](findings.md) §1.

## Does it fit in 1,000,000?

**Yes.** The reveal uses 36% of the reservation. The most it can be charged, with every limit used up, is 455,264 (calculated; CR-13 checks the edge at
1,000,000 and 1,000,001).

## What the sponsor pays (measured, model)

Base fee of 1 gwei in block N-1, and our transactions' tip of 1 gwei on the commit.

| Base fee in block N | Held | Refund | Total cost |
|---|---|---|---|
| 1 gwei | 0.001125 ETH | 0.000767656 | 0.000409600 |
| 1.125 gwei, the highest possible | 0.001125 | 0.000722988 | 0.000454268 |
| 0.875 gwei | 0.001125 | 0.000812324 | 0.000364932 |
| **no reveal** | 0.001125 | **none** | **0.001177256** |

The refund rule holds to the wei, also at a base fee of 7 wei followed by 8. A builder gets no tip from a reveal.

A missed reveal costs the sponsor 2.9 times a good one. The owner, not the sponsor, decides whether to reveal, so a sponsor needs a reason to trust the owner.

## Against earlier measurements

| | 2026-12-20 | Now | Why |
|---|---|---|---|
| Commit | 23,128 | 26,128 | intrinsic cost 9,000, then 12,000 |
| Reveal | 299,528 | 357,344 | the same 3,000; proof 5,646, then 6,772 bytes (54,048); longer claim (768) |
| Public rotation | 309,688 | 367,504 | the same |

Sizes: commit 283 bytes, reveal 7,136, public rotation 7,311, proof 6,772.
