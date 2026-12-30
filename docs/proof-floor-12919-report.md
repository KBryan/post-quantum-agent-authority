# What 48 gas per proof byte changes for our post-quantum account research

2026-12-19. Subject: `PROOF_FLOOR_GAS_PER_BYTE = 48` in EIP-8141. Labels: [TEST] returned by a client; [ARITH]
calculated; [SPEC] read in the EIP; [REASONED] argued, not tested. Earlier benchmarks are unchanged.

## Summary

1. **leanSPHINCS gets 24% cheaper; LMS does not change.** A leanSPHINCS transfer costs 289,800 gas [TEST], against
   380,136 with every byte at 64 [ARITH]. The lower rate covers only the two protocol verifiers.
2. **LMS W2 has lost its cost advantage.** H10/W2 costs 316,584 [TEST]. LMS H10/W4 is still cheaper, but only with a
   tight gas limit, and it does not fit `MAX_VERIFY_GAS` = 100,000.
3. **A sponsored leanSPHINCS recovery costs 599,352 gas** [TEST], 13% less than at 64. Nearly half of it is state gas,
   which the change does not touch.
4. **One sentence of the EIP's rationale is too strong.** A signer can choose most bytes of a secp256k1 proof [TEST].
   The lower rate can still be justified, but not by that.
5. **For new schemes, the verifier type now affects the price of a byte.** A contract verifier's proof must be under
   about 4.2 KB to beat a leanSPHINCS transfer on the floor. It was about 5.6 KB [ARITH].

## 1. Where the constant comes from

| Commit | What it is | Has the constant |
|---|---|---|
| `cb3cde07` | EIPs #12919 by nerolation, merged into `master` 2026-12-19 | yes, introduced here |
| `28729d6a` | previous head of #12845 (SSZ tree hashes) | no |
| `80b7bf10` | merge of `cb3cde07` into the #12845 branch | yes, inherited |

- The commit we were asked to review, `80b7bf10`, **did not introduce the constant and is not on `master`**. #12845
  is open. The constant itself is merged.
- The first drafts of #12919 used 44. #12973, an alternative with the same 48, was closed.
- The gas rule is the same in both versions, but not the byte count. At `80b7bf10`, #12845 counted SSZ bytes. Everything
  below is for `master`.

**Update, later on 2026-12-19.** #12845 moved to `0bbcebe8`. Transactions are RLP on the wire again, and SSZ is used only
for hashing. The floor now counts 70 bytes per frame plus its data, whatever the encoding. Calculated for the
transactions we measured (`frame/floor_12845.py`), not run on a client:

| Floor [ARITH] | `master` | #12845 @ `0bbcebe8` |
|---|---|---|
| leanSPHINCS transfer | 289,800 | 297,928 |
| LMS H10/W2 transfer | 316,584 | 324,648 |
| LMS H10/W4 transfer (execution sets its price) | 181,416 | 189,480 |
| leanSPHINCS sponsored recovery, without state gas | 305,592 | 318,584 |

The order of the schemes does not change, and neither do the conclusions below.

**Update, 2026-12-30.** #12845 merged (`b02c5f5f`), so the right-hand column is now `master`'s rule. Its leanSPHINCS rows are for the
5,646-byte signature. With today's 6,772 bytes the transfer costs 352,744, more than LMS H10/W2 again
([feedback-brief.md](feedback-brief.md) §3).

## 2. The rule

```
floor     = 9,000 + 64 × (frame bytes − protocol proof bytes) + 48 × protocol proof bytes
execution = 9,000 + 475 × frames + 6,000 × value transfers + 4 × data tokens + frame gas
charged   = max(execution, floor) + state gas
```

- "Protocol proof" means the proof bytes of a frame aimed at `SECP256K1_VERIFIER` or `LEANSPHINCS_VERIFIER`. The claim
  and every contract verifier's proof stay at 64.
- A proof frame is charged its whole declared limit, not what its verifier uses.
- `MAX_VERIFY_GAS` limits the declared gas of the validation frames. It is a mempool rule, and data cost is outside it.

## 3. Transfers

Client: Nethermind `master` `888e47a1` merged locally with open PR #17051. This is not a released build. 37 of 37
cases matched figures saved before the node started.

| Transaction | Base | Data | Frames | Execution side | Floor | **Charged** [TEST] | All at 64 [ARITH] |
|---|---|---|---|---|---|---|---|
| leanSPHINCS | 16,425 | 91,072 | 24,476 | 131,973 | 289,800 | **289,800** | 380,136 |
| LMS H5/W2, exact limit | 16,425 | 72,452 | 90,901 | 179,778 | 306,344 | **306,344** | 306,344 |
| LMS H10/W2, exact limit | 16,425 | 75,012 | 92,356 | 183,793 | 316,584 | **316,584** | 316,584 |
| LMS H10/W4, exact limit | 16,425 | 41,220 | 145,202 | 202,847 | 181,416 | **202,847** | 202,847 |
| LMS H10/W4, worst-case limit | 16,425 | 41,220 | 296,591 | 354,236 | 181,416 | **354,236** | 354,236 |

Intrinsic gas is Base + Data. All rows send 1 wei to an existing account. LMS rows are design D with the key in code,
nonce 2; design A and a second nonce are in the data.

- **Verification is a small part of leanSPHINCS's price:** 21,300 of 289,800. Its floor is 157,827 above its
  execution side, so cheaper verification would save nothing.
- **The discount is selective.** Adding a proof of the same length for a contract verifier added 368,064 gas, exactly
  64 for each of the frame's 5,751 bytes [TEST].
- **"Exact limit" favours LMS.** The wallet counts chain hashes before signing and raises the limit until it fits,
  which tends to find cheap signatures. Over two nonces, H10/W4 cost 200,245–207,119.

## 4. Sponsored recovery

The account has no ETH. A recovery key signs a key change, and an ordinary account pays. The account here is a **test
fixture**, not our real recovery account. It makes the same storage writes but omits the safety checks. Same
client; 24 of 24 cases as expected.

| Recovery signature | Execution side | Floor | State gas | **Charged** [TEST] | All at 64 [ARITH] | Declared validation gas |
|---|---|---|---|---|---|---|
| secp256k1 (for scale) | 87,928 | 37,320 | 293,760 | **381,688** | 381,688 | 10,200 |
| leanSPHINCS | 195,632 | 305,592 | 293,760 | **599,352** | 690,728 | 28,400 |
| LMS H10/W2, exact limit | 244,463 | 332,376 | 293,760 | **626,136** | 627,176 | 93,282 |
| LMS H10/W4, exact limit | 270,993 | 197,208 | 293,760 | **564,753** | 564,753 | 153,604 |
| LMS H10/W4, worst-case limit | 417,309 | 197,208 | 293,760 | **711,069** | 711,069 | 299,920 |

- **leanSPHINCS saves 91,376 gas:** 90,336 on its own signature and 1,040 on the sponsor's. LMS W2 saves only the
  1,040. Where execution sets the price, nothing is saved.
- **Sponsorship adds 11,440 gas** to the leanSPHINCS recovery (587,912 self-paid).
- **The floor leaves room for a real account's checks.** The leanSPHINCS recovery could use 109,960 more execution gas
  at no extra charge.
- **State gas is for a first rotation**, which creates three storage slots. A later one creates one (97,920), so the
  leanSPHINCS total would be 403,512 [ARITH].
- **The sponsor is necessary.** Every drained account that tried to pay for itself was refused, and the same recovery
  with funds went through [TEST].

**Cost is not the main obstacle.** The leanSPHINCS and LMS W2 recoveries declare less than 100,000 validation gas,
but our client's budget was 300,000, so admission at 100,000 was not tested. The open draft #12991 would keep every
transaction of this shape, where the account is the sender and another account pays, out of the public mempool.

**Later the same day:** a recovery where the sponsor is the sender fits #12991's rules, and go-ethereum's pool admits it at
100,000 [TEST] ([results](../frame/results/sponsor-sender/README.md)). It needs an account that accepts the call.

## 5. Do our earlier conclusions hold?

| Earlier conclusion | Now |
|---|---|
| A leanSPHINCS transfer costs 385,056 | Valid for `2a8d5a46`. On `master`, 289,800 [TEST] |
| LMS H10/W4 is about 1.45× cheaper | **No longer.** 1.10× at the p99.99 limit [ARITH]; with an exact limit, 1.21–1.38× over the earlier EELS samples [ARITH] and 1.40–1.45× over the four Nethermind samples of §3 (200,245–207,119), whose limit search favours cheap signatures [ARITH on TEST]; dearer at the worst-case limit [TEST] |
| W2 is the LMS setting that can fit 100,000, at a lower price than leanSPHINCS | **Price part reversed.** 306,344 and 316,584 against 289,800 |
| The floor sets the price at W1 and W2, execution at W4 and W8 | Holds. Confirmed at W2 and W4 |
| No LMS setting fits 100,000 at a fixed safe limit | Holds. Not affected by this change |
| Shorter LMS hashes (N24) at W2 are the cheapest LMS option | Holds: about 195,624 at H10 [ARITH from an older format], below leanSPHINCS. Test-only here |
| A drained account needs a sponsor | Holds, now shown on the proof-frame format |

**Overall:** on price and public admission together, LMS N32 has no remaining advantage over leanSPHINCS. W2 can fit but
costs more; W4 can cost less but does not fit. leanSPHINCS also avoids the one-time-key state that makes LMS risky.

## 6. Why price verifiers differently?

The floor has two jobs: limit block size, and stop calldata being used as cheap data storage. The EIP says only the
first applies to protocol proofs, because the bytes "cannot be padded or chosen freely" [SPEC].

- **Padding: correct.** The verifier accepts one length and one encoding.
- **Choosing: not correct for secp256k1.** We built a proof whose `r` and `s` spell out readable text, then recovered
  the matching address. EELS's verifier accepted it (`frame/secp_proof_bytes.py`) [TEST]. It needs an explicit
  message, so that the address does not feed back into what is signed. AnkushinDaniil raised the same doubt on #12919.
- **It is not a cheap way to store data.** One frame carries about 63 chosen bytes, and the rest of its roughly 160
  bytes are still priced at 64, so ordinary calldata is cheaper per useful byte [ARITH].
- **leanSPHINCS: not tested.** Whoever generates the key has some freedom over revealed values, but we did not build an
  example [REASONED].

A sturdier reason is that each protocol proof has a fixed size, must verify, and comes with fixed overhead, so its
effect on block size is bounded. The EIP puts that effect at about 3%. We did not reproduce that figure. A leanSPHINCS
transfer pays about 50 gas per frame byte, against 64 for plain calldata [ARITH].

## 7. Cryptographic agility

EIP-8141 lets any contract verify a new scheme. That still works, but the same bytes now cost a third more than in a
protocol verifier.

- **Break-even moved from 5,617 to 4,205 proof bytes** [ARITH]. Below it, a contract-verified transfer has a lower floor
  than leanSPHINCS. LMS H5/W2 (4,464 bytes) and H10/W2 (4,624) sit between the two, which is why they changed sides.
- **Small signatures are not affected by the floor.** For them, the cost of verifying in EVM code decides.
- **Large contract-verified proofs, such as STARKs, lose most** in relative terms, and they cannot be aggregated away.
- **At 48, LMS H10/W2's floor would be 242,600** instead of 316,584 [ARITH]. The gap of 73,984 is the price of not being a
  protocol verifier.
- **New protocol verifiers are covered:** the EIP that adds one must set its floor rate [SPEC]. Contract verifiers have
  no route to the lower rate. Extending it to them safely is hard, because a contract can accept any bytes.

This is a reasonable trade-off, but it favours schemes adopted through an upgrade. Two things would help: say so in the
EIP, and give criteria for a verifier's rate (fixed length, one encoding, bounded overhead).

## 8. Not covered

- EELS, geth, Besu, Reth and Erigon at 48. Nethermind is the only client we ran.
- Admission at 100,000, the p99.99 limit at 48, a client with #12845's floor, or a port of our real recovery account.
- The race against a key thief during recovery.

Data: `frame/results/nethermind-proof-floor-12919/` and `frame/results/nethermind-recovery-floor-12919/`. The draft reply
is [proof-floor-12919-author-response.md](proof-floor-12919-author-response.md).
