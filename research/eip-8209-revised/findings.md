# Findings

## 1. The merged commitment leaves out the sender, and that can be exploited

The commitment covers `tx.frames`. A reveal also has a `sender`, which nobody signs and no rule mentions. EIP-8141 starts the sender's account warm,
which makes calls to it 2,900 gas cheaper.

**The attack (EN-02).** The owner fits the gas limit of `rotate` with the account as sender: 39,631. An observer sees the reveal, changes only the sender, and
lands that copy first. It matches the commitment. The proof still holds. `rotate` now needs 42,531, runs out of gas and reverts. The commitment is used up, the
owner's reveal is invalid, and the rotation is public. The key has not changed.

- **Evidence:** the full attack in the model. On geth, Nethermind and Nimbus, the same frame succeeds or fails depending on the sender alone.
- **This is our mistake.** Our first study saw that `sender` was free (its §4) and tested it only with ample gas, where the copy does no harm. We then wrote the merged wording.
- **Code that reads the sender** with `TXPARAM` sees whatever the observer chose (EN-01).

**What an account can do today,** without a change to the EIP:

- Set gas limits for a cold account. For our rotation this costs nothing, because the calldata floor sets the price.
- Or add a proof over the signature hash, which covers the sender. The altered copy is then invalid (EN-03, 9,456 gas more).

**What the EIP could do:** use the reveal's signature hash as the commitment.

```python
commitment_hash = compute_sig_hash(tx)
```

It already covers every field and elides proofs, and equals the transaction hash, so pools could spot duplicates by hash. In the model it stops the attack, and CR-01 to CR-15
still pass (EN-07, `results/controls.json`). The alternative is to require fixed values for `sender`, `nonce` and `fees`; we did not test that.

## 2. The ten questions

| # | Question | Answer | Verdict |
|---|---|---|---|
| 1 | Did the revision resolve our original findings? | Yes, all three, and the later one on several frames. It left the gap of §1 | PARTIALLY VERIFIED: model only |
| 2 | Can `PqaaLeanAccount` rotate its key concealed? | Yes, unchanged, in the model. Whether a chain would include the reveal is untested | PARTIALLY VERIFIED |
| 3 | Can an independent sponsor pay? | Yes. It needs only the hash. Clients confirm it for the public form | PARTIALLY VERIFIED |
| 4 | Can an account with no ETH recover? | Yes, and the new key can then act with a sponsor. Clients confirm the public form | PARTIALLY VERIFIED |
| 5 | Does it fit in the reservation? | Yes: 357,344 used, 455,264 at most, of 1,000,000 | VERIFIED |
| 6 | What can be seen before the reveal? | The sponsor, the hash and the number of commitments. Not the account, keys, call or gas | VERIFIED for the bytes; no network was observed |
| 7 | What did clients verify? | The EIP-8141 parts: 33 of 33 on geth, Nethermind and Nimbus. Nothing of EIP-8209 | VERIFIED; EIP-8209 itself BLOCKED |
| 8 | What questions remain? | Nine, in [compatibility.md](compatibility.md) | UNSPECIFIED |
| 9 | Does evidence link our contribution to the revision? | Yes: we wrote it, as EIPs#13000 | VERIFIED |
| 10 | What next upstream? | Report §1 and propose the fix; then ask about the reservation and reorganisations | the case is VERIFIED in the model |

Question 5 is verified under the strictest reading, where all gas counts. "Revealing carries no risk once N-1 is confirmed" would be **REFUTED** if confirmed meant only
"in a block" (EN-05).

## 3. Negative and inconclusive results

- Hiding does not help an account that is emptied before block N, and does not hide ordinary transfers.
- It hides little of an ERC-8001 coordination ([agent-coordination.md](agent-coordination.md)).
- Fork choice, the shuffle, the two-second deadline and the storage of commitments: **BLOCKED**, nothing implements them.
- One commitment can hold all we need, so we did not need to consume several. The text gives no way to do it.

## Recommendation

**Specification amendment warranted.** One line fixes §1. After that, a reference implementation with fork choice is the largest missing piece of evidence.
