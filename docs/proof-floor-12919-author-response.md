# Replies to the EIP-8141 authors: two separate discussions

**Reply 2 is posted; reply 1 is a draft.** They are separate because they can be settled separately: the first is about the price of a
signature scheme, the second about whether a robbed account can be recovered in public, whatever the scheme.

| | Discussion | Where | Ask |
|---|---|---|---|
| 1 | Proof pricing and cryptographic agility | [EIP-8141 thread](https://ethereum-magicians.org/t/eip-8141-frame-transaction/27617), Ethereum Magicians (#12919 is merged) | Is the price gap for contract verifiers intended? Fix one sentence |
| 2 | Sponsored recovery in the public mempool | [EIPs #12991](https://github.com/ethereum/EIPs/pull/12991), as a follow-up to our comment there | Keep a narrow path for a sponsored key change |

Reply 2 went first: #12991 is an open draft, so the rule can still change.

## 1. Proof pricing and cryptographic agility

```markdown
We measured the new 48 gas rate for proof bytes (EIPs #12919) on a Nethermind build, and the numbers match the EIP: a leanSPHINCS transfer costs 289,800 gas. At 64 it would be about 380,000.

Two things we noticed:

**New schemes now start at a disadvantage.** Proofs checked by a contract stay at 64. For a transfer, such a proof has to be under about 4.2 KB to have a lower floor than leanSPHINCS. Before, it was about 5.6 KB. Our LMS W2 accounts ended up on the wrong side of that. Keeping contracts at 64 makes sense to me, since a contract can accept any bytes. But it means a large new scheme only gets the lower rate through a network upgrade. Is that intended? If so, it would help to say it in the rationale, along with what a verifier needs to qualify: one fixed length, one valid encoding, bounded overhead.

**Proof bytes can be chosen, at least for secp256k1.** @AnkushinDaniil raised this on the PR. With an explicit `msg` you can pick `r` and `s` first and recover the address afterwards. We made a proof that spells out readable text, and the EELS verifier accepts it. I don't think it breaks anything, because the rest of the frame makes it dearer than plain calldata. But the rationale says the bytes can't be "chosen freely", so it may be safer to rest it on block size. We haven't tried this with leanSPHINCS.

[Report and data](https://github.com/KBryan/post-quantum-agent-authority/blob/cacbc974744f1fe681f1855b5c5244fcc001cd76/docs/proof-floor-12919-report.md). Happy to send a small PR for the wording if that's useful.
```

## 2. Sponsored recovery in the public mempool

Posted 2026-12-19T19:50:53Z by KBryan: [issuecomment-7873644288](https://github.com/ethereum/EIPs/pull/12991#issuecomment-7873644288), against head `4e6d4ef7`. Text as posted:

```markdown
A follow-up with better numbers. My earlier test used the old format and LMS, which was over the 100k limit. We've now run the recovery with proof frames and leanSPHINCS.

The account has no ETH, its recovery key signs the key change, and an ordinary account with no code pays. It goes through on a Nethermind build, and the same key change without a payer is refused. The validation frames declare 28,400 gas, so the 100k limit isn't what blocks it.

As I read the current rules, this is already allowed in public: the sender approves execution, someone else approves payment, and a payer that isn't the standard paymaster gets one pending transaction. This draft removes that path.

Would you consider keeping it for just this shape?
- every proof uses a protocol verifier
- the payer has no code
- one pending transaction per payer

One payer's balance could then invalidate only one transaction. There may be a cost to nodes I'm not seeing.

I think this matters beyond post-quantum accounts. Whatever scheme an account uses, a stolen key can leave it empty, and the owner then needs someone else to pay. It wouldn't guarantee recovery, since the thief can still race the owner, but the owner could at least try without a private route to a builder.

What we haven't tested: that race, or a node set to the 100k limit (ours used 300k). The account was a small test contract. [Report and data](https://github.com/KBryan/post-quantum-agent-authority/blob/cacbc974744f1fe681f1855b5c5244fcc001cd76/docs/proof-floor-12919-report.md#4-sponsored-recovery).
```

## Notes

- Checked 2026-12-19: #12991 is an open draft at `4e6d4ef7` with only our first comment; `master` was `cb3cde07`. Check both again
  before posting reply 1.
- "Already allowed" is our reading of `master`'s mempool rules: an `only_verify` then `pay` prefix, and
  `MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER` = 1. They do not spell out the case of a payer without code.
- The three-part rule is a proposal. We have not tested a node that enforces it.
- **Found after posting:** the owner does not always need a private route. With the sponsor as the sender, a recovery fits
  this draft's rules [TEST] ([results](../frame/results/sponsor-sender/README.md)). The correction has not been posted.
- Do not call this a recovery guarantee. The race, a willing sponsor and the account's own rules all still matter.
