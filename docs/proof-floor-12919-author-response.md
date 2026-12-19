# Draft reply to the EIP-8141 authors on #12919

**Not posted.** Suggested place: a comment on EIPs #12919. Replace `COMMIT` with a pushed commit first.

```markdown
We ran this on Nethermind (`888e47a1` plus the open #17051) and the numbers match the EIP: a leanSPHINCS transfer costs 289,800 gas. At 64 it would be about 380,000.

It helps recovery too. When an account has been emptied and someone else pays for the key change, a leanSPHINCS recovery comes to 599,352 gas instead of about 690,700. That was with a small test account, and nearly half of it is state gas.

Two things we noticed:

**The bytes can be chosen, at least for secp256k1.** @AnkushinDaniil raised this above. With an explicit `msg` you can pick `r` and `s` first and recover the address afterwards. We made a proof that spells out readable text and the EELS verifier accepts it. I don't think it breaks anything, since the rest of the frame makes it dearer than plain calldata. But the rationale says the bytes can't be "chosen freely", so maybe it should rest on block size instead: one fixed length, must verify, bounded overhead. We haven't tried this with leanSPHINCS.

**Contract verifiers are now relatively more expensive.** Their proofs stay at 64, so a contract-verified scheme needs a proof under about 4.2 KB to have a lower floor than a leanSPHINCS transfer. Before, it was about 5.6 KB. Our LMS W2 accounts fell on the wrong side of that. Keeping them at 64 makes sense to me, since a contract can accept anything, but is the gap intended? If so, a sentence in the rationale would help people choosing a scheme.

[Report and data](https://github.com/KBryan/post-quantum-agent-authority/blob/COMMIT/docs/proof-floor-12919-report.md). Happy to send a small PR for the wording if that's useful.
```
