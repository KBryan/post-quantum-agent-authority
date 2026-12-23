# Draft: reply in the EIP-8209 thread

**Posted** on 2026-12-23 at 02:44 UTC as [post #14](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/14), in a shorter wording.
The points and questions are the same. Below is the draft; the post is what counts.

---

Thanks @alex-forshtat-tbk for reviewing and merging #13000.

I re-ran our [December 20 tests](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/11) against the merged text, and found a gap in the wording I proposed.

The good part first: in our EELS model the key rotation now works end to end. A sponsor pays, and the account needs no ETH. The reveal uses 357,344 of the 1,000,000 gas, and the refunds add up to the wei.

The gap: the commitment covers `tx.frames`, but not the reveal's `sender`. EIP-8141 starts the sender's account warm. So an observer can copy a reveal, change only the sender, and make a call with a tight gas limit run out of gas. The copy still matches the commitment and uses it up, and the original becomes invalid.

A simple fix might be to commit to the reveal's signature hash:

`commitment_hash = compute_sig_hash(tx)`

It already covers every field and elides the proofs. In our model it stops the attack and the other tests still pass. Until then, setting gas limits for a cold account avoids the problem.

I found no client that supports COMMIT or REVEAL yet, so this is all from our own model. geth, Nethermind and Nimbus do confirm the gas difference with ordinary frame transactions.

Two questions I couldn't answer from the text:

- If a reveal needs more gas than its reservation, is it invalid, or does it run out of gas?
- When is block N-1 "confirmed" enough to reveal? If it is reorged out after the reveal is sent, the payload is public without a commitment.

Would you be open to the signature hash change? Happy to draft it.

[Findings](https://github.com/KBryan/post-quantum-agent-authority/blob/main/research/eip-8209-revised/findings.md) · [test matrix](https://github.com/KBryan/post-quantum-agent-authority/blob/main/research/eip-8209-revised/matrix.md) · [commitment vectors](https://github.com/KBryan/post-quantum-agent-authority/tree/main/research/eip-8209-revised/vectors)
