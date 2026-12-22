# Limitations

**What the results are.** Outputs of one verifier on a local Anvil chain with synthetic keys. They say nothing about any deployed validator,
anchor, registry or agent. The publisher's own check of its 4 December package was run and passed (119 checks), but we did not re-derive it.

**Evidence is taken as given.** The verifier detects missing blocks (inside the history or at its start), undeclared coverage, missing code
data, and an anchored digest whose statement was withheld or carries a spoiled signature. The last is conservative: an owner who anchors any
unrelated digest through the same contract makes later signing results `unknown`. It cannot detect a transaction or log removed from a block that is present: that needs receipts-root proofs, which the evidence format
does not carry. An online verifier inherits its node's honesty.

**Study definitions, not standards.** The seven predicates, "authorised", the conditions document, the payload format
`(token, to, amount)` paid by the proposer, and the list of names in a trust policy are ours. Another application's payload gives `unknown`.

**Not implemented.** ERC-8373 revocations, terminal records and `holder_cutoff`; SLH-DSA; ERC-8547 resolutions, looks and the epoch profile's
verdicts (only its record format is built, and no vector exists to check it); `tx-from` completeness; NameWrapper and subnames.

**Test independence.** Expected results were committed (`50386b1`) before the verifier. One person's reading of the specifications produced both,
so a shared misreading would not show. The fixtures did not catch the worst defects in the first verifier: an independent review did, by editing
evidence. It found, among others, that consent was not tied to the payment. A second pass on the
corrected code found six more cases, one of which hid a key rotation. No third pass was made. All the confirmed cases are now in `tests/test_review.py`, which edits logs and
calldata rather than replaying them on a chain. No fixture expectation was changed.

**Mutation testing** covers only checks that exist. One of 98 mutants survives: the branch taken when the two ML-DSA libraries disagree, which no
input reaches.

**The TLA+ model** is bounded (8 events, one intent, one edge) and abstract. It supports the evaluation rules, not the code.

**EIP-8141** cases (D04, D05) ran in the existing EELS harness on `devnets/hegota/0`, not with the ERC-8547 verifier. D05's gate and D04's
recovery are shown there; a day log for such an account is untested.

**The specification moves.** ERC-8547 changed several times in the days before this snapshot, and again the day after it. Only the receipt vectors
and the relayed entry form of `303b7d12` were checked.
