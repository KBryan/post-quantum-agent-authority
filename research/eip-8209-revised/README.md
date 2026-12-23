# EIP-8209 as revised: can it hide a post-quantum key rotation?

Second study, 2026-12-22. Research only: test keys, local execution, nothing sent to a public network. The first study,
[`docs/hidden-rotation-study.md`](../../docs/hidden-rotation-study.md) of 2026-12-20, stands unchanged.

**Answer.** In our model, yes: `PqaaLeanAccount` rotates its key end to end under the text merged on 2026-12-22, with no ETH of its own.
The three problems reported on 2026-12-20 are gone. **But the merged text has a gap, and we wrote that text:** the commitment does not
cover the reveal's `sender`. An observer can change it, make the rotation run out of gas, and use up the commitment.

Two limits on every result here:

- **No client implements EIP-8209.** COMMIT and REVEAL results come from our model on EELS. Client results cover EIP-8141 only.
- **The revision is our own pull request** (EIPs#13000). That our model agrees with it is not independent confirmation.

| Read | For |
|---|---|
| [findings.md](findings.md) | the ten questions, each with a verdict, and the recommendation |
| [specification-history.md](specification-history.md) | who changed what, when, and what is still open upstream |
| [compatibility.md](compatibility.md) | each rule against the account, assumptions, open questions |
| [experiment.md](experiment.md), [matrix.md](matrix.md) | how it was run, what is simulated, CR-01 to CR-16 |
| [gas-analysis.md](gas-analysis.md) | cost, reservation, refunds |
| [visibility-matrix.md](visibility-matrix.md) | who can see what, and when |
| [interoperability.md](interoperability.md) | EELS, geth, Nethermind, Nimbus |
| [agent-coordination.md](agent-coordination.md) | ERC-8001, ERC-8107, ERC-8547 |
| [drafts/magicians-follow-up.md](drafts/magicians-follow-up.md) | draft of our forum reply, posted as [#14](https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/14) |
| `results/results.json` | everything above, machine-readable |
