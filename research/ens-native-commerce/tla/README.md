# Model of the life cycle

`Commerce.tla` models one mandate, one validator, one provider and one or two orders, from the registered name to settlement or refund. `run.py` writes the configurations to `cfg/`, runs TLC and compares
each outcome with the expected one. **Bounded model checking is not a proof.**

It builds on the study of [temporal authority](../../temporal-authority/README.md). Consent is its model A: an acceptance is judged when it is recorded and stands until it expires. The mandate and the trust are live,
and are asked only where the real contracts ask.

| Brief | In the model |
|---|---|
| RegisterIdentity, EstablishTrust, CreateMandate, FreezeMandate | the same, and WithdrawTrust |
| ProposeOrder, AcceptOrder, FundOrder | the same; executing the ERC-8001 intent and funding are one step, as in the desk |
| ProposeAmendment, AcceptAmendment, ApplyAmendment, RecordApplicationFailure | the same, and ExpireAmendment and Reconcile |
| CompleteOrder, ExpireOrder | the same |

| Property | Where |
|---|---|
| type correctness, budget conservation, participant completeness, unique settlement, terminal consistency, no duplicate accounting | invariants |
| authority and trust requirements | `AuthorityRequirements`: facts recorded in the step that used them |
| immutable order identity, monotonic revision, atomic supplemental funding | action properties |
| also: no money is lost, what is settled was paid, an order needs an agreement | invariants |

## Results

Counts and times are in [results/tables.md](../results/tables.md). The largest run has two orders, two amendments each and a budget for which they compete: 353,300 distinct states, complete to depth 36.

- **Both `Safe` configurations hold.**
- **Six controls remove one rule each,** and each breaks the property that it should.
- **`Snapshot_Trust` and `Snapshot_Mandate` fail, and that is the finding:** an amendment can be applied after trust was withdrawn, and after a freeze if it has no supplement.
- `Can_…` shows that the interesting states are reached: an amended order that is settled, and a retry that succeeds.

**Liveness** holds only under stated fairness: time passes, and somebody closes what has expired. Then each order ends and every reservation comes back, without help from the provider or the agent before the deadline. If time may stop
(`Live_NoClock`), it fails. The model puts delivery and acceptance in one step, so it does **not** show the case of a provider whose submitted work is never accepted ([limitations](../limitations.md)).

## Limits

Amounts are in units of 20. Three prices, a clock of two steps, at most two changes of trust and one failure. One budget period. No cryptography, gas or token code; no reverts by reentrancy. Revocation is not separate from a freeze.
