# Optional profile: coordinated executions (sketch)

Status: unpublished sketch for discussion. It adds no signed field and changes none of ERC-8547's results.

**Why so small.** Nine candidate fields were tested by withholding them ([interoperability-matrix.md](interoperability-matrix.md)). Each was
either derivable from the cited transaction, already committed by ERC-8001's `conditionsHash`, or unsafe as a bare block number. What was missing
was agreement on how to read existing data.

## 1. Entry

```
<time>|erc8001|eip155:<chainId>|<token or empty>|<intentHash>|<tx hash or empty>
```

The field after the chain is the token's, so it must be present even when empty. A coordinator's address there would be read as the token.
`intentHash` is needed only when no transaction is cited, or when one transaction executes several intents.

## 2. Recognised coordinators

A validator publishes a list of coordinator contracts and applies it to every agent alike, as ERC-8547 does for tokens and EntryPoints. An event
of any other contract gives `unknown`.

## 3. Question and evidence

> Did every participant consent to this action, under which conditions, and did they hold when it executed?

- **Intent:** from the proposal's calldata, checked against `intentHash` and `payloadHash`.
- **Action:** must equal the payload's effect. A transaction with more matching transfers than consented executions is `unknown`.
- **Conditions:** the document whose hash is `conditionsHash`, given with the log. Without it, mandate and trust are `unknown`.
- **Trust** (when the conditions name an ERC-8107 policy): replayed from events to the action's (block, transaction, log) position.

Answers are `true`, `false` or `unknown`, reported beside the six results. Missing history is `unknown`.

## 4. What it cannot do

It does not change `response`. A relayed execution that moves no listed token still fails step 4 (finding F4). Repairing that needs a change to
the core text: count a recognised coordinator's `CoordinationExecuted` as involvement when a wallet of the day proposed or accepted the intent.

## Recommendation

Raise F1, F3 and F4 first: they are about the specifications as they stand. Offer this profile only if there is interest. Its open questions are
shared formats for the payload and the conditions document.
