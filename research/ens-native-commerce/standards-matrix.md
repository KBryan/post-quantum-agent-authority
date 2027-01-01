# Standards matrix

Checked 2026-12-31. Revisions: [revisions.json](revisions.json). **N** is required by the standard, **A** is this application's policy, **E** is an assumption of the experiment.

| Standard | Status | Used for | Code |
|---|---|---|---|
| ENS (v1) | deployed protocol | names, controllers, addresses, service records | its compiled contracts |
| [ERC-8107](https://eips.ethereum.org/EIPS/eip-8107) | Last Call until 2027-01-12 | is the provider trusted | reference, unmodified |
| [ERC-8001](https://eips.ethereum.org/EIPS/eip-8001) | Final | both agree to the first order | reference with the corrections of ethereum/ERCs#2258 (open) |
| [ERC-8448](https://eips.ethereum.org/EIPS/eip-8448) | Draft | amendments, order, escrow | reference, unmodified |
| [ERC-1271](https://eips.ethereum.org/EIPS/eip-1271), [EIP-712](https://eips.ethereum.org/EIPS/eip-712) | Final | contracts as parties | |
| ERC-8547 | Draft, open pull request | the optional coordination profile for evidence | [research/erc8547](../erc8547/coordinations/README.md), unmodified |
| ERC-8004 | | **not used** | |

| | Statement | |
|---|---|---|
| ERC-8107 | A path counts only if each edge has the required level, scope and validity, and an anchor is on it if anchors are required | N |
| | Which validator, two edges at most, `Full`, scope `ai-inference` | A |
| | Registration continuity is checked offchain before buying | A |
| ERC-8001 | Every participant accepts before execution; authority is judged when an acceptance is recorded | N |
| | The payload `SERVICE_ORDER_V1`, and the intent's hash as order id | A |
| | The desk funds only after both accepted, and asks for trust again | A |
| ERC-8448 | Pull with `transferFrom`; no token call for a supplement of zero; all or nothing | N |
| | Applying uses the intent up, also when it fails; a retry needs a new intent and two new acceptances | N |
| | A price never falls, a deadline never moves closer, parties and asset never change | N |
| | One pending amendment for each order; only the buyer proposes; the supplement is reserved with the buyer's consent | A |
| | Freezing removes the allowance | A |
| ERC-1271 | `isValidSignature(bytes32,bytes)` returns `0x1626ba7e` for a valid signature | N |
| | The desk says so for one digest, during its own call | A |
| all | Names, prices, tokens and deliveries are synthetic; one chain; an honest local node | E |

## Upstream tests

Run alone, with the published files (`run.sh baseline`): ERC-8001 4 of 4, ERC-8107 238 of 238, ERC-8448 184 of 184. **Not run:** ERC-8107's `continuity/` tests, which fork mainnet. The ERC-8547 profile's own
vectors: 69 of 69 in Python, where one more, the ML-DSA signature, is skipped without the `cryptography` package; the Node version checks it.

## What does not fit together

| Combination | Result |
|---|---|
| ERC-8448's coordinator for the first agreement | not possible: it MUST reject other coordination types. A second coordinator is needed |
| ERC-8001's published reference with signers that follow the text | refused: it signs under the domain name `ERC-8001-Core`, and the text says `ERC-8001`. ERCs#2258 corrects it |
| `AgentCard` as buyer under ERC-8448 | not possible: no allowance, no ERC-1271 |
| A Verum contract as a party | not possible in 0.1.22: a view cannot be named `isValidSignature` |
| ERC-8448 with a check of trust at execution | the reference has no place for it. A mandate still counts through the allowance, as the ERC intends |
| ERC-8107 with names that exist only in ENSv2 | not covered by ERC-8107 |
| The ERC-8547 profile with a contract that builds its own intents | `unknown` from the chain alone; `confirmed` when the agent supplies the intent |

## Worth raising upstream

1. **ERC-8001:** ERCs#2258 (open) corrects the published reference, which refuses signatures that follow the standard.
2. **Verum:** exact external names for views and APIs, reported as [verified-solidity#269](https://github.com/KBryan/verified-solidity/issues/269).
3. **The ERC-8547 profile's `read.mjs`:** it finds an intent only in the transaction's calldata and takes no other source. The profile needs no change: its section 3 lets the agent supply the intent.

**Not gaps in ERC-8448,** although an earlier version of this page listed them:

- *Submitted work that is never accepted.* The ERC says that it gives no payment, adjudication, review timeout or refund rule for submitted work, and that a deployment must specify its own. The limit is
  this experiment's: it uses the reference as it is and adds no such rule.
- *A spending policy after consent.* The Rationale says that an external budget stays authoritative at execution and may be reduced or revoked after both parties accept. Taking the allowance away is how this
  experiment does that.
