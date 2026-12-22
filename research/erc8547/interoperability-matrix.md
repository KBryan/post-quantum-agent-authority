# Interoperability matrix

## The composition

| Need | Supplied by | Still missing |
|---|---|---|
| Who the agent is, and who owned it | ERC-8004 | – |
| Which PQ key was the agent's | ERC-8373 | A route for identities owned by smart accounts; both texts say so |
| What the agent says it did | ERC-8547 | – |
| Who agreed, to what, until when | ERC-8001 | Events omit participants and expiry; proposal calldata supplies them |
| Who was eligible | ERC-8107 | Historical reads: replay events, or use an archive node with care at block boundaries |
| What limits applied | ERC-8001 `conditionsHash` | A shared schema for the document and for the payload; this study used its own |
| How the account authenticated | ERC-1271, EIP-7702, EIP-8141 | Nothing ERC-8547 needs |

## Account types (fixtures D01–D08)

| Account | `response` | Completeness | Authority results | Authorisation composed? |
|---|---|---|---|---|
| EOA | 100 | true | decided | yes |
| EOA, execution relayed, token listed (D02) | 100 | true | decided | yes |
| EOA, execution relayed, token not listed or none moved (D02b, D02c) | **0** (100 with the entry form of `303b7d12`, F4) | true | decided | yes |
| Smart account owning the identity (D01, D03, D06, D07) | 100 | unknown | unknown | yes |
| EIP-7702 delegated EOA (D08) | 100 | unknown | decided | yes |
| EIP-8141 account (D04, D05) | not tested | not tested | not tested | execution and gates tested in EELS |

"Unknown" for smart accounts is what the text requires, not an implementation gap.

## Implementations

| Item | ERC vectors | SDK 0.15.0 |
|---|---|---|
| Entries root, v1 and v2 leaves, wallet-set and resolutions hashes, proofs, keygen | reproduced | agrees |
| Empty-day root | reproduced | diverges: pre-draft constant |
| Canonical message v1 | reproduced | diverges: pre-draft format |
| `agentId` above 2^53 | exact | rounded by `Number()` |

The ERC discloses that the deployment predates the draft. These rows measure the distance; they are not newly found defects.

## Candidate profile fields

Tested by withholding each input over the 57 fixtures (`ablate.py`). Counts are fixtures whose verdict changed. Withholding evidence never
turned `true` into `false` or the reverse.

| Candidate | Effect of withholding | Needed as a new field? |
|---|---|---|
| intentHash | trust and mandate in 8, authorisation in 0 | No: `CoordinationExecuted` in the cited transaction carries it. Useful when nothing executed |
| Coordination contract and chain ID | consent 50, authorisation 44 | No: read from the cited receipt. The verifier needs a list of coordinators it recognises |
| Participant acceptance evidence | consent 42, authorisation 39 | No: events and calldata |
| Execution transaction and position | trust 2, authorisation 2 (order only) | No: the entry's hash gives it. Order within the block must be used |
| Historical trust state reference | trust 48, authorisation 38 | No: it must be replayed. A block number would be ambiguous |
| Trust policy identifier, mandate commitment | trust 48, mandate 50, authorisation 39 | No on-chain field: `conditionsHash` commits to them. **The document itself must be available** |
| Historical authority reference, key binding and epoch | signing 50, authorisation 0 | No: ERC-8373 statements and the epoch profile |
