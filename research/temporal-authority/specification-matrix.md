# Specification correspondence

Read on 2026-12-30. Commits and pull request heads are in [revisions.json](revisions.json). ERC-8580, ERC-8547, ERCs#2258 and EIPs#13025 are open and can change.

Classes: **NORMATIVE** (a MUST, or a function's defined behaviour), **RECOMMENDED** (a SHOULD), **IMPLEMENTATION_SPECIFIC**, **APPLICATION_POLICY** (the text leaves it to the application),
**RESEARCH_PROPOSAL** (only in this study), **UNSPECIFIED** (the text is silent).

## 1. Requirements of the abstract model

| Requirement | Class | Source |
|---|---|---|
| The proposer's signature is valid at t_p | NORMATIVE | ERC-8001, `proposeCoordination` |
| Each acceptance's signature is valid at t_a(p) (**model A**) | NORMATIVE | ERC-8001, `acceptCoordination` |
| A signed but unsubmitted acceptance is judged when submitted | NORMATIVE | the same: the function "MUST revert if" the signature "does not validate" |
| All participants accepted, and neither the intent nor any acceptance has expired, at t_e | NORMATIVE | ERC-8001, `executeCoordination` |
| The participant still has authority at t_e (**model B**) | UNSPECIFIED | ERC-8001: absent from the revert conditions of `executeCoordination` and from the definition of `Ready` |
| A signature is **not** validated again at t_e | NORMATIVE for that profile | ERC-8448, *Submission and signatures*: "MUST NOT revalidate" |
| Uninterrupted authority (**model C**) | RESEARCH_PROPOSAL | no text |
| Authority epochs (**model D**) | RESEARCH_PROPOSAL | no text. ERC-8580's `nonces[A]` was made to stop replay of updates |
| May a coordinator refuse to execute a Ready intent for a reason of its own? | UNSPECIFIED | ERC-8001 lists when it MUST revert, and does not say that it may not otherwise; `Ready` is described as "intent executable". ERC-8107 (a gate at execution) and ERC-8448 (`InsufficientExecutionGas`) both assume that it may |
| Terminal: Executed, Cancelled | NORMATIVE | ERC-8001, `executeCoordination` needs `Ready`; `getCoordinationStatus` |
| Terminal: Expired | contradicted | ERC-8001, `cancelCoordination`: after expiry any caller may cancel, and the status MUST be `Cancelled` |
| Ready with a lapsed acceptance is Expired | NORMATIVE for that profile; UNSPECIFIED in ERC-8001 | ERC-8448; a non-normative note in ERCs#2258 |
| A participant can withdraw an acceptance | UNSPECIFIED | ERC-8001 has no function. ERC-8448 points to its own order invalidation |
| The same participant accepts again | NORMATIVE that it cannot | ERC-8001, `acceptCoordination`: "already accepted" |
| Someone eventually executes | UNSPECIFIED | ERC-8001, *Security Considerations*, Liveness: advice on expiries only |

## 2. Signatures and accounts

| Requirement | Class | Source |
|---|---|---|
| `isValidSignature` returns `0x1626ba7e` when the signature is valid, and does not change state | NORMATIVE | ERC-1271, *Specification* |
| Its answer may depend on time and state | specified behaviour | ERC-1271: "context dependent (e.g. time based or state based)" |
| How long an answer holds | UNSPECIFIED | ERC-1271. Together with the line above: a caller cannot assume that it lasts |
| The domain binds chain id and contract | NORMATIVE | ERC-8001, *EIP-712 Domain*. EIP-712 itself leaves the fields to the protocol |
| How an ERC-8580 account answers ERC-1271 | UNSPECIFIED | ERC-8580 only says that it "does not change" ERC-1271 verification |
| The account's proof uses a root at most 64 slots old | RECOMMENDED | ERC-8580, *Specification* ("should"; the draft has no RFC 2119 clause) |
| A replaced policy can act until the window ends | stated consequence | ERC-8580, *Root freshness and policy rotation* |
| ERC-1271 signature with a proof, a slot and a root; tag over chain and account | IMPLEMENTATION_SPECIFIC | PR #245, `Signatures.sol` |
| `nonces[A]` goes up with every `set` | specified behaviour | ERC-8580, *Specification* |
| Upgrades need the approval of a policy update | IMPLEMENTATION_SPECIFIC | PR #235; not in the draft. Relevant to D: a code change is not in `nonces[A]` |
| An EIP-8141 account on the default code as an ERC-8001 participant | not possible through ERC-1271 | EIP-8141 at `b02c5f5f`: such an account "implements no interface that contracts call, such as ERC-1271". EIPs#13025 would add `isValidSignature`, answered from its current keys. Read, not tested |
| Hashes of EIP-8141 transactions (EIPs#12845) | not relevant | a coordination signs EIP-712 digests, not transactions |

## 3. Trust and evidence

| Requirement | Class | Source |
|---|---|---|
| Participants are trusted | APPLICATION_POLICY | ERC-8001, Abstract: optional modules |
| A gate is evaluated again at execution, if execution relies on it | RECOMMENDED | ERC-8107, *Re-evaluation at Execution* |
| Registration continuity | RECOMMENDED | ERC-8107, *Re-registration* |
| Outcomes confirmed, refuted, unknown | NORMATIVE in an optional profile | ERC-8547 coordination profile, section 3 |
| `confirmed` does not mean permitted | stated limit | the same, section 6 |
| Three-valued authority | RESEARCH_PROPOSAL | this study |

## 4. Terms that could be clearer

| Term | Issue | Missing rule or design decision? |
|---|---|---|
| "`Ready` = … intent executable" | a coordinator with its own condition reports Ready and refuses | **open question**: does the list of revert conditions allow others? ERC-8107 and ERC-8448 already rely on yes, and we know of no text that relies on no |
| "valid" acceptance | reads as if validity lasts; it is judged once | design decision. The text is consistent |
| `Expired` | not terminal in the text | harmless: it cannot execute either way |
| "acceptance expiry" and "signature expiry" | for ERC-8580 the signature stops verifying after 64 slots, the acceptance after its own `expiry` | design decision. They are different things, and wallets should show both |
| `TrustLevel.Unknown` | a definite state, not missing evidence | design decision |

Not requiring authority at execution is **not** a missing rule. The text has a mechanism for how long consent lasts, the expiry of the acceptance, and a profile that forbids the alternative.
No row here shows a need for a change to a standard.
