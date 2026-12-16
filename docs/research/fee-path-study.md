# Fee path study (PA-FEE)

This is follow-up (b) from the Chaumian privacy brief (`chaum-pqaa-research-brief.md` §8 item 1,
§9). It asks how a roster pseudonym `ψ` can have its gas paid without linking `ψ` to its principal
`P`.

| Item | Value |
|---|---|
| Base | `main` at `830b0f6` |
| Branch | `research/fee-path` |
| Status | Research only. No contract, signer, ERC or EIP text changes |

The brief's stopping rule applies (§9): **stop if PA-FEE has no answer that does not reintroduce a
trusted linker.**

## 1. What is already recorded

**PQAA account** [INSP]:

- `PQAuthorityAccount` never reads `msg.sender` or `tx.origin`. It has no logic that pays a relayer,
  refunds a relayer or charges a fee; its only payment hook is `receive()`
  (`contracts/src/PQAuthorityAccount.sol:157`).
- Whoever submits pays the gas: "The relayer's ECDSA key pays gas" (`docs/quantum-dependencies.md`
  §4).
- Signatures are relayer-agnostic (`docs/threat-model.md:183-189`).

**ERC-8001** [INSP]. In the vendored reference implementation, `coordinationValue` is recorded and
emitted, and nothing is `payable` (`contracts/external/erc8001/contracts/AgentCoordination.sol`). An
ERC-8001 coordination moves no value. Value moves only when a pseudonym's own `execute` sends it.

**EIP-8141 sponsors**, as this repository records them at the pinned revisions:

| Fact | Label | Source |
|---|---|---|
| A sponsor's `VERIFY` frame can approve payment only; execution approval requires the frame's target to be the sender | [SPEC, as recorded] | `frame/ROTATION.md:96-99` |
| A transaction in which no frame sets `payer` is invalid | [SPEC, as recorded] | `docs/stateful-signer-security.md:111` |
| In a sponsored transaction, the paymaster's `APPROVE` consumes the nonce | [SPEC, as recorded] | `docs/stateful-signer-security.md:141-142` |
| Nethermind holds at most **one** pending transaction per contract sponsor (`MaxPendingTxsUsingNonCanonicalPaymaster = 1`), so anyone can block a shared contract sponsor. An EOA sponsor has no such cap | [TEST] | `frame/ROTATION.md:113-122`, `nethermind_run.py sponsor-cap` |
| A contract sponsor cannot read storage, `BALANCE`, `SELFBALANCE`, `NUMBER` or `TIMESTAMP` during mempool validation, so it must decide by signature | [TEST] | `frame/ROTATION.md:126-133` |
| `yul/SigSponsor.yul` pays only for a transaction its authoriser signed with secp256k1 over the canonical hash, which covers every frame and the fees | [TEST] | `frame/ROTATION.md:136-140` |
| These are mempool rules, not consensus rules: such transactions are valid in blocks | [TEST] | `docs/threat-model.md` T15 |

**Correction to an earlier document.** `docs/research/README.md` (Phase 0 table, "Fee payment")
cites `quantum-dependencies.md` §4 for "EIP-8141 sponsors are public". That section says only that
the relayer pays and is liveness-only. That a sponsor is visible follows from the frame layout: the
sponsor is the target of a `VERIFY` frame in the transaction, which is public. The label should
read [INSP] of `frame/ROTATION.md:92`. Fixed in this branch.

## 2. Candidate fee paths

| ID | Fee path | Who is the public payer | Works today? |
|---|---|---|---|
| FP0 | `P` funds `ψ`, or pays `ψ`'s relayer | `P`, or a relayer paid by `P` | Yes. It **links** (S16, `PCU_Bug_FeeLink`) |
| FP1 | **Roster-entitled issuer relaying.** The issuer runs a relayer that submits any valid signed operation of a pseudonym in its current roster, up to a uniform quota per pseudonym per epoch. `P` pays the issuer a uniform fee when applying | The issuer's relayer, shared by the whole roster | Yes, with no protocol change |
| FP2 | **Issuer sponsor under EIP-8141.** As FP1, but the payer is the issuer's sponsor in a frame transaction whose sender is `ψ`'s frame account | The issuer's sponsor | Only with EIP-8141 and a frame account; both are drafts or research code here |
| FP3 | An open relayer market, with `ψ` reimbursing relayers from its own balance | Any relayer | Moves the problem to funding `ψ`'s balance (FP4) |
| FP4 | Unlinkable value transfer (a shielded pool or value mix) into `ψ` | A pool | Outside this study: not reviewed, and the pool's proof system raises CP7 |
| FP5 | Blind-signature fee tokens (Chaum's later work, not the 1979 memo) | Whoever redeems | Needs post-quantum blind signatures, which are not standardised. Not built |

**The idea under test.** The roster already is an unlinkable entitlement. The issuer signs a list of
pseudonyms, each admitted for a principal it identified and billed, without learning which
pseudonym is whose (CP1 for registration, `PCU_Safe_*`). Sponsoring "any pseudonym in the roster"
therefore needs no new cryptography. The billing is identified, the spending is not, and the link
between them is exactly what the roster's mix hides. FP5 would build that with blind signatures;
FP1 and FP2 reuse the roster.

## 3. Hypotheses, recorded before any experiment

| ID | Hypothesis | Experiment | Falsified if |
|---|---|---|---|
| FH1 | Under FP1 (and FP2), with uniform billing, a uniform quota and requests reaching the relayer through the cascade, the fee path adds no observation that distinguishes which principal holds which pseudonym | TLA+ `PF_Safe`: `ObsEqual` holds | A counterexample under the safe configuration |
| FH2 | Billing tiers link: if principals buy different quotas, a pseudonym's use beyond the base quota reveals its tier | `PF_Bug_Tiered` violates | No violation |
| FH3 | Per-action billing links: a charge to `P` at the time of `ψ`'s action | `PF_Bug_PerActionBilling` violates | No violation |
| FH4 | Direct relaying links: the issuer bills `P` (and learns its network endpoint) and also relays `ψ`'s requests. If requests reach the relayer directly, the issuer links them by endpoint | `PF_Bug_DirectRelay` violates | No violation |
| FH5 | A principal-funded payer links (the existing S16), reproduced in the new model as a control | `PF_Bug_OwnerPays` violates | No violation |
| FH6 | Gas sponsorship does not cover value. Any pseudonym action that sends value needs `ψ` to hold value, which re-opens the funding link unless the value also comes through an unlinkable path | [INSP] of `execute` (value comes from the account's balance) and of ERC-8001 (moves no value) | `execute` can draw value from elsewhere |
| FH7 | FP2 cannot keep the roster and quota checks on chain at the point of payment under the recorded mempool rules. A contract sponsor cannot read state during validation, so it must rely on a per-transaction issuer signature. A shared contract sponsor also admits one pending transaction at a time. FP2 is therefore no better than FP1 for privacy, and worse for throughput unless the sponsor is an EOA, which is classical | [INSP] of §1's recorded tests | The recorded rules allow a state-reading or uncapped contract sponsor |

**The model.** `tla/privacy/PrivacyFee.tla` is a new module; `PrivacyCascade.tla` is not changed.

- **Registration is abstracted** as an ideal roster that publishes the set of pseudonyms. That is
  the property `PCU_Safe_*` checked within its bounds.
- The model adds billing, relaying, quotas and on-chain actions, in the same two-copy
  self-composition with swapped assignments.
- It encodes an observation function. The checks show which conditions are needed within small
  bounds. They prove nothing computational.

## 4. Results

Filled in after the runs.
