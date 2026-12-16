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

TLC runs at `f1ca66c` (TLC 2026.12.06 rev 5073dc5, OpenJDK 17). Raw output is in
`results/2026-12-15-f1ca66c/fee-path/tlc/`. Bounds: 2 principals, 2 pseudonyms, at most 2 requests
per pseudonym. The bound is tiny, and the model encodes its observation function directly. The
checks confirm which conditions are needed within it; the argument for why they suffice is the
reasoning in §5, not the state count.

| Configuration | Expected | Observed | Distinct states | Shortest trace |
|---|---|---|---|---|
| `PF_Safe` | `TypeOK` and `ObsEqual` hold | Hold | 43 | — |
| `PF_Can_ActBoth` | Canary reached: both pseudonyms are served | Violated | 15 | — |
| `PF_Can_Refuse` | Canary reached: a quota refusal happens, and is equal in both copies | Violated | 13 | — |
| `PF_Bug_Tiered` | `ObsEqual` violated | Violated | 13 | Bill both, publish, two requests for pseudonym 1: the second is refused in A (its owner bought 1 use) and served in B (its owner bought 2) |
| `PF_Bug_PerActionBilling` | Violated | Violated | 9 | The first served action charges its owner |
| `PF_Bug_DirectRelay` | Violated | Violated | 9 | The first request arrives from its owner's endpoint |
| `PF_Bug_OwnerPays` | Violated | Violated | 9 | The first served action is paid by its owner |

### Hypotheses

| ID | Verdict | Evidence |
|---|---|---|
| FH1 | **Holds (bounded)** | [MC] `PF_Safe` |
| FH2 | **Holds**: tiers link through quota behaviour even when the bill itself is identical in both copies | [MC] `PF_Bug_Tiered` |
| FH3 | **Holds** | [MC] `PF_Bug_PerActionBilling` |
| FH4 | **Holds** | [MC] `PF_Bug_DirectRelay` |
| FH5 | **Holds** (S16 reproduced) | [MC] `PF_Bug_OwnerPays` |
| FH6 | **Holds.** `execute` is not `payable`, and sends `r.value` from the account's own balance (`PQAuthorityAccount.sol:189`). ERC-8001 moves no value. Gas sponsorship covers pseudonymous ERC-8001 participation, which is value-free, but not value transfers | [INSP] |
| FH7 | **Holds on the recorded evidence.** A contract sponsor cannot read state during validation, so it cannot check the roster or a quota on chain, and must rely on a per-transaction issuer signature. A shared contract sponsor admits one pending transaction on Nethermind. An EOA sponsor avoids the cap but is a classical key. FP2 gives no privacy over FP1, and loses throughput unless its sponsor is an EOA | [INSP] of the [TEST] results in `frame/ROTATION.md:113-140` |

## 5. Answer to PA-FEE

**Gas, yes. Value, no.**

A roster pseudonym's gas can be paid without linking it to its principal, with no new cryptography
and no protocol change, by FP1: **roster-entitled issuer relaying**. It rests on the assumptions CP1
already needs (one honest mix and at least two principals per batch) plus four rules. Each rule is
necessary: breaking any one of them gives a counterexample.

| Rule | Broken by |
|---|---|
| R1. Bill every principal the same amount, at application time, never per action | `PF_Bug_Tiered`, `PF_Bug_PerActionBilling` |
| R2. Give every pseudonym the same quota per epoch | `PF_Bug_Tiered` |
| R3. Send requests to the relayer through the cascade, and return the transaction hash or a refusal by a Chaum return address, never directly | `PF_Bug_DirectRelay` |
| R4. The issuer's relayer is the only payer for every pseudonym in its roster | `PF_Bug_OwnerPays` |

**Does it reintroduce a trusted linker?** Not beyond the roster. The issuer holds both ends: it
identifies and bills `P`, and it relays every request from `ψ`. But linking them needs one of three
things:

- breaking the roster's mix (PA-HONEST-MIX, PA-BATCH);
- a side channel that R1–R3 forbid;
- timing correlation, which is public anyway (threat model §6.4).

So the brief's stopping rule is not triggered. There is one caveat: the issuer is the colluder with
the most to gain. Its view is the worst case of PADV-COL, and every weakening of R1–R4 shows up
there first.

**What FP1 does to liveness and cost:**

- **Censorship.** The issuer can refuse to relay, but it cannot tell whose pseudonym it is refusing.
  It can censor by behaviour, not by principal. A pseudonym's fallback relayer is anyone, at the
  price of a fee path that may link (FP0).
- **Authority is untouched.** The relayer holds no authority (R-SEP; `threat-model.md:183-189`).
- **Exposure is bounded.** The issuer's spend per pseudonym per epoch is at most the registration
  cost (≈ 4.40 Mgas, `arch-b-gas-study.md` §4.2) plus the quota times the largest gas cost of one
  operation. With a uniform fee that covers this worst case, unused quota is the issuer's margin.
  Griefing (operations that pass simulation and then revert) is bounded by the same quota.
- **Quantum.** The relayer's key is ECDSA: liveness and the relayer's own funds only
  (`quantum-dependencies.md` §4). It does not touch authority, and it does not touch the
  pseudonym–principal link.

**What stays open:**

1. **Value.** A pseudonym that must send value needs value it cannot get through FP1 (FH6). That
   needs FP4 or FP5, which this study did not review.
2. **Billing on chain.** If `P` pays the issuer from its own address, it is public that `P` belongs
   to the issuer's population in that epoch. Off-chain or batched billing avoids that.
3. **A post-quantum EIP-8141 sponsor.** The recorded sponsors decide by secp256k1 or P256
   signatures. Whether a post-quantum authoriser is possible within the frame signature schemes is
   not recorded here.
4. **Bounds.** More principals, several epochs and request timing are not modelled.

## 6. Effect on the brief

PA-FEE moves from "unsolved" to **"solved for gas, under R1–R4 and the existing CP1 assumptions;
open for value"**. The go/no-go is unchanged:

- no implementation;
- the conditional go for architecture B stands, and its stopping rule is not triggered for gas;
- item (c), the larger privacy-model bounds, remains.
