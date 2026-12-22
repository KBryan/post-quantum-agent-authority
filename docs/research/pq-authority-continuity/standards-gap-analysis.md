# Phase 13: standards gap analysis

Each gap has the brief's ten fields. "MRE" is a minimal reproducible example in this repository. The smallest
sufficient intervention is preferred; "no change" is a valid outcome and is the verdict for several gaps.

Summary:

| Gap | Standard | Verdict | Layer |
|---|---|---|---|
| G1 | EIP-8081 / EIP-7851 / EIP-8141 | Clarify status | Meta |
| G2 | EIP-8151 | Schedule with EIP-8141, or state the consequence in Hegotá documentation | Protocol (fork scope) |
| G3 | EIP-8141 `HASCLAIM` | No change; guidance already in the text | Wallet/application |
| G4 | EIP-8209 | Two changes needed for claim-checked reveals; merged 2026-12-22 | Protocol (draft) |
| G5 | ERC-1271 | No change; wallet guidance | Wallet |
| G6 | ERC-8001 | No change to the Final text; optional retraction module; clarify extra execute conditions | Application |
| G7 | ERC-8001 reference | Already covered by errata ERCs#2258 | Reference code |
| G8 | ERC-8107 | Small specification change while in Review | Application standard |
| G9 | Wallets (no standard) | No standard justified yet | Wallet convention |

---

## G1. EIP-7851 declined, yet required by an SFI EIP

1. **Problem.** EIP-8081 lists EIP-7851 under *Declined for Inclusion*; EIP-8141 (SFI) has `requires: … 7851` and its
   set-delegate operation writes EIP-7851's indicator with EIP-7851's meaning.
2. **Normative text.** EIP-8141: "The set-delegate operation gives `tx.sender` an ECDSA-disabled delegation, as defined
   in EIP-7851." EIP-8081 Declined list.
3. **MRE.** None needed; textual.
4. **Transition.** Migration.
5. **Consequence.** Implementers and wallet authors cannot tell from the meta EIP whether `0xef0101` and
   `SETSELFDELEGATE` ship in Hegotá. devnet-0 implements both.
6. **Existing mechanism.** EIP-8141's text is self-contained for set-delegate.
7. **Smallest layer.** EIP-8081 note, or EIP-8141 stating which parts of EIP-7851 it adopts.
8. **Compatibility.** None.
9. **Complexity.** Editorial.
10. **Cost.** None.

## G2. Without EIP-8151, migration does not retire the key for applications

1. **Problem.** After set-delegate, ERC-2612 `permit`, raw `ecrecover` checks and ERC-8107's ECDSA-first path keep
   accepting the retired key, including from anyone who breaks it.
2. **Normative text.** EIP-8141 *Accounts After Set-delegate*: "Without EIP-8151, these signatures stay valid, also
   for anyone who breaks the key." EIP-8151 is CFI.
3. **MRE.** `contracts/test/continuity/No8151Counterfactual.t.sol` (`test_permit_retiredKeyStillGrantsAllowance`,
   `test_erc8107_retiredKeyStillAttests`); with EIP-8151, `test_account_lifecycle` stage B refuses them.
4. **Transition.** Migration (and every later state).
5. **Consequence.** Post-quantum migration protects transactions but not token approvals by signature: a quantum
   attacker could still `permit` itself an owner's tokens.
6. **Existing mechanism.** Owners can move permit-only assets before migrating (EIP-8141 advice); applications can
   switch to code-length tests (OpenZeppelin `SignatureChecker`) — which, however, also reject EIP-7702 EOAs.
7. **Smallest layer.** Protocol: ship EIP-8151 with EIP-8141's set-delegate. Application-by-application fixes do not
   scale to deployed immutable tokens.
8. **Compatibility.** EIP-8151 changes `ecrecover` for accounts whose code is neither empty nor `0xef0100`, which is
   its purpose; vouching keeps chosen inputs working.
9. **Complexity.** Already implemented on devnet-0 (EELS, geth).
10. **Cost.** 2,800 gas base plus 3,100 cold / 200 warm per `ecrecover` [SPEC].

## G3. `HASCLAIM` secp256k1 claims ignore the delegation

1. **Problem.** A contract that accepts secp256k1 claims for an account keeps accepting the retired key.
2. **Normative text.** EIP-8141: "`HASCLAIM` … does not look at the account's code."
3. **MRE.** `test_account_lifecycle`, block 26: the `GATE` contract stores `A` for a claim made after migration.
4. **Transition.** Migration.
5. **Consequence.** Residual authority wherever claim consumers exist (the canonical paymaster is named).
6. **Existing mechanism.** The text tells owners to withdraw from such paymasters before migrating; consumers can read
   `EXTCODEHASH`/code prefix of the claimed account.
7. **Smallest layer.** Wallet and application guidance. A protocol change (claims failing for `0xef0101` accounts)
   would also break legitimate uses (claims for the account's *current* key are not secp256k1).
8. **Compatibility.** —
9. **Complexity.** —
10. **Cost.** —
**Verdict: no change.** The text already states it; the study confirms it.

## G4. EIP-8209 reveals cannot carry claim-checked calls

1. **Problem.** A REVEAL transaction cannot contain PROOF frames; the commitment does not cover proofs.
2. **Normative text.** EIP-8209: REVEAL "cannot mix REVEAL frames with any other frame modes".
3. **MRE.** `frame/commit_reveal.py` (re-run here: identical results).
4. **Transition.** Confidential rotation/recovery.
5. **Consequence.** Recovery cannot be hidden until ordering.
6. **Existing mechanism.** None in EIP-8209.
7. **Smallest layer.** EIP-8209: allow PROOF frames in a reveal; commit to all frames with proofs elided.
8. **Compatibility.** Draft; no deployments.
9. **Complexity.** Small (prototype patch exists).
10. **Cost.** +4% for a hidden rotation, plus a 1,000,000-gas reservation at risk [REPRO].

**Closed in the text, 2026-12-22.** [ethereum/EIPs#13000](https://github.com/ethereum/EIPs/pull/13000) made both changes (`643ad71e`).
The fields above describe `cae82202`.

## G5. ERC-1271 is "valid now"; rotation and pending consent

1. **Problem.** A wallet that accepts only its current key invalidates every unsubmitted signature on rotation; one
   that keeps old keys lets a stolen old key keep signing.
2. **Normative text.** ERC-1271 `isValidSignature` answers for the current state.
3. **MRE.** `test_account_lifecycle` stage C: acceptance proved with the rotated-out key refused.
4. **Transition.** Rotation, recovery.
5. **Consequence.** Pending off-chain consent must be re-issued after rotation (with the study's wallet).
6. **Existing mechanism.** Applications can carry validity periods in signed data; wallets choose their key policy.
7. **Smallest layer.** Wallet guidance: on recovery, reject old keys; on routine rotation, the wallet may honour the
   previous key for a grace period, as an explicit wallet policy.
8.–10. None.
**Verdict: no change to ERC-1271.**

## G6. ERC-8001: consent cannot be withdrawn

1. **Problem.** Consent recorded by a thief survives recovery and can be executed.
2. **Normative text.** ERC-8001 has no retraction; before expiry only the proposer may cancel; `executeCoordination`
   MUST revert for four listed conditions and is silent on others.
3. **MRE.** `test_sponsored_zero_eth_recovery` (Y executes on the thief's consent); model `ACL_ThiefConsent`.
4. **Transition.** Recovery after compromise.
5. **Consequence.** A compromised participant is bound until the acceptance expires or the proposer cancels.
6. **Existing mechanism.** Acceptance `expiry` (short TTLs); proposer cancellation; ERC-8001's module pattern.
7. **Smallest layer.** Application: short acceptance expiries for high-value intents; an optional module that lets a
   participant retract before `Ready`, or re-checks ERC-1271 at execution. The Final text needs only a clarification
   that implementations MAY add execution-time refusal conditions (the trust gate here relies on it).
8. **Compatibility.** A module is additive; revalidation at execution changes gas and can strand `Ready` intents.
9. **Complexity.** Low (retraction) to moderate (revalidation, which needs signatures stored).
10. **Cost.** Retraction: one storage write. Revalidation: one ERC-1271 call per participant at execution
   (≈ 21 k + proof bytes for a PQ participant, since the proof must be supplied again).

## G7. ERC-8001 reference and EIP-7702 accounts

The Final reference refuses ECDSA from EIP-7702 EOAs whose delegate lacks ERC-1271 (P7, PM in 8001-F). Errata
ERCs#2258 (open) already fixes this by accepting ECDSA for `0xef0100` code; `0xef0101` stays on ERC-1271 in both.
**No new gap**; the errata is consistent with EIP-8151's code classes.

## G8. ERC-8107: ECDSA-first rule and retired keys

1. **Problem.** "Implementations MUST attempt ECDSA recovery before ERC-1271" lets an `0xef0101` account's retired
   key attest whenever EIP-8151 is absent.
2. **Normative text.** ERC-8107 *Signature Authority*.
3. **MRE.** `No8151Counterfactual.t.sol` `test_erc8107_retiredKey*`.
4. **Transition.** Migration.
5. **Consequence.** Trust can be issued for an agent's name by whoever breaks its old key.
6. **Existing mechanism.** EIP-8151 (if scheduled) closes it; the vouch keeps chosen inputs.
7. **Smallest layer.** ERC-8107 (in Review): attempt ECDSA only when the controller's code is empty or an EIP-7702
   indicator `0xef0100 ‖ addr`; otherwise use ERC-1271 alone. This is exactly ERC-8001 errata's rule and EIP-8151's
   code classes.
8. **Compatibility.** Plain and EIP-7702 EOAs unchanged; contract controllers already use ERC-1271.
9. **Complexity.** A few lines (`EXTCODESIZE`, 3-byte prefix check).
10. **Cost.** One code read (cold 2,600 under current pricing; EIP-8038 values differ).

## G9. Recovery is not observable as recovery

1. **Problem.** Rotation and recovery are the same wallet call; trustors and coordinators cannot react to compromise.
2. **Normative text.** None (no standard for wallet lifecycle events).
3. **MRE.** 8107-D table.
4. **Transition.** Recovery.
5. **Consequence.** Trust issued on the strength of an agent's key is not revisited after a compromise.
6. **Existing mechanism.** Off-chain notification; trustors revoking manually (`revokeTrust`).
7. **Smallest layer.** Wallet convention (a reason field in the rotation event). The evidence does not justify a new
   ERC: no application in this study could act on such a signal automatically without new policy.
8.–10. Negligible.

## Mechanisms the brief asked to evaluate

| Mechanism | Verdict | Reason |
|---|---|---|
| Authority lifecycle metadata | Not justified now | G9: no consumer; a wallet event suffices |
| Explicit consent renewal | Application option | G6: useful for long-lived intents; ERC-8001 expiry already bounds |
| Application-specific recovery policies | Yes, at application level | Recovery semantics differ by application |
| Trust revalidation policies | Already in ERC-8107 (coordinator SHOULDs) | Execution-time gate tested here |
| Optional authority epochs | Extension only | Closes `ACL_ThiefConsent` in the model; changes signed data |
| Signature validity periods | Already available (EIP-712 fields, acceptance `expiry`) | G5 |
| Registration continuity requirements | Already in ERC-8107 | Check concerns registration, not control (by design) |
| Wallet-level implementation guidance | **Most valuable** | Atomic set-up, receiver hooks, ERC-1271 key policy, vouching, pre-migration checklist |
