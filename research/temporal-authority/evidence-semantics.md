# Trust and execution evidence

## 1. ERC-8107: trust as an optional layer

**Is trust part of coordination?** Not by ERC-8001. Its Abstract leaves reputation to "optional modules that reference this specification", and no rule of propose, accept
or execute mentions it. ERC-8107 depends on ERC-8001 (`requires: 8001`) and not the reverse, and speaks to a coordinator that chooses to use it. T(p,S_t) is application policy.

| Relation | What the standards say |
|---|---|
| Trust and authority at acceptance | Independent. ERC-8001 checks the signature. A gate at acceptance is the application's |
| Trust and authority at execution | ERC-8107: a coordinator whose execution relies on the gate SHOULD evaluate it again in the executing transaction. ERC-8001 has no such rule for authority |
| Registration continuity | ERC-8107's counterpart of model C: no new registration since the `TrustSet` event. It needs every relevant event, and a coordinator that cannot get them SHOULD NOT rely on the attestation. That treats Unknown as a reason not to proceed, and does not call it untrusted |
| Closing the interval on chain | ERC-8107's expiry check is the counterpart of model D: nobody can register a name before the expiry read at block B plus the grace period, so a check of that value at execution covers the whole interval |
| Evidence availability | The registry's current records are on chain. Re-registration is visible in events only, so no transaction can check it |
| Validity period | An attestation's `expiry` bounds trust as an acceptance's `expiry` bounds consent. They are unrelated numbers: an acceptance can outlive the trust behind it |

So ERC-8107 already recommends B for *trust*, with a stronger interval check beside it, while ERC-8001 has A for *consent*. This is not a conflict. Trust is a third party's
opinion, which that party may change; consent is the participant's own, given for a stated time.

**Choosing both.** An application can state two lines and implement them separately:

1. *Authority*: Snapshot, with acceptance expiries no longer than it is willing to rely on a past signature; or Live or Epoch in its execution hook.
2. *Trust*: none, at acceptance, or at execution, with gate parameters, and who runs the continuity check off chain.

All twelve combinations satisfy the safety properties in the model (`Trust_*`), each can execute (`Can_*`), and authentication alone does not give trust (`Auth_Implies_Trust` is violated,
as it should be).

**A word used twice.** `TrustLevel.Unknown` in ERC-8107 is a definite answer: no relationship has been recorded. Unknown in this study and in ERC-8547 means that the evidence does not
decide. A failed or missing read of the registry must not be stored as `TrustLevel.Unknown`.

## 2. ERC-8547: what execution evidence shows

The optional [coordination profile](../erc8547/coordinations/README.md) gives a logged coordination one of three outcomes. `confirmed`: a recognised coordinator executed this intent in
this transaction with every acceptance. `refuted`: the evidence contradicts the entry. `unknown`: it does not decide, for example because the node no longer has the transaction.

| Question | Class | Basis |
|---|---|---|
| 1. Did a recognised coordinator execute this intent? | **Directly observable** | `CoordinationExecuted` in a final transaction. "Recognised" is the verifier's published list |
| 2. Were the required acceptances recorded? | **Directly observable** | `CoordinationAccepted` for each participant; for the proposer, `CoordinationProposed` also counts in this profile. A missing event gives `unknown`, not `refuted` |
| 3a. Did each account accept the signature when the acceptance was recorded? | **Derivable**, if the coordinator checks signatures as ERC-8001 requires | follows from 2. For an ERC-8580 account this is authority at ρ_p(t_a(p)), up to 64 slots earlier |
| 3b. Under which policy or key? | **Needs more evidence** | the account's own records at that state. ERC-8580 hides the policy on purpose, so only its owner can show it |
| 3c. Was the participant still authorised at execution, or all the time between? | **Needs more evidence** | see [authority-models.md](authority-models.md), section 3 |
| 4. Was the participant trusted at the relevant state? | **Needs more evidence** | ERC-8107 and ENS history, and the policy that applied |
| 5. Was the resulting action permitted? | **Outside the profile** | it says so in its section 6. `conditionsHash` commits to a document that has to be produced and evaluated. `success` only says that the call succeeded |

**3c and 4 cannot be read from the coordinator.** `test_LogsDoNotShowAuthorityOrTrust` runs the same coordination three times from the same state: nothing changes, authority is revoked
before execution, trust is withdrawn before execution. The coordinator's five logs are identical, byte for byte. Any verdict on 3c or 4 from this evidence alone would have to be the same
for all three, so the only sound one is unknown.

This agrees with the earlier study, which found the composed question answerable only with the registry and account histories and the conditions document
([authority-model.md](../erc8547/authority-model.md)).

The profile's vectors were rerun with both checkers: 67 of 67 (one skipped, it needs a Python package) and 68 of 68 for the copy this repository had then. The upstream version at `02849e64` was newer, with stricter
rules for the form of preimages, and passed its own: 69 of 69 with one skipped, and 70 of 70. The table holds for both. Nothing upstream was changed.
The copy here has since been brought to that version, so a rerun gives the second pair of counts.
