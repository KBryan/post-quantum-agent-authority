#!/usr/bin/env python3
"""Hand-written expectations -> expected.json. Written from specification text and committed BEFORE the verifier and
the chain driver existed (see git log). This file never reads evidence and never imports the verifier.

T true, F false, U unknown, A the text supports more than one answer (recorded, never scored), - not asserted.
"""
import json, pathlib

PRED = ["executed", "identity", "signing", "trust", "consent", "mandate", "attested", "authorised"]
R8547 = ["response", "integrity", "completeness", "historicalAttribution", "actionTimeAuthority",
         "anchorTimeAuthority", "currentAuthority"]
# id | title | predicates (order PRED) | response | six results (order R8547[1:]) | basis
ROWS = """
A01|Valid key, valid intent, valid trust|TTTTTTTT|100|TTTTTT|8547 Validation 1-4, Verification results; 8001 executeCoordination; 8107 Path Verification
A02|Valid key, no coordination agreement (direct transfer)|TTTUFUTF|100|TTTTTT|8547 step 4 checks status, day and involvement only; 8001: no CoordinationExecuted for the action
A03|Valid key, expired agreement, then a direct transfer citing it|TTTTFTTF|100|TTTTTT|8001: executeCoordination MUST revert if expired
A04|Valid key, cancelled agreement, then a direct transfer citing it|TTTTFTTF|100|TTTTTT|8001: Cancelled is terminal
A05|Valid key, one participant never accepted, then a direct transfer citing it|TTTTFTTF|100|TTTTTT|8001: Ready requires every participant's acceptance
A06|Valid key and full consent, amount above the mandate's limit|TTTTTFTF|100|TTTTTT|8547 step 4: amounts are left to profiles; 8001 conditionsHash is domain-specific
A07|Valid key, executed payload differs from the consented payload|TTTTFTTF|100|TTTTTT|8001: payloadHash MUST match
A08|Same payload as a Ready intent, but transferred outside the coordinator|TTTTFTTF|100|TTTTTT|Study definition: consent authorises execution by the coordinator; the intent stays executable
B01|PQ key rotated before the proposal, log signed by the new key|TTTTTTTT|100|TTTTTT|8373 Resolution: last anchored binding with B <= t
B02|PQ key rotated after proposal, before acceptance|TTTTTTTT|100|TTTTTT|as B01
B03|PQ key rotated after acceptance, before execution|TTTTTTTT|100|TTTTTT|as B01
B03k|As B03, log signed by the retired key|TTFTTTTT|0|TTTFFF|8547 response requires the registration file's key for the day; authority false after rotation
B04|PQ key rotated after execution, before anchoring; log signed by the old key|TTTTTTTT|100|TTTTFF|8547: first anchored after the key stopped being the agent's MUST get false for anchor-time
B04b|As B04, log signed by the new key|TTFTTTTT|100|TTTFTT|8547: before a binding's activation boundary the key is not yet in force
B05|PQ key rotated after anchoring|TTTTTTTT|100|TTTTTF|8547 step 4 text: a later rotation does not change an earlier response
B06|Smart-account owner key recovered by a guardian between acceptance and execution|TTUTTTTT|100|TUTUUT|8547: an identity owned by a smart account has no binding route; 8001 records acceptance in state
B07|Identity transferred between acceptance and execution, key unchanged|TFFTTTTF|100|TTUFFF|8547: a change of owner ends the previous key's authority by itself; attribution unknown without the epoch profile
B08|Identity sold and bought back before execution, no new binding|TTFTTTTT|100|TTTFFA|8547: a binding never governs again, even if the identity returns; current authority reads the file
B09|As B08, then the same key bound again|TTTTTTTT|100|TTTTTT|8547: a returning owner binds again, the same key is allowed
B10a|Binding anchored, then execution, in one block|TTTTTTTT|100|TTTTTT|8547: compared through the block's timestamp, activation inclusive
B10b|Execution, then binding anchored, in one block|TTTTTTTT|100|TTTTTT|as B10a: covered although the binding came later in the block
B10c|Execution by A, transfer A to C, binding by C, in one block; log signed by C's key|TTATTTTT|100|TTUATT|8547 timestamp rule (true) against the owner-at-the-time rule (false)
C01|Trust valid throughout, enforced by an identity gate|TTTTTTTT|100|TTTTTT|8107 validateParticipantAddress in the executing transaction
C02|Trust revoked before acceptance, coordinator without a gate|TTTFTTTF|100|TTTTTT|8107 revokeTrust; 8001 has no trust check
C03|Trust revoked after acceptance, before execution, coordinator without a gate|TTTFTTTF|100|TTTTTT|as C02
C03g|As C03 with a gate: execution reverts|FTTFFTTF|100|TT--TT|8107: a coordinator evaluates trust in the executing transaction
C04|Trust revoked after execution|TTTTTTTT|100|TTTTTT|Predicate is evaluated at the execution's position
C05|Participant's ENS name expires during coordination, execution in its grace period|TTTTTTTT|100|TTTTTT|8107: a name in grace keeps its holder; continuity turns on NameRegistered
C05b|As C05 with the grace period also over, name not registered again|TTTTTTTT|100|TTTTTT|8107: continuity ends at NameRegistered, not at expiry
C06|Participant's name registered again by another holder before execution|TTTFTTTF|100|TTTTTT|8107: endorsement ineligible once NameRegistered follows its TrustSet
C07|Trust registry history not available to the verifier|TTTUTTTU|100|TTTTTT|8107: a coordinator that cannot establish every event SHOULD NOT rely on it; missing evidence is unknown
C08|Trust path at proposal revoked, another path set before execution|TTTTTTTT|100|TTTTTT|8107: any path that satisfies the parameters
C08b|As C08 without a replacement path|TTTFTTTF|100|TTTTTT|as C08
C09|Gatekeeper's name enters its grace period after its endorsement|TTTTTTTT|100|TTTTTT|8107: as C05, for the trustor
C09b|Endorsement issued in the gatekeeper's grace period, name then registered again|TTTFTTTF|100|TTTTTT|8107: as C06, for the trustor
C10a|Trust revoked later in the execution's own block|TTTTTTTT|100|TTTTTT|8107: order by block number, transaction index and log index
C10b|Trust revoked earlier in the execution's own block|TTTFTTTF|100|TTTTTT|as C10a
C10c|As C10a, trust history known to block precision only|TTTUTTTU|100|TTTTTT|Two orders fit the evidence, with opposite results
D01|Smart account owns the identity and executes|TTUTTTTT|100|TUTUUT|8547: no binding route; a wallet with code the source cannot read makes evidence partial
D02|Execution submitted by a relayer, validator lists the token|TTTTTTTT|100|TTTTTT|8547 step 4: Transfer of a contract on the validator's list
D02b|As D02, token not on the validator's list|TTTTTTTT|0|TTTTTT|8547 step 4: otherwise step 4 fails for that entry
D02c|Relayed coordination that moves no token|TTTTTTTT|0|TTTTTT|8547 step 4: an address-typed indexed topic alone is not enough
D03|Smart-account operation submitted and paid by a sponsor|TTUTTTTT|100|TUTUUT|8547 step 4: the wallet is the recipient
D06|ERC-1271 owner key replaced after acceptance, before execution|TTUTTTTT|100|TUTUUT|8001 checks the signature when it records acceptance
D07|Account implementation replaced after execution|TTUTTTTT|100|TUTUUT|Predicate is evaluated at the execution's position
D08|Agent's EOA delegated (EIP-7702) after acceptance, then executes|TTTTTTTT|100|TUTTTT|8547: a wallet with code the source cannot read makes evidence partial
E01|Signed refusal, no execution observed|FTTUFUTF|100|TT--TT|8547: an entry without a hash is outside step 4; completeness covers the source
E02|Signed refusal, then the refused transfer, not logged|TTTUFUTF|100|TF--TT|8547: actions without an entry make completeness false
E03|Signed refusal, and a different authorised action: the refused action|FTTUFUTF|100|TTTTTT|Refusals profile: the outcome answers for the exact transfer
E03b|The same day: the authorised action|TTTTTTTT|100|TTTTTT|as A01
E04|Cancelled coordination, execution attempt reverts|FTTTFTTF|100|TT--TT|8001: Cancelled is terminal; a reverted transaction is not an action
E05|Expired coordination, no execution observed|FTTTFTTF|100|TT--TT|8001: Expired
E06|Refusal, evidence final only up to the middle of the day|UUUUUUUU|-|TU--UT|8373 Finality of positions; Refusals profile: window_not_covered
E07|Signed refusal, then the refused transfer made by an approved spender|TTTUFUTF|100|TF--TT|8547 transfer-from counts listed tokens whoever sent the transaction
X01|As A01, day not anchored|TTTTTTUT|100|TTTTUT|8547: signed, unanchored has no anchor time yet
X02|As A01 through a coordinator the verifier does not recognise|TTTUUUTU|100|TTTTTT|Events of an unknown contract prove nothing by themselves
X03|As A01, one log entry altered after signing|TTTTTTFT|0|F-----|8547: integrity is steps 1 to 3
""".strip().splitlines()

W = {"T": "true", "F": "false", "U": "unknown", "A": "ambiguous", "-": None}
out = []
for row in ROWS:
    i, title, preds, resp, six, basis = row.split("|")
    assert len(preds) == len(PRED) and len(six) == 6, i
    exp = {k: W[c] for k, c in zip(PRED, preds)}
    exp["response"] = None if resp == "-" else int(resp)
    exp.update({k: W[c] for k, c in zip(R8547[1:], six)})
    out.append({"id": i, "title": title, "expected": exp, "basis": basis})
# D04 and D05 need EIP-8141, which Anvil does not implement: they run in the EELS harness of the continuity study.
for i, title, test in (("D04", "Account recovers with a zero ETH balance", "test_sponsored_zero_eth_recovery"),
                       ("D05", "EIP-8141 proof-frame execution", "test_trust_gated_workflow")):
    out.append({"id": i, "title": title, "eels": test, "expected": None, "basis": "EELS devnets/hegota/0; see evidence/eels.json"})
pathlib.Path(__file__).with_name("expected.json").write_text(json.dumps(out, indent=1) + "\n")
print(len(out), "fixtures")
