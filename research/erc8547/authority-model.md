# Authority model

**Question.** Can an independent verifier establish that an agent was authorised to perform an action when it executed, after keys, ownership,
agreements and trust have since changed?

**Answer.** Yes, for an action executed through an ERC-8001 coordinator the verifier recognises, with a payload format it knows, if it has the
complete event history and the document behind `conditionsHash`. No single specification gives that answer, and ERC-8547 does not claim to.

## What ERC-8547's results establish

| Result | Establishes | Does not establish |
|---|---|---|
| Integrity | This key signed this log for this agent and day | That the key was the agent's |
| Completeness | No action the source can see is missing from the log | Anything about sources the verifier did not read |
| Historical attribution | Which owner and wallets the actions belong to | That the owner approved them |
| Action-time authority | The *log-signing* key was in force when each action happened | That it authorised the action: it signs afterwards |
| Anchor-time authority | The key was in force when the day was anchored | As above |
| Current authority | The registration file names the key now | Anything about the past |

`response` = 100 adds that each cited transaction succeeded, falls within the day and involves an agent wallet. The text is explicit that
"these are the only receipt checks this standard defines", and leaves amounts and calldata to profiles (*Validation*, step 4).

| Does ERC-8547 establish authority to… | | Basis |
|---|---|---|
| sign an activity log | **Yes** | Action-time and anchor-time authority |
| control an account | No | *Security Considerations*: "This ERC protects the integrity of the record, not the agent's funds or control" |
| execute a transaction | No | Step 4 checks status, day and involvement (A02) |
| spend an amount | No | Amounts are left to profiles; a validator MUST NOT fail step 4 on them (A06) |
| act for another participant | No | No result concerns a second party (A05) |
| act under a coordination agreement | No | A03, A04, A07 and A08 all get `response` 100 |
| be eligible under a past trust policy | No | C02, C03, C06 and C08b all get `response` 100 |

These are boundaries, not defects.

## Predicates

Each is `true`, `false` or `unknown`. The evaluation position *p* is that of the transfer's own log (block, transaction index, log index);
state is read just before it, from final blocks only.

| Predicate | True when, at *p* | Source |
|---|---|---|
| ExecutionObserved | the claimed transfer is in a successful transaction | receipt |
| IdentityAt | the paying wallet is the identity's owner or its `agentWallet` | ERC-8004 events |
| SigningAuthorityAt | the last admitted binding with B ≤ t names this key, and its owner still holds the identity | ERC-8373 |
| TrustSatisfiedAt | a path satisfying the committed policy exists to every participant | ERC-8107 and ENS events |
| CoordinationConsent | a recognised coordinator executed an intent **whose payload is this transfer, proposed by the payer**, with every acceptance, unexpired and not cancelled | ERC-8001 events and proposal calldata |
| MandateSatisfied | registry, agent, principal, token, amount, recipient and time fit the document committed in `conditionsHash` | ERC-8001 payload |
| AttestationVerified | the log verifies for this agent and proves into an anchored root. Whether its key was in force is the authority results' question | ERC-8547 |

If several transfers match a claim that names no transaction, or several coordinations in one transaction could have caused a transfer, a value
is given only when it is the same for every pairing.

**Authorised** = ExecutionObserved ∧ IdentityAt ∧ TrustSatisfiedAt ∧ CoordinationConsent ∧ MandateSatisfied (Kleene: any `false` gives `false`;
otherwise any `unknown` gives `unknown`). It is this study's definition, not a term from any ERC.

SigningAuthorityAt and AttestationVerified are reported beside it, not inside it. The PQ key signs the record; it does not move funds. A retired
log key does not make an authorised payment unauthorised (B03k), and a perfect log does not make an unauthorised one authorised (A02).

## Rules the experiments forced

1. **Position, not block.** With a revocation in the execution's own block, the block number alone gives the wrong answer in one of two cases
   (C10a, C10b). Without the order, the answer is `unknown` (C10c).
2. **At execution, not now.** Reading today's state changes old verdicts (`Bug_CurrentState` in the model).
3. **Missing is not false.** Without the registry history, trust is `unknown` (C07).
4. **Trust passes through names.** A new registration ends an endorsement (C06); expiry alone does not (C05, C05b).
5. **Consent is for the coordinator's execution.** The same transfer made directly is not the consented execution (A08).
6. **A recovered or rotated account does not undo consent already recorded** (B06, D06, and D04 in EELS). An acceptance signed by a thief
   before recovery also remains valid. That is a property of ERC-8001 to design around.

## Formal model

[`formal/HistoricalAuthority.tla`](formal/HistoricalAuthority.tla): one agent, one two-party intent, one trust edge, up to 8 events, two or three
to a block. The world keeps live state and records what it said when the intent executed. The verifier sees only the event log and replays it.

| Property | Meaning |
|---|---|
| Sound | verdict `true` ⇒ the live state had the right owner and valid trust at the execution |
| NoFalseDenial | verdict `false` ⇒ one of them failed |
| SigningTrue | the replayed key verdict equals the live key |
| DirectNever | a transfer outside the coordinator is never authorised (true by the definition of consent) |
| NoRewrite, SigningStable | a decided verdict never changes as the log grows |

All hold in the three safe configurations (886,206, 848,538 and 886,206 states). Each of five shortcuts breaks the property it should, and four
reachability checks confirm that the interesting cases occur. One of them is an authorised execution after an account recovery, using consent
recorded before it.

The model shows that replaying to the right position is enough and which shortcuts are not. It does not verify the Python code.
Not modelled: cryptography, reorganisations, paths longer than one edge, amounts, and partial histories other than trust.
Bounded checking is not a proof for longer chains. TLC results: [`evidence/tlc.json`](evidence/tlc.json).
