# Authority models

Four answers to "when must participant *p* hold authority?", compared before any is preferred. The conclusion is in [README.md](README.md).

## 1. Vocabulary

| Symbol | Meaning |
|---|---|
| P, I | participants; a coordination intent |
| S_t | chain state after event *t*. *t* orders events by block, transaction and log position, because events in one block share a timestamp |
| A(p,t) ∈ {Valid, Invalid, Unknown} | is whoever controls *p* entitled to act for it in S_t? Unknown: the evidence at hand does not decide it |
| T(p,S_t) ∈ {Trusted, Untrusted, Unknown} | does *p* meet a stated trust policy in S_t? |
| C(I,t) | None, Proposed, Ready, Executed, Cancelled or Expired |
| V(p,m,σ,t) | does *p*'s account accept signature σ over *m* in S_t? The answer of ECDSA recovery or of `isValidSignature` |
| ρ_p(t) | the state whose authority V looks at when it is asked in S_t |
| t_p ≤ t_a(p) ≤ t_r ≤ t_e | proposal, acceptance of *p*, Ready, execution. t_a(p) is when the acceptance is **recorded**, not when it is signed |

ρ_p(t) = t for a plain account and for an ERC-1271 account that reads its current signer. For an ERC-8580 account it is the state of the recent root in the
proof: t − 64 slots ≤ ρ_p(t) ≤ t − 1 slot.

Seven things that are easily merged, and what shows each:

| | Concept | Shown by | Does not show |
|---|---|---|---|
| 1 | Account identity | the address in `participants` | who controls it |
| 2 | Authentication | V(p,m,σ,t) | that the signer still has authority later, or had it at another time |
| 3 | Delegated authority | the account's own rules (policy, grant, key row) in S_ρ | what the principal intended |
| 4 | Trust eligibility | ERC-8107 path evaluated in S_t | consent, or authority over the account |
| 5 | Consent | a recorded acceptance of I | authority now, trust |
| 6 | Coordination state | C(I,t) | that the participants still agree |
| 7 | Execution evidence | receipt and events | 3, 4, or that the action was permitted |

**V and A are different, in both directions.** A recorded signature can stop verifying while authority is unchanged, and can go on verifying after
authority is gone. Both happen with ERC-8580 (section 3).

## 2. Definitions

ERC-8001 refuses an acceptance whose signature does not validate, so every model below also has A(p, ρ_p(t_a(p))) = Valid. A model that asks for authority
*only* at execution cannot be built on ERC-8001 without dropping that rule.

| | Requires, for every p ∈ P |
|---|---|
| **A** Snapshot | A(p, t_a(p)) = Valid |
| **B** Live | A, and A(p, t_e) = Valid |
| **C** Continuous | A(p, t) = Valid for every state t from t_a(p) to t_e |
| **D** Epoch | A, and E(p, t_e) = E(p, ρ_p(t_a(p))), where E(p,·) is a counter that goes up at every administrative change of authority |

**Order.** If E counts every change that can end authority, then D ⇒ C ⇒ B ⇒ A, and none of these can be reversed.

- D ⇒ C: E never goes down, so equal values at the ends mean that no change happened between them. Authority was Valid at the start and nothing changed it.
- C ⇒ B ⇒ A: the interval contains t_e, and B includes A.
- Not B ⇒ C: authority is revoked and then restored. Not C ⇒ D: a rotation keeps authority Valid but changes the epoch.

TLC confirms all twelve pairs within its bounds (`Implies_*`). Without the condition on E the first step fails (`Epoch_Incomplete`).

## 3. Evidence

Two valid endpoints do not show continuity (`Continuous_Endpoints` finds a counterexample of 7 states). What does:

| To establish | Enough | Not enough |
|---|---|---|
| A | the recorded acceptance, from a coordinator known to check signatures | the signature checked again later |
| B | a **new** signature checked in the executing transaction, or a direct read of current authority | the recorded signature checked again |
| C | every change of authority in the interval, and proof that none is missing | valid answers at both ends; the same policy value at both ends |
| D | the counter at ρ_p(t_a(p)) and at t_e | the counter at t_a(p) |

The right-hand column for ERC-8580, each case observed in geth (`results/tables.md`):

- *Checking the recorded signature again.* With an unchanged policy it fails once its root is 65 slots old. With a replaced policy it still passes
  while the root is recent enough. It measures the age of the signature.
- *A new signature.* The replaced policy can still make one for 64 slots, with a root from before the change. B is then only known up to 64 slots back.
- *The same policy value.* The policy was replaced and put back: `policyCommitments[A]` is the same, and `nonces[A]` has gone up by 2.
- *The counter at t_a(p).* An acceptance signed by the replaced policy was recorded 20 slots after the replacement. `nonces[A]` at t_a(p) already counted the
  change, so comparing it with t_e would miss it. The state of the root gives the right value.

## 4. Comparison

| | A Snapshot | B Live | C Continuous | D Epoch |
|---|---|---|---|---|
| **State needed** | one flag and expiry per acceptance: what ERC-8001 keeps | nothing more on chain; new evidence at execution | the history of the account | one number per participant, agreed at acceptance, and a counter the account exposes |
| **ERC-8001** | is what the text requires | possible in the execution hook, with evidence in `executionData`; the text neither asks for it nor forbids it | not possible on chain: a contract cannot read past states or logs | possible without changing it: the epochs go in `coordinationData`, which every acceptance commits to |
| **ERC-1271** | direct use | needs a second signature: `isValidSignature` answers about a signature, not about the account | no history | no counter in the interface |
| **ERC-8580** | works, with a lag of up to 64 slots | up to 64 slots old; exact only by reading the current commitment, which means naming `policy_key` | store updates are public, but which one belongs to the account is hidden | `nonces[A]` is such a counter for policy replacement. An observer needs `A`, or a proof that the ERC does not define |
| **ERC-8448** | required | **forbidden** ("MUST NOT revalidate a mutable ERC-1271 signing policy at execution time") | not addressed | not addressed |
| **Revocation after acceptance** | no effect. The acceptance's expiry is the bound, or the proposer cancels | blocks execution | blocks, also if restored | blocks, also if restored |
| **Rotation after acceptance** | no effect | the new key must sign again | no effect | blocks |
| **Recovery after acceptance** | acceptance stays, whoever gave it | the recovered account must sign again | blocks if there was a time without authority | blocks |
| **Withdrawing consent** | not possible for a participant who did not propose | by not signing again: acceptance no longer binds | – | by any change of the counter |
| **Work for the parties** | one signature each | two signatures each, and every participant online at the end | an indexer that everyone believes | one signature each, and a new intent after each rotation |
| **Liveness** (someone executes when possible, clock waits) | Ready leads to Executed | not guaranteed. Resumes once authority is back | not guaranteed. Never resumes | not guaranteed. Never resumes |
| **Open assumptions** | acceptance expiries are chosen well | what counts as new evidence; who collects it | the history is complete and can be attributed | the counter covers every change |

"Never resumes": ERC-8001 refuses a second acceptance by the same participant, so an intent blocked under C or D can only run out. The parties need a new one.

Three consequences are easy to miss:

- **B and D make consent revocable.** Under ERC-8001 an acceptance binds until it expires. Under B a participant can stop the coordination by staying silent,
  and under D by rotating a key. That may be wanted, but it is a change to what "accepted" means to the others.
- **A, B and C are about the participant, D is about the authority that consented.** After a rotation the participant still has authority, so A and C let an acceptance
  by the retired key stand. An application that worries about retired keys, rather than about accounts without a controller, is asking for D or for short expiries.
- **D's counter has a scope.** `nonces[A]` counts `set` calls. It does not see a policy whose own rules depend on time or on other state, a change of the
  account's code, or a stolen key. An account that changes in those ways can satisfy D and not C.
