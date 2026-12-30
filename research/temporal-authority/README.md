# Temporal authority and agent coordination

**Status: research.** Nothing here changes a standard, a contract of this repository or a cryptographic primitive, and nothing is proposed.

| File | Content |
|---|---|
| [authority-models.md](authority-models.md) | definitions, four models, the evidence each needs, comparison |
| [interoperability.md](interoperability.md) | functional matrix |
| [evidence-semantics.md](evidence-semantics.md) | ERC-8107 trust, ERC-8547 evidence |
| [specification-matrix.md](specification-matrix.md) | where each requirement comes from; terms |
| [limitations.md](limitations.md) | limits and threats to validity |
| [tla/](tla/README.md) | TLA+ model |
| [results/tables.md](results/tables.md), `results/*.json` | generated results; `summary.json` is the overview |

## 1. Abstract

ERC-8001 lets several agents agree on chain to one intent. An agent can be a contract account whose controller changes, such as one whose policy is kept under ERC-8580. We ask when such an agent has to hold authority
for its participation to stay valid. We define four models (at acceptance, at execution, without interruption, and by epoch), check them in TLA+, and observe the published ERC-8001 reference with plain, ERC-1271 and ERC-8580
prototype accounts. **ERC-8001 fixes the first: authority is judged once, when an acceptance is recorded, and the acceptance then stands until it expires.** The others can be added by an application, at a cost in evidence and liveness.
With ERC-8580, checking a recorded signature again at execution is wrong in both directions: it fails for an unchanged policy after 64 slots, and passes for a replaced one before that. We found no need to change a standard.

## 2. Motivation

An acceptance may be executed long after it was given. In between, keys are rotated, accounts are recovered, trust is withdrawn. Application authors may assume that a Ready coordination has participants who are authorised *now*. PR #245 showed
that an ERC-8580 account can propose and accept through ERC-1271. It stopped at Ready.

## 3. Research questions

1. When must an agent possess valid authority for its participation to remain valid?
2. What evidence establishes each answer, and what looks like evidence but is not?
3. What do ERC-8001, ERC-1271, ERC-8580 and ERC-8107 require, and what do they leave to the application?
4. What does an execution prove afterwards?

## 4. Related standards and earlier work

ERC-8001 (Final), ERC-1271, EIP-712, ERC-8107 (Last Call until 2027-01-12), ERC-8448 (Draft), EIP-8141 (Draft), and the open drafts ERC-8580 and ERC-8547. Exact revisions: [revisions.json](revisions.json).

Earlier in this repository: [consent across migration, rotation and recovery](../../docs/research/pq-authority-continuity/erc8001-consent-continuity.md), which already found that a recorded acceptance outlives its key and
sketched epochs; the [ERC-8547 study](../erc8547/authority-model.md) of past authority; ERC-8580 [upgrades](../../frame/geth/erc8580-upgrade/README.md) (PRs #231, #235) and [ERC-1271](../../frame/geth/erc8580-erc1271/README.md) (PR #245). New here: the
four models side by side, the ERC-8580 lag and its effect on each, execution with mixed participants, and authority and trust varied separately.

## 5. Formal definitions

In [authority-models.md](authority-models.md). In short, for every participant *p*, with t_a(p) the time its acceptance is recorded and t_e the execution:

| A Snapshot | B Live | C Continuous | D Epoch |
|---|---|---|---|
| valid at t_a(p) | and at t_e | at every state between | at t_a(p), and no administrative change since |

If the epoch counts every change, D ⇒ C ⇒ B ⇒ A, and no converse holds.

## 6. Method

1. Rerun PR #245 as it is.
2. Observe the published reference, unmodified, through propose, accept, change, execute: in geth with the ERC-8580 prototype, in Foundry with a test wallet. Run the lifecycle also on ERCs#2258.
3. Add Live and Epoch as *test* policies in the reference's execution hook, with an ERC-8107 gate that is switched separately.
4. Check the abstract model with TLC, with controls that must fail.
5. Classify every requirement by its source.

Expected outcomes are in the tests and in `tla/run.py`; a different outcome fails the run.

## 7. Functional results

7 of 7 tests of PR #245 pass again. 14 new tests give 148 observations, all as expected ([matrix](interoperability.md)).

- The reference behaves as model A in every case. Rotation, recovery and revocation after acceptance do not affect execution.
- An acceptance signed by an ERC-8580 policy that had **already been replaced** was recorded 20 slots after the replacement. "At acceptance" means up to 64 slots earlier for such an account.
- The recorded signature stopped verifying after 64 slots with nothing changed, and still verified after the policy was replaced.
- The policy commitment can return to an old value; `nonces[A]` cannot. To use it as an epoch, it must be read in the state of the acceptance's root.
- Trust and authority policies combine freely (24 cases).
- The coordinator's logs are identical whether authority or trust was lost before execution or not.

## 8. Model-checking results

72 of 72 configurations gave the expected outcome, the largest with 125,132 distinct states. Numbers for each: [results/tables.md](results/tables.md). Bounds and fairness: [tla/README.md](tla/README.md).

- All safety properties hold under all four models and three trust policies, within the bounds.
- "Terminal states are stable" is **false for the text of ERC-8001**: anyone may cancel after expiry, which turns Expired into Cancelled. That a finished coordination never executes holds.
- Only Snapshot guarantees that a Ready intent executes while authority can change. After a loss and return of authority, Live resumes, and Continuous and Epoch do not.
- Every intent ends if time passes and someone marks the expiry. Execution needs much more, and is not guaranteed if a participant is silent.

## 9. Comparative analysis

**Which model fits ERC-8001?** A, bounded by the expiry of the acceptance. The text checks signatures when they are submitted, and lists what execution checks without mentioning them. ERC-8448, a profile of it, forbids checking them again.

**What belongs to the application?** Whether to ask for more than A; how long acceptances last; whether trust counts, and when; and who watches the history. The hook, `executionData` and `coordinationData` are enough to build B or D without changing ERC-8001.

**What each stronger model costs.** B turns acceptance into a first step that a second signature has to confirm. C cannot be enforced by a contract. D ends an intent at every key rotation, and with ERC-8580 it needs either the store key `A`, which links the account to
its policy record, or a proof that the ERC does not define.

**A cheaper answer for most cases:** short acceptance expiries. They bound how old authority can be, need no new evidence, and are already in the standard.

## 10. Threats to validity and 11. Limitations

In [limitations.md](limitations.md). The main ones: no zero-knowledge proof, one client on a development branch, no public mempool, bounded models, an ERC-1271 format that the ERC's authors have not adopted, and one author for most of the material.

## 12. Future work

First, a survey: do deployed ERC-8001 coordinators and their users expect a check at execution, and do any refuse a Ready intent? Everything about clarifying the standard depends on it.
A first pass is in [survey/](survey/README.md) (30 December 2026): some refuse, one checks signatures again, and what users expect is still open.
Then: rerun when ERC-8580 has a reference verifier and its authors have answered on ERC-1271; a second client; an EIP-8141 default account as a participant once EIPs#13025 is settled.

## 13. Reproduction

```sh
JAVA=/path/to/java TLA2TOOLS=/path/to/tla2tools.jar ./research/temporal-authority/run.sh
```

Needs python3, git, node, Foundry, Go, Java and `tla2tools.jar` ([where to get it](../../tla/README.md)). The first run fetches go-ethereum. Exit code 0: all passed; 1: a failure; 2: a tool was missing, and that part is reported as SKIPPED.
Keys in the geth tests are random, so state roots differ between runs; the results do not. Run times differ too. Recorded with the versions in `results/summary.json`.
