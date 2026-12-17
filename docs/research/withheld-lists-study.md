# A mix that withholds its lists or refuses valid inputs

This follows from `mix-removal-study.md` §4 and S30. A registry can now remove a mix proven by a
receipt (PA-REMOVE). But a receipt exists only when a mix **accepted** an item and then did not
output it. A corrupt mix that stops earlier leaves no receipt. The check window cannot open
(`BrokenChain`), registration stalls, and nothing proves who is to blame.

| Item | Value |
|---|---|
| Base | `main` at `f6b672f` |
| Branch | `research/withheld-lists` |
| Status | Research only. Changes are confined to `rust/chaum-privacy-research/` (additions to `registry`, a new test file), `scripts/research/` and `docs/research/`. No TLA+ change is planned |

## 1. The question

### 1.1 Ways to stall without a receipt

| Mode | What hop `j` does | Today |
|---|---|---|
| **W1: silence** | Publishes nothing, or an accepted list but no output list or items | The window cannot open. No evidence exists |
| **W2: false refusal** | Refuses a valid input, claiming it failed to open, so the input never enters its accepted list | The chain check fails (`BrokenChain`). The sender's `proves_drop` fails against hop `j − 1`, which did output the item, and against hop `j`, which never accepted it |
| **W3: items that do not match the list** | Publishes a signed output list but other items, or none | Hop `j + 1` cannot accept items that never arrive. Without the items on a public board, this is one hop's word against the next's |

### 1.2 A proof for false refusal

W2 can be proven. The sender reveals `m` and `expected` for hop `j`. Anyone recomputes
`seal(ek_j, aad_j, expected, m)`, and checks four things:

1. the result has the fixed input length for hop `j`;
2. it is in hop `j − 1`'s signed output list, so it reached hop `j`;
3. it is not in hop `j`'s signed accepted list for that batch;
4. it is not in any accepted list hop `j` signed earlier in the same key epoch.

An honest mix opens every such input (ML-KEM correctness), so its only legitimate refusals are:

- **Size:** check 1 rules this out;
- **Replay** from an earlier batch: check 4 rules this out, provided the registry has every list
  the mix published;
- a **duplicate** in the same batch: the first copy is accepted, so check 3 fails.

This needs the registry to record published lists, which is a public **board**. It is the same
reasoning as `proves_drop`. It is not a new cryptographic construction, but it is new evidence,
and it is tested here rather than assumed.

### 1.3 A deadline for silence

W1 and W3 cannot be proven cryptographically: absence is not something one can sign. With a
board, absence is still public:

- every hop must post its signed lists and its output items;
- the board refuses items that do not hash to the signed list;
- hop `j`'s deadline starts when its input is on the board.

After the deadline, the **first** hop with a missing posting is blamed. A hop downstream of a
silent hop is never blamed, because its clock never started. This rests on an assumption, not a
proof: the board must not censor or delay an honest mix's posting past the deadline.

### 1.4 What to do with a mix blamed by the deadline

| Policy | Effect | Risk |
|---|---|---|
| **T-stall** | Keep the cascade; wait for the mix or for an operator | One corrupt mix can stall registration indefinitely, as today |
| **T-remove** | Remove the blamed mix, as PA-REMOVE does for a proof | An adversary that can knock **honest** mixes offline past the deadline can remove them one at a time, until its own mixes fill the cascade. A fully corrupt cascade links every letter (`all_mixes_corrupt_link_everything`) |

The second risk is the question for the Python model. With replacements drawn at random from a
pool of `M` mixes, `c` of them corrupt, the cascade is fully corrupt once the third corrupt mix
has been drawn. In a random order, the expected position of the third corrupt mix is
`3(M + 1)/(c + 1)`. The cascade's first three positions are drawn without any denial, so the
expected number of forced removals is `3(M + 1)/(c + 1) − 3`. At `M = 100` and `c = 10`, that is
**24.5**.

### 1.5 Design

| Component | Design |
|---|---|
| Rust: `registry` | `MixRegistry::publish(list)` records a list that verifies under a known key (the board). `accuse_refusal(mix, prev_outputs, accepted, &Receipt)` checks §1.2 and removes the mix as `accuse` does. A separate `Board` type models §1.3: `post_input(hop, at)`, `post_hop(hop, accepted, outputs, items, at)` (refused if the items do not hash to the output list), and `blame(now, deadline)` |
| Rust: `tests/withheld.rs` | The tests in §2. The existing tests stay unchanged |
| Python: `scripts/research/capture.py` | Pool of `M = 100` mixes with `c = 10` corrupt, a cascade of 3 drawn at random, and replacements drawn from the rest in random order. Each run, the adversary denies one honest mix in the cascade. Under T-remove the mix is removed and replaced; under T-stall nothing changes. 10,000 trials |

## 2. Hypotheses, recorded before the code and the runs

| ID | Hypothesis | Evidence | Falsified if |
|---|---|---|---|
| WH1 | **W2 stalls today.** Hop 1 refuses one valid input. The window refuses to open (`BrokenChain`), and the affected sender's evidence proves no drop against hop 0 or hop 1 | Rust `false_refusal_stalls_without_a_receipt` | The window opens, or either drop proof is accepted |
| WH2 | **The refusal proof removes the refusing mix.** `accuse_refusal` with the sender's evidence removes hop 1, and the standby takes its place | Rust `false_refusal_is_proven_and_removed` | It is refused or removes another mix |
| WH3 | **No framing through legitimate refusals.** Against an honest mix, `accuse_refusal` is refused for: a replay of an item accepted in an earlier batch (whose list was published); a valid encryption of the wrong length; a duplicate in the same batch; and evidence whose input is not in the previous hop's output list. Mutants that drop check 1 or check 4 are caught | Rust `honest_refusals_cannot_be_turned_into_accusations`; mutants | Any is accepted, or a mutant survives |
| WH4 | **The deadline blames the first silent hop only.** Hop 1 posts nothing: after the deadline, `blame` names hop 1, never hop 2, and nothing before the deadline. Hop 1 posts items that do not match its list: the board refuses them, and hop 1 is blamed. An honest run blames no one | Rust `deadline_blames_the_first_silent_hop` | Any differs |
| WH5 | **T-remove lets denial capture the cascade.** Under T-remove, every trial reaches a fully corrupt cascade, after a mean number of forced removals within 20% of 24.5. Under T-stall, no trial is captured | `capture.py` | Any trial is not captured under T-remove, the mean is outside 20%, or any trial is captured under T-stall |

## 3. Results

| Commit | Holds | Raw output |
|---|---|---|
| `7b19611` | `src/cascade.rs` (`Behaviour::RefuseInput`), `src/registry.rs` (`publish`, `accuse_refusal`, `Board`), `tests/withheld.rs` (4 tests; 64 Rust tests, all passing); `scripts/research/capture.py` and `test_capture.py` (5 tests; 90 in the directory, all passing) | `results/2026-12-16-7b19611/withheld-lists/` (`rust-tests.txt`, `wh5.json`, `wh5.txt`, `COMMANDS.md`) |

### 3.1 Rust

| ID | Result |
|---|---|
| WH1 | Hop 1 refused sender 0's valid input. The issuer refused to sign a roster one item short, so **no window exists to open**: the stall comes one step earlier than predicted. `proves_drop` failed against hop 0 (it output the item) and against hop 1 (it never accepted it) |
| WH2 | `accuse_refusal` removed hop 1, and standby 9 took its place: route `[0, 9, 2]` |
| WH3 | Refused, with `InvalidProof`: the replay from an earlier batch, the wrong-length encryption, the same-batch duplicate (both before and after that batch's lists were recorded), an item never sent, and a sender's accepted item. A refusal at hop 0 returned `FirstHop` |
| WH4 | Honest: no blame at any time. Hop 1 silent: no blame before `1 + D`, hop 1 from then on, never hop 2 (whose posting was refused with `NoInput`). Mismatched items, a short item set and the wrong hop's lists were refused, and hop 1 was blamed |

Mutants (`COMMANDS.md`): dropping check 1, check 4 or the board's item check is caught. Dropping
check 3 **survived at first**, because check 4 covers it once the batch's lists are recorded. An
assertion that accuses before they are recorded was added, and then the mutant was caught.

### 3.2 Python: capture under denial

`M = 100`, `c = 10`, a cascade of 3, 10,000 trials.

| Policy | Captured | Forced removals: mean (predicted) | Median | 90th percentile | Captured with no removal |
|---|---|---|---|---|---|
| T-remove | **10,000** | 24.53 (24.55) | 23 | 42 | 6 |
| T-stall | 9 | — | — | — | 9 |

### 3.3 Hypotheses

| ID | Result | Verdict |
|---|---|---|
| WH1 | No window opened (the issuer refused the roster first); neither drop proof was accepted | **Holds.** The stall comes before the window, not at `BrokenChain` |
| WH2 | Hop 1 removed and replaced | **Holds** |
| WH3 | All refused; mutants of checks 1 and 4 caught | **Holds** |
| WH4 | As §3.1 | **Holds** |
| WH5 | T-remove: every trial captured, mean within 0.1% of 24.5. T-stall: 9 trials captured | **Falsified as stated.** All 9 had a fully corrupt cascade from the first draw, before any denial: probability `C(10,3)/C(100,3)` = 0.074%, about 7 in 10,000. The criterion did not separate that baseline from capture by denial. No T-stall trial was captured by denial |

## 4. What this means

1. **Selective withholding is now provable.** A mix that refuses one valid input (W2) leaves no
   drop receipt, but the refusal proof removes it. It needs a board that records every accepted
   list the mix publishes, so that an honest mix's legitimate refusals (replays, wrong lengths,
   duplicates) cannot be turned against it. Hop 0 is not covered: its inputs come from the issuer,
   not from a mix's signed list.
2. **Silence can be attributed, but acting on it is the problem.** On a board, a deadline blames
   exactly the first silent hop and never an honest hop downstream of it. But the blame is only
   as good as the board's liveness, and **removing on a deadline hands a mix-denial adversary the
   cascade**. In this model, with 10 corrupt mixes in a pool of 100, about 24.5 forced removals on
   average (23 median, 42 at the 90th percentile) give it a fully corrupt cascade, which links
   every letter. Each forced removal costs it one denial of service against one mix, for one
   deadline.
3. **Not removing on a deadline keeps the cascade safe and the stall unsolved.** Under T-stall,
   denial never changes the cascade, but one corrupt mix that stays silent stalls registration
   indefinitely, as before.
4. **So there is no free rule for silence.** The choice is between liveness and resistance to
   capture. Options the owner could weigh, none of them evaluated here:
   - a limit on deadline removals per period, which slows capture in proportion;
   - replacements drawn only from a vetted set;
   - removal after repeated blames;
   - a person who decides.

   Removal on **proof** (PA-REMOVE and the refusal proof) has no such cost, because only corrupt
   mixes can be proven.
5. **Halting is the safe failure.** A rule that runs out of standby mixes halts. That costs
   liveness, but it does not capture the cascade.

### Limits

- **The board is an assumption** (PA-BOARD): it must not censor or delay an honest mix's posting
  past the deadline. Its cost is not measured. Posting every item on a public chain is expensive,
  and `arch-b-gas-study.md` measured per-epoch costs without it.
- **Hop 0 refusals are not covered.**
- **The capture model** draws replacements in a random order and lets the adversary deny one mix
  per run with certainty. It does not model the adversary's cost of denial, or a limit on how
  often it can deny.
- **The framing tests cover the strategies listed.** The argument in §1.2 rests on the existing
  assumptions (LMS, SHA-256, ML-KEM correctness).
