# TemporalAuthority.tla

One ERC-8001 coordination with abstract signature checks, four authority models (`Model`) and an independent trust policy (`TrustPolicy`). **Bounded model checking, not a proof.**

```sh
JAVA=/path/to/java TLA2TOOLS=/path/to/tla2tools.jar ./run.py              # all 72 configurations, about 20 s
./run.py Safe_Live Implies_Live_Continuous                                # some of them
java -cp tla2tools.jar tlc2.TLC -deadlock TemporalAuthority               # the base configuration, by hand
```

`run.py` holds the configurations and the expected outcomes, writes `cfg/*.cfg` and `TemporalAuthority.cfg` (= `Safe_Snapshot`), and fails if an outcome differs. Results: [`../results/tables.md`](../results/tables.md).
How to get `tla2tools.jar`: [`tla/README.md`](../../../tla/README.md).

## What is modelled

- **Truth and evidence are separate.** `auth`, `epoch` and the ghost `broken` are true. `avail`, `Observed` and `cont` are what an observer can show. Guards read only the second kind; the
  properties compare the two.
- Actions of the brief: `Propose`, `Accept`, `AdvanceTime`, `UpdateAuthority` (revocation or rotation), `RestoreAuthority`, `UpdateTrust`, `Execute`, `Cancel`, `Expire`. Added: `UpdateEvidence`, by which
  evidence of a participant's authority disappears or returns.
- `Expire` is an action here. In ERC-8001 the status is derived from the time. Execution checks the time itself, so the delay does not matter for safety.
- A Ready intent with a lapsed acceptance expires, as in ERCs#2258 and ERC-8448.
- The base lifecycle has Expired as terminal. `CancelExpired = TRUE` gives the text of ERC-8001, where it is not (`Text_*`).

## Bounds

Two participants, one intent, clock 0..2, intent expiry 2, acceptance expiries {1, 2}, two changes of authority per participant, evidence that comes and goes. Trust runs use three trust values, one change
and no gaps in evidence. Four runs have three participants, one has two intents. Exact constants are in `cfg/`.

## Properties

| Brief | In the module | Result |
|---|---|---|
| 1 Valid lifecycle | `P1_ValidLifecycle` | holds |
| 2 Participant completeness | `P2_Completeness` | holds |
| 3 Single execution | `P3_SingleExecution` | holds |
| 4 Terminal state stability | `P4_TerminalStability` | holds in the base lifecycle, **violated under the text of ERC-8001** (Expired → Cancelled) |
| | `P4w_TerminalNeverExecutes` | holds in both |
| 5 Expiry | `P5_Expiry` | holds |
| 6 Authority semantics | `P6_AuthoritySemantics`, for each model | holds; violated if continuity is inferred from endpoints |
| 7 Trust separation | `P7_TrustSeparation`, `P7_TrustPolicy` | hold; `AuthImpliesTrust` is violated, as it should be |
| 8 Evidence completeness | `P8_EvidenceCompleteness` | holds; violated if missing evidence is read as valid or as invalid |
| 9 Conditional liveness | `P9_*` | below |

## Fairness and liveness

No property is claimed without these assumptions.

| Assumed | Shown | Without it |
|---|---|---|
| the clock advances and someone marks expiry (weak fairness) | every open intent ends (`Live_Resolve_*`, all models) | `Live_NoClock`: it can stay open for ever |
| every participant accepts, someone executes, the clock waits for them, authority and evidence do not change, nobody cancels | a proposed intent executes (`Live_Responsive_*`, all models) | `Live_Absent` (one participant silent), `Live_Hasty` (the clock does not wait) |
| someone executes, the clock waits, nobody cancels; **authority may change** | a Ready intent executes under Snapshot only (`Live_Ready_*`) | |
| as above, evidence is available, time stands still, and authority is valid for good from some point | it executes under Snapshot and Live, not under Continuous and Epoch (`Live_Resume_*`) | |

## Reading the numbers

One worker and a fixed fingerprint, so states, distinct states and depth are the same in every run. Exception: when a *temporal* property is violated, TLC stops at a moment that depends on
speed, so the counts and the trace length of such runs can vary (seen in `Live_NoClock`). The verdict does not. Configurations named `Can_*`, `Missing_*`, `Text_Terminal`, `Auth_Implies_Trust`, `Epoch_Incomplete`, `Continuous_Endpoints` and part of `Implies_*` and
`Live_*` must fail; they show that the checks can fail.
