# ERC-8547: historical agent authority

Can an independent verifier establish that an agent was authorised to act when it acted, after its keys, owner, agreements and trust have changed?

**Yes, under conditions:** the action ran through an ERC-8001 coordinator the verifier recognises, in a payload format it knows, and it has the
complete event history and the document the participants committed to. The answer
comes from composing ERC-8004, 8001 and 8107. ERC-8547 supplies an authenticated record of the action. It does not establish that the action was
authorised, and does not claim to. No new signed field was needed, because this study's conditions document fits under ERC-8001's existing
`conditionsHash`.

- [findings.md](findings.md): ten findings, ranked, with reproduction commands
- [authority-model.md](authority-model.md): what each result guarantees, the seven predicates, the formal model
- [interoperability-matrix.md](interoperability-matrix.md): composition, account types, candidate fields
- [coordinations/](coordinations/README.md): an optional profile for ERC-8001 coordination entries, merged upstream
  on 2026-12-23 as [alextitonis/ERCs#2](https://github.com/alextitonis/ERCs/pull/2), and named as optional in the ERC draft since `7cf48698`
- [optional-profile.md](optional-profile.md) and [discussion-draft.md](discussion-draft.md): an unpublished sketch, and the
  record of the Magicians exchange with an unposted follow-up
- [specification-snapshot.md](specification-snapshot.md), [limitations.md](limitations.md)
- [evidence/fixtures.md](evidence/fixtures.md): every fixture and its results

## Reproduce

```
TLA2TOOLS=/path/to/tla2tools.jar ./run.sh
```

Needs uv or Python 3.13, git, node, Foundry (`anvil`), and JDK 17 for the model. Everything runs on a local chain with synthetic keys; the network
is used only to download dependencies and pinned comparison repositories. Exit codes: 0 all passed, 1 a failure, 2 a part was skipped.
Machine-readable results are in `evidence/`.

## Reproduction results

| # | Item | Label | Where |
|---|---|---|---|
| 1 | Canonical messages v1, v2, v3 | Independently reproduced | `test_01_*` |
| 2 | ML-DSA-65 keygen, signatures, rejections (two libraries) | Independently reproduced | `test_02_*` |
| 3 | Merkle roots and proofs | Independently reproduced | `test_03_*` |
| 4 | Legacy v1 leaves | Independently reproduced | `test_04_05_*` |
| 5 | `pq-leaf-v2` leaves | Independently reproduced | `test_04_05_*` |
| 6 | Empty-day root | Independently reproduced; SDK 0.15.0: observed implementation divergence | `test_06_*`, F10 |
| 7 | RFC 8785 reports | Independently reproduced | `test_07_09_*` |
| 8 | ERC-8004 `requestHash` | Independently reproduced, also through the reference registry on a local chain | `test_08_*` |
| 9 | Validator report commitments (`responseHash`) | Independently reproduced | `test_07_09_*` |
| 10 | Ownership epochs | Insufficient evidence: no published vector. Record format built from the text only | `test_10_*` |
| 11 | ERC-8373 activation boundaries | Independently reproduced against TMerlini's cases; ordering across a sale: specification-derived expectation | `test_controls.py`, F1 |
| 12 | Transfer and rebinding | Independently reproduced, with one disagreement on current authority (F5) | B07–B10, `test_controls.py` |
| 13 | Source-relative completeness (`transfer-from`) | Specification-derived expectation; `tx-from`: outside tested scope | D01–D08, E02, E07 |
| 14 | Uncited and off-chain entries | Independently reproduced | `test_14_*`, E01 |
| 15 | Refusals profile | Reference implementation reproduced (31 and 35 checks) | `run.sh` |
| – | Receipt vectors (step 4) | Independently reproduced, except P4, which needs an unstated token list (F3). At `303b7d12`: all cases | `test_step4_*`, `test_upstream_303b7d12.py` |
| – | 4 December evidence package | Reference implementation reproduced (119 checks, publisher's script); not part of `run.sh` | limitations.md |

## Counts

| Suite | Result |
|---|---|
| Fixtures on Anvil | 57 fixtures, 832 asserted values, 0 mismatches |
| Test suite | 315 passed, 0 failed, 0 skipped (25 on `303b7d12` and 8 on the coordination profile, added 2026-12-22) |
| Coordination profile | 65 vectors, 70 of 70 checks in both checkers; 43 recorded executions; 70 of 70 mutants killed (copy of upstream `02849e64`, 2026-12-30) |
| Coordination profile on a public chain | Base Sepolia, 7 entries: 6 `confirmed`, 1 `refuted` as expected; read from two nodes, repeated offline in the test suite |
| Verifier mutants | 97 of 98 killed, 1 survivor explained |
| TLA+ | 13 of 13 configurations as expected |
| EIP-8141 cases D04, D05 (EELS, separate harness) | 46 fills passed; 174 of 174 recorded expectations, byte-identical to the earlier run |

Existing regressions, run on the same commit: Foundry 145 passed, 0 failed, 3 skipped (two suites and one FFI test skip themselves; the `GasBench` contracts were excluded with `--no-match-contract GasBench` and not run); Rust 213
passed, 0 failed; authority-continuity TLA+ 16 of 16 configurations as expected.

## Layout

`vectors/` pins, upstream vectors, expected results · `chain/` contracts and scenarios · `verifier/` the verifier, which imports neither the SDK
nor `chain/` · `tests/` · `formal/` · `evidence/` generated results
