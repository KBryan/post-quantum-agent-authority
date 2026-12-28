# EIPs #13055: verifiers that can be composed and called

Run on 2026-12-28 against [ethereum/EIPs#13055](https://github.com/ethereum/EIPs/pull/13055) @ `c6152ca8` (open). The PR lets a
contract verifier test the claims of earlier proof frames with `HASCLAIM`, and makes the protocol verifiers precompiles.
Comment with these results: [8155878902](https://github.com/ethereum/EIPs/pull/13055#issuecomment-8155878902).

No client implements the PR. `eels-patches/eels-4209-eips13055.patch` is our reading of it, on top of the four patches of
`frame/rules.py`.

## Results

`results.csv`: 48 of 48 cases as expected.

| Topic | Finding |
|---|---|
| Return values | A bad signature sent to a protocol verifier gives a successful call with empty output. A good one sent to a contract verifier that returns nothing gives the same result, so a caller cannot tell them apart. |
| Zero message | In a direct call a zero `msg` is the literal zero hash. A secp256k1 signature of it can be made from the public key alone, and the precompile accepts it. The same proof fails in a proof frame, where the zero `msg` becomes the signature hash. |
| Groups | The `GroupVerifier` example of the EIP-8571 draft works for a 2-of-2 of secp256k1 and leanSPHINCS, a 1-of-2, and nested groups. Missing, repeated, late and circular claims are rejected. |
| Member signatures inside the group's proof | Accepted in a proof frame when the members use protocol verifiers, because the pure context allows calls to precompiles. The draft says this form does not work there. |

Not tested: the public mempool rule, which still admits only protocol verifiers in proof frames. It is read from the text.

## Checks on the tests

- **Without the PR** (`results-unpatched.csv`): 25 of 48 match, so 23 cases depend on the new rules.
- **Mutants** of `proves_claim` in the patched EELS, each caught:

  | Change | Cases that differ |
  |---|---|
  | `tx.frames[:before]` → `tx.frames` (later claims count) | 6 |
  | `tx.frames[:before]` → `tx.frames[:before + 1]` (a claim can rest on itself) | 2 |
  | the zero `msg` of a slice is resolved in proof frames too | 1 |

- **EELS's own tests** (`tests/bogota/eip8141_frame_transactions`, `state_test`): 944 fail before the fifth patch, because the
  other four change the rules, and 1,263 after it. No failure went away. Of the 319 new ones, the 116 in four groups were
  examined and follow from the PR: a verifier is warm like any precompile, or a `VERIFY` frame that targets one no longer
  halts. The other 203 were not examined one by one; by their names most assert that calls to a verifier halt.

## Limits

- EELS #4209 pins an older leanSPHINCS (36-byte key, 32-byte message, 5,646-byte signature). Its gas is not that of the PR.
- The `gas` notes in the CSV files include the caller's memory expansion. They are not measurements of the verifiers.

## Reproduce

```
git clone -b feat/frames-40-byte-sig-hash https://github.com/spencer-tb/execution-specs eels-4209   # @ 23830a199
(cd eels-4209 && uvx uv@latest sync)
for p in eips12958 eips12966 eips12919 c1f411a6 eips13055; do git -C eels-4209 apply "$PWD/frame/eels-patches/eels-4209-$p.patch"; done
eels-4209/.venv/bin/python frame/eels_composable_verifiers.py --results frame/results/eels-composable-verifiers
```

Leave out `eips13055` for the control.
