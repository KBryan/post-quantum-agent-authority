# Phase 9 stage 6: gas, admission, signer cost and a second client

Workstream F and the cross-client check. Pins: [`phase9-progress.md`](phase9-progress.md).
Account and verifiers: `PqaaClaimAccountZ`, `LmsClaimVerifierA/D` (stage 3). Evidence labels as in
[`assurance-ledger.md`](assurance-ledger.md).

**Summary**

1. **Master's intrinsic cut (#12966, 12,000 → 9,000) moves every transaction by exactly −3,000**
   [TEST, 720/720 rows], and nothing else. D − A, the m40 − m32 deltas and the negative cases do not change.
2. **#12617 changes nothing executable.** It states that frame-data cost is outside `MAX_VERIFY_GAS`.
   That is how this repository already counted the prefix. Read the other way, it would have added 72k
   (W2) to 142k (W1) per proof [ARITH].
3. **Admission at master's `MAX_VERIFY_GAS = 100,000`** [ARITH on TEST costs]:
   - No parameter set is admitted at its worst-case or p99.99 declared limit.
   - A wallet that counts chain hashes before signing gets 99.4–99.9% of W2 signatures in with
     the key in code. With the key in storage it gets 89–94% (design A) and 61–89% (design D: its VERIFY
     reads three cold words, 6,977 gas against A's 4,852).
   - W1: 0–48%. W4 and W8: none.
   - At #12644's 300,000, everything up to W4 is admitted, even at the worst case.
4. **Counting costs about one hash per candidate and no leaf.**
   - Declaring the cap less VERIFY and changing the fee by 1 wei on a miss takes 1.0 attempts on average
     (3 of 2,000 transactions needed a bump; 0.07 ms in Python).
   - Searching for the exact limit takes about 184 attempts (H5/W2) or 444 (H5/W4): 13–20 ms in Python.
   - **At H5/W2 the exact limit saves no gas:** the calldata floor binds at every admissible limit.
   - **At H5/W4 it saves 54,065 gas** against the p99.99 bound (199,238 against 253,303 on average)
     [ARITH, formula checked on 253 executed transactions].
5. **Second client: Nethermind PR #17051 @ `a24e8a9956`** (open; implements #12931, #12954, #12958) agrees
   with EELS on all 36 cases [TEST]:
   - controls, with gas equal frame by frame;
   - both TXPARAM accounts refused;
   - 20 negatives;
   - every transaction hash equal to the independent `txid.py` value.
   It also shows two things about proof replacement on a live pool:
   - a same-payload proof swap is refused as an underpriced replacement;
   - after a re-signed fee bump replaces a transaction, the replaced hash returns `null` while its
     nonce is consumed by the replacement. The replacement is a different payload (new fees), so this
     is the lookup miss a weakened signer acts on (`PR_Rpc_*`), not the same-payload case of
     `PayloadInference`, which the pool's swap refusal prevents here.
6. **Geth cannot run this revision.** `hegota-devnet-0` @ `189a6185d5` (2026-12-17) still has 32-byte
   claims and a Keccak signature hash. Blocked, not compared.

## 1. Master's gas changes (#12966, #12617) [TEST]

`frame/eels-patches/eels-4209-eips12966.patch` (sha256 `e987d6ff…0b35`) sets `TX_FRAME_INTRINSIC` to
9,000 on top of the #12958 patch. That is the only executable change between EELS 4209's rules and
master for these transactions. The patch was applied to the EELS 4209+12958 tree for this run and
reverted afterwards.

```
<eels-4209-12958 + 12966>/.venv/bin/python frame/eels_claim_z.py --results frame/results/eels-claim-z-4209-12958-12966   # 2 min 39 s
python3 -I frame/claim_key_summary.py frame/results/eels-claim-z-4209-12958-12966 > …/summary.txt
```

| Compared with `eels-claim-z-4209-12958` | Result |
|---|---|
| `tx_gas`, 720 rows | **−3,000 in every row** (whether execution or the floor binds: the intrinsic enters both) |
| every other column | identical |
| controls, 24 extra negatives, DH6 17/17 | identical files |
| D − A (−2,048 W1/W2; +1,332 storage, −736 code at W4/W8), m40 − m32 | unchanged (summary §§1–3 differ only in the transaction-gas medians) |

The floor binds at W1 and W2, and execution binds at W4 and W8. A row's binding side does not
change, because both sides move by 3,000.

**#12617** adds one sentence to mempool rule 6: frame data cost is intrinsic gas, not
`limits.execution`, so it is outside `MAX_VERIFY_GAS`. EELS has no `MAX_VERIFY_GAS`: it is a
mempool rule. The repository's prefix (proof limits + VERIFY limit, `frame/README.md`) already left
data out. If data cost had counted, a proof frame would add `4 × (claim tokens + 4 × proof bytes)`:
+139k (H5/W1), +72k (H5/W2), +38k (H5/W4), +21k (H5/W8) [ARITH,
`results/phase9-gas/verify-budget.md` last column]. No W1 or W2 transaction would then fit 100,000.

## 2. What the mempool admits at master [ARITH on TEST costs]

`frame/phase9_verify_budget.py` reads the 720 rows above:

- needed proof limit = fixed + 267 × chain hashes. `fixed` is the largest in the probe pass. The
  model is at or above all 720 executed rows.
- prefix = needed + VERIFY's measured gas.
- chain hashes come from 200,000 seeded random digests per OTS type, as in `eels_proof.py`.

Full table: `frame/results/phase9-gas/verify-budget.md`. At `m = 32`; `m = 40` adds 6 gas.

| Set | Key in code (A ≈ D) | Key in storage, A | Key in storage, D | Worst-case prefix | Fits 300k |
|---|---|---|---|---|---|
| H5/W1 | 47.6% | 5.9% | 0.5% | 134.7k–140.9k | all |
| H5/W2 | 99.9% | 93.9% | 89.1% | 143.2k–149.4k | all |
| H10/W1 | 28.7% | 0.2% | 0.0% | 137.0k–143.2k | all |
| H10/W2 | 99.4% | 89.1% | **61.0%** | 145.4k–151.6k | all |
| H5/W4, H10/W4 | 0% | 0% | 0% | 291.3k–299.8k | all, worst case included |
| W8 | 0% | 0% | 0% | about 2.33M | none |

The shares are for a wallet that **counts before signing** and declares the exact prefix. A wallet
that declares a fixed bound for its parameter set is never admitted at 100,000: the p99.99 prefix is
at least 101.5k for every set.

Design D with the key in storage pays 2,125 gas more in VERIFY than A (three cold words against
one), and at H10/W2 that costs 28 percentage points of admission. With the key in code, D and A differ
by 57 gas in VERIFY and 125 in the verifier, and their admission is the same.

## 3. Counting before signing [TEST timings, ARITH gas]

The chain-hash count, and so the gas a signature needs, follows from the LM-OTS digest
`Q = H(I ‖ q ‖ D_MESG ‖ C ‖ D)`, which is known before any chain is computed. PQAA's `C` is fixed per leaf,
so a wallet can try candidate transactions (another limit, or the fee ± 1 wei) at the cost of one
signature hash and one `Q` each. Only the accepted candidate is bound and signed: no leaf is spent
on a miss, and P1/P2 are untouched.

`frame/phase9_limit_search.py` ran 2,000 transactions per row: master encoding through `txid.py`, design D,
key in code, `m = 32`, H5. Timings are Python 3.9 on the measured machine. Output:
`results/phase9-gas/limit-search.{csv,md}`.

| Set | Cap | Strategy | Admitted | Attempts mean / max | Search time mean / max | tx gas (master) |
|---|---|---|---|---|---|---|
| H5/W2 | 100k | declare cap − VERIFY, bump fee on a miss | 2000/2000 | 1.0 / 2 (3 bumps) | 0.07 / 0.45 ms | 306,344 |
| H5/W2 | 100k | ascend to the exact limit | 2000/2000 | 183.9 / 205 | 12.6 / 20.2 ms | 306,344 |
| H5/W2 | 100k | no count, p99.99 bound | **0/2000** | 1 | — | — |
| H5/W2 | 300k | declare the cap | 2000/2000 | 1.0 / 1 | 0.07 ms | 391,877 |
| H5/W2 | 300k | no count, p99.99 bound | 1998/2000 | 1 | — | 306,344 |
| H5/W4 | 300k | declare the cap | 2000/2000 | 1.0 / 1 | 0.06 ms | 358,085 |
| H5/W4 | 300k | ascend to the exact limit | 2000/2000 | 443.5 / 487 | 19.6 / 45.4 ms | **199,238** (177,208–210,850) |
| H5/W4 | 300k | no count, p99.99 bound | 2000/2000 | 1 | — | 253,303 |

The table shows four things:

- **At W2 the exact limit buys admission, not gas.** The transaction pays the calldata floor (306,344)
  for any proof limit up to about 213k. Declaring the 300k cap moves it onto the execution side
  (+85,533).
- **At W4 the exact limit saves 54,065 gas on average** against the p99.99 bound, and 158,847 against
  declaring the cap.
- **The two p99.99 misses at W2/300k are what the bound allows.** 249 and 252 chain hashes, against a
  bound of 243. Over 100,000 transactions, the share above the bound was 1.1 × 10⁻⁴; over random digests
  it was 5 × 10⁻⁵ [TEST]. A wallet that does not count loses those leaves.
- **Gas formula.** `tx gas = max(intrinsic + 475·frames + 6,000 (value) + 4·tokens + proof limits +
  VERIFY used + SENDER used, intrinsic + 64·encoded frame bytes)`. It reproduces all 240
  execution-bound EELS rows and all 13 Nethermind transactions exactly (all of those were
  floor-bound). `frame/phase9_limit_gas.py`.

**Signer latency.** Nothing in this phase changes the measured signer path
([`phase6-measurements.md`](phase6-measurements.md)): LMS signing 0.6–2.7 ms at H10, about 8 ms per
replica for the durable bind. The signature hash is now SHAKE256 over the elided payload, a few
hundred bytes, which is negligible beside that. Counting adds the search above. The figures are
Python; a Rust implementation of the same hashes would be faster, but this was not measured.
**Not built:** the Rust signer does not count today, and cannot sign a 40-byte digest
([`phase9-proof-replacement.md`](phase9-proof-replacement.md) §4).

## 4. Second client: Nethermind PR #17051 [TEST]

| | |
|---|---|
| Client | NethermindEth/nethermind `a24e8a9956e456772b8d416479a3b49b8b922a32` (PR #17051, on #17037; both open). `web3_clientVersion` Nethermind/v2.4.0-preview-fit/linux-arm64/dotnet11.0.1 |
| Image | `docker build` of that commit's `Dockerfile` → `pqaa-nethermind:pr17051-a24e8a9` (local) |
| Chain | `Chains/spaceneth.json` of that commit + Osaka and Amsterdam EIPs + 8141 at genesis + EIP-8282 predeploys. RPC on 127.0.0.1:8546 |
| Matches master | length-prefixed claims (#12931), SHAKE256 signature hash (#12954), TXPARAM 0x08/0x10 removed and zero-`msg` HASCLAIM (#12958), PROOF mode 3, payload field order, transaction hash `keccak(0x06 ‖ rlp([sigHash, witnessHash]))` |
| Differs from master | intrinsic 12,000 (master 9,000; same as EELS 4209); pool verify budget 300,000, the minimum its config accepts (master `MAX_VERIFY_GAS` 100,000); a protocol verifier's proof floored at 48 gas/byte (not used here) |

```
python3 frame/nethermind_claim_z.py chainspec --spaceneth <nm>/src/Nethermind/Chains/spaceneth.json --run-dir DIR
docker run … (printed)          # --name pqaa-nm-claimz, port 8546
<eels venv>/bin/python -I frame/nethermind_claim_z.py run --run-dir DIR      # 34 s
```

Transactions are built and hashed by `frame/txid.py` alone, with no EELS code. Expectations are in
`plan()`, written before the run. Output: `frame/results/nethermind-claim-z-pr17051/nethermind-claim-z.json`.

| Group | Cases | Result |
|---|---|---|
| Controls: A/D × m32/m40 × key in storage/code, H5/W2, nonce 2, leaf 10, EELS's declared limit | 8 | all included; **transaction gas and every frame's gas equal to the EELS 4209+12958 rows** (8/8) |
| The TXPARAM account (stage 3's `orig`) | 2 | refused ("validation prefix frame reverted"): this client implements #12958 |
| Stage 3 negatives (other window, other nonce, corrupt, other key, accept-all verifier, zero key, `k = 31`, `m = 65`, padded proof) × A/D | 18 | all refused at admission, with the same split as EELS: "claim does not hold" or "frame reverted" or a format error, case for case |
| Two proof frames of one claim, leaves 8 and 9 | 2 | included (as EELS): the account cannot tell how many leaves a transaction spends |
| R1: X (leaf 8), then Y = same payload, leaf 9 | 2 | X included; **Y refused: "replacement transaction underpriced"** |
| R2: X (leaf 8), then Z = fees × 1.25, re-signed on leaf 9 | 2 | Z replaced X and was included; **`eth_getTransactionByHash(X)` = `null`, although X's nonce is consumed by Z** |
| R3: X, then W = fees × 1.25 with X's proof | 2 | W refused: "PROOF frame claim does not hold" (the fee is in the signed hash) |

**36/36 as expected. 14/14 transaction hashes returned by the node equal `txid.py`'s.** 13/13 included
transactions return their hash from `eth_getTransactionByHash`.

What the replacement cases add to stage 5:

- **On this pool, a third party cannot swap a pending transaction's proof.** The swap does not change
  the fee, so the pool refuses it as an underpriced replacement. A fee change needs a new signature
  (R3). Only the key holder can replace, by signing again, and that spends a new leaf, as
  `ProofReplacement.tla` found. This is one pool's policy, not a protocol rule. A builder or another
  node's pool may hold another variant (stage 4, case 2).
- **A lookup miss with a consumed nonce is an ordinary outcome on a real pool** (R2). X's leaf has
  signed X's message, and X's signature was public. A signer that releases X's leaf on that miss
  would sign a second message with it. That is the `PR_Rpc_*` counterexample. (That a miss can also
  hide the *same* payload under another proof is [MC] `PR_Infer_Payload_M`; this pool refuses the
  same-fee swap that would show it.)

**Not compared.** Gas at master's 9,000 intrinsic (the client has 12,000); admission at 100,000 (the
client cannot be configured below 300,000); RLP-74 or SSZ identities (the client implements
neither). This is an open PR on a moving branch, so its agreement is with that commit only.

## 5. Geth: blocked

`ethereum/go-ethereum` `hegota-devnet-0` @ `189a6185d5` (2026-12-17) is the newest frame-transaction
branch. Its `core/types/tx_frame.go` still has a fixed claim (`params.FrameTxClaimLength`), a Keccak
signature hash, and `HasClaim(verifier, key, msg common.Hash)` over 32-byte words [INSP]. It cannot
carry these transactions. No Geth result is claimed for this revision. The repository's earlier Geth
results (`frame/geth_proof*.py`) are for `dc5d5fa6`-era encodings.

## Files

| Path | What |
|---|---|
| `frame/eels-patches/eels-4209-eips12966.patch` | intrinsic 9,000 on EELS 4209+12958 |
| `frame/results/eels-claim-z-4209-12958-12966/` | the 720-row run, controls, negatives, summary at master's intrinsic |
| `frame/phase9_verify_budget.py`, `results/phase9-gas/verify-budget.md` | admission at 100k and 300k |
| `frame/phase9_limit_search.py`, `results/phase9-gas/limit-search.{csv,md}` | count-before-sign search |
| `frame/phase9_limit_gas.py`, `results/phase9-gas/limit-gas.txt` | transaction gas of each strategy |
| `frame/nethermind_claim_z.py`, `results/nethermind-claim-z-pr17051/` | the Nethermind run |
