# LMS under proof frames on geth (`hegota-devnet-0` @ `94a7e8fa45`)

Recorded 2026-12-13 with `frame/geth_proof.py`, from the `PqaaProofAccount` and `LmsProofVerifier`
bytecode in `frame/out` on `main`. The third execution client after EELS and Nethermind.

- geth: `ethereum/go-ethereum` branch `hegota-devnet-0` @ `94a7e8fa45a739957559a82d39a26afea4389969`
  (2026-12-11, "tests: register the Amsterdam and Bogota BPO fixture forks").
  `web3_clientVersion`: `Geth/v1.17.12-unstable-94a7e8fa-20261212/linux-arm64/go1.27.5`.
- Image: built from source, `docker build -t pqaa-geth:hegota-devnet-0-94a7e8f .` with the repo's
  `Dockerfile` (no local Go toolchain). Image ID
  `sha256:336fc5686dbb82e07bc9d7afca39a774a1c56fecf083972edb66ed39e6625097` (local build, not in a
  registry). Bases: `golang:1.27-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1`,
  `alpine:latest@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc`.
  No official image of this branch was found (`ethereum/client-go:hegota-devnet-0`,
  `ethpandaops/geth:hegota-devnet-0`: no manifest).
- EELS, for the comparison: `ethereum/execution-specs` `forks/bogota` @ `ab54779a2` (2026-12-14). It
  contains `c6b189512` and the `4ac9c0fd` floor (`8e378e1ca`, PR #4167). Venv by `uvx uv@latest sync`.
- Chain: `geth --dev` (chain id 1337, every fork through Bogota at genesis), from a custom genesis.
  The dev genesis (`geth --dev dumpgenesis`) plus the verifier, the recipient and one
  `PqaaProofAccount` per case, each at the nonce its case needs: `genesis.json` here. Deployed by
  genesis, not by transactions, because the claim binds the account nonce and a CREATEd account
  starts at nonce 1. geth's dev mode accepts a genesis through `geth init` on its datadir.

## Commands

```
docker run --rm pqaa-geth:hegota-devnet-0-94a7e8f --dev dumpgenesis > dev-genesis.json
<eels>/.venv/bin/python frame/geth_proof.py genesis --dev-genesis dev-genesis.json --run-dir frame/results/geth-proof
docker run --rm -v <dir>:/pqaa:ro -v pqaa-geth-proof-data:/data pqaa-geth:hegota-devnet-0-94a7e8f --datadir /data init /pqaa/genesis.json
docker run --rm -d --name pqaa-geth-proof -p 127.0.0.1:8547:8545 -v <dir>:/pqaa:ro -v pqaa-geth-proof-data:/data \
  pqaa-geth:hegota-devnet-0-94a7e8f --dev --datadir /data --http --http.addr 0.0.0.0 --http.vhosts '*' \
  --http.api eth,net,web3,txpool,debug
PYTHONDONTWRITEBYTECODE=1 <eels>/.venv/bin/python frame/geth_proof.py run --run-dir frame/results/geth-proof
```

`<dir>` was a copy of `genesis.json` outside `~/Documents` (Docker Desktop could not read the repo
folder: "operation not permitted"); the copy is byte-identical (sha256 `9002dae1…1133665`).

## Encoding geth follows (read from source)

- PROOF is frame mode **3** (`core/types/tx_frame.go`: `ModeProof = 3`). Flags are approval scope
  (bits 0–1) and atomic batch (bit 2); `FlagsLimit = 0x8`, so there is no `PROOF_COMMIT_FLAG`.
- Payload `[chain_id, nonce_keys, nonce, sender, frames, fees, blob_versioned_hashes]`, with
  **`nonce_keys` present and empty** (reserved; a non-empty list is refused at decode).
  `fees = [max_fee, max_priority_fee_per_gas]`, `max_fee` a total wei budget.
- Signature hash: each proof elided to `[claim, len(proof)]`.
- Floor: `FrameTxFloorGas = 12,000 + 64 × Σ len(rlp(frame))` (`FrameTxFloorGasPerByte = 64`), the
  `4ac9c0fd` formula; per-frame (475) and value costs on the standard side only.
- The only revision geth names is in `a5ec8b5` ("update the protocol verifiers to
  EIP-8141@2a8d5a46"), which concerns the protocol verifiers. The frame encoding is the EELS
  `forks/bogota` one: **all 100 transactions are byte-identical** to what `execution_testing`
  builds for the same case at chain id 1337 [TEST]. So, against `nethermind_proof.py`, the harness
  changes mode 4 → 3 and adds the empty `nonce_keys` list after `chain_id`, i.e. it writes what
  `eels_proof.py` writes.
- Pool budget: `core/txpool/framepool/prefix.go` `MaxVerifyGas = 100_000` (and
  `MaxVerifyStateGas = 500_000`), Go constants. No flag or config changes them (no reference outside
  `prefix.go`), so **a 300k run was not possible without a code change, and none was made**.
  `ClassifyPrefix` sums the declared execution limits of the proof frames and every frame up to the
  payment-approving VERIFY and refuses with `ErrPrefixGasLimit` before any proof is verified.

## Results

`geth-proof.json`, 100 cases, one account each. **100 of 100 behave as expected** [TEST].

| Case | Prefix | Pool | Error / gas |
|---|---|---|---|
| H5/W1, H10/W1, H5/W2, H10/W2, H5/W4, H10/W4 at p99.99, every signature (45) | 106,715–202,645 | refused | `frame validation prefix exceeds gas limit` |
| The same at worst case (45) | 139,806–298,715 | refused | `frame validation prefix exceeds gas limit` |
| H5/W8, H10/W8 worst case | 2,336,380 / 2,338,560 | refused | `frame validation prefix exceeds gas limit` |
| H5/W2, proof limit 94,000 (×3, n = 1, 2, 3) | **100,000** | admitted, included | tx 311,264; frames 94,000 / 4,529 / 3,000 |
| H5/W2, proof limit 94,001 | **100,001** | refused | `frame validation prefix exceeds gas limit` |
| control (H5/W2, 94,000) | 100,000 | admitted, included | tx 311,264; frames 94,000 / 4,529 / 3,000 |
| q_in_other_window (94,000) | 100,000 | refused | `invalid frame execution: proof frame claim does not hold (validation code executed)` |
| claim_for_other_nonce (94,000) | 100,000 | refused | `invalid frame execution: validation prefix frame failed (validation code executed)` |
| corrupt_signature (94,000) | 100,000 | refused | `invalid frame execution: proof frame claim does not hold (validation code executed)` |

- **Every LMS set is refused at 100k, at p99.99 and at worst case** [TEST], with the error #204
  reports. The refusal is the declared-limit sum alone: no signature was verified for these.
- **The boundary is at the declared sum: 100,000 is admitted, 100,001 refused** [TEST].
- At 100,000 the pool runs the verifier: the three negatives are refused after executing
  validation code, and the control is admitted [TEST].
- **The four included transactions pay exactly what EELS computes** (311,264, floor-bound), with
  the same frame charges (proof frame = declared 94,000, VERIFY 4,529, SENDER 3,000) and the same
  verifier gas, signature by signature: entry 3,000 and `needed` 85,435 / 91,858 / 91,858 / 87,082
  on both (geth `debug_traceTransaction`; EELS tracer on the identical transaction) [TEST].
  311,264 is also the H5/W2 p99.99 figure of `eels-proof-4ac9c0fd` (floor-bound, so independent
  of the declared limit) [ARITH].

The four 94,000 transactions needed a signature that fits under 94,000. They were chosen by
varying `max_priority_fee_per_gas` (1 or 2), which changes the signature hash, until the EELS fit
of `needed` on chain hashes (plus its largest residual) left 1,000 gas [ARITH]; the gas then
measured is above. That is grinding over a fee field, test-only, outside PQAA spec §3.3.
`eth_sendRawTransaction` round trip: median 1.6 ms, at most 12.0 ms, on an Apple-silicon Mac in
Docker: an indication, not a benchmark.

## Not verified

- A 300k budget on geth: there is no flag or config for it; not run.
- Inclusion of any LMS transaction at its EELS-derived p99.99 or worst-case limit on geth (all
  refused by the pool); block-level execution of such a transaction (e.g. through the Engine API,
  bypassing the pool) was not tried.
- Which EIP-8141 commit geth's frame code as a whole implements: only the encoding, floor and pool
  rules above were read from source, and the byte identity with EELS was tested.
- A signature that needs more than its 94,000 limit (out-of-gas in the proof frame) was not sent.
- The geth image is a local build; its ID is reproducible only with the same base-image digests.
