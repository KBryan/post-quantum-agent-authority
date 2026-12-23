# Experiment

## Two separate environments

| | Reference model | Clients |
|---|---|---|
| Runs | COMMIT and REVEAL, CR-01 to CR-16 | the EIP-8141 parts only |
| Software | EELS `forks/bogota` @ `468aed2e` and our patch | unpatched geth, Nethermind, Nimbus, EELS `devnets/hegota/1` @ `8f251b18` |
| Results | `results/model.json`, [matrix.md](matrix.md) | `results/clients.json`, [interoperability.md](interoperability.md) |

The first study needed five patches. EELS has since merged EIP-8141's current claims, hashes and leanSPHINCS, so one remains:
`model/eels-468aed2e-eip8209.patch`.

**Real in the model:** EIP-8141's frames, `HASCLAIM`, gas and leanSPHINCS verification (upstream's code), the account's bytecode, the signatures.

**Simulated:** the ledger of commitments (outside the state, by block number), the escrow, the refund, "reveals first". A missed slot is a later timestamp.

**Not modelled:** fork choice, the shuffle, the mempool, the two-second deadline.

## The workflow asked for

CR-01, CR-03 and CR-04 cover its eleven steps. A sponsor commits in block N-1; the reveal runs first in block N; the new key makes a transfer in that same block;
the retired key is refused there and later.

## Checks on the harness

- **Three other computations of the commitment** agree with the harness on ten vectors: EELS, `vectors/check.mjs` (no shared code), and Foundry's
  `cast` 1.10.1, run once by hand.
- **Weakened models fail.** Four rules were removed in turn; each time the tests meant to notice did (`results/controls.json`).
- **The patch leaves EIP-8141 alone.** Upstream's EIP-8141 suite gives the same outcome with and without it (6,933 passed), and identical fixtures.
- **Two runs gave identical files.**
- **The first study reproduces:** `frame/commit_reveal.py` again wrote a file identical to the committed one (26/26, 104/104).

## Reproduce

```sh
git clone -b forks/bogota https://github.com/ethereum/execution-specs eels && cd eels && git checkout 468aed2e
git apply <repo>/research/eip-8209-revised/model/eels-468aed2e-eip8209.patch && uv sync --all-packages && cd <repo>
export PYTHONPATH=<eels>/src:<eels>/packages/testing/src

<eels>/.venv/bin/python research/eip-8209-revised/model/run.py --results DIR --controls     # about 30 s
<eels>/.venv/bin/python research/eip-8209-revised/model/agents.py --results DIR             # needs solc 0.8.30, as frame/build.py
node research/eip-8209-revised/vectors/check.mjs                                            # Node 24
python3 research/eip-8209-revised/native/replay.py research/eip-8209-revised/native/fixtures.json.gz --out FILE   # Docker, about 30 s
python3 research/eip-8209-revised/model/summary.py                                          # results.json and matrix.md
```

`run.py` also writes `commitments.json`, kept here as `vectors/commitments.json`. `native/fill.sh` makes the client fixtures again.
