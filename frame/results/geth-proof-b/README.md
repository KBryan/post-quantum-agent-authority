# Strategy B on proof frames on geth (`hegota-devnet-0` @ `94a7e8fa45`)

Recorded 2026-12-14 with `frame/geth_proof_b.py` (ticket 5 of `specs/proof-frame-strategy-b.md`), from
`PqaaProofAccountB` and `LmsProofVerifier` in `frame/out` on `main` at `ad4e57b`.

- geth, image and EELS: as in [`../geth-proof/`](../geth-proof/README.md): `ethereum/go-ethereum`
  `hegota-devnet-0` @ `94a7e8fa45`, image `pqaa-geth:hegota-devnet-0-94a7e8f` (local build),
  `web3_clientVersion` `Geth/v1.17.12-unstable-94a7e8fa-20261212/linux-arm64/go1.27.5`; EELS
  `forks/bogota` @ `ab54779a2`.
- Chain: `geth --dev` (chain id 1337), custom genesis (`genesis.json`): the dev genesis plus the
  verifier, the recipient and one `PqaaProofAccountB` per case at the nonce it needs. Initialised
  from a byte-identical copy outside `~/Documents` (Docker Desktop cannot read the repo folder).
- Transactions: built by `eels_proof_b.py` at chain id 1337 and sent as `execution_testing` encodes
  them (the encoding `../geth-proof/` found byte-identical to geth's). VERIFY limit 6,298, the exact
  figure `eels_proof_b.py --measure` calibrated; `D` commits it.

```
docker run --rm pqaa-geth:hegota-devnet-0-94a7e8f --dev dumpgenesis > dev-genesis.json
<eels>/.venv/bin/python frame/geth_proof_b.py genesis --dev-genesis dev-genesis.json --run-dir frame/results/geth-proof-b
docker run ... init; docker run ... --dev          (printed by the command above; RPC on 127.0.0.1:8547)
PYTHONDONTWRITEBYTECODE=1 <eels>/.venv/bin/python frame/geth_proof_b.py run --run-dir frame/results/geth-proof-b
```

## Result

**24 of 24 cases as expected; all 12 included transactions used exactly EELS's gas**
(`geth-proof-b.json`) [TEST]. Each signature was made once; its declared proof limit was set after
signing, to the gas EELS measured the signature needs (`needed`). No fee field was varied (unlike
`../geth-proof/`, which ground the priority fee to place strategy-A signatures at the boundary).

### Declared exactly

| LMS | Samples | Prefix = `needed` + 6,298 | Admitted and included | Refused ("frame validation prefix exceeds gas limit") | Tx gas (geth = EELS) |
|---|---|---|---|---|---|
| H5/W2 | n = 1–7 | 87,758–101,375 | 6 | 1 (101,375) | 313,312 |
| H10/W2 | n = 1–8 | 92,386–104,431 | 4 | 4 (100,456–104,431) | 323,552 |
| H5/W4 | n = 1–3 | 156,613–156,643 | 0 | 3 | — |
| H10/W1 | n = 1–3 | 105,097–109,072 | 0 | 3 | — |

These are other signatures than ticket 3's (chain id 1337 changes `D`), so the counts differ from
its 7/7 and 8/8. With 7–8 samples, 6/7 and 4/8 are consistent with the estimated shares (89% and
72% [ARITH], `../eels-proof-b/`), not a new estimate.

### One signature, three declared limits (H5/W2, `needed` = 87,838)

| Declared proof limit | Prefix | geth |
|---|---|---|
| 93,703 | 100,001 | refused: "frame validation prefix exceeds gas limit" |
| 87,837 (`needed` − 1) | 94,135 | refused: "invalid frame execution: proof frame claim does not hold (validation code executed)" |
| 93,702 | 100,000 | **admitted and included**, 313,312 gas (= EELS) |

The same LMS bytes in all three (`boundary_same_lms_bytes: true`). geth's pool runs the validation
prefix before admitting, so a limit that is too low is refused at the pool, not included as a
failure: nothing is spent, and the wallet re-sends with a higher limit. Under strategy A each of
these limits would be a different signed message, so a second attempt would need a second leaf.

Not tested here: fee bumps (same signature at a higher fee) through geth's replacement rules; EELS
covers them (`../eels-proof-b/`). geth's budget is a Go constant, so no 300k run.
