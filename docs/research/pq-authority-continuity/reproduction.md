# Reproduction

All commands run locally; none contacts a public network except `git clone` and package downloads.

## 1. EELS fixtures (Phases 3–8, 12)

```sh
git clone https://github.com/ethereum/execution-specs eels && cd eels
git checkout f3ca78c8393dc172aa26a4bce905dd209c48f240        # branch devnets/hegota/0
cd <repo>
python3 frame/continuity/build_contracts.py                  # forge inspect → frame/continuity/contracts.json
frame/continuity/run.sh <eels> OUT "not engine"              # copies the test into <eels>/tests/bogota/pqaa_continuity
python3 frame/continuity/extract.py OUT RESULTS              # expectations.json, blocks.json, costs.csv, …
python3 frame/continuity/selftest.py <eels> OUT --jobs 8     # inverts each of 174 expectations
```

Expected: `23 passed`; `extract.py` prints `"expectations": 174, "expectations_pass": 174`; self-test prints
`174/174 inverted expectations detected`. `lastblockhash.json` must match
`frame/results/continuity/lastblockhash.json` if `contracts.json` is unchanged (contract metadata hashes change
bytecode, so rebuild with the repository's `foundry.toml`).

## 2. geth replay (Phase 11)

```sh
git clone https://github.com/lightclient/go-ethereum geth && cd geth
git checkout 52f72c8db8fba23c9884974cbbed26e05f43e2c7
go build -o evm ./cmd/evm                                    # Go 1.27.3 used
for f in OUT/fixtures/blockchain_tests/for_bogota/bogota/pqaa_continuity/authority_continuity/*.json; do
  ./evm blocktest "$f"; done
```

Expected: every entry `"pass": true` (23 in total).

## 3. Counterfactual without EIP-8151

```sh
cd contracts && forge test --match-contract No8151Counterfactual      # 9 passed
```

## 4. TLA+ (Phase 10)

```sh
cd formal/authority-continuity && python3 gen.py
PATH=/opt/homebrew/opt/openjdk@17/bin:$PATH TLA2TOOLS=../../tla/tla2tools.jar ./run.sh
```

Expected outcomes: `expected.tsv`; recorded output: `results/`. About 25 minutes on 4 workers (`ACL_Live` ≈ 11 min).

## 5. Reproductions of earlier work

```sh
<patched eels>/.venv/bin/python frame/commit_reveal.py --results DIR   # 22/22 scenarios; JSON identical to frame/results/hidden-rotation
cd tla && java -cp tla2tools.jar tlc2.TLC -workers 2 -deadlock -config LR_Safe.cfg LeanRotation.tla   # 181,812 distinct states
```

## 6. Regression suites run on this branch

| Suite | Command | Result |
|---|---|---|
| Solidity format | `cd contracts && forge fmt --check` | clean |
| Solidity tests | `forge test --no-match-contract GasBench` | 145 passed, 3 skipped (2 fork suites need an RPC; 1 FFI test needs `--profile ffi`) |
| Gas benchmarks | `forge test --match-contract GasBench --gas-limit 9223372036854775807` | 2 passed |
| Rust | `cd rust && cargo fmt --check && cargo test --locked --release` | 195 passed |
| Upstream smoke test | `uv run fill tests/bogota/eip7851_code_controlled_delegation/test_migration.py --fork Bogota` (in EELS) | 82 passed, 33 skipped |
