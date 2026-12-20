# Devnet-1 for EIPs#12845 (SSZ tree hashes)

Etan Kissling posted a Kurtosis recipe for a devnet of
[EIPs#12845](https://github.com/ethereum/EIPs/pull/12845) on 2026-12-20
([comment](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7893564092)). The PR head was `c3fefb29`.
`devnet-1-treehash.yaml` is a verbatim copy of that recipe. In it:

- every execution client is commented out with a `<… build of EIPs#12845>` placeholder;
- the consensus client is `ethpandaops/nimbus-eth2:8141-treehash-minimal`;
- the preset is minimal, with Gloas at epoch 0 and Heze at epoch 2;
- spamoor sends frame transactions of every shape, plus EOA load;
- Dora is the block explorer.

The devnet can run once one execution client publishes a build.

## Is this machine ready?

```sh
devnet/treehash/ready.sh
```

The script checks five things:

- Docker is running;
- Kurtosis is installed, and its engine runs (the script starts it if it is down);
- our `frame/txid.py` reproduces the `c3fefb29` hash vectors (`--profile SSZ-45T SSZ-45T-8250`);
- all three images pull;
- what has moved upstream: the PR head, the recipe, and execution-client builds tagged `treehash` under
  `ethpandaops/*` on Docker Hub.

Upstream news never fails the check. `--upstream` runs only the upstream part.

State on 2026-12-20, on an arm64 Mac (15 CPU, 12 GB for Docker):

- **READY:** all three images have arm64 builds and pull.
- **Smoke run:** a stock devnet (geth + nimbus, minimal preset, Dora) came up under Kurtosis 1.23.0 and made blocks,
  then was removed.
- **No execution-client build of #12845 exists yet.**

## When a build appears

1. Run `ready.sh`. If the PR head or the recipe has moved, re-pin first: add the new vectors to `frame/upstream/`
   and a profile to `frame/identity_vectors.py`.
2. In `devnet-1-treehash.yaml`, uncomment that client's participant and set its `el_image`.
3. Start the devnet:

   ```sh
   kurtosis run --enclave hegota-treehash github.com/ethpandaops/ethereum-package \
       --args-file devnet/treehash/devnet-1-treehash.yaml --image-download always
   ```

4. Watch Dora and spamoor (`kurtosis enclave inspect hegota-treehash` lists their ports). Heze activates at
   epoch 2, which is slot 16 on the minimal preset.
5. Remove the devnet with `kurtosis enclave rm -f hegota-treehash`.

## Our own transactions

`frame/c3fefb29_builder.py` builds `PqaaLeanAccount` transactions under the rules of `c3fefb29` (test keys only).
Run it with the patched EELS virtualenv and solc 0.8.30, as `frame/lean_account_run.py`:

```sh
python frame/c3fefb29_builder.py build --out results/c3fefb29-builder     # plan.json, preload.json, devnet-1-pqaa.yaml
python frame/c3fefb29_builder.py check --plan results/c3fefb29-builder/plan.json
python frame/c3fefb29_builder.py send  --plan results/c3fefb29-builder/plan.json --rpc http://127.0.0.1:PORT
```

The plan holds one account through its whole operational life. The transactions are sent in this order:

1. a transfer signed by operational key 1;
2. a rotation to key 2, signed by the recovery key and sent and paid by a sponsor;
3. a transfer signed by the old key 1, which must be refused;
4. a transfer signed by key 2.

`devnet-1-pqaa.yaml` is Etan's recipe plus two lines: `network_id` and `additional_preloaded_contracts`. The second
holds the account's code and storage, its sponsors and the recipient. Start the devnet with it in place of
`devnet-1-treehash.yaml`, then run `send` against an execution client's RPC port. `send` checks three things for each
transaction:

- the outcome;
- that the node returns our transaction hash;
- the account's storage afterwards.

It writes `devnet-run.json` next to the plan.

**What `check` covers:** it uses neither `txid.py` nor `rules.py`. It decodes each transaction with #12845's own
`tests.py` and hashes it with that PR's `frame_tx_hashes.py`, pinned in `frame/upstream/eip-8141-pr12845-c3fefb29/`.
It then verifies every proof against that signature hash: leanSPHINCS with `py_lean_pq`, secp256k1 with EELS's
recover. It also checks the frame rules that changed: explicit targets, no reserved flag bits, and `VERIFY` frames
that target the sender.

Then it breaks one thing at a time and requires the check to catch each. On a transfer and on the rotation, it breaks:

- a proof bit;
- a gas limit;
- a target, made null;
- `ELIDED_FLAG`, set;
- the signature, made over master `c1f411a6`'s hash.

The result, in `results/c3fefb29-builder/check.json`: 4/4 transactions and 10/10 controls.

**Other checks run on 2026-12-20:**

- **Whole case table:** all 99 frame transactions of `lean_account_run.py`'s case table, built with
  `PQAA_RULES=c3fefb29`, have the transaction hash of the reference.
- **Default build unchanged:** with the default `PQAA_RULES=c1f411a6`, that table (111 transactions) is byte-identical
  to the one on main.
- **Preload:** on a stock geth + nimbus devnet, the preload landed in genesis: code, storage, nonce, balances and
  chain id 3151908.
- **Reproducible:** two builds give byte-identical files.

**Not yet tested:**

- No client runs `c3fefb29`, so nothing has executed these transactions. Their gas limits are those of the
  `c1f411a6` runs, and the intrinsic and floor are recalculated.
- The payload hash comes from our `txid.py` alone: the reference module computes no transaction root.
- `send` has not been run against a node.
- The account code is unchanged. At `c3fefb29`, `FRAMEPARAM 0x00` is the target rather than the resolved target.
  With explicit targets the two are equal. The verifier addresses (`0x81a1`, `0x81a3`) and the claim encoding have
  not changed.
