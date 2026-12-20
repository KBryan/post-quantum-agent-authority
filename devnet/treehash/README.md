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

## Not yet ready: our own transactions

Spamoor sends upstream's frame-transaction shapes, not ours. Our account tooling follows master `c1f411a6`:

- `rust/src/lean_recovery.rs`: the `pqaa-lean` signer signs `PqaaLeanAccount`'s rotation digest, which does not
  depend on the transaction hash. Its verifier addresses and frame layout are those of `c1f411a6`.
- `rust/src/frame.rs` signs with keccak-256 over an RLP payload.

To send one of our transactions on this devnet, we would need to:

1. build it under the `c3fefb29` rules: `frame/txid.py` computes that head's signature hash (`ssz_sig_hash_40`)
   and checks it against the vectors;
2. check that our verifier addresses and claim encoding still hold at that head.

Neither step is done.
