# Devnet-1, EIPs#12845, with ethrex e95c8c5, 2026-12-24

The first run with ethrex, which Etan added to the recipe on 2026-12-23. Three clients, each with a third of the
validators:

- ethrex `ghcr.io/lambdaclass/ethrex:hegota-devnet-1-treehash`, commit `e95c8c59b1`
  (`sha256:501817a7c8cd515f3dd640315e9b08100d7fd50336c3131902e1eaf6689579a0`);
- Nethermind `13f3c72` and nimbus-eth1 `204f3026`, the images of the last run (`results/treehash-devnet-1-13f3c72/`).

The PR head was `0f923526`, whose hash vectors are those of `1d62dd5e`.

## Result: no split

| | Run 1 | Run 2 |
|---|---|---|
| Blocks compared, all identical | 0 to 48 | 0 to 30 |
| Receipts compared, all identical | 433 | 234 |
| Targeted transactions | 34/34 | 34/34 |
| State checks | 36/36 | 36/36 |
| Targeted transactions included by | nimbus-eth1 and Nethermind | ethrex, all of them |
| Finalized block | 29 | none, stopped earlier |

- **Two runs**, because ethrex only imported the targeted transactions in run 1. In run 2 every stage was sent to
  ethrex just before a slot of its validators.
- **The targeted transactions** are the plan of `results/treehash-devnet-1-13f3c72/rules/plan.json`: 1-byte
  default-code selectors, vouch, `SELFDESTRUCT` in frame transactions, EIP-4758.
- **Our account's plan** (`results/treehash-builder-1d62dd5e/plan.json`): the leanSPHINCS transfer, the sponsored
  rotation and the transfer with the new key have status 1 in both runs, with the same receipts and storage on all
  three clients.
- **The retired key** is refused by ethrex and Nethermind, because the validation prefix fails.
- **A tampered leanSPHINCS proof** is refused by all three clients (`run2/tamper.log`).

## Not covered

- The retired key on nimbus-eth1. This build is known to accept it into its pool and then to block the nonce, so we did
  not send it there.
- The public deploy frame of EIPs#13028, which is newer than these builds.
- Account keys longer than 43 bytes, and `VOUCH` through `DELEGATECALL` or `CALLCODE`.

## Running it

The config is `devnet/treehash/devnet-1-treehash.yaml` with ethrex's digest pinned, plus `network_id: "3151908"` and an
`additional_preloaded_contracts` that merges the accounts of both plans. Run 2 has
`genesis_delay: 30`. The RPC ports are in each `lib.py`; run 2's also has the genesis time and the beacon API.

```sh
python3 account3.py ../../treehash-builder-1d62dd5e/plan.json account-result.json
python3 rules3.py ../../treehash-devnet-1-13f3c72/rules/plan.json rules-result.json
python3 ../../treehash-devnet-1-13f3c72/compare.py RPC_A RPC_B      # cmp-en: ethrex, Nethermind; cmp-eb: ethrex, nimbus-eth1
python3 ../../treehash-devnet-1-13f3c72/producers.py RPC
```
