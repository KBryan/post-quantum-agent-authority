# Devnet-1 re-run, EIPs#12845, nimbus-eth1 204f3026, 2026-12-22

A retry [at Etan Kissling's request](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7950953274), after he
bumped the nimbus-eth1 image. The setup is that of the first run (`results/treehash-devnet-1-a33d1465/`): the same
recipe with our account preloaded (`results/treehash-builder-1d62dd5e/devnet-1-pqaa.yaml`) and the same plan.

- Nethermind `nethermindeth/nethermind:hegota-devnet-1-treehash-02db62f`, unchanged since the first run;
- nimbus-eth1 `ethpandaops/nimbus-eth1:hegota-devnet-1-ssz`, now `v0.4.5-204f3026`
  (`sha256:8b3dc3e88c29e25c95beb0313c74e6cbedb47533716ccec6ce5c0488c8955ece`).

The PR head was `be55bc25`. It is `a33d1465` with master merged in, which changes only EIP-4758 and EIP-8209. Before
the run, the hash vectors matched (102/102, 63/63, 7/7) and the plan's `check` passed 23/23.

## Result

- **leanSPHINCS is fixed in nimbus-eth1** (status-im/nimbus-eth1#5383). It included all three valid transactions with
  status 1, and the account's storage is the same on both clients (`crosscheck-nimbus-eth1.log`).
- **Nethermind, 4/4** (`devnet-run-nethermind.json`), as in the first run.
- **The chains split at block 16**, the first Heze block, before any transaction of ours (`fork-blocks.txt`).
  Nethermind rejected nimbus-eth1's block for its block access list: "incorrect changes for 0x3652…fff2 at index 1"
  (`el-nethermind-excerpt.log`). That address sent the block's first transaction, one of spamoor's frame transactions.

## Cause

The two builds use different values of `FRAME_TX_INTRINSIC_COST`. All 87 frame transactions compared cost exactly
3,000 gas more on nimbus-eth1. The 90 other transactions cost the same on both (`gas-diff.txt`). The first
transaction of nimbus-eth1's block 16 used 43,224 gas on Nethermind and 46,224 on nimbus-eth1, with 6,500 gas in
its frames on both (`first-heze-tx.txt`).

| | value |
|---|---|
| nimbus-eth1 `204f3026` (commit `f17de6d6bf`) | 12,000 |
| execution-specs `devnets/hegota/1` and the devnet-1 scope note (9,000 is deferred to devnet-2) | 12,000 |
| Nethermind `hegota-devnet-1` (NethermindEth/nethermind#17135) | 12,000 |
| Nethermind `hegota-devnet-1-treehash`, `02db62f` | 9,000 |
| EIP-8141 on master (#12966) and in #12845 | 9,000 |

## Not established

- Whether the builds agree on everything else. Nethermind's treehash branch lacks 13 commits of its `hegota-devnet-1`
  branch, so other differences may appear once the base cost matches.
- Whether nimbus-eth1 refuses the retired key. We sent that transaction to it only after its nonce had been used, and
  it was refused for the nonce.

`gas-diff.txt` was taken earlier than the other files. The scripts have this run's RPC ports hardcoded.
