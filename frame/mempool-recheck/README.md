# What it costs a node to recheck pending frame transactions

Measured on 2026-12-26, after [a comment on ethereum/EIPs#12644](https://github.com/ethereum/EIPs/pull/12644#issuecomment-8095380027)
that argues for keeping `MAX_VERIFY_GAS` at 100,000 because one block can force a node to recheck its whole pool.

Setup: 1,000 pending frame transactions from 1,000 senders. Every sender delegates (EIP-7702) to one contract, whose `VERIFY` code
hashes 4 KiB blocks up to about the limit, reads the sender's own slot 0 and approves. Then a block changes state.
go-ethereum `hegota-devnet-1` at `137e737c`, Nethermind `master` at `77cf7f9e`, EIP-8141 at `ab15ef23`.

```sh
./run.sh geth         # needs Go
./run.sh nethermind   # needs Docker
```

## Time to recheck all 1,000 (median)

| `MAX_VERIFY_GAS` | geth | Nethermind, time budget off | Nethermind, default budget of 1 s: rechecked in that second |
|---|---|---|---|
| 100,000 | 0.72 s | 0.52 s | 1,000 |
| 300,000 | 2.4 s | 1.3 s | 776 |
| 1,000,000 | 8.1 s | 4.4 s | 222 |

Cost grows in line with the limit. geth is timed over the whole pool reset, Nethermind over the simulations only, so do not
compare the clients with each other. The geth pool holds 64 slots by default; the test raises that to 1,000.

## What makes a node recheck

| Change in the block | Gas of the block | geth rechecks | Nethermind rechecks |
|---|---|---|---|
| A slot in another contract that every `VERIFY` reads | - | refused at admission | refused at admission |
| Slot 0 of each of the 1,000 senders | 15.4M | 1,000 | 1,000 |
| One slot in the storage of the shared delegate | 36,668 | - (see below) | 1,000 |
| An account that no transaction depends on | 30,668 / 36,668 | 1,000 | 0 |

- geth keeps no dependencies: it rechecks everything on every head, whatever changed.
- Nethermind tracks accounts, not slots. A write to the delegate's storage selects every sender that delegates to it, although
  `VERIFY` runs on the sender's storage and only the delegate's code matters. Comparing the delegate's code hash would avoid it.
- Clearing the senders' slots evicts all 1,000 in both clients, so the rechecks do read the new state.

## Limits

- One laptop (Apple M5 Pro), not idle; geth native, Nethermind in a Linux container. 5 samples per row, 3 at 1,000,000.
- State is in memory. Cold disk reads would add to every recheck.
- Only Keccak was measured. Other operations may cost more time per gas.
- Other clients, sponsored transactions and gossip between nodes are not covered.
- The senders share one delegate; a change of that delegate by a plain transfer was not tested.

`asm.py` prints the bytecode. `results-geth.log` and `results-nethermind.log` are our output.
