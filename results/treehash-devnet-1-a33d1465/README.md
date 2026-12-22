# Devnet-1 run, EIPs#12845 @ a33d1465, 2026-12-21

Etan Kissling's recipe as edited at 15:06 UTC on 2026-12-21. It has two participants:

- Nethermind `nethermindeth/nethermind:hegota-devnet-1-treehash-02db62f` (`v2.4.0-preview+02db62f0`);
- nimbus-eth1 `ethpandaops/nimbus-eth1:hegota-devnet-1-ssz` (`v0.4.5-63429cba`).

Both pair with nimbus-eth2 `8141-treehash-minimal`. We used `results/treehash-builder-1d62dd5e/devnet-1-pqaa.yaml`,
which adds our account to the starting state. Kurtosis 1.23.0 ran on arm64. Genesis was at 23:55:50 UTC, and Heze
activated at slot 16.

## Result

- **Nethermind, 4/4** (`devnet-run-nethermind.json`), sent through its RPC after slot 18. The transfer with key 1,
  the rotation sent and paid by a sponsor, and the transfer with key 2 were included (352,744, 375,064 and 352,744
  gas). Nethermind returned our transaction hash for each, and the account's storage matched the plan after each.
  The node refused the transfer signed by the retired key 1 ("validation prefix frame reverted").
- **nimbus-eth1 rejected the block** with our first transfer. It refused Nethermind's block 24 with
  `Error processing tx with index 10: invalid frame tx: proof frame claim does not hold`
  (`el-nimbus-eth1-excerpt.log`). Index 10 is our transfer. The chains split at block 24 (`fork-blocks.txt`): blocks
  0 to 23 are identical, and each client has kept building its own chain since. `crosscheck-nimbus-eth1.log` shows
  that none of our transactions exists on the nimbus-eth1 chain.
- **Ours was the first leanSPHINCS proof on the devnet.** Every proof frame before block 24 that spamoor sent names
  the secp256k1 verifier (`0x…81a1`, 131 bytes; `proof-frames.txt`). Ours names leanSPHINCS (`0x…81a3`,
  6,854 bytes).

## Cause

nimbus-eth1 `63429cba` (2026-12-21 17:46 UTC, "hegota-devnet-1 (SSZ proof of concept)") still implements the
leanSPHINCS of `2a8d5a46` to `c1f411a6`. In `execution_chain/evm/protocol_verifiers.nim` and
`crypto/lean_sphincs.nim` it uses:

- a 36-byte public key;
- `msg` of exactly 32 bytes, padded with zero bytes to the 36-byte message;
- a 5,646-byte signature;
- 21,200 gas.

#12845 at `1d62dd5e` and at `a33d1465` takes leanSPHINCS from master (#12932, lean-sphincs `27c690a`):

- a 40-byte key;
- a 40-byte `msg`, unpadded;
- a 6,772-byte signature;
- 23,500 gas.

Our proof follows `27c690a`. All 93 proofs in the plan verify against the vendored upstream signer, and the plan's
`check` passes against #12845's reference hasher, 23/23 on this date. Nethermind `02db62f` accepts it, and
nimbus-eth1 cannot decode it: its length check alone rejects it. [TEST]

Not established: whether nimbus-eth1 accepts a proof made with the old parameters, since we sent none.
