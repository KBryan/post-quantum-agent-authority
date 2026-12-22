# Devnet-1, EIPs#12845, Nethermind 13f3c72 and nimbus-eth1 204f3026, 2026-12-22

A retry with the Nethermind image that [benaadams announced](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7958095967),
then a targeted test of the other rules that image changed. Reported on #12845:
[retry](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7960676608),
[targeted test](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7961217634).

- Nethermind `nethermindeth/nethermind:hegota-devnet-1-treehash-13f3c72`
  (`sha256:fc7345c690438caf272274049b8a6571b3e45a3a57514cb665ef2b3c0567a8ca`). It sets `FRAME_TX_INTRINSIC_COST` to
  12,000 and merges `hegota-devnet-1` up to `d24077cc3d`.
- nimbus-eth1 `ethpandaops/nimbus-eth1:hegota-devnet-1-ssz`, still `v0.4.5-204f3026`
  (`sha256:8b3dc3e88c29e25c95beb0313c74e6cbedb47533716ccec6ce5c0488c8955ece`).

The PR head was `be55bc25`. Before the run, the hash vectors matched (102/102, 63/63, 7/7) and the plan's `check`
passed 23/23.

## 1. The retry: no split

The setup is that of the last run (`results/treehash-devnet-1-204f3026/`) with the new Nethermind image.

- **Blocks 0 to 39 are identical** on both clients, and all 306 receipts match. The last run split at block 16, the
  first Heze block (`compare.log`).
- **Both clients built Heze blocks**, 13 by Nethermind and 11 by nimbus-eth1, with 123 frame transactions. Neither
  rejected a block. Block 22 was finalized (`producers.log`).
- **Our three valid transactions** are included with status 1, with the same receipts and account storage on both.

### A mempool difference

After the rotation we sent both clients the transfer signed by the retired key 1. Its proof is valid, but the
account's `VERIFY` frame reverts.

- Nethermind refused it: "validation prefix frame reverted".
- nimbus-eth1 accepted it into its pool. It never included it, but it then refused the valid transfer by key 2, which
  has the same nonce, with `txErrorReplacementGasTooLow`. The transfer was included once we sent it to Nethermind.

At `204f3026`, `execution_chain/core/tx_pool/tx_desc.nim` checks a frame transaction's shape, verify gas and proofs, but
does not simulate the validation prefix, as EIP-8141's mempool rules ask. This is not a consensus difference. It is why
two rows of `devnet-run-both.json` have `"ok": false`; `retired-key.log` has the rest.

## 2. Targeted test: no difference found

`rules/build.py` builds 17 cases, two copies each, from the text of EIP-8141, EIP-8565 and EIP-4758 at `be55bc25`. Each
case fixes the expected frame statuses, logs and final state before a client sees it, except for the EIP-7708 transfer
logs, which are only compared between the clients. Each frame transaction also passes #12845's own reference hasher and
a check of its proofs.

| Rule | Cases |
|---|---|
| 1-byte default-code selectors | set-delegate, set-key, vouch; 12 malformed or unproven operations revert; unknown first bytes, the old 4-byte selectors, another target and `DEFAULT` mode are successful no-ops |
| Vouch operation and `VOUCH` | set, another input, cleared, reverted, unrolled with its batch, static call, gone in the next transaction; the exact gas limit (199/200 without code, 399/400 on a keyed account) |
| `SELFDESTRUCT` in frame transactions | `SENDER` and `DEFAULT` frames; to a new account, a verifier address and itself; twice; in an unrolled batch |
| EIP-4758 | code, storage and nonce stay, also for a contract created in the same transaction and for init code; the `CREATE2` address stays taken |

Two fresh devnets, so that each client imports blocks the other built:

| Run | Blocks built by | Transactions | State checks | Clients differ |
|---|---|---|---|---|
| 1 (`run1.log`) | Nethermind, except the last stage | 30/34 | 36/36 | no |
| 2 (`run2.log`) | nimbus-eth1 | 34/34 | 36/36 | no |

The four failures of run 1 were an error in our expected values, not in a client. We expected status 0 for the first
frame of an unrolled batch. EIP-8141 says that "executed frame receipts retain their execution status". Run 2 has the
corrected value and the same transactions.

## Not covered

- Account keys longer than 43 bytes, which take three storage words.
- `VOUCH` through `DELEGATECALL` or `CALLCODE`.

## Running it

`rules/build.py` needs the environment of `frame/treehash_builder.py`. The other scripts need only Python.

```sh
python rules/build.py OUT_DIR ../../devnet/treehash/devnet-1-treehash.yaml   # plan.json, devnet.yaml
python3 rules/run.py plan.json RPC_NETHERMIND RPC_NIMBUS result.json [BEACON_API]
python3 compare.py RPC_NETHERMIND RPC_NIMBUS
```

With `BEACON_API`, `run.py` sends each stage to nimbus-eth1 just before a slot its validators propose, as in run 2. We
ran the targeted devnets with `genesis_delay: 30`.
