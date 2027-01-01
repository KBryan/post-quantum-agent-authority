# EIP-8585: the retired ECDSA key in EELS

Run on 2026-12-31 (local time). Analysis:
[eip-8585-codeless-migration.md](../../../docs/research/pq-authority-continuity/eip-8585-codeless-migration.md).

No client implements EIP-8585. `frame/eels-patches/eels-f3ca78c8-eip8585.patch` is our reading of ethereum/EIPs
`13161a65`, on EELS `devnets/hegota/0` @ `f3ca78c839`. That branch already has EIP-8141's set-delegate operation,
EIP-7851 and EIP-8151. The keystore contract is in `frame/continuity/test_eip8585_codeless.py`.

## Result

21 of 21 tests pass and 351 of 351 recorded outcomes are as expected (`results.csv`).

An account sets a leanSPHINCS key with `setKey`, then moves to a smart wallet (`0xef0101`). A `permit` its ECDSA key
signed before the migration is submitted in both states:

| `PQAA_8585_RULE` | `ECRECOVER` | Codeless | After the move |
|---|---|---|---|
| `as8585` | EIP-8585 as written, no EIP-8151 | Refused | **Accepted, tokens moved** |
| `both` | EIP-8585 as written, with EIP-8151 | Refused | Refused |
| `record` | EIP-8585 without "and is an EOA", no EIP-8151 | Refused | Refused |
| `only8151` | EIP-8151 alone | Accepted | Refused |
| `off` | Neither | Accepted | Accepted |

The result is the same whether the account moves by EIP-8141's set-delegate operation or by a delegate that runs
`SETSELFDELEGATE`. ERC-8107 behaves like `permit`. ERC-8001 and OpenZeppelin's SignatureChecker refuse after the move,
because they ask the wallet.

Also checked:

- The `r = 0` form is accepted only with a proof of the current key, bound to the account.
- The retired key cannot send a type-0 or frame transaction, or sign an EIP-7702 authorization.
- Whoever holds the recorded key can replace it and lock the owner out.

## Checks on the tests

- `check_8585.py` reads each outcome from the filled fixtures, separately from `fill`'s own check.
- Seven mutants of the patch were each caught: the record ignored in `ECRECOVER`, the EOA condition dropped, the
  message not bound to the account, a fallback to ECDSA, and the three refusals (`VERIFY` without the flag, other
  transaction types, EIP-7702 authorizations) switched off.
- EELS's own state tests for EIP-8141, EIP-7851 and EIP-8151: 3,567 pass without the patch and 3,565 with it. The two
  failures assert that frame flag bit 3 is reserved; EIP-8585 defines that bit.

## Limits of the patch

- Keys are 32 bytes and messages 32 bytes, as in this devnet. Longer keys and 40-byte messages are not modelled.
- `HASCLAIM` inside proof frames is left out, so the EIP's threshold examples were not run.
- Gas is partial: the `r = 0` path, the default code's keystore reads and the extra intrinsic costs are not charged,
  and the keystore is not warm from the start. Take no gas figures from these runs.
- A `SENDER` frame with the default code flag and no set-delegate data still runs a delegate's code.

## Reproduce

```
git clone -b devnets/hegota/0 https://github.com/ethereum/execution-specs eels-8585
(cd eels-8585 && git checkout f3ca78c839 && git apply "$PWD/../frame/eels-patches/eels-f3ca78c8-eip8585.patch" && uv sync)
frame/continuity/run_8585.sh eels-8585 OUT
python3 frame/continuity/check_8585.py OUT results.csv
```
