# PqaaLeanAccount on EELS, Nethermind and go-ethereum's pool

Recorded 2026-12-20 with `frame/lean_account_run.py`. Design: [`docs/sponsor-sent-rotation-design.md`](../../../docs/sponsor-sent-rotation-design.md).
Account: `frame/yul/lean_account.yul`, deployed by `PqaaLeanAccount.yul`.

| Client | Rules | As expected [TEST] |
|---|---|---|
| EELS #4209 @ `23830a199` + `frame/eels-patches/` | EIP-8141 `c1f411a6` | 111/111, and the deadline boundary 2/2 |
| Nethermind #17101 @ `cd4c64c9` | `c1f411a6` | 111/111 |
| go-ethereum #36447 @ `52f72c8db8fb`, with #12991's pool rules | older, 64-byte claims | 30/30 |

EELS and Nethermind run the same signed bytes. Outcome, transaction gas and gas per frame agree in all 110 transactions
compared. Each result is also checked against the storage, balance and event that the Python reference predicts.

## Gas (EELS and Nethermind)

| | Charged | What sets it |
|---|---|---|
| Transfer | **289,608** | the floor; the account's own check uses 6,721 |
| Rotation sent by a sponsor | **309,688** | the floor; `rotate` itself uses 42,443 |
| Rotation that fills slot 1 for the first time (from a key of 32 bytes or less) | **407,608** | the same, plus 97,920 state gas |
| Rotation sent by the account itself | 577,960 | two leanSPHINCS signatures |
| Transfer with a secp256k1 key | 30,814 | |
| Deployment | 1,498,803 | |

Declared validation gas: 29,300 for a transfer and 27,400 for a rotation. #12991's limit is 100,000.

## What is covered

- **The goal:** a thief spends three nonces after the rotation is signed, and it still lands. It also lands when the account has no
  ETH. The old key is then refused and the new one works.
- **Every check in the account has a mutant:** the same account with that check removed or weakened. 26 mutants. In 24 the attack then
  succeeds. The other two remove something the account needs to allow: rotation by any caller, and plain ETH. The refusal of a zero
  digest has no test, because no known input gives one. The constructor's checks are tested without mutants.
- **Moving to another scheme:** to secp256k1 and back, and to a contract verifier with a 64-byte key.
- **A rotation to an address with no code** locks the operational path. It does not open the account, and recovery still works.
- **ETH** from an ordinary account, from a contract with 2,300 gas, and from a `SENDER` frame.
- **Deployment** gives the expected code and storage. Five kinds of bad arguments are refused.
- **go-ethereum:** its pool admits the transfer and the sponsor's rotation. It refuses a stranger's key and a corrupt proof.

`drot-vectors.json` holds ten vectors for the rotation digest.

## Expectations that were wrong at first

None was a fault in the account, and its code did not change after the first run.
- **Nethermind's pool refuses the "payer for another sender" mutant,** because a payer with other code may not read its storage. A
  block could hold it: EELS shows the attack works there. It is now expected, and not compared.
- **Nethermind's pool wants the whole `max_fee` plus the value sent.** Two accounts held exactly `max_fee`, so transfers of 1 wei were
  refused. A block collects less, so EELS accepted them. This is the spec's pool rule; the accounts now hold more.
- **On EELS** the same mutant needed more gas than its frame declared, and the event check did not apply to a mutant that stores a
  malformed verifier.

## Limits

- **Research only, not audited.** leanSPHINCS is under audit and may change.
- The recovery signer is not built. Tests sign with the Python package.
- go-ethereum runs a variant that differs only in how it asks for a claim. The pool and the state transition are called from a Go
  test, not through a node or between peers. Its gas follows other rules and is not comparable.
- Nethermind does not apply #12991.
- The account has no token-receiver hooks, so a "safe" ERC-721 or ERC-1155 transfer to it fails.

## Reproduce

```sh
PY=<patched eels>/.venv/bin/python     # frame/rules.py
$PY frame/lean_account_run.py prepare --spaceneth <nethermind>/src/Nethermind/Chains/spaceneth.json --run-dir RUN
$PY frame/lean_account_run.py eels --run-dir RUN
# run the printed docker command on a fresh node (on macOS, RUN must be outside ~/Documents), then:
$PY frame/lean_account_run.py nethermind --run-dir RUN
$PY frame/lean_account_run.py prepare-geth --run-dir GRUN     # then frame/geth/pqaa_lean_account_test.go, see its header
```
