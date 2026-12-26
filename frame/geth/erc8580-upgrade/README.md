# Code upgrades authorized by the Private Policy Keystore (ERC-8580)

Tests of the two-phase code upgrade proposed in
[ethereum/ERCs#2413](https://github.com/ethereum/ERCs/pull/2413#issuecomment-8076222116), with the ERC at `b17f7a06`. They run in
go-ethereum's `hegota-devnet-1` branch (commit `137e737c`) with a small patch of ours. This is an experiment, not a client
implementation.

```sh
./run.sh                            # clones geth, applies the patch, runs the tests; needs git and Go
./build.py /path/to/solc --check    # optional: rebuilds the test contracts, needs solc 0.8.28
```

`results.log` is our output. Keys are random, so state roots differ between runs.

## The question

The upgrade needs two keystore proofs: one with a root of slot `s_1` schedules it, one with a root of slot
`s_2 > s_1 + MAX_ROOT_AGE` executes it. Can a policy that the user has replaced still change the account's code?

## Results

`MAX_ROOT_AGE` is 64 slots.

| Case | Result |
|---|---|
| Policy replaced before the upgrade is scheduled, as the proposal claims | blocked, in all 64 slots in which the old policy can still schedule |
| Upgrade scheduled while the stolen key is still in force, policy replaced afterwards | **the old policy executes it, up to 64 slots after the replacement** |
| The same, with a delay of 100 slots between scheduling and execution | blocked if the policy is replaced within 35 slots of scheduling, otherwise not |
| The same, with cancellation by the current policy too | blocked in our run with the policy replaced after 97 slots and the upgrade cancelled two slots later |
| Cancellation that does not need a newer root | the old policy cancels the user's own upgrade |
| Cancellation and scheduling that need a newer root than the last one used | the old policy cannot |

One run of the attack (`TestERC8580Attack`):

| Slot | |
|---|---|
| 200 | the thief schedules, with the root of slot 136 |
| 202 | the user replaces the policy |
| 266 | the thief executes, with the root of slot 202 |
| 400 | the thief empties the account, with no proof |

One slot later, in 267, the same execution is invalid, and so is a payment with the old policy. The upgrade is what makes the
loss permanent.

So a delay is enough by itself if it is longer than `MAX_ROOT_AGE` plus the time in which the user notices the scheduled upgrade
and replaces the policy. Cancellation adds about 64 slots to that time. Neither helps a user who does not notice before the delay
ends.

`TestERC8580Timing` compares geth with a model of the rules in 1,360 cases (replacement slot, execution slot, with and without the
delay). They agree in all.

## Approval level

As drafted, `is_update` is true only for the policy store, so an upgrade needs no more approval than a payment.
[A later comment](https://github.com/ethereum/ERCs/pull/2413#issuecomment-8101667712) suggests that the account passes the level as
a public input. In these tests the policy has two keys, one to spend and one for `is_update`. The tests above use one key for
both, so that thief could also have replaced the policy.

| The thief has | Account | Result |
|---|---|---|
| the spend key | as drafted | cannot replace the policy, but **can upgrade the account**, even after the user replaces the policy |
| the spend key | as drafted, delay of 100 slots | blocked if the policy is replaced within 35 slots of scheduling, otherwise not |
| the spend key | `ApprovalLevel`: upgrades need `is_update = true` | can spend, cannot schedule or execute an upgrade |
| the update key, replaced before scheduling | `ApprovalLevel` | blocked by `s_2 > s_1 + MAX_ROOT_AGE` alone, in all 64 slots |
| the update key, still in force | `ApprovalLevel` | can upgrade, but can also **replace the policy at once**, which locks the user out |
| the spend key | `SelfCallOnly`: the upgrade functions only check that the account calls itself | **can upgrade**, through the account's `execute` |

So with the approval level, a longer delay only helps against a thief who holds the update key and schedules an upgrade instead of
calling `set`. The upgrade functions must check the proof with `is_update = true` themselves.

## What is real

- The recent root contract with `max_age`: the runtime code in [ethereum/EIPs#13018](https://github.com/ethereum/EIPs/pull/13018) at
  `ee5e03db`. The patch adds that pull request's system call, which writes the parent state root in every block. An entry for slot
  `S` therefore holds the state from before the block of slot `S`.
- Proof frames, claims and the signature hash of EIP-8141, as geth has them.
- The policy store, and policy changes through it.
- Import: a new chain executes the blocks of three runs again through geth's normal import, and reaches the same state root.

## What is not

- **There is no zero-knowledge proof.** `ClearVerifier` runs the checks of `POLICY_KEYSTORE_PROGRAM` in the clear, in a proof frame:
  the commitments, the Merkle branch against the state root, and the policy. The question is about time, not about what is hidden.
- The test policy is two P-256 keys, not a LeanVM program; in most tests they are the same key. The escape hatch and absence proofs are not implemented.
- `ClearVerifier` says explicitly whether `sender_policy_hash` is NULL, because the ERC does not define an encoding.
  `is_update` is a separate input. For an account as drafted it is always false, as in the ERC.
- The account keeps its code behind a proxy, and `RECENT_ROOT_ADDRESS` is `0x8272`, because the pull request has no address yet.
- Blocks only. The public mempool is not tested, and there is no second client.
