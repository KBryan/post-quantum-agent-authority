# Design: a leanSPHINCS account whose rotation a sponsor can send

**Built and tested 2026-12-20:** see [the results](../frame/results/lean-account/README.md). Research only, not audited. The recovery signer
(§4) is built [for test keys only](lean-recovery-signer.md). Written 2026-12-19 as a design; the owner approved it with the decisions in §9. The owner chose leanSPHINCS for both keys; the
version with an LMS operational key is [kept as an alternative](sponsor-sent-rotation-lms-alternative.md). It builds on
[the sponsor-sender test](../frame/results/sponsor-sender/README.md).

> leanSPHINCS is **under audit and may change**; its repository says not to use it in production (read 2026-12-19, at the
> commit EIP-8141 names, `e03316df`). This account is research, like the others here.

## 1. Goal

An account whose operational key is stolen, and which has no ETH, can install a new key through the public mempool as EIPs
#12991 (a draft) would restrict it. Someone else pays. The thief can delay this, but cannot change it, replay it or make
it fail. Ordinary transactions are public under the same rules.

It is a new account, `PqaaLeanAccount`. `PqaaFrameAccountR` uses a signature format that EIP-8141 has removed, and stays as it is.

## 2. What leaves the design with LMS

| LMS needed | Why it goes |
|---|---|
| `n0` and leaf windows | The key has no leaves tied to nonces |
| The starting nonce rules and tree sizes | Same |
| The record of retired trees | Using a key again does not break it |
| The recovery floor | Same |
| A durable signer store (A-MONO, witnesses) | The signer keeps no state that must not go back |
| A contract verifier | `LEANSPHINCS_VERIFIER` is part of the protocol |

**One limit stays.** A key is specified for 340,000 signatures (standard profile) or 32,610,000 (automated). Every distinct
message counts, on every device and chain. The protocol does not count them. Passing the limit weakens the key gradually.

## 3. The account

### 3.1 Storage

| Slot | Content |
|---|---|
| 0 | operational claim key, bytes 0 to 31 |
| 1 | operational claim key, bytes 32 to 63, zero-padded |
| 2 | key length `k` (1 byte), operational verifier (20 bytes), `epoch` (8 bytes) |

- **The recovery key and its verifier are in the code**, set at deployment, and never change.
- `epoch` starts at 1 and goes up by one with each rotation.
- The operational verifier is stored so that a rotation can move to another scheme (§5).

### 3.2 Operational path

A `VERIFY` frame with the account as sender. The account:
1. builds `k || 32 || key || 0^32` from storage; the zero message stands for the signature hash;
2. requires `HASCLAIM(verifier, claim)`;
3. approves the frame's allowed scope.

The frame's data must be empty.

### 3.3 `rotate(verifier, k, key, deadline)`

Any caller, in any frame that can write, with no value. It:
1. reverts if `block.timestamp > deadline`;
2. computes

   ```
   Drot = keccak256(TAG, chainid, account, epoch, verifier, k, key, deadline)
   ```

3. requires `HASCLAIM` for the recovery verifier, the recovery key and the message `Drot`;
4. checks the new key: `k` from 32 to 64, bytes after `k` zero, key not all zero, verifier a nonzero address, and not the recovery key;
5. writes slots 0 to 2 with `epoch + 1`, and emits `Rotated(epoch + 1, verifier, k, key)`.

It makes no calls, so it cannot be re-entered.

### 3.4 Why each part is there

| Part | Without it |
|---|---|
| Any caller | Only the account could send it. #12991 excludes that shape, and the thief could take its nonces |
| Verifier, `k` and key in the digest | Whoever submits it installs another key |
| `epoch` in the digest | It can be replayed. The current key is not enough: after A to B to A, an old A to B would be valid again |
| `chainid`, `account` | It replays on another chain, or on another account with the same recovery key |
| `TAG` | A signature made for something else could be used here |
| `deadline` | A rotation signed but never sent stays valid until the next one. Anyone who has it could later install a key the owner has discarded |
| New key not the recovery key | One stolen key would then be both |
| Only the recovery key can rotate | A thief with the operational key could rotate, raise `epoch`, and cancel every recovery in flight |

**A failed rotation costs the account nothing.** The sponsor pays. The signature stays valid until it lands or expires.

## 4. The signer

- **Two keys from separate seeds,** stored apart. The recovery key signs rotations only.
- **The recovery signer** reads `epoch`, builds `Drot` from the fields, and never signs a hash it is handed. It shows the new
  key, the verifier and the deadline, and warns if the verifier is not a protocol verifier.
- **It checks that the new key signs** and that the verifier accepts the result, before installing it.
- **It counts signatures** per key and warns well before the limit. With several devices, each gets a share of the limit. A lost
  count is a risk to manage, not the immediate break it is with LMS.
- **Signing again after a deadline.** An unused signature is dead only once a **final** block is past its deadline. A reorg can bring back
  an earlier block, where it still works [MC, `tla/README.md` §26].
- **No finality rule for the new key.** Using the new key before the rotation is final risks a rejected transaction, not the key.

**Built 2026-12-20, except the signature itself:** [the recovery signer](lean-recovery-signer.md). We have no vetted leanSPHINCS
implementation. The Python package and go-ethereum's code are enough for tests only. The Rust signer stays LMS.

## 5. The main risk: one scheme for both keys

A break of leanSPHINCS, or of how clients verify it, exposes the operational and recovery keys together.

- **Storing the verifier helps only before a break is used.** The owner can move the operational key to another scheme. The recovery
  key cannot move, so an attacker who can forge it can take the account back.
- **A recovery key under a second scheme** would close this, through a contract verifier. But that recovery could not be public
  under #12991. Decision 2.
- The scheme's own claim is 143-bit security for one key in an idealised model, with a Lean proof. We have not reviewed it.

## 6. What this does not solve

- **Delay.** A builder can leave the rotation out, and a thief can outbid it. The thief cannot invalidate it by taking nonces.
- **The sponsor's risk.** A rotation that reverts still costs the sponsor, so it should simulate first. After that, only another
  signed rotation landing first, or the deadline, can make it fail.
- **The owner needs a sponsor:** any account with a little ETH, even when this one has funds.
- **Losing the recovery key,** or having it stolen.

## 7. Cost

**Measured on EELS and Nethermind 2026-12-20 [TEST]:** transfer **289,608**, rotation **309,688**, or **407,608** when it fills slot 1 for
the first time. The estimates made before [ARITH]:

| | Estimate | Basis |
|---|---|---|
| Transfer | about 290,000 | 289,800 measured for a leanSPHINCS account with its key in code. The floor sets the price, so reading storage adds nothing |
| Rotation, first or later | about 310,000 | the fixture's floor of 305,656, plus 4,096 for 64 more bytes of calldata |

- **No state gas in the usual case.** The three slots are filled at deployment. The fixture paid 293,760 for three new ones. Moving
  from a key of 32 bytes or less to a longer one fills slot 1 for the first time: 97,920.
- **Validation gas:** about 27,400 declared for the rotation, as measured. The operational path needs 21,300 for the proof
  and three storage reads, well under 100,000.

## 8. Plan

**All six steps were done by 2026-12-20.** The plan as approved:

1. **Model.** A small TLA+ module: two signed rotations, replays, a deadline, and a thief with the operational key. Controls: no
   `epoch`, the current key in place of `epoch`, no deadline, and rotation by the operational key.
2. **Update the tools. Done 2026-12-20** for EELS and Nethermind, at EIP-8141 `c1f411a6`. EELS needs four patches of ours
   (`frame/eels-patches/`), and Nethermind is open PR #17101. The sponsor-sender test passes there, 30/30, with the same gas
   (`frame/results/nethermind-c1f411a6/`). go-ethereum #36447 still follows older rules (step 5).
3. **Account.** Yul, with a Python reference and vectors for `Drot`.
4. **Tests on EELS and Nethermind,** each with a control that rotates:
   - transfer, theft, nonces taken, a sponsor's rotation, a transfer by the new key, the old key refused;
   - every row of §3.4, each also with that part removed from the account;
   - a rotation to another verifier, and another rotation back.
5. **go-ethereum #36447's pool:** both the transfer and the rotation. Its claims are the older 64-byte format, so this needs a variant.
6. **Measure** both rows of §7.

The signer is separate work: see [its own document](lean-recovery-signer.md).

**Risks:** #12991 is a draft. `HASCLAIM` and the signature hash have changed this month. leanSPHINCS may change after its audit. `Drot`
depends on none of these, but the verifier's key and message formats do.

## 9. Decisions

**Taken 2026-12-20, as recommended:** a deadline, leanSPHINCS for recovery, and plain ETH accepted. The options as they were put:

1. **A deadline on a signed rotation.** Recommended. An unused signature then expires, and the owner signs again if inclusion takes
   longer.
2. **The recovery scheme.** leanSPHINCS, as chosen, keeps recovery public and simple, with the risk in §5. The deployment could name
   another verifier instead, at no cost to the design.
3. **Plain ETH transfers.** R refuses them, which is also why a drained R account cannot simply be topped up. Recommended: accept
   them, so the account works as an ordinary wallet. A top-up is still not a recovery, as the thief can spend it.
