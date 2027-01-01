# A second migration path: EIP-8585 codeless accounts

Written 2026-12-31. Text read: EIP-8585 (Draft, merged 2026-12-28), EIP-8141, EIP-8151 and EIP-7851, all at
ethereum/EIPs `13161a65`. EIP-8585 is not listed in the Hegotá meta EIP (EIP-8081) at that commit; EIP-8141 is
scheduled and EIP-8151 is only considered. EIPs#13081, an open clarification of `isAuthenticated`, changes nothing here.

The rest of this study migrates an account by changing its **code** to `0xef0101 ‖ wallet`. EIP-8585 leaves the
code alone: the new key goes into a protocol **keystore**, and `ECRECOVER` reads that keystore. This document
asks what that changes for ERC-8001 consent and ERC-8107 trust.

**Evidence.** No client implements EIP-8585 to our knowledge. **[SPEC]** is read from the text. **[EELS]** runs on the
execution specs (devnet-0) with EIP-8585 added by our own patch: real secp256k1 and leanSPHINCS proofs, the real
application contracts, 21 tests and 351 recorded outcomes
([results](../../../frame/results/eip8585-codeless/README.md)). It shows what the text does when implemented as we
read it, not what a client team shipped. **[SIM]** is the earlier Foundry run with a simulated precompile
(`contracts/test/continuity/Eip8585Codeless.t.sol`, 13 tests); the two agree wherever both apply.

## 1. Result

1. **ERC-8001 and ERC-8107 both work for a codeless account without any change** [EELS, SIM]. Recorded acceptances and
   attestations are untouched; the retired ECDSA key is refused; the new key is accepted through `ecrecover`.
2. **The protection moves.** ERC-8001's code-length rule no longer contributes anything, because the account has no
   code. Everything rests on EIP-8585's `ECRECOVER` change [EELS, SIM].
3. **The retired ECDSA key can come back.** If the account later becomes `0xef0101`, EIP-8585 as written lets
   `ECRECOVER` return it for its old ECDSA key again, unless EIP-8151 is active [SPEC, EELS, SIM]. See §4.
4. **One key is the whole authority.** There is no native split between an operational and a recovery key, so a
   stolen key can be used to lock the owner out [SPEC, EELS]. An agent needs a delegate on top. See §5.
5. **The ERC-8001 errata (ERCs#2258) matters more.** The Final reference refuses an EIP-8585 account that also has
   an EIP-7702 delegate without ERC-1271; the errata accepts it [EELS, SIM].

## 2. The two paths

| | `0xef0101 ‖ wallet` (this study) | EIP-8585 |
|---|---|---|
| Where the key is | Wallet storage | Keystore contract, keyed by account |
| Account code | 23 bytes | Unchanged: empty or `0xef0100 ‖ delegate` |
| Who checks a signature for an application | The wallet, through ERC-1271 | The protocol, through `ecrecover(hash, 27, 0, account)` and a proof in the same transaction |
| What the key signs | What the wallet asks for | `keccak256(0x1900 ‖ account ‖ hash)` |
| Retires ECDSA in `ecrecover` | EIP-8151 | EIP-8585 itself, while the account is an EOA |
| Operational and recovery keys | Separate, by wallet rule | One key |
| Visible in account code | Yes | No; event `KeyChanged` and keystore storage |
| Can be undone | No | No |

EIP-8141's own **keyed accounts** are a third path. They hold `0xef0101 ‖ DEFAULT_ACCOUNT`, so their retirement depends
on EIP-8151 as in the first column, and they give no answer to ERC-1271 [SPEC].

## 3. What applications do

"New key" is the `r = 0` form with a proof of the current key. "Old key" is an ECDSA signature by the retired key. [EELS, SIM]

| State of the account | Key | ERC-8001 reference | ERC-8001 errata | ERC-8107 | ERC-2612 permit | OZ SignatureChecker |
|---|---|---|---|---|---|---|
| Codeless, key set | New | Accepted | Accepted | Accepted | Accepted | Accepted |
| Codeless, key set | Old | Refused | Refused | Refused | Refused | Refused |
| Codeless, key rotated | Rotated out | Refused | Refused | Refused | Refused | Refused |
| Codeless, `ECRECOVER` unchanged, or EIP-8151 alone | Old | **Accepted** | **Accepted** | **Accepted** | **Accepted** | **Accepted** |
| Key set, EIP-7702 delegate without ERC-1271 | New | **Refused** | Accepted | Accepted | Accepted | **Refused** |
| Key set, EIP-7702 delegate without ERC-1271 | Old | Refused | Refused | Refused | Refused | Refused |
| Key set, then `0xef0101`, EIP-8585 as written | Old | Refused¹ | Refused¹ | **Accepted** | **Accepted** | Refused¹ |
| Same, with EIP-8151 or the fix in §4 | Old | Refused | Refused | Refused | Refused | Refused |

¹ By the wallet, if its ERC-1271 does not accept ECDSA. The wallet in the EELS run answers only to its post-quantum key.

**Row 4 is the argument against splitting the EIP.** A reply in the EIP's thread suggests handling `ecrecover`
separately. In the `0xef0101` study, ERC-8001 refused the retired key even without EIP-8151, because the account had
code. A codeless account has no such second line, and EIP-8151 passes it because its code is empty. The keystore and
the `ECRECOVER` change have to ship together.

**Consent and trust, compared with the existing matrices**

| Artefact | Under EIP-8585 | Changed from the `0xef0101` path? |
|---|---|---|
| Recorded acceptance or attestation | Stays effective | No |
| The same, given by a thief | Stays effective after recovery | No: neither standard looks at the key again |
| Unsubmitted ECDSA signature | Refused after `setKey` | Same result, different guarantor (protocol alone) |
| Unsubmitted signature by a rotated-out key | Refused | Same result; the protocol now decides, not the wallet |
| Proposer nonce, cancellation right | Unchanged (`msg.sender` is the same) | No |
| Relayed consent | Works: the proof names the account, so any sender can carry it | No |
| ERC-8107 gate | Admits: name and address are unchanged | No |
| Contract wallet whose owner migrates | Follows the owner's new key if it checks with `ecrecover` | Better: an `0xef0101` owner is refused under EIP-8151 unless it vouches |

Two limits for applications that want to react to a key change:

- **A contract cannot read the record.** The keystore offers `setKey` and two `isAuthenticated` functions, and no
  getter [SPEC]. So consent bound to a key epoch, the extension our formal model uses against a thief's consent, cannot be built on
  the keystore as specified. Off-chain code can read the storage slot or `KeyChanged`.
- **Rotation and recovery still look the same**: both are `setKey` and one event. Which key proved the transaction can
  be seen only in its proof frames, off-chain.

Checks made off-chain with a local library still accept the old key. The EIP says so, and the pre-ERC "Off-chain
signature checks after ECDSA deactivation" (Magicians 30953) covers it. ERC-8001 acceptances and ERC-8107
attestations that a service collects before submitting are in that class: re-check them on-chain before relying on them.

## 4. The retired key returns after a move to `0xef0101`

EIP-8585: "If `signer` has a keystore record and is an EOA, it returns empty output." An account with
`0xef0101` code is not an EOA by the EIP's definition. So, for an account that has retired its ECDSA key:

1. It sets a post-quantum key. `ECRECOVER` stops returning it for ECDSA signatures.
2. Later it moves to a smart wallet, through EIP-8141's set-delegate or set-key operation, or because its delegate
   runs `SETSELFDELEGATE`. Its code becomes `0xef0101 ‖ …`.
3. The condition "is an EOA" is now false. `ECRECOVER` returns the account for its old ECDSA key again.

**Reproduced in EELS**, by both routes in step 2. One `permit`, signed before the migration, is refused while the account
is codeless and accepted after the move, and the 7 tokens it allows are then transferred:

| `ECRECOVER` rule | Codeless | After `0xef0101` |
|---|---|---|
| EIP-8585 as written, no EIP-8151 | Refused | **Accepted, tokens moved** |
| EIP-8585 as written, with EIP-8151 | Refused | Refused |
| EIP-8585 without "and is an EOA", no EIP-8151 | Refused | Refused |
| EIP-8151 alone | Accepted | Refused |
| Neither | Accepted | Accepted |

`permit` and ERC-8107 accept that signature. Whoever has broken the key can then take allowances or issue trust. The
old key does **not** regain the right to send transactions or sign EIP-7702 authorizations: those rules test only the
record [EELS].

EIP-8151 closes this, but EIP-8585 does not require it, and it is not scheduled. The EIP's security section says that
after such a move the *stored* key has no effect; it does not say that the *old* key returns. Its rationale says the
rules that depend on a record "hold for good".

**Smallest fix:** drop "and is an EOA" from that sentence. Only an EOA can create a record, and the only way for it
to stop being an EOA is `0xef0101`. The condition therefore has no other effect than this one, and removing it also
saves the account access it costs. The runs show no difference for accounts that stay EOAs.
Alternatively the EIP could require EIP-8151, or state the consequence.

## 5. Authority for agents

This project separates a key that acts from a key that recovers. EIP-8585 does not:

- **A single key.** Whoever holds it can call `setKey`. A thief replaces it, and the owner's key stops working.
- **The EIP's social recovery example** makes the key "owner **or** guardians". That recovers a *lost* owner key. With a
  *stolen* one the thief proves the same virtual key, sets a new one and removes the guardians. The example is
  correct for what it claims, but should not be read as theft protection.
- **No verifier can add the distinction.** It runs in EIP-8141's pure context and sees a claim and a proof, not
  what the transaction does, so it cannot demand more for `setKey` than for a transfer.
- **Contract verifiers are outside the public pool** under EIP-8141's structural rule 1, so threshold keys need
  private submission. andreolf has already raised this in the thread.

**A layout that keeps the separation** [SPEC, not built]:

| Role | Where |
|---|---|
| Root and recovery key, kept cold | EIP-8585 keystore record |
| Agent's operational key, with limits | Storage of an EIP-7702 delegate |

The delegate cannot change the record: `setKey` needs the account's own frame, authenticated by the recorded key. The
root key can always replace the delegate. The costs are:

- The agent's key cannot originate the account's transactions, since only the recorded key validates them. The agent
  calls the delegate from another account.
- The delegate must implement ERC-1271 for the agent to consent in ERC-8001. Both versions then reach it.
- The delegate must not be able to run `SETSELFDELEGATE`, directly or through `DELEGATECALL`. That would
  cancel the root key and, without EIP-8151, trigger §4.

Compared with `PqaaLeanAccount`, this keeps EOA compatibility and a root key enforced by the protocol, but loses
direct sending by the agent and adds a dependency on an unscheduled EIP. It is not a reason to change course now.

## 6. What to do

| Item | Recommendation |
|---|---|
| ERC-8001 | No change to the standard. One more reason for the errata (ERCs#2258) |
| ERC-8107 | No change. ECDSA-first is the right order for delegated EIP-8585 accounts |
| PQAA accounts | No change. They test claims and approvals, not `ecrecover` |
| EIP-8585 | §4 reported on 2027-01-01 ([Magicians 30949/12](https://ethereum-magicians.org/t/30949/12)); no reply yet |
| Later | Repeat §3 on a client once one implements the EIP |

## 7. Limits

- EIP-8585 is our reading in both environments: a patch in EELS, a model in Foundry. No independent implementation exists.
- devnet-0 implements an older EIP-8141 (32-byte messages and keys, Keccak signature hash). The set-delegate operation,
  `SETSELFDELEGATE` and EIP-8151 are the devnet's own. EIP-8141's newer set-key operation was not run.
- The social recovery example of §5 was checked only in Foundry.
- Not covered: gas, mempool behaviour, new accounts whose address derives from a post-quantum key, and EIP-8565 vouching.
- The EIP is a few days old and still changing.

Reproduce: the commands in the [results README](../../../frame/results/eip8585-codeless/README.md), and
`cd contracts && forge test --match-contract Eip8585CodelessTest`.
