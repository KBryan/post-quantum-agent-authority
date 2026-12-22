# PqaaClaimAccountR on EELS, Nethermind and go-ethereum's pool

Recorded 2026-12-21 with `frame/claim_account_r_run.py`. Design: [`docs/sponsor-sent-rotation-lms-alternative.md`](../../../docs/sponsor-sent-rotation-lms-alternative.md),
with the owner's decisions of 2026-12-21: a leanSPHINCS recovery key, no self-paid recovery path, a deadline. Account:
`frame/yul/claim_account_r.yul`, deployed by `PqaaClaimAccountR.yul`; Python reference `frame/claim_account_r.py`.

`PqaaFrameAccountR` reads signatures with opcodes EIP-8141 has removed, so it cannot be extended. This is the new account the design
describes: R's LMS operational key and rules for new trees, on proof frames (design D, `LmsClaimVerifierD`, window `n - n0`), and a
rotation that any sender can submit with the recovery key's signature over
`Drot = keccak256(TAG, chainid, account, slot 0, key, root, n0, deadline)`.

| Run | Rules | As expected [TEST] |
|---|---|---|
| EELS #4209 @ `23830a199` + `frame/eels-patches/` | EIP-8141 `c1f411a6`, leanSPHINCS `e03316df` | **111/111** |
| Nethermind #17101 @ `cd4c64c9` | `c1f411a6` | **111/111** |
| `1d62dd5e/reference.json`: #12845's reference checker; LMS by RFC 8554 | #12845 @ `1d62dd5e`, leanSPHINCS `27c690a` | **97/97** frame transactions |
| `wide-eels/`: 40-byte recovery keys and msgs, on EELS | `c1f411a6` | **43/43** |
| `geth.json`: go-ethereum #36447 @ `52f72c8db8fb`, with #12991's pool rules | older, 64-byte claims | **94/94**, the pool as expected for all 70 asked |

EELS and Nethermind run the same signed bytes. Outcome, transaction gas and gas per frame agree in all 110 transactions compared; the
111th is refused by Nethermind's pool by design (a payer with other code may not read its storage). Each result is also checked
against the storage, balance and `Rotated` event the reference predicts.

## Gas (EELS and Nethermind, LMS H5/W4)

| | Charged | What sets it |
|---|---|---|
| Transfer | 219,260 to 239,285 | the LMS proof's execution; its limit is set to what the signature needs |
| Rotation sent by a sponsor, the first (`n0` and the retired record are new slots) | **503,544** | the floor 307,704, plus 195,840 state gas |
| A later rotation (only the retired record is new) | **405,624** | the floor, plus 97,920 state gas |
| Rotation sent by the account itself | 653,192 | an LMS and a leanSPHINCS proof |
| Deployment | 1,513,049 | |

The design estimated about 504,000 and 406,000 [ARITH]. `rotate` itself uses 56,280 execution gas. Declared validation gas: 27,400
for a rotation sent by a sponsor (#12991's limit is 100,000), 164,397 to 184,422 for a transfer, so LMS transactions stay private
under #12991, as the design says.

## What is covered

- **The goal:** a thief spends three nonces after the rotation is signed, and it still lands. The owner's signer sets `n0` to the
  nonce at signing; the new tree then starts at window 3. It also lands when the account has no ETH, through another contract, and
  when the account sends it itself.
- **`n0` one too high** locks the operational path; a second recovery with a lower `n0` fixes it. The account has no
  `n0 >= old n0` check, as the design requires.
- **Every check has a mutant:** the same account with that check removed. 27 mutants; in 25 the attack then succeeds. The other two
  remove something the account needs to allow: rotation by any caller, and plain ETH. Each part of `Drot` (tag, chain, account,
  slot 0, key, root, `n0`, deadline), the deadline check, each rule for a new tree (LMS and OTS types, zero low bytes, non-zero
  root, not the current tree, not a retired one, and the retired record itself), `n0 < 2^64`, both claim tests, the window
  `n - n0`, and the calldata, value, sender and VERIFY-data checks.
- **Not reached by a test:** `n < n0` in VERIFY (with these trees no signature exists for the window it would compute) and the
  refusal of a zero digest. The constructor's checks are tested without mutants; seven kinds of bad arguments are refused.
- **ETH** from an ordinary account, from a contract with 2,300 gas, and from a `SENDER` frame.
- **1d62dd5e:** the same 77 cases with a 40-byte recovery key (lean-sphincs `27c690a`). One bytecode serves both: a 40-byte
  recovery key gets a 40-byte claim msg (`Drot` and 8 zero bytes). No client runs these rules, so the plan is checked offline:
  every transaction hash matches #12845's own code, every leanSPHINCS and secp256k1 proof verifies except the corrupt one, and every
  LMS proof verifies with `frame/lms.py`'s RFC 8554 verifier over the signature hash. **`wide-eels/`** runs the account with 40-byte
  recovery keys and msgs at a verifier that holds every claim; a control with a 32-byte msg for a 40-byte key fails the rotation.

`drot-vectors.json` holds ten vectors for the rotation digest.

## go-ethereum #36447 (§7 step 4)

That client still has the older claim, key (32) || msg (32), and its HASCLAIM takes words. So it runs a variant, both test-only:
`PqaaClaimAccountRGeth.yul`, the same body with a `hasclaim` that tests a key longer than 32 bytes as its keccak256 hash, and
`LmsClaimVerifierDGeth.yul`, design D's verifier with the claim key `keccak256(dkey)` and the 64-byte `dkey` at the head of the proof.
This is how that client's own leanSPHINCS verifier carries its public key. The recovery key is the hash of the leanSPHINCS public key
(k = 32). `geth/pqaa_claim_account_r_test.go` asks the pool about the first transaction of each case and then executes every
transaction as in a block.

- **The pool** admits all 57 first transactions sent by a sponsor, including the rotation of a drained account and one through
  another contract, with 27,400 gas of declared validation. It refuses all 12 with an LMS proof ("expected a protocol proof"),
  including the account's own rotation, and the corrupt recovery proof. So under #12991 the owner's transfers need a private route,
  and recovery does not: the design's point.
- **The cases** are those of EELS and Nethermind without ETH and deployment (ordinary transactions): 67 cases, 26 of the 27 mutants
  (all but "ETH refused"), each attack succeeding on its mutant.
- **The verifier's own checks,** which no other case reaches (each fails, if it does, at the account): a stranger's valid proof under
  our key's hash is refused, and accepted by a control verifier without the hash check, which then lets the stranger spend; a
  corrupt LMS signature is refused.
- Gas, under that client's older rules and not comparable with the table above: a transfer 224,034 to 260,091, the first rotation
  599,712, a later one 501,792, the account's own rotation 750,368. The LMS proof's limit is EELS's, plus 5,000 for the cold access
  that client charges to the frame and the hash.

## Model

`tla/ClaimRotation.tla` ([`tla/README.md`](../../../tla/README.md) §28): no signature lands twice, at most one rotation lands per
tree replaced, a replaced tree never returns, a discarded signature never installs the current tree, and a locked account can be
fixed. Each of the design's controls (no slot 0 in the digest, no deadline, the `n0` check it rejects) and a missing retired-tree
check breaks the property it protects.

## Limits

- **Research only, not audited.** leanSPHINCS is under audit and may change. Tests sign with the Python packages. Its recovery
  signer, `pqaa-lean sign-claim-r` (test keys only), is in [`docs/claim-recovery-signer.md`](../../../docs/claim-recovery-signer.md);
  results in `../claim-signer/`. Its operational signer, `pqaa claim-sign` (test keys only, H5 and H10), is in
  [`docs/claim-operational-signer.md`](../../../docs/claim-operational-signer.md); results in `../claim-op-signer/`.
- **go-ethereum runs a variant** of the account and of the LMS verifier, test-only, for its older claim format. Its pool is called
  from a Go test in the package, not over RPC.
- Nethermind does not apply #12991. The LMS gas limits come from EELS rows measured under `c1f411a6`.
