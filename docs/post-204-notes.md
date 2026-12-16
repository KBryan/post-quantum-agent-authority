# Notes on EIP-8141 thread post #204 (one EIP-8250 nonce key per one-time key)

Status: design note, 2026-12-13; §6 updated 2026-12-16. Nothing here is built or tested. Evidence classes as in
`docs/assurance-ledger.md`, plus **[ARITH]** for figures computed but not measured.

Source: ariutokintumi, [post #204](https://ethereum-magicians.org/t/eip-8141-frame-transaction/27617/204),
2026-12-13, run on geth `hegota-devnet-0` in dev mode (code: github.com/ariutokintumi/QRAC,
`contracts/hegota`, `tools/hegota.py`). Spec text: EIP-8141 at `2a8d5a46` (2026-12-11), EIP-8250 as
last changed at `8f987970` (2026-12-09).

## 1. What #204 reports and proposes

- LMS H10/W4 with `K = 4` leaves per nonce, verified by a contract in a proof frame: 181,653–212,188
  gas in the verifier over 8 signatures, consistent with our EELS and Nethermind figures
  (`frame/README.md`, "LMS under proof frames"). geth refuses the transaction at
  `eth_sendRawTransaction`: "frame validation prefix exceeds gas limit" (`MAX_VERIFY_GAS = 100,000`).
- leanSPHINCS through the protocol verifier (21,200 gas) with a declared prefix of 71,300 is admitted
  and included. An EIP-7851 migration (ECDSA proof plus a leanSPHINCS proof of possession) is
  included, and the old key is then refused ("sender not an eoa").
- **The stuck-account case:** "with K keys per nonce every replacement of a stuck transaction spends
  one key, and if all K signed versions of one nonce die before one lands, the account cannot move
  again." EIP-8250 "would remove that with one nonce key per one-time key."
- **The question:** if the cap stays at 100k, are stateful schemes checked by a contract "valid but
  not eligible for the public mempool" (as EIP-8141 says of a contract-verified STARK), or could a
  stateful scheme get a protocol verifier? It points to EIP-8483, which "already checks leanXMSS
  proofs of possession in contract bytecode on the execution layer."

The owner will write the reply. This note records what PQAA's existing designs say about it.

## 2. Why one nonce key per leaf conflicts with PQAA's window

PQAA confines leaf `q` to one nonce: the verifier admits `q` only in `[K·n, K·n + K)`, with
`n = TXPARAM(0x01)` (`docs/stateful-signer-security.md` §1, requirement 3). Under proof frames the
claim key carries `floor(q / K)` and the account tests it against `keccak256(pkHash || nonce)`
(`frame/README.md`, "Nonce binding"). The [MC] result rests on A-NONCE: each `TXPARAM(0x01)` value is
consumed at most once per chain history (`docs/threat-model.md` §3).

Under EIP-8250 [SPEC, EIP-8250 @ `8f987970`]:
- the single-use form is `nonce_keys = [k]` with `nonce_seq = MAX_NONCE_SEQ`. It requires every
  selected key to be unused, and consuming the transaction exhausts each key;
- `TXPARAM(0x01)` returns `tx.nonce_seq`, so **every single-use transaction has the same
  `TXPARAM(0x01)`**, `MAX_NONCE_SEQ`;
- "Verifier code that previously assumed `TXPARAM(0x01)` is the legacy account nonce MUST either
  enforce `TXPARAM(0x0D) == 0` or be updated to handle keyed sequences."

So #204's scheme and PQAA's are incompatible as written:
- PQAA's plan is the first option: refuse any non-empty `nonce_keys` (`TXPARAM(0x0D) == 0`;
  `docs/feedback-brief.md` §7 Q2, `docs/threat-model.md` T16). Such an account refuses every #204
  transaction.
- Without that refusal, the window degenerates. With `n = MAX_NONCE_SEQ = 2^64 − 1` for every
  transaction, the window `[K·n, K·n + K)` is the same for all of them and holds no leaf index
  (`q < 2^h`), so the account happens to refuse them all; any window derived from `n` alone is
  shared by every single-use transaction, and cannot confine a leaf to one of them. Strategy B's `D`
  commits `TXPARAM(0x01)`, not the key set, so one `D` signature could be included under any number
  of fresh keys (T16).

**The binding needed if leaves are keyed by nonce key** (`K = 1` per key):
1. The account requires `TXPARAM(0x0D) == 1` and `TXPARAM(0x01) == MAX_NONCE_SEQ` (one single-use key).
2. The nonce key commits to the leaf and to the tree: `nonce_key = keccak256(pkHash || q)`. The tree
   must be in it, because a nonce key, once exhausted, stays exhausted: with `nonce_key = q`, a tree
   installed by rotation could never use the leaves the old tree spent, and two trees on one account
   would share one namespace (requirement 2).
3. The verifier binds `q` to the claim, as now: it accepts claim key `keccak256(pkHash || q)` only
   for a signature at leaf `q`. The account tests
   `HASCLAIM(verifier, TXPARAM(0x0F), TXPARAM(0x08))`: the claim key **is** the nonce key, so a
   claim holds only for the leaf the consumed key names.
4. A strategy B digest must commit the key set (`TXPARAM(0x0E)`, `nonce_keys_hash`) in place of the
   nonce. `Drec` needs no change for replay (it is bound to the tree it retires), but a recovery
   transaction would also need a nonce key, from its own namespace.

With that binding, A-NONCE becomes "each nonce key is consumed at most once per chain history",
which EIP-8250's single-use form gives on any one history [SPEC]. The reorg caveat is unchanged: an
orphaned block un-consumes the key. The model (`tla/`) has not been run for this binding.

**What it costs** [SPEC, EIP-8250 @ `8f987970`; ARITH]: "each fresh key costs 97920 state gas"
(EIP-8037's 64 bytes at `CPSB = 1530`) and "12100 execution gas for the cold read and write of its
slot", about 110k per transaction against H10/W4's 265k [TEST, EELS, p99.99 limit]. It also leaves
one storage slot per signature, `2^h` per tree, for good.

**What it changes about fee bumps.** Transactions on disjoint key sets "are replay-independent"
[SPEC, EIP-8250]. A fee bump signs a new leaf under a new key, so it is a second transaction, not a
replacement: if the first one lands later, both execute. A wallet that bumps fees must then make
its calls idempotent. Under one nonce, at most one of the `K` variants can land.

## 3. The stuck account in PQAA's existing designs

The case #204 describes is real for strategy A, and PQAA records it
(`docs/erc-recommendation.md` §3: "all `K` leaves spent on transactions that never land leaves the
account stuck at that nonce"). Two existing designs already address it, at `dc5d5fa6`:
- **Strategy B** (`frame/STRATEGY_B.md`): one leaf signs `D`, which leaves the fees out, and the
  account enforces a signed fee cap. Every fee variant up to the cap reuses the same signature, so a
  fee bump costs no leaf [TEST, EELS and Nethermind; MC]. The account is stuck only if the cap is too
  low, and then one more leaf in the window can sign a higher cap. **Now built under proof frames**
  (update 2026-12-14; `frame/STRATEGY_B.md`, "Version 3"; EELS `forks/bogota` @ `ab54779a2`, geth
  `hegota-devnet-0` @ `94a7e8fa45`; commits `3506d51`–`a17e78f`): `D` also leaves out the proof
  frame's claim and declared limit. On EELS the same LMS bytes are included at three fees and three
  proof limits, and at one gas below what the signature needs the transaction is rejected and the
  same bytes are then included [TEST]. On geth one signature is refused at a prefix of 100,001 and
  at one gas below its need, then included at exactly 100,000 [TEST].
- **Recovery through `Drec`** (`frame/ROTATION.md`): the recovery signature covers neither the nonce
  nor the fees, so one recovery signature lands at whatever nonce is free (G5 option 3). An account
  whose operational leaves for nonce `n` are all spent can be moved on by a rotation at `n`, signed by
  the recovery tree, without operational leaves [TEST, EELS and Nethermind; MC]. The cost is a
  rotation (about 0.4 Mgas) and the rest of the old tree. Not built under proof frames.

So PQAA does not need keyed nonces for liveness, and keeps one-variant-lands semantics. Strategy B
is now on proof frames, where #204 runs; recovery through `Drec` is not.

## 4. The declared limit: the same concern as `tools/hegota.py`

**Update 2026-12-16.** "Burns its leaf" below is true only of a signer that signs before counting
chain steps. A signer that counts first can raise the limit, or change the message, before any
one-time signature exists (#206, §6).

**Update 2026-12-14.** Under strategy B on proof frames (§3) the declared limit is not signed, so
the concern below applies to strategy A only. A strategy B wallet signs, measures, and declares the
exact gas; a signature that does not fit 100k stays valid at any higher limit. Declared exactly,
an estimated 89% of H5/W2 and 72% of H10/W2 signatures fit 100,000 [ARITH]; W1 under 2%, W4 never
(`frame/results/eels-proof-b/`). On geth, 6 of 7 H5/W2 and 4 of 8 H10/W2 signatures were admitted
and included at exactly their need (`frame/results/geth-proof-b/`) [TEST].

#204's `tools/hegota.py` "stops before spending a key when a transaction is over the limit". That is
the finding in `frame/README.md` ("The declared limit is what counts"): under proof frames the
declared limit is covered by the signature hash, so the wallet fixes it before signing. A signature
over a limit that is too low, or over a prefix that the pool will refuse, burns its leaf, because
re-signing with another limit signs a second message with that leaf. At `MAX_VERIFY_GAS = 100,000`,
no LMS set fits at its p99.99 limit, so a signer that does not check first spends a leaf on every
transaction the pool refuses.

PQAA's signer (`rust/`) does not check the prefix against a node's cap before using a leaf. It does
refuse, before using a leaf, rotations the account would reject (R1). A check against a configured
cap belongs in the same place. Not built.

## 5. A protocol verifier for a stateful scheme

Not a PQAA decision. Two facts for the discussion:
- A protocol verifier is pure and cannot read the nonce, so it cannot do the range check itself. A
  stateful protocol verifier would still need the leaf index in its claim and an account (or the
  protocol) that ties it to a nonce or nonce key, as in §2 [INSP, EIP-8141 @ `2a8d5a46`].
- EIP-8483 ("Post-Quantum Material Registration", Draft, at `c0a4ab4c`, 2026-12-13) verifies a
  1,894-byte leanXMSS proof of possession in a system contract's bytecode on the execution layer. It
  accepts "a leanXMSS signature at any leaf index", and its "Reusing a leaf for proofs of possession"
  section says "the system contract cannot prevent this" and that "preventing leaf reuse belongs in
  registration and key management" [SPEC]. It is a stateful verifier in EL code with no leaf binding
  at all, which is the same split PQAA argues for: the chain checks the signature, the signer keeps
  the state.

## 6. Post #206 (ariutokintumi, 2026-12-14)

Sources: [post #206](https://ethereum-magicians.org/t/eip-8141-frame-transaction/27617/206)
(2026-12-14 02:59 UTC) and the comment it points to for its numbers and caveat, on
[EIPs PR #12644](https://github.com/ethereum/EIPs/pull/12644#issuecomment-7686193019) (2026-12-14 03:05 UTC).
Their account: [`QRACProofAccountCore.sol`](https://github.com/ariutokintumi/QRAC/blob/main/contracts/hegota/QRACProofAccountCore.sol)
and [`QRACLMSClaimVerifier.sol`](https://github.com/ariutokintumi/QRAC/blob/main/contracts/hegota/QRACLMSClaimVerifier.sol),
LMS H10/W4, the signature in a `PROOF` frame and approval in `VERIFY` through `HASCLAIM`, as ours.
Run on a single-node dev chain from the `ethpandaops/nethermind:hegota-devnet-0` image (`21bb37f`),
and on geth `hegota-devnet-0`. Recorded from the thread; none of it is reproduced here.

**The default budget.** That Nethermind image defaults `TxPool.FrameTxMaxVerifyGas` to 100,000 and
refuses the sends with "frame transaction validation prefix exceeds the node verification budget";
geth refuses them too. So both clients refuse LMS H10/W4 by default. That corrects #205, which said
Nethermind defaults to 300k: our 300k came from a `bogota-devnet-3` build (`3491aba`,
`frame/README.md`), where the limit is hardcoded. #207 (the owner, 2026-12-14 05:25 UTC) accepts the
correction. With `--TxPool.FrameTxMaxVerifyGas=300000` the sends are accepted and included.

**Gas** [their TEST]:

| | Prefix declared | Gas used, existing address | Gas used, new address |
|---|---|---|---|
| LMS H10/W4, contract verifier | 277,075 (`PROOF` 207,075, expiry 10,000, `VERIFY` 60,000) | 291,378 | 474,978 |
| leanSPHINCS, `LEANSPHINCS_VERIFIER` | 71,300 | 390,112 | 573,712 |

The 291,378 is `PROOF` charged at its declared 207,075, expiry 3,051, `VERIFY` 16,404 and
`SENDER` 3,000; about 10% above our ~265k for H10/W4 at its p99.99 limit [TEST, EELS], the same
range. The leanSPHINCS figures are set by the calldata floor of its 5,646-byte signature, on
Nethermind and geth alike; so at 300k a W4 LMS send costs about 25% less gas than a leanSPHINCS
send to an existing address, and 17% less to a new one. On geth the W4 claim alone measured
181,653–212,188 gas over 8 signatures, so W4 never fits 100k, as in our tables.

**Counting before signing: a correction to our claim.** Our
[PR #12644 comment](https://github.com/ethereum/EIPs/pull/12644#issuecomment-7542013954) (2026-12-09) said
"a stateful signer can't change that limit without risking one-time key reuse", and that at 100k
"W2 gets only 72–89% of signatures through, with each failure consuming a leaf". #206's PR comment
answers that the signer does not have to change the limit after signing. The number of chain steps,
and so the verifier's gas, follows from `Q = H(I || q || D_MESG || C || message)`, which is fixed
before the one-time signature is computed. Their wallet sets a limit, counts the steps for that
exact message, raises the limit until it covers them, and only then signs
([`frametx-proof.js` L242–254](https://github.com/ariutokintumi/QRAC/blob/8084222/packages/sdk/src/frametx-proof.js#L242-L254)).
A message that does not fit costs a hash, not a leaf, and a W2 signer that misses 100k can change
the message (the fee by one wei) and count again.
We posted the correction on the PR on 2026-12-16
([comment](https://github.com/ethereum/EIPs/pull/12644#issuecomment-7772923028)): a W2 signature
that misses 100k costs a hash, not a leaf, so W2 can work at 100k; W4, the cheapest LMS setting per
send, never fits 100k, and that is the LMS case for 300k.

This holds for PQAA's signer as well [INSP]: `C` is deterministic per leaf
(`rust/src/lms.rs`, `randomiser`), so a re-roll has to change the message, not `C`, but `Q` and the
step count are still known before `ots_sign` computes a chain. Computing `Q` for several candidate
messages releases nothing: only the message actually signed is. So "each miss costs a leaf" is true
only of a signer that signs without counting, which is what ours does today (§4). Consequences:
- Under strategy A, a counting signer can re-roll the fee until a W2 message fits a 100k prefix, at
  about one hash per try. With 72–89% of messages fitting [ARITH, §4], a few tries almost always
  suffice. W1 (under 2%) would need on the order of 50–1,000 tries, and W4 never fits.
- Under strategy B, `D` leaves out the fees, so a fee change does not re-roll `Q`; the re-roll is
  another leaf in the window (#207's "about 0.6% for H10/W2 and 0.01% for H5/W2" that all four miss),
  or another committed field. Strategy B's advantage is then fee bumps without a new leaf, not the
  fit.
- The mapping from step count to gas (about 267 gas per chain hash plus a fixed part per set,
  `frame/README.md`) would have to be exact per verifier version. Not built.

**Nethermind's time bound.** Nethermind also bounds prefix simulation by time,
`TxPool.FrameTxSimulationTimeoutMs`, 250 ms by default. On two of three freshly started nodes (a
laptop, under Docker) the first LMS send was refused with "validation-prefix simulation timed out";
resending the same bytes was accepted, and every later send passed. They read it as a cold start. A
stateful wallet must treat this refusal like any other: resend the same bytes, never sign again.
PQAA's key store makes a retry for the same digest idempotent (`docs/protocol-spec.md` §3.3,
`rust/src/keystore.rs`, `window_sign`); nothing tells the wallet that the refusal was transient.

**Fee bumps.** Under distinct single-use nonce keys (#204's proposal) the versions of one operation
become independent transactions, and both can land unless they share a nonce key. Two options, from
the [EIP-8250 thread](https://ethereum-magicians.org/t/eip-8250-keyed-nonces-for-frame-transactions/28437):
wait for an expiry deadline before signing the next version (their Daisugi accounts), or bind a fixed
window of `K` leaves to one nonce key, so a fresh-leaf bump is an ordinary replacement. Their hegota
account does the second on the legacy nonce, as PQAA's strategy A does. On their Nethermind node three
versions of one send, each with a fresh leaf, replaced each other in the pool before the fourth was
included [their TEST]. That is a pool replacement test we have not run; #207 says so. Under strategy B
(§3) a fee bump needs no new leaf. A window of `K` leaves per nonce key is the binding §2 describes
per nonce; under EIP-8250 `D` would have to commit the key set (§2, item 4). Not built.

**Since then.** Posts #208–#211 (2026-12-14 to 2026-12-16) are about SLH-DSA-SHA2-128s, contract
versus native verification, and are not recorded here.
