# Notes on EIP-8141 thread post #204 (one EIP-8250 nonce key per one-time key)

Status: design note, 2026-12-13. Nothing here is built or tested. Evidence classes as in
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

Recorded from the thread; not verified here.
- The `ethpandaops/nethermind:hegota-devnet-0` image defaults `TxPool.FrameTxMaxVerifyGas` to
  100,000, so both clients refuse LMS sends by default. That corrects #205, which said Nethermind
  defaults to 300k: our 300k came from a `bogota-devnet-3` build (`3491aba`, `frame/README.md`).
- At 300,000, the H10/W4 sends were accepted and included, at 291,378 gas.
- On fee bumps, two options: wait for an expiry before signing the next version, or bind a window of
  `K` leaves to one nonce key. Under strategy B (§3) a fee bump needs no new leaf. A window of `K`
  leaves per nonce key is the binding §2 describes per nonce; under EIP-8250 `D` would have to
  commit the key set (§2, item 4). Not built.

A follow-up to #205 with the strategy B results is drafted for the owner; not posted.
