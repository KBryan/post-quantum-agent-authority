# Phase 9: confidential recovery

**Question.** Can a recovery stay hidden until its place in the chain is fixed, so that a thief holding the
operational key gets no warning?

The study distinguishes four things that are often merged: *commitment-based confidentiality* (contents hidden,
commitment public), *encrypted submission* (contents hidden from the public pool, known to a decryptor),
*inclusion* (the transaction is in a block) and *final ordering* (the block cannot be reorganised away). No
environment used here implements fork choice, so no claim is made about finality.

## 1. Models

| | A. Public recovery | B. Sponsored recovery | C. EIP-8209 as written (`cae82202`) | D. EIP-8209 with the repository's two changes | E. Encrypted submission |
|---|---|---|---|---|---|
| Visible before ordering | Everything: account, new key, recovery proof | Same as A; also the sponsor | Commit: payer, that something is committed | Commit as in C | Ciphertext, sender of the envelope |
| Visible after ordering | Everything | Everything | Everything (reveal) | Everything (reveal) | Everything |
| Confidentiality assumption | None | None | Commitment hiding (hash preimage); new key unguessable | Same as C | Encryption secure; decryptors release only after ordering |
| Additional trust | None | Sponsor will send | Payer posts a 1,000,000-gas reservation | Same as C | A decryption committee or builder; threshold honesty |
| Availability | Public pool (self relay) | Public pool (self relay shape) [SPEC] | Reveal must land in the next block or the reservation is lost [REPRO] | Same | Depends on the release mechanism |
| Latency | 1 block | 1 block | 2 blocks | 2 blocks | ≥ 1 block plus release |
| Gas overhead | — | 0 for the account | **Does not work**: a REVEAL cannot carry the PROOF frame `rotate` needs; without it `rotate` reverts and the commitment is spent [REPRO] | +4% (322,656 vs 309,688) [REPRO, c1f411a6 rules] | Not measured |
| Compatible with EIP-8141 | Yes | Yes | No, for claim-checked calls | Needs two changes to EIP-8209 | Yes, as an off-protocol layer |
| Compatible with application authorisation | Yes | Yes | — | `rotate` accepts any caller, so yes; account transfers are not hidden (caller is `ENTRY_POINT`) | Yes |
| Required protocol changes | None | None | — | Allow PROOF frames in REVEAL; commitment covers all frames with proofs elided | None at L1; needs an encrypted-mempool system |
| Evidence | [MEAS] | [MEAS] | [REPRO] 22/22 scenarios identical | [REPRO] | [SPEC] analysis only, not run |

## 2. Why hiding matters for recovery

Without it, the thief sees the rotation in the pool and can empty the account ahead of it. The earlier study's
control shows the thief's transfer and the public rotation in one block [REPRO]. Hiding helps when assets cannot
all be moved at once (locks, vesting, stakes) or when the thief is waiting; it does not help an account already
drained.

## 3. Model E was not run

The brief asks for "encrypted transaction submission using an established library and a simulated release
mechanism". This was not built. A simulation without a real ordering mechanism would show only that encryption
hides contents, which is not in doubt; what matters is who can decrypt before ordering, and that cannot be
simulated honestly without a concrete release protocol. Recorded as **not run**.

## 4. Classification of H8

**Dependent on proposed protocol changes.** Confidentiality until inclusion is achievable with EIP-8209 only if
(1) a REVEAL may carry PROOF frames and (2) the commitment covers every frame of the reveal with proofs elided.
Both changes were posted for discussion by the repository's author earlier (Magicians 28105/11); EIP-8209 is
not scheduled for Hegotá. Ordering guarantees beyond inclusion were not tested.

**Update, 2026-12-22.** [ethereum/EIPs#13000](https://github.com/ethereum/EIPs/pull/13000) merged both changes (`643ad71e`), so model D is
now EIP-8209's text and model C is its earlier text (`cae82202`). The classification stands: EIP-8209 is still a
Draft, is not scheduled, and has no client implementation that we know of.
