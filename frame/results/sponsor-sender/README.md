# Sponsored recovery with the sponsor as the sender

Recorded 2026-12-19 with `frame/sponsor_sender.py`. **30/30 as expected on each client** [TEST].

**Question.** EIPs #12991 (draft) and go-ethereum #36447 admit to the public mempool only a sender that pays for
itself. Can an account with no ETH still be recovered through it?

**Answer: yes, if the account lets another sender call its key change.** The sponsor is the sender and pays. The
recovery key's proof is an extra proof frame, and the account tests it with `HASCLAIM` while it runs.

| Recovery, leanSPHINCS | geth's pool, 100,000 limit | Valid in a block | Declared validation gas | Charged, Nethermind |
|---|---|---|---|---|
| Sponsor is the sender | **admitted** | yes | 27,400 | 599,416 |
| Account is the sender, sponsor pays (what we tested before) | **refused** | yes | 28,900 | 601,400 |

With secp256k1 the result is the same: 9,200 validation gas and 381,393 charged.

**Two ways to authorise, both tested:**
- `rotateByTx`: the recovery key signs the sponsor's whole transaction.
- `rotateByDigest`: it signs the new key, the account, the chain and a counter. Any sponsor can then submit it, also
  through another contract.

**Refused or without effect, as intended:**
- a replay, by the same transaction or by another sponsor;
- a new key changed after signing;
- a signature for another account, or a digest signature used by `rotateByTx`;
- a valid proof by another key, a corrupt proof, or none;
- `rotateByTx` called by another contract inside a correctly signed transaction.

**The tests detect missing checks.** On geth, three weakened accounts each failed exactly the cases aimed at them:
without the claim test, the counter, or the signed-frame check. These runs were not kept.

**What changes for the owner**
- The account's own nonce is not used, so a thief who spends nonces does not invalidate the recovery. In the earlier
  shape a moved nonce does [TEST].
- A failed key change is still included, and the sponsor pays for it. In the earlier shape an invalid claim makes the
  transaction invalid.

**Limits**
- The account is a **test fixture**, not a port of `PqaaFrameAccountR`. R's `rotate` accepts only calls from itself, so
  R as written cannot use this path.
- No opcode reads the account's own nonce, so the recovery key has to sign `n0`, the new LMS tree's first nonce. It must
  be the finalized nonce: see [`docs/rotation-start-nonce.md`](../../../docs/rotation-start-nonce.md). These runs first
  signed the nonce + 1, which would lock a real account, and were repeated with the nonce itself. Outcomes did not change.
- LMS is not covered: it needs a contract verifier, which #12991 keeps out of the public pool.
- geth: the pool and the state transition were called from a Go test, not through a running node or between peers.
- Nethermind does not apply #12991, and its pool limit is 300,000. It refused the repeated transaction as already
  known; geth refused it for its nonce.
- The two clients use different claim formats and signature hashes, hence two builds of the fixture. Their gas is not
  comparable.
- Not run: the thief's race itself, and a contract as sponsor.

**Clients:** the Nethermind build of [`../nethermind-proof-floor-12919/README.md`](../nethermind-proof-floor-12919/README.md);
go-ethereum #36447 @ `52f72c8db8fb`, with Go 1.27.5.

Reproduce: the commands are in the headers of `frame/sponsor_sender.py` and `frame/geth/pqaa_sponsor_sender_test.go`.

## leanSPHINCS at lean-sphincs 27c690a (#12845 @ 1d62dd5e): a plan and an EELS run of the fixture

Added 2026-12-21. EIP-8141 master `9d3f9505` moves leanSPHINCS to a 40-byte key and claim msg (6,772-byte signature).
`RecoveryFixtureS` puts a 32-byte message in a claim's last 32 bytes, so `rotateByDigest` could not work with a 40-byte
msg. `yul/RecoveryFixtureSWide.yul` puts it in the msg's first 32 bytes and leaves the rest zero, as the 27c690a signer
pads it, and reads the msg length from the claim, so its secp256k1 claims keep a 32-byte msg. It differs from
`RecoveryFixtureS` only in `msg_at`; `RecoveryFixtureS.hex` and `RecoveryFixtureSGeth.hex` are unchanged.

- **`1d62dd5e/plan.json`**: `PQAA_RULES=1d62dd5e sponsor_sender.py prepare-nethermind`, the same 26 cases and 30
  transactions, signed with the 27c690a test keys. No client implements these rules, so it has not run.
- **`1d62dd5e/reference.json`**: `check-reference`, **28/28 as expected** [TEST]. Each transaction (the two repeats
  excepted) against #12845's own decoder, hashes and proof checks (`treehash_builder.verify_tx`): the reference's
  transaction hash, and every recovery proof verifies, with two exceptions where the protocol is to refuse the transaction:
  the corrupt proof and `rotateByTx` with the key changed after signing. The account-is-sender cases pay through a
  sponsor's `VERIFY` frame, which EIP-8141 allows. The check first required every `VERIFY` frame to target the sender and
  reported them; since its approval rule follows the EIP (2026-12-21), it reports nothing else.
- **`wide-eels/`**: `sponsor_sender_wide_eels.py`, **30/30 as expected** on EELS (c1f411a6 rules) [TEST]. The fixture
  itself, with 40-byte leanSPHINCS-shaped keys and msgs at a contract verifier that holds every claim, and secp256k1
  recovery keys with real signatures. The two cases that only a signature check refuses are left out for the 40-byte
  keys. A control on `RecoveryFixtureS` with 40-byte msgs still rotates by transaction but not by digest.

Not covered: a leanSPHINCS signature checked while the fixture runs (no client), and geth, which has no 1d62dd5e rules.
