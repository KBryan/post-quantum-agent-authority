# PQ-EL Breakout #1 (2026-12-08): notes on our MAX_VERIFY_GAS comment

Comment: https://github.com/ethereum/EIPs/pull/12644#issuecomment-7517767000
(corrected 13:18 UTC: LMS is SHA-256 with N = M = 32, not SHA-256/192)

## The one-line version
LMS verified in EVM code needs 87k–176k per VERIFY frame. At 100k, only W2 fits reliably.
Because of the EIP-7976 calldata floor, W4 is the cheapest per transaction (184k–236k against
315k for W2), and W4 needs the 300k cap.

## Likely questions

**Why not use W2 and stay under 100k?**
W2 fits, but the floor (64 gas per signature byte) sets its price: H10/W2 costs 315k per transaction.
H10/W4 has a smaller signature (2,512 B against 4,624 B) and costs 184k–236k, so execution
binds. That is 25–42% cheaper, and it puts less data in blocks. At 100k the cheapest option is excluded.

*If someone checks the 315k:* it's measured on EELS, not estimated. In all four floor-bound rows
(H5/H10 × W1/W2), the total is exactly 64 × signature bytes + 19,050. A naive
"64 × bytes + 21,000" gives about 317k for H10/W2, so expect that challenge. We haven't broken
down the 19,050; the receipts are the source (`frame/results/eels-frames.csv`). The W4 floor,
2,512 × 64 + 19,050 ≈ 180k, sits below its measured 184k–236k, so "execution binds" holds.

**Do these numbers hold at 7188434f (proof frames)?**
We don't know. The accounts use SIGDATACOPY, which is gone at 7188434f, and we haven't rebuilt
them. Leave it at that.

*Since the call:* measured on EELS at d44d2fd4 (2026-12-09) and with the 4ac9c0fd floor
(2026-12-10). Nothing fits 100k at the p99.99 declared limit. H10/W4 costs about 265k per
transaction and H10/W2 about 322k–324k, so W4 is still the cheapest (`frame/README.md`).

**Why a stateful scheme when leanSPHINCS is native (13,200 gas)?**
We don't claim LMS is better for an account that can use leanSPHINCS. Statelessness decides
it. On size, an H10/W4 LMS signature is about 2.5 KB, against 7,740 B for leanSPHINCS. By our
arithmetic (not measured), the floor puts a leanSPHINCS transaction at about 0.51 Mgas:
7,740 × 64 + 19,050 ≈ 514k. That uses the same 19,050 offset as our measured rows, and assumes
it carries over to a proof-frame transaction at 7188434f, which we haven't checked. At
4ac9c0fd (2026-12-10) the floor is 12,000 + 64 × the RLP bytes of all frames. A proof frame,
a VERIFY frame and one SENDER frame come to about 7,890–7,950 bytes, so roughly 517k–521k
(still about 0.52 Mgas, and still arithmetic, not measured). LMS remains relevant where the signer is already stateful or
size-constrained, and as one more data point for the cap.

*Since the call (2026-12-13):* `2a8d5a46` (EIPs PR #12912, 2026-12-11) changes leanSPHINCS to a
21,200-gas verifier with a 5,682-byte proof (36-byte public key, 5,646-byte signature) and a
`keccak256(pk)` claim key. Measured on EELS PR #4175 (open) with the 4ac9c0fd floor, a
leanSPHINCS transaction now costs 385,056 gas (ETH transfer) or 389,536 (68-byte call), set by
the floor [TEST] (`frame/results/eels-leansphincs-4175/`). The H10/W4 signature is now a little
under half the leanSPHINCS signature's size, and H10/W4's 265k is about 1.45× cheaper, not 2×.

**Could the verifier be optimised to fit 100k?**
- The cost is about 267 gas per chain hash. The floor is about 184 (warm STATICCALL plus
  SHA-256 of 55 bytes), so little headroom is left.
- Grinding the randomiser `C` (best of 256) brings W1 under 100k (93k–97k), but W4 only to
  122k–138k, which is still over. Grinding is not allowed by our spec §3.3: the owner decided
  on 2026-12-05 that `C` stays seed-derived.
- SHA-256/192 (RFC 9858 / SP 800-208 N24/M24), measured since with test-only code
  (`frame/results/eels-proof-n24-4ac9c0fd/`): verification is about 20% cheaper, and N24/W2's
  p99.99 validation prefix is 86k–88k, **under 100k**. Its worst case (116k–118k) is not, so a
  signature above p99.99 costs a leaf. It lowers the security margin (≈2^96 with Grover, and 96
  bits against a colliding signer), and we rejected it for that reason. It is
  `docs/pq-scheme-evaluation.md` §6.1, and the owner has not decided yet.
- A Keccak LMS would be about 4× cheaper, but it is non-standard and we don't recommend it.

**Why do W1's numbers straddle 100k ("sometimes")?**
The number of chain hashes depends on the message digest. H5/W1 ranges from 96,862 to 101,119,
and H10/W1 from 97,328 to 105,842, from 7–8 signatures per row. A wallet can't predict a fit
without trying, which is why W1 at 100k is fragile.

**Why 4,624 B and not RFC 8554's 4,620 B?**
The signatures are in HSS form with L = 1: a 4-byte `Nspk = 0` header before the LMS signature
(`frame/lms.py:8`). That's what the PQAA verifiers accept. Every size in the table includes it.

**What's the worst case?**
We only have observed values (7–8 signatures per row). We have not computed or measured a
theoretical worst case. Say exactly that.

**Does H matter?**
Barely: H10 costs about 2.3k more than H5, the same at every W. That's measured, not
estimated. In `frame/results/eels-frames.csv`, after taking out the chain-hash count
difference at 267 gas per hash, the H10 − H5 gap is +2,321 (W1), +2,316 (W2) and +2,314 (W4).
That matches the fit's fixed parts (37.2k → 39.5k at W2, 23.6k → 25.9k at W4). The raw gaps in
the means (W1 2.5k, W2 1.6k, W4 0.9k) differ only because the H5 and H10 samples (7–8
signatures each) had different chain-hash counts. Say: "about 2.3k for five more Merkle
levels; the rest is chain-hash variance across samples."
It works out to about 460 gas per level, more than one SHA-256 call (196 at the floor). We
haven't broken down the rest (loop bookkeeping, the longer signature); don't explain it.

**Does W8 fit at 300k? Should the cap go higher?**
No. H5/W8 exceeded our 290k frame limit on EELS and was rejected. Nethermind's pool refused it even with
the frame limit raised to 1.6M (`validation prefix exceeds the node verification budget`, with
Nethermind at 300k). We are not asking for a cap above 300k.

*Where 290k comes from:* it's the execution limit we set on our `VERIFY` frames, just below the
300k cap (`frame/eels_run.py:51`). It's our choice, not a protocol reserve.

**What's in the numbers?**
They come from a minimal validation account written for measurement, not a wallet. They
include its overhead: two cold SLOADs, SIGDATACOPY, the TXPARAM, FRAMEPARAM and SIGPARAM
checks, and APPROVE. The sender check adds 23 gas. The setup was EELS `52ca492` and one
client, Nethermind `master-71667a0` (Eip8141Prototype set, not FramesDevnet1, no nonce keys).
On Nethermind, 14 included transactions were re-executed in EELS with byte-identical results,
and blocks went in through the Engine API.

**Client timing or FOCIL impact?**
We have no data on either. Point to AnkushinDaniil's measurement (3.1–5.3 ms median reject on
all 7 ELs) and to nerolation's view that FOCIL isn't the limiting factor.

**Was anything deployed?**
The frame accounts ran only on local EELS and Nethermind, not on a public network. (Our separate
ERC-1271 account is on Sepolia, but it is unrelated to 8141.)

## Statefulness, if it comes up
- The protocol consumes each nonce once. The account's range check admits only leaves in
  `[K·nonce, K·nonce + K)` with K = 4, so a leaf is confined to one nonce.
- Nothing on chain can stop a one-time key signing twice. Under RFC 8554 §5.4.1, two
  signatures on one key can allow a forgery. That protection lives entirely in the signer
  (Rust key store).
- Details: docs/feedback-brief.md §4 and docs/stateful-signer-security.md.

## Don't claim
- Anything about proof-frame gas at 7188434f.
- A theoretical worst case.
- More than one client besides EELS.
- That the accounts are audited or deployable (they are neither).
