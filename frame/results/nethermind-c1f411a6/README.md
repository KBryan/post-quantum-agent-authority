# The claim and recovery harnesses on Nethermind, under EIP-8141 `c1f411a6`

Recorded 2026-12-20. **131/131 as expected** [TEST].

| Harness | Directory | Result |
|---|---|---|
| `nethermind_claim_z.py` (LMS claim accounts, pool replacement) | `claim-z/` | 40/40 |
| `nethermind_proof_floor.py` (leanSPHINCS and LMS transfers) | `proof-floor/` | 37/37 |
| `nethermind_recovery_floor.py` (sponsored recovery) | `recovery-floor/` | 24/24 |
| `sponsor_sender.py` (recovery sent by the sponsor) | `sponsor-sender/` | 30/30 |

- **Client:** NethermindEth/nethermind PR #17101 @ `cd4c64c9fb`, **open, not merged**, on master `de2a85f23e`. Image
  `sha256:e40cf1c6a46d84f7b8faddbd74eab4c1ddd524fd2cdf2ab666e07f1a4087b01e`. Its pool allows 300,000 validation gas; the
  EIP allows 100,000.
- **Transaction hashes:** every included transaction has the hash `frame/txid.py` (RLP-M2) gives it.
- **Gas:** all 8 claim controls equal EELS (`../eels-claim-z-c1f411a6/`). Against the runs of 2026-12-19, every outcome is
  the same and so is the gas, except for ten LMS rows with an "exact" limit. Their limit depends on the signed message,
  which changed with the hash: the cost rules did not.

**What the new rules change in the pool:**
- **A second valid proof of a pending transaction is dropped** as "already known" (R1). It has the same transaction hash.
  Before, it was refused as an underpriced replacement. Signing the same transaction on another leaf gains nothing.
- **A bad proof does not block the good one.** A corrupt variant, sent first, is refused; the valid variant with the same
  transaction hash is then included (R4).
- **Elided forms are refused:** `ELIDED_FLAG` on a complete frame, and a stripped proof.

**Control:** the same claim cases signed under the older rules (`PQAA_RULES=d2bd6d42`) and sent to this client: all 8
that should be included are refused, "PROOF frame claim does not hold". That output is not kept.

**Not covered:** announcements between peers by payload hash, as this is one node. The accounts are test fixtures, not
`PqaaFrameAccountR` or `PqaaLeanAccount`.

Reproduce: build the image from the PR head (`docker build --build-arg COMMIT_HASH=cd4c64c9 -t pqaa-nethermind:pr17101-cd4c64c .`),
then follow each script's header.
