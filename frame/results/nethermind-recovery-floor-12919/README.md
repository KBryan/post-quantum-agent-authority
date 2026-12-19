# Sponsored recovery at 48 gas per proof byte (EIPs #12919), on Nethermind

Recorded 2026-12-19 with `frame/nethermind_recovery_floor.py`. **24/24 as expected** [TEST]. Client, image and
rules: [`../nethermind-proof-floor-12919/README.md`](../nethermind-proof-floor-12919/README.md).

**The account is a test fixture** (`frame/yul/RecoveryFixture.yul`), not a port of `PqaaFrameAccountR`. It makes the
same five storage writes as R's `rotate` and emits an event of the same size, but omits R's checks. Its `rotate`
uses 62,942 gas; R's used 57,926 on EELS, where earlier reads had warmed the slots.

- Twelve included cases: gas = max(execution side, floor) + 293,760 state gas, the five slots hold the new values, and the
  expected party paid the whole fee.
- Twelve refused cases: a drained account paying for itself (6), and, with leanSPHINCS and with LMS W2, a sponsor
  proof by another key, a corrupt recovery proof and a missing sponsor proof (6).
- `charged_if_all_at_64` is [ARITH]: the same receipt with the floor at 64 for every byte.
- LMS limits: "exact" covers the signature found by raising the limit; one sample per row.
- Not run: the key thief's race, admission at 100,000, a later rotation, a contract sponsor, any other client.

The figures are in [`docs/proof-floor-12919-report.md`](../../../docs/proof-floor-12919-report.md).
