# PR #58 runs (rows of tla/results/SUMMARY.md)

All [MC]: bounded model checking, not proofs.

|---|---|---|---|---|---|
| G1_Bug_BurnNotSticky | P1 AP2 AP2Gen | holds | 8664549 | 148s |  |
| G1_Bug_BurnNotSticky_C3 | P1 AP2 AP2Gen | VIOLATED: AP2 | 22588277 | 333s | 31 |
| G1_Bug_BurnNotSticky_R3 | P1 AP2 AP2Gen | holds | 13895094 | 208s |  |
| G1_Bug_FreeConflict | P1 AP2 AP2Gen | VIOLATED: AP2 | 6443368 | 108s | 30 |
| G1_Bug_PickDigest | TypeOKM P1 CrashWaste AP1 AP1BindB AP2 | VIOLATED: AP1BindB | 1637193 | 46s | 22 |
| G1_Burn | TypeOKM P1 CrashWaste AP1 AP1BindB AP2 MonoNext AP2Gen BurnFinal | holds | 8645373 | 172s |  |
| G1_Burn_C3 | TypeOKM P1 CrashWaste AP1 AP1BindB AP2 MonoNext AP2Gen BurnFinal | holds | 37055465 | 746s |  |
| G1_Burn_R3 | TypeOKM P1 CrashWaste AP1 AP1BindB AP2 MonoNext AP2Gen BurnFinal | holds | 13806438 | 254s |  |
| G1_Can_Repaired | Can_RepairedEquivocation | VIOLATED: Can_RepairedEquivocation | 2146214 | 51s | 23 |
| G1_Can_SignedAbove | Can_SignedAboveBurnt | VIOLATED: Can_SignedAboveBurnt | 5950329 | 100s | 29 |
| RB_Bug_RebindAfterUse | TypeOK OneTimeUse | VIOLATED: OneTimeUse | 42 | 1s | 9 |
| RB_Canonical_RecLeaves | OneRecoveryLeaf | VIOLATED: OneRecoveryLeaf | 15 | 0s | 4 |
| RB_Keygen | TypeOK OneTimeUse Usable | VIOLATED: Usable | 112 | 1s | 10 |
| RB_Keygen_CorrectAfterUse | TypeOK OneTimeUse Usable | VIOLATED: Usable | 319 | 0s | 11 |
| RB_Keygen_Planned | TypeOK OneTimeUse Usable | holds | 18 | 0s |  |
| RB_Late_Canonical | TypeOK OneTimeUse Usable | holds | 194 | 0s |  |
| RB_Late_Canonical_L | TypeOK OneTimeUse Usable | holds | 1889 | 0s |  |
| RB_Late_NonceFree | TypeOK OneTimeUse OneRecoveryLeaf Usable | holds | 76 | 0s |  |
| RB_Late_NonceFree_L | TypeOK OneTimeUse OneRecoveryLeaf Usable | holds | 534 | 0s |  |
