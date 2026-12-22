# Findings

Environment unless stated: EELS `devnets/hegota/0` `f3ca78c8` (unmodified), replayed on geth `52f72c8`
(unmodified). Evidence classes as in [README.md](README.md).

## 1. Principal findings

| # | Finding | Evidence | Layer |
|---|---|---|---|
| F1 | An EOA moves to leanSPHINCS authorisation in **one atomic frame transaction** (set-delegate + wallet set-up), keeping its address, balances, NFTs, allowances, operator approvals, ENS name, recorded ERC-8001 consent and ERC-8107 trust. 1,100,118 gas self-paid; 1,112,662 sponsored with 0 ETH | [MEAS] | Protocol + wallet |
| F2 | After migration the ECDSA key can no longer originate anything (legacy transactions, default-code frames, EIP-7702 authorisations) | [MEAS], [MODEL] `ACL_ProtocolOnly` | Protocol |
| F3 | Whether *applications* stop accepting the key depends on **EIP-8151** (CFI, not scheduled). With it: permit, ecrecover and ERC-8107 ECDSA signatures are refused, including signatures made before migration. Without it: all three accept the retired key, for the owner or anyone who breaks it | [MEAS] with, [SIM] without, [MODEL] `ACL_No8151` | Protocol |
| F4 | **Residual authority** remains even with EIP-8151: contracts that accept secp256k1 claims via `HASCLAIM` keep accepting the retired key, as EIP-8141 states | [MEAS], [SPEC] | Application |
| F5 | On-chain permissions granted *by* the account (allowances, operator approvals) survive and stay usable by their holders; migration revokes nothing | [MEAS] | Application state |
| F6 | **Unsubmitted signatures do not survive**: a pre-migration permit, ERC-8001 acceptance or ERC-8107 attestation signed with ECDSA is refused after migration; after rotation, consent proved with the old PQ key is refused by the study's wallet | [MEAS] | Protocol (ECDSA) / wallet (PQ) |
| F7 | A zero-ETH account recovers through a sponsor-sent rotation that uses no account nonce; the sponsor cannot choose the key. Without a sponsor recovery never completes | [MEAS], [MODEL] `ACL_LiveNoSponsor` | Wallet + availability |
| F8 | **Consent a thief recorded survives recovery and is executable** (ERC-8001 has no retraction; only the proposer may cancel before expiry). An epoch-bound acceptance would prevent it but is not ERC-8001 | [MEAS], [MODEL] `ACL_ThiefConsent` | Application |
| F9 | Trust a thief issued survives recovery; the owner can revoke it; nothing revokes it automatically. Rotation and recovery are indistinguishable on-chain | [MEAS] | Application/user |
| F10 | ERC-8107 trust and gates follow the **name and its address record, not the controller**: a parent reassigning the name leaves the gate admitting the account; changing `addr`, expiry or revocation makes the gate reject. This is ERC-8107's stated design | [MEAS], [SPEC] | Application + ENS governance |
| F11 | ERC-8001 needs **no amendment** for post-quantum accounts: its reference routes accounts with code to ERC-1271, and a wallet answering with `HASCLAIM` works. Its Final reference excludes EIP-7702 EOAs whose delegate lacks ERC-1271 (fixed by errata ERCs#2258) | [MEAS] | Application |
| F12 | ERC-8107's mandatory ECDSA-first order is the only reason a retired key can attest when EIP-8151 is absent; restricting ECDSA to empty or `0xef0100` code would remove that dependency | [SIM], [SPEC] | Application standard |
| F13 | Confidential recovery is not possible with EIP-8209 as written; it is with two changes (proof frames in reveals; commitment over all frames) | [REPRO] | Protocol (draft) |
| F14 | Post-quantum cost is dominated by **proof bytes** (≈ 85% of a 389,664-gas transfer on devnet-0), not by verification (21,300) | [MEAS] | Economics |

**Update to F13 and H8, 2026-12-22.** EIP-8209 now has both changes (EIPs#13000); it is still an unscheduled Draft. See
[confidential-recovery.md](confidential-recovery.md) §4.

Formal model (bounded): every safety property of the brief holds under the study's design; each safeguard was
shown necessary by a configuration that removes it and reaches a violation; with the thief-consent finding, 11 violations, every one expected.

## 2. Hypotheses

| | Classification | Conditions and reasons |
|---|---|---|
| **H1** Address continuity | **Supported within tested conditions** | devnet-0 and geth; set-delegate writes code at `tx.sender` [MEAS, SPEC] |
| **H2** Asset continuity | **Supported within tested conditions** | ETH, ERC-20, ERC-721, ERC-1155, allowances, operators; fees paid by account or sponsor [MEAS]. Safe transfers into the account need wallet receiver hooks |
| **H3** Authority retirement | **Partially supported** | Retirement at protocol level is permanent and later updates work (rotation, recovery) [MEAS]. Application-level retirement needs EIP-8151 (CFI), and `HASCLAIM` claims remain [MEAS, SIM] |
| **H4** Recovery continuity | **Supported within tested conditions** (block validity) | Zero ETH throughout, sponsor-sent, no account nonce [MEAS]; public-mempool admission not tested; needs a willing sponsor [MODEL] |
| **H5** Identity continuity | **Supported within tested conditions** | ENS stand-in owner and `addr` unchanged through migration, rotation, recovery [MEAS]. Expiry, grace, wrapped and emancipated names not tested |
| **H6** Consent continuity | **Partially supported** | Recorded consent is handled consistently (always effective) [MEAS]; that includes a thief's, and there is no retraction [MEAS, MODEL]; unsubmitted consent dies at migration and (wallet-dependent) at rotation |
| **H7** Trust continuity | **Partially supported** | Records and validity conditions survive [MEAS]; their meaning tracks name and address, not controller, by design [MEAS, SPEC]; a thief's attestations persist until revoked |
| **H8** Confidential recovery | **Dependent on proposed protocol changes** | EIP-8209 needs two changes [REPRO]; encrypted submission not run |
| **H9** Cryptographic agility | **Partially supported** | Address-keyed applications need no change [MEAS]; applications that authenticate by ECDSA signature must move to ERC-1271 (with EIP-8151) or will keep accepting a retired key (without it) [MEAS, SIM] |
| **H10** Coordination interoperability | **Supported within tested conditions** | EOA, PQ, recovered PQ, ERC-1271 and EIP-7702 participants in one ERC-8001 intent with the errata; with the Final reference, EIP-7702 participants whose delegate lacks ERC-1271 are refused [MEAS] |

## 3. General versus standard-specific

**General (any application on Ethereum):** F1–F7, F13, F14; and the lesson behind F8–F10 — any application that
records consent or trust keyed by address inherits it across key changes, honest or not.

**Specific to ERC-8001:** no retraction (F8); Final reference and EIP-7702 (F11).
**Specific to ERC-8107:** ECDSA-first order (F12); name-keyed trust (F10), which is a documented design choice.

## 4. Answers to the research questions

1. **Can an Ethereum account migrate without moving its assets?** Yes. One frame transaction; no asset moves; the
   address is unchanged [MEAS].
2. **Can legacy account authority be permanently retired?** At protocol level yes: set-delegate is irreversible and
   the key can no longer originate transactions or authorisations. At application level only with EIP-8151, and even
   then secp256k1 claims via `HASCLAIM` remain usable.
3. **Does address continuity imply authority continuity?** No. The same address changes controller by design at
   migration, and an attacker who breaks ECDSA first could migrate the account to its own key [MODEL].
4. **Which application permissions survive migration?** On-chain state: allowances, operator approvals, recorded
   consent, recorded trust, ENS. Not surviving: unsubmitted ECDSA signatures (with EIP-8151).
5. **Can an account recover without holding ETH?** Yes, with a sponsor that sends the rotation [MEAS]; not without
   one [MODEL].
6. **Can recovery remain confidential until transaction ordering?** Not with current EIP-8209; yes until inclusion
   with two changes [REPRO], merged into the EIP on 2026-12-22. Ordering after inclusion was not tested.
7. **Can an agent preserve its ENS identity through migration?** Yes; ENS is untouched [MEAS]. ENS lifecycle events
   (expiry, re-registration) are independent of the key and were modelled, not tested on ENS.
8. **Does previously recorded coordination consent survive rotation?** Yes, in ERC-8001 it always does [MEAS].
9. **Should previously issued but unsubmitted consent remain valid?** The evidence supports: not after recovery from
   compromise (the study's wallet refuses old keys, which also closes the thief's path); after routine rotation it is
   a wallet policy choice. After migration, unsubmitted ECDSA consent is retired by EIP-8151, which the study
   considers the right default for post-quantum safety.
10. **Can trust attestations retain their intended meaning after recovery?** Their records and validity conditions do.
    Whether they still mean what the issuer intended is not observable: recovery looks like rotation, and attestations
    the thief issued remain until revoked.
11. **Can agents using different authorisation mechanisms coordinate?** Yes [MEAS], with the errata for EIP-7702 EOAs.
12. **Can ERC-8001 support post-quantum accounts without amendment?** Yes, via ERC-1271. Retraction would be an
    additive module, not an amendment.
13. **Can ERC-8107 support post-quantum accounts without amendment?** Yes for issuing and validating trust via ERC-1271
    [MEAS]. One small change is advisable while it is in Review: no ECDSA attempt for `0xef0101` controllers (G8).
14. **Which properties require application-level policy?** Execution-time trust evaluation; registration and controller
    continuity checks; consent freshness and retraction; reaction to recovery; which signature path to use.
15. **What is the measured economic cost of the complete lifecycle?** On devnet-0: migration ≈ 1.10 M gas once;
    each PQ transfer ≈ 390 k (×8 a default-code frame transfer); each rotation or recovery ≈ 400 k; PQ consent and
    trust operations +100 k to +350 k over ECDSA. Proof bytes dominate.
16. **Which findings generalise beyond autonomous agents?** All protocol and asset findings (F1–F7, F13, F14), and the
    rule that address-keyed records survive any key change, including a thief's.
17. **Which protocol changes, if any, are justified by the evidence?** Scheduling EIP-8151 with EIP-8141's set-delegate
    (G2); the two EIP-8209 changes if confidential recovery is wanted (G4, merged 2026-12-22); a status clarification for EIP-7851 (G1).
    No change is justified for `HASCLAIM` or ERC-1271.
18. **What remains unresolved before production deployment?** Measurement at the current EIP-8141 revision; a third
    client; public-mempool admission of sponsored migration; ENS lifecycle on real ENS; recovery-key replacement and
    guardianship; a vouching wallet; audit of leanSPHINCS and of the wallet.
