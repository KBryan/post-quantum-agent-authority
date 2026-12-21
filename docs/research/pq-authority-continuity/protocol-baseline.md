# Phase 0: protocol baseline

Research date: **2026-12-20**. Specification texts were read at `ethereum/EIPs` master `c1f411a6`
(2026-12-19) and `ethereum/ERCs` master `5b768841` (2026-12-20). Copies are not committed; the
revisions below are enough to fetch them. Statuses are as of those commits, not as remembered.

Machine-readable form: [matrices/protocol-dependency.csv](matrices/protocol-dependency.csv).

## 1. Dependency matrix

| Standard | Revision (last change) | Status | Hegotá (EIP-8081 `c4f09a4f`) | Research relevance | Required functionality | Implementation used | Experimental limitation |
|---|---|---|---|---|---|---|---|
| EIP-8141 Frame transactions | `c1f411a6` | Draft | SFI | Carries migration, PQ transactions, sponsorship, claims | PROOF/VERIFY/SENDER frames, `HASCLAIM`, `APPROVE`, set-delegate, leanSPHINCS verifier | EELS `devnets/hegota/0` `f3ca78c8` (older revision); geth lightclient fork `52f72c8` | devnet-0 predates c1f411a6 (§3) |
| EIP-7851 Code-controlled EOA delegation | `d108f5a9` | Draft | **Declined** (yet `requires` of 8141) | Defines `0xef0101` and its meaning | ECDSA-disabled indicator, `SETSELFDELEGATE` | EELS devnet-0, geth #36361 | Its semantics reach Hegotá only through 8141's set-delegate |
| EIP-8151 Account-code-restricted ecRecover | `bc465314` | Draft | **CFI** | Decides whether `ecrecover` still accepts a retired key | Code-class test, transient-storage vouch | EELS devnet-0 (with vouch), geth #36376 | Not scheduled; both outcomes tested ([SIM] for "without") |
| EIP-8209 Commit-reveal frames | `cae82202` (2026-10-20) | Draft | Not listed | Confidential recovery (H8) | COMMIT/REVEAL frames | None (repository prototype on patched EELS) | No client implementation |
| EIP-7702 Set EOA code | Final | Final | (Prague) | `0xef0100` delegation keeps ECDSA live | Authorisations, delegation indicator | EELS, geth | — |
| EIP-712 | Final | Final | — | Typed data of permit, 8001, 8107 | Domain separator, struct hash | Contracts here | — |
| ERC-1271 | `8dd085d1` | Final | — | Contract signature check; PQ wallet's consent path | `isValidSignature` | PQ wallet in Op DSL; OwnerWallet | — |
| ERC-2098 | Final | Final | — | Compact signatures (8001 requires 64/65-byte support) | 64-byte `r‖vs` | Not exercised | [SPEC] only: same precompile, same EIP-8151 outcome |
| ERC-5267 | `8dd085d1` | Final | — | Domain retrieval | `eip712Domain()` | Applications' domains unchanged | [SPEC] only |
| ERC-4337 | `c8d8c210` | Final | — | Alternative path; not used | — | — | Out of scope |
| ERC-137 ENS | `8dd085d1` | Final | — | Identity of 8107 | `owner`, `addr` | Stand-in registry and resolver | No registrar, expiry, NameWrapper |
| ERC-8001 Agent coordination | `110d5c24` (2025-12-16) | **Final** | — | Consent continuity (H6, H10) | propose/accept/execute/cancel | Vendored reference (byte-identical to ERCs `5b768841`); errata of ERCs#2258 (open, head `b4f55bd4`) | — |
| ERC-8107 ENS trust registry | `831b1c15` (2026-10-23) | Review | — | Trust continuity (H7) | `setTrust`, `validateParticipantAddress`, identity gates | Vendored reference (byte-identical) | Stand-in ENS |
| EIP-8037 State gas | (via 8141 `requires`) | — | (Glamsterdam) | Every new slot is charged state gas | 2-D gas | EELS devnet-0 | Pricing of devnet-0, not mainnet |
| EIP-7976 Calldata floor | `5ef38012` | Last Call | — | Proof bytes priced as calldata | Floor cost | EELS devnet-0 | — |
| EIP-8038 State-access gas | `b0c9c52b` | Last Call | — | Cold/warm costs in 7851, 8151 | — | EELS devnet-0 | — |

## 2. The ten questions of the brief

1. **Is EIP-7851 incorporated into EIP-8141?** Yes, in substance [SPEC]. EIP-8141's set-delegate operation
   (`SET_DELEGATE_SELECTOR || delegate`, run by the default code) "gives `tx.sender` an ECDSA-disabled
   delegation, as defined in EIP-7851" and writes `0xef0101 || delegate`. It needs a secp256k1 claim of the
   sender over the signature hash. EIP-8081 lists EIP-7851 itself as *Declined*, but EIP-8141 (SFI) requires
   it, so the indicator's meaning enters Hegotá through EIP-8141. That is a status inconsistency worth stating
   (gap G1).
2. **EIP-7702 delegation versus retirement.** `0xef0100` delegates code and keeps the ECDSA key fully in force
   (it can still send any transaction and sign new authorisations). `0xef0101` stops the key from originating
   transactions and authorisations. Neither erases the key [SPEC, MEAS].
3. **EIP-8151.** `ecrecover` returns the signer only if its code is empty or exactly `0xef0100 || addr`;
   otherwise only if the account vouches for that exact input in a transient storage slot. Base cost 2,800 gas,
   plus 3,100 cold or 200 warm for the code read [SPEC]. CFI, not SFI.
4. **PROOF frames and `HASCLAIM`.** A PROOF frame verifies `(verifier, key, msg)` once; `HASCLAIM` lets any
   frame test it. `HASCLAIM` does not look at account code: "A contract that tests a secp256k1 claim for the
   account, such as a canonical paymaster instance it owns, keeps accepting the key" [SPEC]. Confirmed here
   [MEAS].
5. **leanSPHINCS.** Verifier `0x81a3`; at c1f411a6 a 36-byte public key and 5,646-byte signature, 21,200 gas,
   message padded with four zero bytes. devnet-0 instead uses claim key `keccak(pk)` and proof `pk ‖ sig`
   (5,682 bytes). Signatures are stateless; no state management is needed. *Since 2026-12-21* master
   (`9d3f9505`, #12932) uses a 40-byte public key and message, a 6,772-byte signature and 23,500 gas; this
   study was not re-run at that revision.
6. **Sponsorship.** A payer approves with `APPROVE_PAYMENT`; the sender approves execution separately. The
   payer needs ETH; the sender needs none [SPEC, MEAS].
7. **Public mempool.** Four recognised validation prefixes: self relay (with or without deploy) and canonical
   paymaster (with or without deploy). A non-canonical paymaster is limited to one pending transaction. Other
   transactions may use private pools [SPEC]. The lightclient geth fork at `52f72c8` restricts public frame
   transactions to self-payment (commit title) [SPEC: commit message, not tested here].
8. **EIP-8209.** A REVEAL transaction "cannot mix REVEAL frames with any other frame modes", so it cannot carry
   the PROOF frame a claim-checked rotation needs [SPEC, REPRO] (see [confidential-recovery.md](confidential-recovery.md)).
9. **ERC-8001 signature validation.** Normative: propose and accept MUST revert if the signature "does not
   validate ... under the ERC-8001 EIP-712 domain"; the standard is "compatible with EOA and contract wallets
   via ECDSA and ERC-1271" but does not fix the order of the two checks. The reference checks ECDSA only when
   the signer has no code, and ERC-1271 otherwise. Execution re-checks only status, expiries and the payload.
   There is no retraction of an acceptance [SPEC].
10. **ERC-8107.** "Implementations MUST attempt ECDSA recovery before ERC-1271". "The ENS name, not the key
    behind it, is the identity": a new controller inherits attestations naming the name as trustee. The
    registration-boundary check is a coordinator SHOULD; it concerns registration, not control [SPEC].

## 3. Implementations and their revisions

| Component | Revision | Kind | What it implements |
|---|---|---|---|
| EELS `ethereum/execution-specs` branch `devnets/hegota/0` | `f3ca78c8393dc172aa26a4bce905dd209c48f240` | Unmodified upstream | 8141 (older revision: fixed 64-byte claims `key32 ‖ msg32`, Keccak signature hash, `TXPARAM(0x08)`), set-delegate, 7851 `SETSELFDELEGATE`, 8151 with vouch, leanSPHINCS verifier |
| geth, `lightclient/go-ethereum` | `52f72c8db8fba23c9884974cbbed26e05f43e2c7` (2026-12-19) | Upstream development fork, unmodified | Frame transactions, 7851, 8151, frame pool |
| Repository's patched EELS (c1f411a6 rules) | scratch, see `frame/README.md` | Locally modified | 8141 at c1f411a6, **without** set-delegate, 7851 and 8151; not used for this study's migration |
| Nethermind | images `master-71667a0` (2026-12-04) and repository builds | — | Not run (see [cross-client-results.md](cross-client-results.md)) |

Upstream work in progress, as seen on 2026-12-20: EELS PRs #4161 and #4149 merged into `eips/bogota/eip-7851`,
#4172 into `devnets/hegota/0`, #4148 into `eips/bogota/eip-8151`; #4164, #4154, #4203 (a VOUCH precompile)
and #4209 open. geth #36361 (7851) and #36376 (8151) merged, #36436 open, tracker #36378. Nethermind #17088
and #17036 merged, #17072 (EIP-8565 VOUCH) and #17025 open. None of these was changed or relied on beyond the
two revisions in the table.

## 4. Test vectors

No upstream test vectors cover migration with application state. The upstream EELS
`tests/bogota/eip7851_code_controlled_delegation/test_migration.py` was filled as a smoke test: 82 passed,
33 skipped as not convertible to frames [MEAS]. This study's 23 fixtures are new (§ reproduction).

## 5. Open design discussions that bear on the results

- Whether EIP-8151 is scheduled (CFI) decides the legacy-signature result of H3 and H9.
- Public mempool rules for sponsors and contract verifiers (EIPs#12991, draft).
- Vouching interface (EIP-8565 drafts, EELS #4203): how a wallet would let chosen ECDSA inputs through.
- ERC-8001 errata (ERCs#2258, open): domain name and ECDSA for `0xef0100` accounts.
