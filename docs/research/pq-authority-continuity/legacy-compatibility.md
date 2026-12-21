# Phase 4: legacy application compatibility

Stages: **A** before migration, **B** after migration, **C** after operational key rotation, **D** after
recovery. Environment as in [account-migration.md](account-migration.md). The no-EIP-8151 column comes from the
Foundry counterfactual (`contracts/test/continuity/No8151Counterfactual.t.sol`, 9/9 pass) [SIM].

Machine-readable: [matrices/account-compatibility.csv](matrices/account-compatibility.csv).

## 1. Matrix

| Behaviour | Category | A | B | C | D | B without EIP-8151 [SIM] | Class (B) |
|---|---|---|---|---|---|---|---|
| Legacy transaction (type 2) from `A` | Protocol transaction authority | ✓ | ✗ `SENDER_NOT_EOA` | ✗ [SPEC] | ✗ [SPEC] | ✗ (EIP-7851 alone) | Intentionally retired |
| Default-code frame transaction (secp256k1 claim) | Protocol transaction authority | ✓ | ✗ invalid | ✗ [SPEC] | ✗ [SPEC] | ✗ | Intentionally retired |
| EIP-7702 authorisation signed by `A` | Protocol transaction authority | ✓ | skipped, code and nonce unchanged | — | — | skipped | Intentionally retired |
| secp256k1 claim of `A` accepted by a contract via `HASCLAIM` | Application acceptance | ✓ | **✓** | ✓ [SPEC] | ✓ [SPEC] | ✓ | **Application-policy dependent** (residual authority) |
| ERC-2612 `permit` signed before migration, submitted after | Application acceptance | — | ✗ | ✗ [SPEC] | ✗ [SPEC] | **✓** funds move | Intentionally retired (needs EIP-8151) |
| `permit` signed after migration | Application acceptance | — | ✗ | ✗ [SPEC] | ✗ [SPEC] | **✓** | Intentionally retired (needs EIP-8151) |
| ecrecover-based app | Application acceptance | ✓ | ✗ | ✗ [SPEC] | ✗ [SPEC] | **✓** | Intentionally retired (needs EIP-8151) |
| OpenZeppelin `SignatureChecker` app (code-length test) | Application acceptance | ✓ | ✗ | ✗ [SPEC] | ✗ [SPEC] | ✗ (goes to ERC-1271) | Requires reauthorisation |
| EIP-712 typed signatures in general | Account signature validation | ✓ | via the wallet's ERC-1271 only | 〃 | 〃 | ECDSA path accepts the retired key | Application-policy dependent |
| ERC-1271 `isValidSignature` of `A` | Account signature validation | — (EOA) | ✓ current operational key only | ✓ new key; old key ✗ | ✓ | same | Requires application migration (apps must call it) |
| ERC-2098 compact signatures | Account signature validation | ✓ [SPEC] | ✗ [SPEC] | ✗ | ✗ | ✓ [SPEC] | Unverified (same precompile, same rule) |
| ERC-5267 domain of applications | Application | unchanged [SPEC] | unchanged | unchanged | unchanged | — | Preserved |
| ERC-5267 domain of the account | Account | none | the study's wallet has none | — | — | — | Unsupported (wallet choice) |
| ERC-20 allowances (`approve`, earlier `permit`) | On-chain permission | ✓ | ✓ usable | ✓ [SPEC] | ✓ [SPEC] | ✓ | Preserved |
| ERC-721 / ERC-1155 operator approvals ("marketplace permissions") | On-chain permission | ✓ | ✓ usable | ✓ [SPEC] | ✓ [SPEC] | ✓ | Preserved |
| Balances, NFT ownership, ETH | Asset | ✓ | ✓ | ✓ [SPEC] | ✓ | ✓ | Preserved |
| Receiving safe ERC-721 transfers | Asset | ✓ | ✓ with wallet hooks | ✓ | ✓ | ✓ | Preserved if the wallet implements hooks |
| ERC-8001 recorded acceptance | Historical record | ✓ | ✓ executed | ✓ | ✓ executed | ✓ | Preserved |
| ERC-8001 unsubmitted ECDSA acceptance | Previously issued authorisation | ✓ | ✗ | ✗ [SPEC] | ✗ [SPEC] | ✗ (1271 path) | Requires reauthorisation |
| ERC-8107 recorded trust (as trustor or trustee) | Historical record | ✓ | ✓ | ✓ | ✓ | ✓ | Preserved |
| ERC-8107 unsubmitted ECDSA attestation | Previously issued authorisation | ✓ | ✗ | ✗ [SPEC] | ✗ [SPEC] | **✓** (ECDSA-first) | Intentionally retired (needs EIP-8151) |
| ENS owner and `addr` | Identity | ✓ | ✓ | ✓ | ✓ | ✓ | Preserved |

✓ accepted or present; ✗ refused; "[SPEC]" not executed at that stage, derived from the rule that governs it;
"—" not applicable.

## 2. Reading the matrix

**Five layers behave differently** and must not be merged:

1. *Protocol transaction authority* ends at migration, by EIP-7851 semantics through EIP-8141. This holds
   whatever EIP-8151 does [MEAS, MODEL `ACL_ProtocolOnly`].
2. *Account-level signature validation* is whatever the wallet's ERC-1271 says. The study's wallet accepts only
   the current operational key, so rotation invalidates every unsubmitted consent signed with an older key.
   That is a wallet choice.
3. *Application acceptance* splits by code path. ECDSA-first applications (ERC-2612 `permit`, a raw `ecrecover`,
   ERC-8107's required order) depend entirely on EIP-8151: with it they refuse the retired key; without it they
   accept it — for the owner and for anyone who breaks the key. Applications that test `code.length` first
   (OpenZeppelin `SignatureChecker`, ERC-8001's reference) refuse it either way and need ERC-1271 support from
   the wallet.
4. *On-chain permissions* (allowances, operator approvals) are state keyed by address; nothing in a migration
   touches them. They remain exercisable by the spender or operator. A compromised spender stays a threat;
   migration does not revoke anything.
5. *Historical records* (recorded consent, trust) survive.

**Residual authority.** Even with EIP-8151, a contract that accepts secp256k1 claims through `HASCLAIM` keeps
accepting the retired key. EIP-8141 says so and names the canonical paymaster as an example. The study's `GATE`
contract shows it [MEAS: gate storage holds `A` for a message signed after migration].

## 3. Counterfactual details (no EIP-8151)

revm does not accept `0xef0101` code; the test writes a 23-byte stand-in that begins with `0xfe`. Under EIP-8151
both are in the same code class (neither empty nor `0xef0100`), and ECDSA-first paths read only
`code.length`, so the substitution does not change their outcome. For ERC-1271 paths the stand-in halts, which
represents a wallet that does not accept ECDSA. The EIP-7702 control shows the errata accepting a delegated
EOA's ECDSA signature while the Final reference reverts without data (the delegate has no ERC-1271 code).
