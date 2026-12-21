# Research methodology

## 1. Environments

| Environment | Revision | Role | Evidence class |
|---|---|---|---|
| EELS `devnets/hegota/0` | `f3ca78c8` | Primary: fills blockchain fixtures with fork `Bogota` | [MEAS] |
| geth `lightclient/go-ethereum` | `52f72c8` | Second client: replays the fixtures with `evm blocktest` | [MEAS] |
| Foundry (revm) | `forge` in `contracts/` | Counterfactual without EIP-8151 | [SIM] |
| TLC | 2026.12.06.191047 (rev 5073dc5), JDK 17.0.21 | Bounded model checking | [MODEL] |
| Patched EELS (c1f411a6 + EIP-8209 patch) | earlier session's tree | Reproduction of the hidden-rotation study | [REPRO] |

No public network was contacted by any test. Keys are deterministic test keys (secp256k1 from the EELS
framework, leanSPHINCS from seeds `0xA1…`).

## 2. Harness design (EELS)

Each test builds a chain of blocks. Every application-level action whose outcome matters is wrapped by a
**probe** contract that calls the target, and stores `1 + success + 10·[target has no code]` in a slot named
after the check, plus the first return word when asked. The fixture's post-state then pins every outcome: the
fill fails if any outcome differs. This avoids reading logs or traces (EELS emits no traces for frame
transactions) and makes the fixture self-checking on any client that replays it.

Account state that matters (code `0xef0101 ‖ wallet`, the wallet's key slots, the epoch, balances, nonces) is
asserted directly in the post-state.

**Self-test.** For each of the 174 named expectations, the test is filled again with that expectation inverted.
Every inverted run failed, and every failure was a `KeyValueMismatchError` on the probe's storage, not some
other error: 174/174 (`frame/results/continuity/selftest.json`).

**Guard against silent success.** Calls to an address without code succeed in the EVM. Three deployments first
failed silently (EIP-8037 code-deposit state gas exceeded a 16 M limit), and the calls to them looked like
successes. The probe now records "no code" separately, and deployments run with 60 M gas.

### Architecture

```mermaid
flowchart LR
    subgraph Build
      SOL[contracts/test/continuity + vendored ERC-8001/8107] -->|forge inspect| CJ[contracts.json]
    end
    subgraph EELS[EELS devnets/hegota/0]
      T[test_authority_continuity.py] -->|fill| FX[23 blockchain fixtures]
      T --> MF[manifest: probe slots, labels]
    end
    CJ --> T
    FX -->|evm blocktest| G[geth 52f72c8]
    FX --> X[extract.py]
    MF --> X
    X --> R[expectations.json, blocks.json, costs.csv]
    MF --> ST[selftest.py: invert each expectation]
    ST -->|re-fill| EELS
    SOL --> F[Foundry counterfactual: no EIP-8151]
    M[TLA+ models] --> TLC[TLC, 16 configurations]
```

## 3. What a result means

- A **frame transaction outcome** is a block validity fact on devnet-0 rules, confirmed by geth.
- An **application outcome** is what the deployed reference contract does, under those rules.
- A **mempool outcome** is never measured: EELS has no mempool. Mempool statements are [SPEC] or cite earlier
  repository evidence.
- A **TLC result** is about the bounded model, not about any implementation.

## 4. Classification rules

Phase 4 outcomes use the brief's classes. A behaviour is *Intentionally retired* when the protocol stops it by
design (EIP-7851, EIP-8151), *Requires reauthorisation* when the user must sign again with the new mechanism,
*Application-policy dependent* when the outcome is decided by the application's code path (e.g. ECDSA-first
vs code-length test), and *Unverified* when not executed.

Hypotheses use the brief's six classes; "Supported within tested conditions" always names the conditions.

## 5. Threats to validity

- devnet-0 implements an older EIP-8141 than c1f411a6 (claim encoding, signature hash, leanSPHINCS key form).
  Semantics tested here (set-delegate, HASCLAIM, APPROVE, 8151) are unchanged in c1f411a6 [SPEC]; gas is not.
- Both clients may share a misreading of the spec. EELS is the executable specification of devnet-0, so
  agreement means "matches the devnet", not "matches the text".
- The wallet is this study's own; a different wallet would differ in policy (e.g. whether ERC-1271 accepts
  rotated-out keys). Those results are labelled wallet guarantees.
