# Is a New ERC Justified? An Evidence-Based Recommendation

**Recommendation: no new ERC at this time.** Ship PQ agent authority as an ERC-1271 account
pattern on top of ERC-8001 and ERC-8107. Make three targeted contributions to existing
standards instead. A new ERC becomes justified only if the trigger condition in section 5 is met.

## 1. What a new ERC would have to standardise

An ERC is justified only where **two independently built components must agree on bytes**
and no existing standard already defines those bytes. For each piece of PQAA:

| PQAA piece | Who must agree on it? | Existing standard / precedent | Gap? |
|---|---|---|---|
| PQ participant in coordination | ERC-8001 contract ↔ account | ERC-1271 | **None.** Demonstrated with the unmodified reference implementation (`Erc8001Integration.t.sol`) |
| PQ controller of a trust identity | ERC-8107 registry ↔ ENS ↔ account | ERC-1271, ENS | **None.** Demonstrated on mainnet ENS (`Erc8107Fork.t.sol`) |
| LMS signature encoding | Signer ↔ verifier | RFC 8554, SP 800-208 | **None.** RFC test vectors pass byte for byte |
| Consuming a one-time key before a `view` check | Account ↔ any 1271 consumer | Safe's `signMessage` / empty-signature `isValidSignature` convention | **None at the interface.** Consumers see a plain ERC-1271 boolean. This is a security property of the account, not an interop surface |
| Scope encoding, grant chains, budgets | Account ↔ tooling that builds grants | ERC-7710 (redemption interface, context opaque), ERC-7715 (wallet permission requests), ERC-7579 modules | **Not yet.** Today one implementation exists, and its tooling is in this repo. Draft standards already define the container |
| Algorithm identifiers (`alg` byte) | Account ↔ signer ↔ indexers | EIP-7932 (protocol-level algorithm registry, Draft) | **Defer** to EIP-7932 numbering once it stabilises |
| Leaf ↔ nonce binding for AA transports | Signer ↔ EntryPoint / protocol | ERC-4337 2-D nonce; EIP-8141 `tx.nonce` | **Convention, not an interface** (see standards-analysis §1) |

No row has two independent parties that need new shared bytes today. The authorisation gap
identified in [standards-analysis.md §3](standards-analysis.md) is real, but it is an
*implementation* gap, a missing secure pattern, not an *interoperability* gap.

## 2. Why "the authority gap is real" does not imply "a new ERC"

- Consumers (ERC-8001, ERC-8107, Permit2, DEXs) only ever ask ERC-1271 a yes/no question. PQAA's
  scope, budgets, revocation and single use all sit behind that boolean, and they **compose
  without anyone else changing**. That is the strongest evidence that ERC-1271 is the right
  abstraction boundary.
- The bounded, delegated authority category is already being standardised (ERC-7710/7715 are
  Drafts with production deployments). A competing PQ-specific delegation ERC would fragment
  the space. The PQ-specific part is only (a) the signature scheme and (b) consumption
  before `view`. Neither is visible at the interface.
- Standardising now would freeze choices that the evidence says are still moving: the ML-DSA and
  Falcon precompiles (EIP-8051/8355/8052) will change the economics, and EIP-8141 may change
  how validation can touch state. It already has, three times since `dc5d5fa6`: proof frames,
  a native leanSPHINCS verifier, and reserved `nonce_keys` (§3, item 3). None of this changes
  the ERC-1271 boundary the recommendation rests on.

## 3. What to contribute instead (concrete, small, evidence-backed)

1. **ERC-8001 (Final): errata and one Security Consideration.**
   - F-1: the reference implementation uses EIP-712 name `"ERC-8001-Core"` where the spec
     mandates `"ERC-8001"`. Fix whichever is wrong.
   - F-2: `acceptCoordination` should say "the attestation's participant", not "the caller",
     to match the reference implementation and allow relaying.
   - Add: *"ERC-1271 participants that use stateful (one-time) signature schemes MUST consume the
     one-time key before the acceptance is submitted, because `isValidSignature` is called via
     STATICCALL. Implementations SHOULD accept an empty signature for such participants."*
2. **ERC-8107 (Review): one Security Consideration.**
   - Note A-ADDR: ECDSA-first verification adds a 160-bit (≈2^80 quantum) address-preimage
     path to every contract controller. Consider allowing a controller to opt into
     "ERC-1271 only" (for example via ERC-165) when it declares a PQ authority, and point to
     the ENS governance dependency ([quantum-dependencies.md](quantum-dependencies.md)).
3. **EIP-8141 (Draft): feedback.** Written against `dc5d5fa6`. The feedback itself is
   [feedback-brief.md](feedback-brief.md).
   - **Support raising `MAX_VERIFY_GAS` to `300,000` (EIPs PR #12644).** The PQAA frame account,
     run on EELS and Nethermind with identical results ([frame/README.md](../frame/README.md)),
     costs 87–96k in `VERIFY` at W2 and 150–174k at W4 (at `dc5d5fa6`). Under 100k, W2 only just
     fits and W4 does not. Under 300k both fit. (Nethermind admitted them at its own default
     budget of 300,000; the EIP says 100,000, and geth, Reth and Ethrex enforce it, per the
     description of Nethermind PR #15762, which would have lowered Nethermind's default to 100k
     and was closed unmerged on 2026-11-10.)
     - **The work behind 300k.** Nethermind's mempool DoS benchmark (De Angelis, Ankushin and
       Arto, [ethresear.ch/t/26224](https://ethresear.ch/t/26224), 2026-11-06) finds 300,000
       "a safe MAX_VERIFY_GAS, provided block import is protected": at 100 tx/s (30M gas/s) with
       a pause of transaction validation during block import and a per-head CPU budget. Without
       those protections, its slowest machine "brings the cap back to 100,000". The
       privacy-applications post (mmjahanara, [ethresear.ch/t/25889](https://ethresear.ch/t/25889),
       2026-09-02) asks for "at least 250k": a single-note spend needs 211,828 gas, and "nothing
       fits in 100,000".
     - **Where LMS lands** [TEST, EELS, proof frames at `d44d2fd4`; `frame/README.md`]. H10/W4's
       prefix at the p99.99 declared limit (202,645, about 203k) fits 250k and 300k. Its worst
       case (298,715, about 299k) fits only 300k, with little room. W1 and W2 (106,715–114,721
       at p99.99) fit 250k and 300k but not 100k. SHA-256/192 N24/W2's p99.99 prefix
       (86k–88k, `frame/results/eels-proof-n24-4ac9c0fd/`) fits 100k, but adopting that
       parameter set is still the owner's decision
       ([specs/lms-sha256-192-measurement.md](../specs/lms-sha256-192-measurement.md)). Also note for EIPs PR #12617: the EIP-7976 calldata
     floor, not verification, sets the price at W ≤ 2, so W4 is the cheaper transaction once
     it is admitted (table in [standards-analysis.md](standards-analysis.md)).
   - **Document the pattern for stateful signers.** A one-time key cannot be marked used inside
     `VERIFY`. The sound pattern binds the leaf to `tx.nonce` (`K` leaves per nonce, for `K − 1`
     fee bumps, rejecting any `q` outside `[K·nonce, K·nonce + K)`), or signs a fee-agnostic
     digest that commits to every `SENDER` frame and caps `max_fee`. The note should also cover
     liveness (all `K` leaves spent on transactions that never land leaves the account stuck at
     that nonce) and capacity (`2^h / K` transactions per tree). Ask for a note under Security
     Considerations.
   - **Since `dc5d5fa6` (update, 2026-12-08; master `8f987970` on 2026-12-09 changes nothing
     here).** Master was then `d44d2fd4`. The two requests above
     stand, adjusted as follows:
     - **`MAX_VERIFY_GAS`.** It is still `100,000` (master `2a8d5a46`, 2026-12-13), and #12644
       is still open. It now also covers proof frames, where the declared limit counts, so
       nothing we measured fits 100k at p99.99 ([frame/README.md](../frame/README.md)).
     - **The stateful-signer note.** EIP-8141 now has a "leanSPHINCS Signature Limit" section,
       which says the signer counts its signatures. A note on stateful schemes belongs beside it.
       Proof frames replace the signature list (`7188434f`), so the nonce binding moves into
       `VERIFY` code that tests claims (`HASCLAIM`). The note should describe that pattern.
     - **Keyed nonces.** `nonce_keys` is reserved for EIP-8250 (`d44d2fd4`). The note should
       say that a nonce-bound leaf range or fee-agnostic digest is sound only while the account
       refuses non-empty `nonce_keys`, or binds the key set. Otherwise one leaf, or one
       signature, can be included under several key sets. The EIP's "Nonce Introspection"
       section states the general rule. The note would apply it to stateful signers
       ([threat-model.md](threat-model.md) T16).
   - **Not requested:** allowing `SSTORE` in `VERIFY`. The authors require that removing every
     `VERIFY` frame leaves execution unchanged, so builders can aggregate PQ signatures
     (Magicians, post #152). Nonce binding already gives single use.

## 4. What PQAA should be in the meantime

- A **reference ERC-1271 account pattern** (this repo), documented and tested. It is
  composable with ERC-8001, ERC-8107, and, untested here, ERC-7710 delegation managers that
  validate delegations through ERC-1271.
- Optional adapters (future work): an ERC-7579 validator module and an ERC-4337 `validateUserOp`
  path using `nonce key = uint192(H(keyId, q))`.

## 5. Trigger for revisiting

Propose an ERC if, and only if, **at least two independent implementations** (for example A0Rust's
agent runtime and a second wallet or agent framework) need to:
- construct or verify the same grant and scope encodings off-chain, **or**
- discover and request standing ERC-1271 approvals from PQ accounts through a common wallet RPC
  (the natural home would be an ERC-7715 extension, not a new account standard).

At that point the candidate is a narrow **"PQ permission context for ERC-7710/7715"**:
the `Grant` struct, the scope-item encoding (spec §5), and the `ApproveTyped` request. That is
about one page of normative text, not a new account standard.
