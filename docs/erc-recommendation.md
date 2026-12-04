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
  how validation can touch state.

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
3. **EIP-8141 (Draft): Magicians feedback.**
   - **Public-mempool budget.** `MAX_VERIFY_GAS` is `100,000`. In-EVM LMS verification (assembly
     verifier, `bench/verify-matrix.csv`) averages 93–102k at `W = 2` and 164–175k at `W = 4`.
     Only `W ≤ 2` fits, and then only if the signer grinds the randomiser, leaving about
     10–15k for the account's own validation work (worst-case table in
     [standards-analysis.md](standards-analysis.md)). Ask whether in-EVM PQ verification is meant
     to use the public mempool. If it is, the cap needs a PQ allowance or a precompile path
     (EIP-8051/8052).
   - **Document the pattern for stateful signers.** A one-time key cannot be marked used inside
     `VERIFY`. The sound pattern binds the leaf to `tx.nonce` (`K` leaves per nonce, for `K − 1`
     fee bumps, rejecting any `q` outside `[K·nonce, K·nonce + K)`), or signs a fee-agnostic
     digest that commits to every `SENDER` frame and caps `max_fee`. The note should also cover
     liveness (all `K` leaves spent on transactions that never land leaves the account stuck at
     that nonce) and capacity (`2^h / K` transactions per tree). Ask for a note under Security
     Considerations.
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
