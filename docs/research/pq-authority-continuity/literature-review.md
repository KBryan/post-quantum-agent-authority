# Literature review

Scope: the primary sources this study tested against, and what each says about continuity. Sources were read
at the revisions in [protocol-baseline.md](protocol-baseline.md). Secondary literature on quantum timelines is
deliberately left out: no result here depends on when a cryptographically relevant quantum computer appears.

## 1. Protocol

**EIP-8141 (frame transactions).** Separates who authorises (VERIFY frames approving execution and payment),
what proves (PROOF frames with protocol verifiers, tested by `HASCLAIM`) and what runs (SENDER frames). For
continuity, three passages matter. The *set-delegate operation* lets an account without code write
`0xef0101 ‖ delegate` under a secp256k1 claim of its own key. *Accounts After Set-delegate* states that the
operation "cannot be undone", that the key can no longer send other transaction types or sign EIP-7702
authorisations, that `HASCLAIM` "does not look at the account's code" (so secp256k1 claims remain usable),
and that without EIP-8151 legacy signatures "stay valid, also for anyone who breaks the key". The text also
recommends an atomic batch so that a failed wallet set-up undoes the delegation. This study's results are
tests of these statements; the text already predicts most of them.

**EIP-7851.** Defines the ECDSA-disabled delegation indicator and `SETSELFDELEGATE`. Declined for Hegotá as a
standalone EIP but required by EIP-8141.

**EIP-8151.** Restricts `ecrecover` by the signer's code class, with a per-input vouch in transient storage
(`keccak(VOUCH_PREFIX ‖ hash ‖ v ‖ r ‖ s)`). Without it, every contract that authenticates by `ecrecover` keeps
accepting a key the account has retired.

**EIP-7702.** Code delegation that leaves the key in force. Relevant as the "migration pending" state.

**EIP-8209.** Commit-reveal frames: a commitment to a reveal frame, revealed in a later block, with a gas
reservation. Its REVEAL transaction excludes other frame modes.

**EIP-8037, EIP-7976, EIP-8038.** State gas for new storage, calldata floors and state-access costs; together
they decide the cost of storing consent and trust records and of carrying 5.6 kB proofs.

**ERC-7562** (referenced by EIP-8141's mempool section). The validation-rule ancestry of the public frame
mempool; EIP-8141 removes staking and reputation, so paymaster relationships are restricted.

## 2. Signatures and accounts

**EIP-712, ERC-1271, ERC-2098, ERC-5267.** The typed-data and contract-signature conventions every application
in this study uses. ERC-1271 is the only standard way for a post-quantum wallet to express consent to an
application that does not read frame claims; its semantics are "valid now", so the wallet decides whether old
keys count.

**ERC-4337.** An alternative account-abstraction path with its own mempool; it gives smart accounts but does not
change an EOA's address-bound ECDSA authority, which is what EIP-7851 and EIP-8151 address.

## 3. Cryptography

**leanSPHINCS** (ethereum/lean-sphincs, `formal/Scheme/Spec.lean` at `e03316df`, as cited by EIP-8141). A
stateless hash-based scheme over Keccak-256. Stateless signing removes the state-management risk the repository
studied for LMS (`docs/stateful-signer-security.md`), at about twice the signature size of LMS H10/W4.
**FIPS 205 (SLH-DSA)**, **RFC 8554** and **NIST SP 800-208** are the standardised hash-based relatives already
reviewed in `docs/pq-scheme-evaluation.md`. This study does not evaluate the schemes.

## 4. Identity, trust and coordination

**ERC-137 (ENS).** Names resolve through a registry owner and a resolver's `addr` record. Ownership and the
`addr` record are independent of the account's key.

**ERC-8001.** Intents with participant acceptances recorded on-chain; execution requires `Ready` status, live
expiries and the payload. It does not re-validate signatures at execution, and has no acceptance retraction.

**ERC-8107.** Trust between ENS names, signed by the name's controller (ECDSA first, then ERC-1271), with paths,
gates and a coordinator-side registration-boundary check. It states that the name, not the key, is the identity,
and that trust follows a name to its next controller, bounded by expiries and monitoring.

## 5. Repository research this study builds on

- `docs/sponsor-sent-rotation-design.md`: recovery key signs a rotation that anyone may submit; operational key
  cannot rotate; epoch and deadline bind the signature.
- `docs/hidden-rotation-study.md`: EIP-8209 cannot carry a claim-checked rotation without two changes.
- `tla/README.md` §26: reorgs can revive a signed rotation until a final block passes its deadline.
- `docs/erc-8001-errata.md`: the reference's treatment of EIP-7702 accounts and the domain name.

## 6. Gaps in the literature

No source found evaluates, end to end, what happens to an account's *application-level* relationships
(allowances, recorded consent, trust, pending signatures) when its authority mechanism changes. The EIPs state
account-level effects; application standards state their own rules; nothing composes the two. That composition
is this study's contribution.
