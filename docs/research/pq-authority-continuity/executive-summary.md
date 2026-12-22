# Executive summary

**What was asked.** When an Ethereum account moves from ECDSA to post-quantum authorisation under the Hegotá
proposals, what carries over: its address, assets, identity, agreed coordination and trust?

**What was done.** The full lifecycle — migration, operation, rotation, theft, zero-ETH recovery — was executed on
the unmodified Hegotá devnet-0 execution specification (EELS) with real application contracts: an ERC-20 with
permit, an ERC-721, an ERC-1155, the ERC-8001 and ERC-8107 reference implementations, and an ENS stand-in.
All 23 resulting test chains replay identically on an unmodified geth development fork. A Foundry counterfactual
covers the case where EIP-8151 does not ship, and a bounded TLA+ model checks 14 safety and 3 liveness properties.

**Answer in one paragraph.** An account can migrate in a single atomic transaction without moving anything, and
its address, assets, approvals, ENS name, recorded consent and recorded trust all survive. The ECDSA key stops
being able to send transactions. Whether applications also stop accepting it depends on **EIP-8151**, which is not
scheduled: without it, a quantum attacker could still sign token permits and trust attestations with the broken
key. Even with it, contracts that accept secp256k1 claims keep accepting the old key. Recovery works with no ETH
if someone sponsors it. Consent or trust that a thief recorded before recovery remains effective — ERC-8001 has no
way to withdraw consent — so recovery restores control of the account but not of its past commitments.

**Hypotheses.** Supported within tested conditions: H1 address, H2 assets, H4 recovery, H5 identity, H10
interoperability. Partially supported: H3 retirement, H6 consent, H7 trust, H9 agility. Dependent on protocol
changes: H8 confidential recovery.

**Recommendations, smallest first.**
1. Ship EIP-8151 together with EIP-8141's set-delegate, or state plainly in Hegotá documentation that migration does
   not retire the key for `ecrecover`-based applications.
2. Wallet guidance: atomic set-up; receiver hooks; refuse old keys after recovery; a pre-migration checklist (submit
   or cancel pending signatures; withdraw from claim-based paymasters).
3. ERC-8107 (in Review): attempt ECDSA only for controllers with empty or `0xef0100` code.
4. ERC-8001 applications: short acceptance expiries for valuable intents; an optional retraction module.
5. EIP-8209, if confidential recovery is wanted: proof frames in reveals and a commitment over all frames.
   (Merged into the EIP on 2026-12-22, EIPs#13000.)

No change is recommended for `HASCLAIM` or ERC-1271.

**Cost (devnet-0 gas).** Migration ≈ 1.10 M once; a post-quantum transfer ≈ 390 k (eight times a default-code
frame transfer); a recovery ≈ 400 k. About 85% of a post-quantum transfer is the cost of carrying the 5.7 kB proof.

**Open before production.** Measurement at the current EIP-8141 text; a third client; public-mempool admission of
sponsored migration; real ENS lifecycle; recovery-key replacement; audits.
