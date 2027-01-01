# Limitations

**Scope.** A prototype on a local chain. No audit. Synthetic names, tokens, prices and deliveries; no inference was run. Nothing here says that it is ready for real money.

**Not tested**
- Public networks, and execution clients other than anvil.
- ENSv2, wrapped names, and ERC-8107's own mainnet fork tests (`continuity/`), which were left out of the baseline.
- Tokens that charge fees, rebase, or call back.

**Trust and identity**
- Onchain trust survives a new registration of the name. Only the offchain check sees it ([identity-binding.md](identity-binding.md)).
- Trust is a snapshot. It is not asked when an accepted amendment is applied.
- The provider's endpoint, models and prices are claims. An endorsement is the validator's word.

**Delivery**
- The result is a hash. No contract can tell whether the inference was done or was any good.
- **If the buyer never accepts submitted work, the provider is stuck.** The ERC-8448 reference has no dispute and no timeout after submission. The ERC leaves both to the deployment, and this experiment adds neither. The opposite holds too: an agent that accepts bad work pays for it, and
  the owner has no veto except by freezing first.

**Amendments**
- Only the buyer proposes. A provider's proposal is valid ERC-8448, and the desk has no function to accept it.
- One pending amendment for each order. Prices never fall, as ERC-8448 requires.
- Anyone may execute an accepted amendment, also at a moment when it must fail, such as during a freeze. That uses it up, and both have to accept a new one. ERC-8448 says so.
- The reference gives an application 500,000 gas. The story fits at Osaka and Amsterdam prices with this token; a costly token may not.

**Mandate**
- "At most 150 for each payment" limits each transfer from the desk into escrow (100, then 120). The payment from escrow to the provider is 220.
- Fixed windows: up to one budget can be settled at the end of a period and another at the start of the next.
- The owner can withdraw the desk's money while an amendment is pending. The amendment then fails, and nothing else happens.

**Post-quantum**
- The LMS keys protect the owner, the agent and the provider where they act through a `PQAuthorityAccount`. Transactions, the validator's signature and the chain itself still use ECDSA.
- `PQAuthorityAccount` is a research prototype with stateful keys: each leaf may sign once.

**Verum**
- The proof is about the program, not the compiled bytecode, and rests on `verumc`, z3 and `solc`. The generated contract is about 600 bytes below the size limit.

**TLA+**
- One or two orders, three prices, a short clock. Consent, trust and transfers are abstract. Bounded checking is not a proof.

**Evidence**
- The ERC-8547 profile says `confirmed` only when the agent supplies the intents, because the desk builds them inside its own call and they are not in the transaction's calldata. The program recomputes the
  hashes, so a false intent does not pass.
- Only the profile's entries are evaluated. No ERC-8547 attestation is signed: it names an agent by `agentRegistry` and `agentId`, and this experiment uses no such registry.
- `confirmed` says that both accepted and that it was executed. It does not say that the action was allowed or that the service was delivered.
