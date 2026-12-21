# Limitations

1. **Revision gap.** devnet-0 implements an older EIP-8141 than the text read (`c1f411a6`): fixed 64-byte claims,
   Keccak signature hash, leanSPHINCS claim key `keccak(pk)` and proof `pk ‖ sig` (5,682 bytes). The semantics tested
   (set-delegate, `HASCLAIM`, `APPROVE`, atomic batch, EIP-8151) are unchanged in the text; **gas figures are not
   transferable** to c1f411a6 or mainnet.
2. **Two clients, one lineage of reading.** EELS and the lightclient geth fork agree; both follow devnet-0. Nethermind
   was not run.
3. **No mempool.** Public-pool admission of sponsored migration and transfers, and of sponsor-sent recovery, was not
   tested here; statements about it are specification-derived or cite earlier repository runs.
4. **ENS stand-in.** No registrar, expiry, grace period, renewal, NameWrapper, fuses or emancipation. Those parts of
   8107-E were modelled abstractly or not run. Real ENS tests need a mainnet fork (`MAINNET_RPC_URL`).
5. **One wallet.** The wallet is this study's own (Op DSL, unaudited). Results attributed to the wallet (ERC-1271
   current-key rule, rotation rules, receiver hooks) are design choices, not properties of EIP-8141.
6. **No vouching wallet.** EIP-8151's vouch was not exercised; a wallet that vouches could keep selected ECDSA inputs
   working after migration.
7. **Counterfactual is simulated.** revm cannot hold `0xef0101`; a 23-byte stand-in with the same code class was used.
   The ECDSA-first results do not depend on it; ERC-1271 results represent a non-accepting wallet.
8. **Model is bounded and abstract.** Three owner keys, time 0..2, two rotations; cryptography as a predicate; no gas,
   reorgs or recovery-key compromise.
9. **Not measured.** EIP-8209 on devnet-0 (no implementation); encrypted submission (model E); ERC-2098 and ERC-5267
   behaviour; latency; validation-gas budgets against `MAX_VERIFY_GAS`.
10. **Test keys.** Deterministic keys; leanSPHINCS from the EELS Python package; nothing here is suitable for real
    funds.
11. **Author relationship.** The repository author co-authored ERC-8001 and ERC-8107. Findings about them were derived
    from executable tests and quoted normative text; where the standards' design is the cause of a negative result
    (F8, F10, F12), the result is reported as such.
