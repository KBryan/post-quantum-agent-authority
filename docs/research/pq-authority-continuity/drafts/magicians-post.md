<!-- DRAFT for human review. Not posted. Suggested venue: a new thread in Ethereum Magicians "Primordial Soup"
     or a reply in the EIP-8141 thread. Note: an earlier decision holds the separate HASCLAIM follow-up (#194) until
     EIPs #12845 or #12882 merges; finding 3 below touches HASCLAIM and may need to wait or be cut. -->

# What survives a post-quantum account migration? Results on Hegotá devnet-0

We ran the whole lifecycle of an existing EOA — migration with EIP-8141's set-delegate, post-quantum operation with
leanSPHINCS, rotation, theft, and zero-ETH recovery — on the unmodified `devnets/hegota/0` execution spec
(`f3ca78c8`), with real application contracts around it: an ERC-20 with permit, an ERC-721, an ERC-1155, ENS (a
stand-in), and the ERC-8001 and ERC-8107 reference implementations. The 23 resulting test chains replay unchanged
on geth (`lightclient/go-ethereum` `52f72c8`). Disclosure: I co-authored ERC-8001 and ERC-8107; they are used as
case studies, and negative results about them are included.

**Results**

1. **Migration is one atomic frame transaction** and moves nothing: address, balances, NFTs, allowances, operator
   approvals, ENS, and recorded ERC-8001/ERC-8107 state all survive. ~1.10 M gas on devnet-0 (1.11 M if a sponsor pays
   for an account with 0 ETH).
2. **Protocol retirement works.** After set-delegate the key cannot send legacy or default-code transactions, and
   its EIP-7702 authorisations are skipped.
3. **Application retirement depends on EIP-8151.** With it, `permit`, raw `ecrecover` and ERC-8107's ECDSA-first
   check refuse the retired key — including signatures made before migration. Without it (simulated), all three
   accept it, for anyone who breaks the key. Even with EIP-8151, a contract that tests secp256k1 claims through
   `HASCLAIM` keeps accepting the key, as the EIP-8141 text says.
4. **Pending signatures die; recorded state lives.** Unsubmitted ECDSA consent and attestations are refused after
   migration; allowances and recorded consent keep working.
5. **Zero-ETH recovery works** with a sponsor-sent rotation (no account nonce used; the sponsor cannot pick the key).
6. **Recovery does not undo what a thief recorded.** An ERC-8001 acceptance the thief submitted survived recovery and
   was executed; ERC-8001 has no retraction. ERC-8107 attestations by the thief persist until revoked by hand.
   On-chain, recovery and routine rotation are indistinguishable.
7. **Cost is in the bytes.** A leanSPHINCS transfer costs ~390 k gas on devnet-0; ~85% is intrinsic gas for the
   5,746-byte proof, ~5% verification.

A bounded TLA+ model of the lifecycle (14 safety, 3 liveness properties) agrees, and shows each safeguard is needed:
without atomic set-up the account can lock; without the epoch in the rotation digest a retired key can come back; if
the operational key could rotate, its thief would own the account.

**Questions for the community**

- Should EIP-8151 ship with EIP-8141's set-delegate? Without it, migration protects transactions but not signature-
  based approvals.
- EIP-8081 declines EIP-7851 while EIP-8141 (SFI) requires it. Could the meta EIP say which parts ship?
- Is wallet guidance (submit or cancel pending signatures and withdraw from claim-based paymasters before migrating;
  refuse old keys after recovery) the right place for the remaining risks?

Full study, fixtures, model and commands: `<link to repository path once published>`.
