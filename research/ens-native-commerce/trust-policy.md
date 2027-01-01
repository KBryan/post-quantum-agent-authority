# Trust policy

The owner's rule: *buy only from a provider that `validator.3ei.eth` has fully endorsed for AI inference, where I have fully endorsed the validator.*

| ERC-8107 parameter | Value |
|---|---|
| gatekeeper | `treasury.3ei.eth` |
| scope | `keccak256("ai-inference")` |
| `minEdgeTrust` | Full |
| `maxPathLength` | 2 |
| `requiredAnchors` | `validator.3ei.eth` |
| `enforceExpiry` | yes |

The desk sets this gate once, in its constructor, and has no function to change it. ERC-8107 keys a gate by the contract that set it.

ERC-8107's levels are used as categories: an edge is `Full` or it does not count. There is no score, and nothing is added up or averaged.

| Question | Checked | Where |
|---|---|---|
| endorsed, by this path, for this scope | ERC-8107 | onchain |
| endorsement expired or withdrawn | ERC-8107 | onchain |
| the address belongs to the name | ERC-8107 and the resolver | onchain |
| the signer controlled the trustor's name | ERC-8107, when the endorsement was set | onchain |
| still the same registration | `identity.py`: `NameRegistered` after the endorsement, and expiry | **offchain** |
| still the same controller | `identity.py`: controller now and at the endorsement | **offchain** |
| evidence not available | `unknown`, which is not eligible | offchain |

**When it is asked:** when an order is proposed, when it is funded, and when an amendment is proposed. **Not** when an amendment that both accepted is applied, because ERC-8448 leaves no place for it, and
not at settlement, because delivered work is paid. If trust is withdrawn in between, the owner can freeze.

Trust is not authority. An endorsement gives a provider no money, and merchants also need the owner's approval in the mandate.
