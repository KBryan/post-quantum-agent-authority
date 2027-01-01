# Draft pull request description

**Title:** research: ENS-native agent commerce with ERC-8107, 8001, 8448 and a Verum mandate

Two agents find each other by ENS names, check trust, agree an order, amend it from 100 to 220, and settle it inside a mandate of 500. It runs on a local chain with plain accounts and with post-quantum ones. No agent identity
registry is used. Research prototype: not audited, and everything in it is synthetic.

**New**
- `contracts/verum/agent-commerce`: the mandate in Verum, its native tests, and the generated Solidity
- `contracts/extensions/agent-commerce`: `CommerceDesk`, the buyer, and a handwritten second version of the mandate for comparison
- `contracts/external/agent-commerce`: unmodified upstream references and ENS bytecode, with their origin
- `contracts/test/agent-commerce`: scenarios with both policies, a differential fuzz test, an invariant test, and the story with LMS keys
- `research/ens-native-commerce`: the demo, TLA+ model, controls, results and documents

**Changed:** `contracts/foundry.toml` compiles the generated policy with one optimizer run, since it is over the contract size limit otherwise, and lets tests read `out` and the ENS bytecode. `.gitignore`. No existing contract is changed.

**How to check:** `research/ens-native-commerce/run.sh demo` takes seconds. `run.sh all` runs everything.

**Know before merging**
- Trust survives a new registration of a name onchain. Only an offchain check sees it.
- A provider whose submitted work is never accepted has no remedy in the ERC-8448 reference.
- The generated policy is about 600 bytes below the size limit, and costs 23% more gas for each order than the handwritten one.
- CI runs the Solidity tests. It does not run the Verum compiler, TLC or the demo.
