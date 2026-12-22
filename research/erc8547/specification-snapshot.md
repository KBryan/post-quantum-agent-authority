# Specification snapshot

Retrieved 2026-12-21; full commit hashes in [`vectors/pins.json`](vectors/pins.json). Specifications move: every result in this directory is
about these revisions only.

| Specification | Status then | Revision | Sections used |
|---|---|---|---|
| ERC-8547 | Draft, unmerged (ethereum/ERCs#2319) | `eeee9afd`, 2026-12-21 | Hashing; Registration file extension; Daily action log; Signed message; Validation; Verification results; Report; Completeness; Ownership epochs; Security Considerations |
| ERC-8373 | Draft | `5b768841`, 2026-12-20 | Admission; Anchoring and proof-of-possession; Resolution (B = max(anchor time, `activated_at`)) |
| ERC-8004 | Draft | `503591a6`, 2026-01-25 | Identity Registry; Validation Registry |
| ERC-8001 | Final | `110d5c24`, 2025-12-16 | Primary Types; Interface; Semantics |
| ERC-8107 | Review | `831b1c15`, 2026-10-23 | Trust attestations; Registration continuity; Path verification; Identity gates |
| EIP-8141 | Draft | `19ca3abf`, 2026-12-21 | Used only through the existing EELS harness, which pins `devnets/hegota/0` at `f3ca78c8` |
| EIP-8209 | Draft | `cae82202`, 2026-10-20 | Read; no fixture depends on it |
| ERC-1271, ERC-4337, EIP-7702 | Final | `8dd085d1`, `c8d8c210`, `bbc3f958` | Signature check; `UserOperationEvent`; delegated code |

**Later revision, checked in part.** On 2026-12-22 ERC-8547 moved to `303b7d12`. Only its receipt vectors and its new entry form for relayed
executions were tested ([`vectors/upstream-303b7d12/`](vectors/upstream-303b7d12/), `tests/test_upstream_303b7d12.py`); its other four vector
files are unchanged. ERC-8373 moved to `b2998577`, which adds a paragraph on the evidence for cutoff rejections; it was read, not tested. The
fixtures, `evidence/` and the pins stay on the revisions above.

**Posts are not the specification.** Two places where discussion or assets differ from the text at this revision:

- `assets/eip-8547/receipt-vectors.json` was last changed on 2026-12-20 (`e653d514`). The token-list rule in step 4 is from 2026-12-21
  (`6a03ef95`). Case P4 follows the earlier text (finding F3; repaired at `303b7d12`).
- The ERC discloses that the reference deployment started before the draft and signs an earlier format. SDK 0.15.0 still does
  (`evidence/sdk-comparison.json`).

**ERC-8107 is in Review and ERC-8547 is a pull request**, so either may change after this snapshot. ERC-8001's reference contract names its
EIP-712 domain `ERC-8001-Core`, while the text says `ERC-8001`. Neither name enters `intentHash`, so nothing here depends on it.
