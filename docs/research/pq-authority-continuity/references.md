# References

Revisions are those read on 2026-12-20. EIPs master `c1f411a6`; ERCs master `5b768841`.

## Ethereum specifications

- EIP-8081, Hegotá hardfork meta. https://eips.ethereum.org/EIPS/eip-8081 (`c4f09a4f`)
- EIP-8141, Frame transactions. https://eips.ethereum.org/EIPS/eip-8141 (`c1f411a6`)
- EIP-7851, Code-controlled EOA delegation. https://eips.ethereum.org/EIPS/eip-7851 (`d108f5a9`)
- EIP-8151, Account code restricted ecRecover. https://eips.ethereum.org/EIPS/eip-8151 (`bc465314`)
- EIP-8209, Commit-reveal transaction frames. https://eips.ethereum.org/EIPS/eip-8209 (`cae82202`)
- EIP-7702, Set EOA account code. https://eips.ethereum.org/EIPS/eip-7702
- EIP-8037 (state gas), EIP-7976 (`5ef38012`), EIP-8038 (`b0c9c52b`). https://eips.ethereum.org/
- EIP-712. https://eips.ethereum.org/EIPS/eip-712
- ERC-1271. https://eips.ethereum.org/EIPS/eip-1271 (`8dd085d1`)
- ERC-2098. https://eips.ethereum.org/EIPS/eip-2098
- ERC-5267. https://eips.ethereum.org/EIPS/eip-5267 (`8dd085d1`)
- ERC-4337. https://eips.ethereum.org/EIPS/eip-4337 (`c8d8c210`)
- ERC-7562 (validation rules, referenced by EIP-8141). https://eips.ethereum.org/EIPS/eip-7562
- ERC-137, ENS. https://eips.ethereum.org/EIPS/eip-137 (`8dd085d1`)
- ERC-8001, Agent coordination framework. https://eips.ethereum.org/EIPS/eip-8001 (`110d5c24`)
- ERC-8107, ENS trust registry for agent coordination. https://eips.ethereum.org/EIPS/eip-8107 (`831b1c15`)
- ERC-8001 errata, ethereum/ERCs#2258 (open, head `b4f55bd4`).

## Implementations

- ethereum/execution-specs, branch `devnets/hegota/0`, `f3ca78c8393dc172aa26a4bce905dd209c48f240`.
- lightclient/go-ethereum, `52f72c8db8fba23c9884974cbbed26e05f43e2c7`.
- ethereum/lean-sphincs, `formal/Scheme/Spec.lean` at `e03316dff00781c6e11a9ddaba15d3f6b63a87d5` (as cited by EIP-8141).
- OpenZeppelin Contracts v5.4.0 (`SignatureChecker`, `ECDSA`, `ERC20Permit`), as vendored in `contracts/lib`.
- TLA+ tools 2026.12.06.191047 (rev 5073dc5).

## Cryptographic standards (background, not evaluated here)

- NIST FIPS 205, Stateless hash-based digital signature standard (SLH-DSA).
- IETF RFC 8554, Leighton–Micali hash-based signatures; NIST SP 800-208.

## Discussions

- Ethereum Magicians, EIP-8209 thread, post 11 (repository author, 2026-12-20).
  https://ethereum-magicians.org/t/eip-8209-commit-reveal-transaction-frames/28105/11
- ethereum/EIPs#12991 (public mempool scope for frame transactions, draft).

## Repository documents

- `docs/sponsor-sent-rotation-design.md`, `docs/hidden-rotation-study.md`, `docs/erc-8001-errata.md`,
  `docs/pq-scheme-evaluation.md`, `tla/README.md` §26.
