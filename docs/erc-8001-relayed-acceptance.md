# Relayed acceptance: an optional extension of ERC-8001

Draft of 2026-12-23. Not posted, and no ERC number has been requested. Code: `contracts/extensions/erc8001-relayed/`.
Tests: `contracts/test/Erc8001RelayedAcceptance.t.sol`.

## Abstract

One function that lets any caller submit an acceptance that a participant has signed. ERC-8001 is unchanged.

## Motivation

ERC-8001 requires `acceptCoordination` to revert when the caller is not a participant. An agent without gas, or a post-quantum
account that approves typed data through ERC-1271, then needs a participant to submit its acceptance. The signature already
shows who accepted, so a relayer without authority can do it.

## Specification

The key words "MUST" and "SHOULD" are to be interpreted as described in RFC 2119 and RFC 8174.

An implementation MUST implement ERC-8001, its caller rule for `acceptCoordination` included, [ERC-165](https://eips.ethereum.org/EIPS/eip-165) and:

```solidity
interface IERC8001RelayedAcceptance {
    function acceptCoordinationFor(bytes32 intentHash, IAgentCoordination.AcceptanceAttestation calldata attestation)
        external returns (bool allAccepted);
}
```

- `supportsInterface` MUST return `true` for `0x11929944`, the selector of this function.
- `acceptCoordinationFor` MUST NOT restrict the caller to participants.
- It MUST revert if `attestation.participant` is not a participant, and in every other case in which ERC-8001 requires
  `acceptCoordination` to revert, the caller rule excepted.
- If valid, it MUST have the effects, event and return value of `acceptCoordination`. `CoordinationAccepted` names
  `attestation.participant`, not the caller.
- Both functions MUST share one record: a participant accepts an intent at most once.

## Rationale

- **A new function, not a changed rule.** ERC-8001 is Final, and profiles build on its caller rule: ERC-8448 requires the caller of
  `acceptCoordination` to be a participant. A coordinator that wants that rule for every acceptance does not offer this extension.
- **No new signed type.** The attestation is ERC-8001's, so wallets need no change.
- **Only acceptance.** ERC-8001 names no caller rule for `proposeCoordination` or `executeCoordination`. Proposing does not count as accepting
  here, and the proposer signs an acceptance like everybody else.

## Security considerations

- Whoever holds a signed attestation can submit it, at any time until it expires. Under ERC-8001 alone only participants can.
- **An older attestation can block its renewal.** The first acceptance recorded is final. Suppose a relayer withholds an attestation, the
  signer issues another that expires later, and an outsider submits the old one first. The new one is then refused, and once everybody has
  accepted, the intent becomes `Expired` when the old one lapses. Another relayer does not help, nor does submitting the new one oneself.
  Short expiries make this easier to trigger, because they need renewing sooner. So:
  - Signers SHOULD NOT issue a second attestation for an intent while an earlier one is unexpired.
  - Signers SHOULD choose an expiry that covers the expected execution time.
- An ERC-1271 signer may be able to withdraw an attestation that nobody has submitted yet. For PQAA's `PQAuthorityAccount`, tested:
  - Revoking the grant that approved it works at once. That grant can approve nothing afterwards; in the test the master key approves the
    renewal.
  - Replacing the approval with one that expires sooner works only once the new expiry has passed. The account refuses an expiry at or
    before the current block's time, so the old attestation can still be submitted, and block the renewal, until then.
  - Revoking does not help once the old attestation is recorded.
- A participant signs for one coordinator, which the domain names, and can read `supportsInterface` there before signing.
- A relayer can withhold an acceptance, but cannot change one. While it is the only attestation outstanding, the participant can send the
  same one through another relayer, or submit it itself.

## Status

Built on the corrected reference of ethereum/ERCs#2258 with one refactoring (`AgentCoordination.diff`). Three PQAA agents coordinate through a
relayer that holds no authority. Same author throughout, no independent review, nothing deployed.
