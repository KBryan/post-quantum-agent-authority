# ERC-1271 for accounts controlled by the Private Policy Keystore (ERC-8580)

[ERC-8580](https://github.com/ethereum/ERCs/pull/2413) (at `fff889cf`) does not say how an account that it controls answers
`isValidSignature(hash, signature)`. This is a prototype of two ways, in go-ethereum's `hegota-devnet-1` branch (commit
`137e737c`) with the patch, chain and policy store of [`../erc8580-upgrade`](../erc8580-upgrade). It is an experiment, not a proposal
for a final format.

```sh
./run.sh                            # clones geth, applies the patch, runs the tests; needs git and Go
./build.py /path/to/solc --check    # optional: rebuilds the test contracts, needs solc 0.8.28
```

`results.log` is our output. Keys are random, so state roots differ between runs.

## The two designs

- **A, `Direct`**: `signature` holds the proof, and the account calls the verifier.
- **B, `Framed`**: the proof is in a proof frame of the same transaction, and the account looks for it with `HASCLAIM`.

In both, `signature` also holds a slot and its state root. The account checks them with an ordinary call to the recent root contract
of EIP-8272, with `max_age` = `MAX_ROOT_AGE` = 64. That needs no `VERIFY` frame.

Each comes in two versions: `Raw` gives the policy the app's `hash` as `sighash`; `Tagged` gives it
`keccak256(abi.encode(keccak256("ERC-8580 ERC-1271 signature"), chainid, account, hash))`.

## Results

| | A | B |
|---|---|---|
| Propose and accept in the unchanged reference implementation of ERC-8001 | works, from an ordinary transaction | works, but only in a frame transaction that carries the proof |
| `eth_call`, as for a login or an order book | works | **fails**: `HASCLAIM` halts outside a frame transaction, and uses up the gas it was given |
| Signature with a root that is 64 slots old, then 65 | valid, then invalid | valid, then invalid |

| | `Raw` | `Tagged` |
|---|---|---|
| The app's `hash` is the signature hash of a transaction that spends | **the signature authorizes the transaction, and the thief empties the account** | blocked |
| The same proof for another account under the same policy | blocked by `sender_commitment` | blocked |
| A new proof for the other account around the same policy signature, by someone who knows `secret` but has no key | **valid**, if the app's message does not name the signer | blocked |

A and B do not differ in the second table.

What follows for the ERC:

1. **`sighash` must not be the app's hash.** It should bind the purpose, the chain and the account. `sender_commitment` does not help
   here, because the policy does not get it as an input: it only sees `sighash`, `root` and `is_update`.
2. **A proof lasts 64 slots at most, but the approval inside it may last longer.** Our test policy signs `root`, so there both end after
   about 13 minutes. The ERC does not ask a policy to sign `root`; see the next section.
3. After a policy change in slot 202, the old policy can sign until slot 266, as for payments. `TestERC1271Window` compares the account
   with a model in 19,170 cases (policy, root slot, current slot). They agree in all.
4. The newest usable root is that of the previous slot (EIP-8272). A wallet that uses the root of the current slot gets a signature that
   is not valid until the next one.
5. As in the ERC, `is_update` is false for a signature, so a key that can only spend can sign a permit for all tokens. If the account
   asks for `is_update` = true instead (`DirectTaggedUpdate`), it cannot, but then every login needs the approval of a policy change.

The transaction in the first row of the second table needs a wallet that signs a hash without showing what it is. A wallet that computes
the hash itself from typed data is not exposed. The thief must also guess the root that the wallet will use; the test gives it to them.

## Does the approval expire, or only the proof?

This was [asked on Ethereum Magicians](https://ethereum-magicians.org/t/erc-8580-private-account-abstraction/31031/3). We compare our
policy with one that signs only `sighash` and `is_update` ("rootless"). Someone who knows `secret` but has no key makes a new proof, with
a newer root, around an old policy signature.

`DirectExpiring` is design A with an expiry in the signature. The tagged `sighash` includes it, and the account checks it.

| `DirectExpiring` | policy signs `root` | rootless policy |
|---|---|---|
| New proof around an old policy signature, 300 slots later, before the expiry | blocked | **valid** |
| The same in the slot of the expiry, then one slot later | blocked | valid, then blocked |
| The expiry changed, with no new policy signature | blocked | blocked |
| New proof for another account | blocked | blocked |
| The policy is replaced in slot 400, long before the expiry | blocked | valid until slot 464 |

- The expiry is an upper limit. If the policy signs `root`, the approval still ends after 64 slots, so a long-lived order needs a policy
  that does not.
- An app can read the expiry only if the ERC fixes the format of the signature.

**Finalized and latest state.** One proof passes a check against both only if they are less than 64 slots apart: at 63 slots one root
works, from 64 to 96 none does. Finalized state is normally about 64 to 96 slots behind. Two proofs, one for each state, work at every
distance from 60 to 96; the test checks them one by one, not packed into one signature. A verifier should not use the finalized state
alone: an expired login still passes there, 80 slots back, because the clock of that block is behind.

## What is not real

- **There is no zero-knowledge proof.** As in `../erc8580-upgrade`, `ClearVerifier` runs the checks of `POLICY_KEYSTORE_PROGRAM` in the
  clear. So these tests say nothing about proof size, gas or privacy.
- Design A assumes that a contract can call a verifier for these proofs. The ERC only describes a leanPCS frame; its Backwards
  Compatibility section allows a direct STARK verifier.
- The test policy is P-256 keys, not a LeanVM program. The escape hatch and absence proofs are not implemented, so an account whose policy
  was never changed cannot sign here.
- `Token` and `Ballot` are small test apps. `AgentCoordination` is `contracts/external/erc8001`, unchanged.
- Blocks and calls only. The public mempool is not tested, and there is no second client.
