# Nullifiers and the escape hatch (ERC-8580)

Tests of the commitment and nullifier design proposed for ERC-8580 in
[ethereum/ERCs#2413](https://github.com/ethereum/ERCs/pull/2413#issuecomment-8290899452), with the ERC at `fff889cf`. They run
on go-ethereum's simulated backend (v1.17.12), with real Groth16 proofs checked on chain by gnark's Solidity verifiers. This is
an experiment, not a client implementation.

```sh
./run.sh        # needs Go 1.27 and solc 0.8.24 or later (set SOLC to choose one); about a minute
```

`results.log` is our output. The trusted setup is local and keys are random, so gas and addresses differ between runs.

## The question

In the proposal, an update spends the nullifier `nAn = H(secret, A, n)` and adds the commitment `c(A, n+1) = H(A, policy, n+1)`.
It never shows `A`. The ERC's escape hatch reads the store in the current state instead of taking a branch. In this design that
means the spend has to show `cAn`, so the account can check that the commitment exists, and `nAn`, so the account can check it is
not spent. What can someone who sees only public data link?

## Results

Four users: Alice spends through the escape hatch at nonces 0, 1 and 2 from different accounts, Carol at nonces 0 and 2, Dave
from two accounts at nonce 0, and Bob only updates. The observer reads only the logs of the store and the accounts (the same
values are in the calldata).

| Case | Result |
|---|---|
| Alice's accounts at nonces 0, 1 and 2 (different salts) | **linked**, together with both of Alice's updates |
| Dave's two accounts, both at nonce 0, no update | **linked** (same `nA0`) |
| Carol at nonce 0 and at nonce 2, with nothing at nonce 1 | not linked |
| Alice with Carol, Bob's updates with each other, Alice's account that never used the hatch | not linked |
| Replaced policy spends, account checks the nullifier | blocked (`not live`), both at nonce 1 and for the default policy |
| Replaced policy spends, account checks only that the commitment exists | **accepted**, at nonce 1 and for the default policy after two updates |
| Second update from a spent nonce, valid proof | blocked (`nullified`) |
| Escape proof with a nullifier of another nonce, a random one, a wrong secret or another account's salt | the circuit rejects it |

An escape-hatch spend at nonce `n` links the account to the update that added `cAn` and to the one that later spends `nAn`.
Each update shows `(nAn, c(A, n+1))` together, so escape-hatch spends of one key at the same or at consecutive nonces all end up
in one group. A gap of one nonce with no escape-hatch use breaks the chain.

Dropping `nAn` from the escape hatch removes the link but also revocation: a replaced policy can then spend through the hatch
for ever. The other way to revoke, marking `cAn` as replaced at update time, would put `cAn` in the update and link updates to
each other. So the hatch has to choose between linkage and revocation.

For comparison, the ERC as written shows `A` in every update and in every escape-hatch spend, so all of them are linked. The
proposal with a nullifier-checking hatch leaks less than that.

## What is not real

- Hashes are MiMC over BN254 instead of keccak256, and the policy is one EdDSA key whose hash stands in for a LeanVM program
  hash. The links come from which values are public, not from the hash.
- The proofs are Groth16, not leanSTARK, and the accounts call a verifier contract instead of using a proof frame.
- Updates prove their commitment against an on-chain SHA-256 tree of depth 8 (the ERC uses the state tree). Normal private
  spends (membership of `cAn` and non-membership of `nAn` against a recent root) are not implemented; only the escape hatch is.
