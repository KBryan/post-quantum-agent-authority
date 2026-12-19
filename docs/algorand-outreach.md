# Algorand: what we can offer, and two messages

> **Status, 2026-12-19.** The owner approved both messages. They are to be posted once this file is merged, because the first links to
> the results on `main`.

## 1. Verified Solidity on the AVM: first test

Can the Solidity that `KBryan/verified-solidity` emits run on Algorand through `algorandfoundation/puya-sol`?

Pinned: verified-solidity `0a32eb9` with `--sol`, z3 4.12.5; puya-sol `8285292`; go-algorand v5.1.2-stable, consensus v43.
Commands: [`algorand/puya-sol/`](../algorand/puya-sol/).

| Contract | Theorems | Default options | EVM ABI, divergences accepted | Program |
|---|---|---|---|---|
| verified-solidity (deposit) | 8 | compiles | compiles | 2,520 B |
| verified-escrow | 13 | compiles | compiles | 4,597 B |
| verified-crowdfund | 48 | compiles | compiles | 7,996 B |
| verified-rps | 126 | compiles | compiles | 9,004 B |
| verified-name-registry | 118 | compiles | compiles | 10,882 B |
| verified-erc20 | 82 | compiles | compiles | 11,010 B |
| verified-atomic-swap | 36 | low-level call result | compiles | 8,063 B |
| verified-secured-loan | 49 | low-level call result | compiles | 9,589 B |
| verified-erc721 | 524 | packed address | compiles | 25,116 B, **over 16 KB** |
| verified-solidity-interop | 14 | Yul `create` | Yul `create` | — |
| pq-authority-account (`main`) | 82 | `uint160(address)` | compiles | 34,165 B, **over 16 KB** |

The first error is named where a contract does not compile. The LMS verifier contract also compiles, to 19,870 bytes, which
is over the limit; its source came from a plain `reachc` build, because `reach sol` has never been seen to finish on it.

**Only the deposit contract was deployed and called** (ARC-4 profile, default options, localnet):

| Case | Result |
|---|---|
| Deposit with the wrong payment; withdrawal by another account; second withdrawal | refused, as proved |
| Deposit 5 Algo, app funded with 1 Algo beforehand; withdraw | paid 5 Algo |
| Deposit 5 Algo, app not funded; withdraw | **fails**: the app account would fall below its 0.1665 Algo minimum balance |
| The same app after a 1 Algo top-up; withdraw | paid 5 Algo |

Reach proves that the balance covers the transfer. On the AVM the account must also keep a minimum balance for its storage,
which the proof does not model. puya-sol documents this cost, so this is a missing assumption in our proof, not a fault in
puya-sol. The withdrawal also needed more than one call's 700 units, which puya-sol tracks in its issue #4.

A second difference matters for PQAA and was read, not run. `PQAuthorityAccount` consumes the LMS leaf even when the inner
call fails. On the AVM a failed inner call aborts the whole transaction, so the leaf would not be consumed on chain while its
signature is already public and stays usable until its deadline.

## 2. Message for go-algorand (new issue)

**Title:** AVM v14: one-block `sha256` still costs about 2.7 times its measured time

> ## Problem
>
> #6817 makes `sha256` much cheaper for short inputs, which helps hash-based signatures a lot. We measured an RFC 8554 LMS
> verifier (H10/W4, SHA-256, 32-byte hashes) in a logic signature:
>
> | | v13 (v5.1.2-stable) | v14 (master b0c7623) |
> |---|---|---|
> | LMS, average | 25,285 | 13,765 |
> | LMS, worst case | 44,156 | 22,083 |
> | `falcon_verify` logic signature (Falcon-1024) | 1,704 | 1,419 |
>
> One-block hashes are still charged well above their time. #6817 lists a rate of 0.37 for a 32-byte `sha256`, and calls
> the difference "a few units". That is right for a single hash, but this verifier makes about 500 one-block hashes per
> signature on average and up to about 1,000.
>
> The whole-number cost per 64-byte chunk looks like the cause. From the published rates (0.37 at 32 bytes, 1.00 at 4,096),
> the time is about 3.3 units for the first block and 1.07 for each one after. At 1 per chunk, the base has to be 8 to
> cover long inputs, and short inputs pay it too.
>
> ## Solution
>
> A chunk slightly under 64 bytes would let the base drop. For example, 4 + 1 per 60 bytes covers those two rates at every
> length from 0 to 4,096 bytes. It costs 5 for a one-block hash instead of 9, and 73 at 4,096 bytes instead of 72. It would
> take about 15% off our average.
>
> We derived this from the rounded rates for one CPU, so it would need checking against your fits for all the machines.
> Would you consider it before v14 is final?
>
> A related question: is a hash-based scheme such as SLH-DSA being considered, as a fallback that does not rely on lattices?
>
> Code, vectors and results: https://github.com/KBryan/post-quantum-agent-authority/tree/main/algorand
>
> ## Dependencies
>
> None that we know of.
>
> ## Urgency
>
> Low, but easier while v14 is still in `future`.

## 3. Message for puya-sol (new issue)

**Title:** Formally verified Solidity on puya-sol: what should a proof assume about the AVM?

> We maintain [verified-solidity](https://github.com/KBryan/verified-solidity), which continues the Reach compiler. It
> proves properties with Z3 (balance sufficiency, arithmetic, assertions) and emits plain Solidity only if they hold. We
> tried its output on puya-sol `8285292`.
>
> **Results.** Of 10 example contracts, 6 compile with default options. With `--contract-abi evm` and the divergences
> accepted, 9 compile and 8 fit in 16 KB. The tenth uses Yul `create`. We deployed the simplest one, a deposit that only its
> depositor can withdraw, on a v43 localnet. It refused and accepted the calls it should.
>
> **What we learned.** One proof did not carry over. We prove that the contract can always pay the deposit back. On the AVM
> the withdrawal failed when nobody had funded the app separately, because the payout would have taken the account below its
> minimum balance. A top-up fixed it. Your "Costs the escrow pays" page documents this, so it is our proof that lacks an
> assumption, not a bug in puya-sol.
>
> We would like to model the AVM properly, and have three questions:
>
> 1. Are the EVM divergences pages meant to be a complete list of the semantic differences? We would turn each one into an
>    assumption or a check.
> 2. Could the build output give the minimum balance a contract's declared storage needs, for example in
>    `artifact-manifest.json`? A verifier or a deploy script could then check the funding.
> 3. Would a machine-readable proof report next to the `.sol` file be useful to you or to auditors? Ours lists the theorem
>    count and the assumptions.
>
> We can share the contracts, the commands and the deployment script.
