# Ethereum foundations: the Yellow Paper, what changed since, and what PQAA rests on

*Research note, 2026-12-27. Source: the [Ethereum Yellow Paper](https://ethereum.github.io/yellowpaper/paper.pdf),
Shanghai version `efc5f9a` (2025-02-04). It is not our own [`paper.md`](paper.md).*

**In short**

1. The Yellow Paper is still the right model of accounts, transactions, gas and calls. It is not the current protocol.
   `efc5f9a` is the head of the upstream repository, but it describes Shanghai (April 2023). Mainnet has since had
   Cancun, Prague and Osaka.
2. Three of its axioms are the ones PQAA works on: the sender is found by ECDSA recovery, a sender has no code, and
   validity is decided before execution. EIP-8141 replaces all three.
3. **Amsterdam reaches mainnet on 2027-01-26 and broke a gas assumption in `PQAuthorityAccount`** (§4). In one case a
   relayer could burn a signed leaf. This is fixed here, and in the account redeployed on Sepolia on 2026-12-29.

Evidence labels are those of [`assurance-ledger.md`](assurance-ledger.md). "YP" is the Yellow Paper; numbers in
parentheses are its equations.

## 1. Which document to trust for what

| Question | Source |
|---|---|
| Concepts and notation: state, transactions, calls, tries | Yellow Paper, with the changes in §3 |
| Exact rules of a fork, Cancun or later | [EELS](https://github.com/ethereum/execution-specs), one directory per fork, and the EIPs |
| Fork choice, finality, validators | [consensus-specs](https://github.com/ethereum/consensus-specs). YP §11 leaves them out |
| Public mempool rules | The EIP concerned. YP has none: it defines valid blocks, not what nodes relay |

An unfinished `cancun` branch of the Yellow Paper has had no commit since 2025-02-26. Of the 59 open upstream pull requests
(2026-12-27), many correct the Shanghai text, so check a surprising formula against EELS before relying on it.

| Fork | Mainnet | Main changes for us |
|---|---|---|
| Shanghai | 2023-04-12 | The Yellow Paper's version |
| Cancun | 2024-03-13 | Transient storage (1153), `MCOPY` (5656), restricted `SELFDESTRUCT` (6780), blobs (4844) |
| Prague | 2025-05-07 | EOA delegation (7702), calldata floor (7623) |
| Osaka | 2025-12-03 | Transaction gas cap of 2^24 (7825), P-256 precompile (7951), `CLZ` (7939). Our `foundry.toml` targets it |
| Amsterdam | **2027-01-26 14:40:23 UTC**, epoch 505600 | State gas and repricing (8037, 8038, 2780), 64-gas floor (7976), block access lists (7928) |
| Heze, with a small execution-layer fork | No date | Validators register post-quantum keys (EIP-8483). No account or transaction rule |
| Izar | No date; target Q1 2027 | Post-quantum consensus signatures (EIP-8558) |
| Bogota | No date | Frame transactions (EIP-8141, scheduled for inclusion, still Draft) |

Heze and Bogota were planned as one upgrade, Hegotá, and older notes in this repository use that name. The split and the order above were proposed
for [ACDE #252](https://github.com/ethereum/pm/issues/2353) on 2026-12-29. Notes from the call say it was agreed, with the first of these forks in
late January or early February 2027 and Bogota at the end of the first quarter or early in the second. We have not checked the notes against a recording, and
no specification sets these dates. The notes attach the early date to "Izar"; by the agenda's order it would be Heze's.

The Ethereum Foundation's [announcement of 2026-12-29](https://blog.ethereum.org/2026/12/29/cl-upgrade-jan727) expects the move to post-quantum validator
signatures, which is Izar's change, in Q1 2027. That is a target, not an activation epoch. A
[post by an All Core Devs chair](https://benjaminion.xyz/vfc/posts/2026-12-31-war-and-peace/) on 2026-12-31 says ACDE #252 put
post-quantum work on the consensus layer ahead of the execution layer, and that shipping Izar within a handful of weeks was proposed.

**Notice before a fork may get shorter.** Today mainnet must wait at least 30 days after the final testnet upgrade.
[ethereum/pm #2341](https://github.com/ethereum/pm/pull/2341), open as of 2026-12-31, would add an urgent mode with a default of
14 days. All Core Devs would have to enable it for each upgrade. *For us:* if it were enabled for Bogota, there would be about half
the time to test and migrate accounts between the last testnet and mainnet.

Amsterdam's date is `GLOAS_FORK_EPOCH` in the consensus-specs mainnet configuration, read 2026-12-27 [SPEC]. The meta EIP (7773) still
leaves the mainnet row empty. Sepolia activated on 2026-10-06 and Hoodi on 2026-12-15.

## 2. The core model, and what each part means for PQAA

**State (YP §4.1).** The world state σ maps a 160-bit address to four fields: nonce, balance, storage root and code hash.
An account "controlled by a key" has no field for that key: the link is only that the address is a hash of the public key
(316). *For us:* an EOA has nowhere to record a post-quantum key. That is why PQAA puts its keys in contract storage, and
why EIP-8141 has to define `KEY_SLOT` for accounts that switch keys.

**Transactions (YP §4.2, Appendix F).** A transaction does not name its sender. The sender is *recovered* from the
secp256k1 signature (323). *For us:* this is the root of the quantum problem. Every ordinary transaction publishes enough to
recover the public key, and for an EOA no other form of authority exists. It is also why a PQAA v0.1 operation needs an
ECDSA relayer to carry it.

**Two rules for `s`.** Transactions must have a low `s` (313). The `ecrecover` precompile accepts a high `s` too (212). *For us:*
a contract that calls `ecrecover` directly accepts two encodings of each signature, so signature bytes must never serve
as a unique identifier.

**Validity comes before execution (YP §6, 69).** Signature, nonce, balance and gas limit are checked first. After that
"there can be no invalid transactions from this point". The nonce increment and the fee are irrevocable (73–75), even if
the call reverts. *For us:* this is the protocol's own single-use mechanism. A sequential nonce is consumed exactly once per
chain history. A leaf in our contract is weaker by default, because it is ordinary storage: if `execute` reverts, the leaf is
unspent on chain although its signature is public. The signer must therefore treat a leaf as used when it signs, not
when the chain confirms it (AP1, AP2).

**Calls (YP §8, §9).** A failed call restores the state from before it. The caller continues and sees only a 0. *For us:* this is
what lets `execute` consume the leaf while the inner call fails (P8).

**Static calls (159).** Under `STATICCALL` no state change is possible, at any depth. *For us:* this is why ERC-1271's view call
can never consume a one-time key, and why PQAA uses bind-then-verify.

**The 63/64 rule (331).** A call can forward at most `n − ⌊n/64⌋` of the gas left after its own charges. Asking for more is
not an error: the amount is silently capped. *For us:* the gas checks in `execute` exist because of this (§4).

**Storage pricing (Appendix H, `SSTORE`).** The price depends on three values: at the start of the transaction, now, and
new. *For us:* the first use in a nonce bitmap word costs far more than later uses in the same word.

**Hashing (Appendix D, F).** State roots, code hashes, addresses and signing hashes are all Keccak-256. The paper calls the
uniqueness of a trie root true "within acceptable precision". *For us:* A-KECCAK is an assumption of Ethereum itself, not one we add.
The 160-bit address is the shortest hash in the system (A-ADDR).

**Finality (YP §11).** The paper only says that a head and a finalised block arrive from the Beacon Chain. *For us:* AP5
cannot be derived from execution-layer rules. It rests on A-FFG, and today on BLS signatures, which are not post-quantum.
From 2027-01-07 until Izar, [EIP-8560](https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8560.md) also pauses attester slashings, so the protocol does not penalise breaking finality.
The Ethereum Foundation [expects](https://blog.ethereum.org/2026/12/29/cl-upgrade-jan727) slashing to be re-enabled in Q1 2027.

## 3. Where the Yellow Paper no longer holds

### 3.1 Rules

| Yellow Paper (Shanghai) | Now, or scheduled | Effect on PQAA |
|---|---|---|
| Sender has no code (69; EIP-3607) | Prague: code may be a delegation, `0xef0100 ‖ address`. EIP-8141: no such restriction on frame transactions | "Has code" no longer means "has no ECDSA key" |
| `ORIGIN` "is never an account with non-empty associated code" | False since Prague. In a frame it returns the frame's caller | Never use it for authority |
| Transaction types 0, 1, 2 | Adds 3 (blobs), 4 (set code); EIP-8141 proposes 6 | — |
| Sender is recovered by ECDSA | EIP-8141: `sender` is a field; proof frames verify claims | Allows a post-quantum sender without a relayer |
| Validity is decided before execution | EIP-8141: a `VERIFY` or `PROOF` frame that fails makes the transaction *invalid* | Nodes must run code to validate, hence `MAX_VERIFY_GAS` and the mempool rules |
| Nonce increments before execution | EIP-8141: when `APPROVE` grants payment | A rejected frame transaction consumes no nonce, but the leaf that signed it is public |
| Signing hash is Keccak-256 | EIP-8141: SHAKE256, 40 bytes, of which many uses take 32 | Our 32-byte strategy A message is the first 32 bytes |
| `SELFDESTRUCT` deletes the account | Cancun: only in the transaction that created it. Amsterdam: the leftover balance is no longer burnt | Bitmaps and nonces of an existing account cannot be wiped (see T16 for the exception) |
| Storage or memory only | Cancun: transient storage, cleared after each transaction, and in EIP-8141 between frames | Cannot carry an approval from one frame to another |
| 9 precompiles, code limit 24,576 bytes | 18 at Osaka; 65,536 bytes at Amsterdam | SHA-256 (`0x02`), which LMS uses, has not changed |

### 3.2 Gas

From EELS (`23830a199`), checked against the EIPs at `7107043e` [SPEC].

| Item | Yellow Paper | Osaka | Amsterdam |
|---|---|---|---|
| Plain transfer to an existing account | 21,000 | 21,000 | 21,000 (12,000 + 3,000 + 6,000) |
| Transaction with no value | 21,000 | 21,000 | 15,000 |
| Calldata, non-zero / zero byte | 16 / 4 | 16 / 4, floor 40 / 10 | 16 / 4, floor 64 / 64 |
| Cold account access | 2,600 | 2,600 | **3,000** |
| `CALL` with value, extra | 9,000 | 9,000 | **11,300** |
| Cold `SSTORE`, zero to non-zero | 22,100 | 22,100 | **110,020** (12,100 execution + 97,920 state) |
| New account | 25,000 | 25,000 | **183,600** state gas |
| Contract code, per byte | 200 | 200 | **1,530** state gas, plus hashing |
| Clearing a slot, refund | 4,800 | 4,800 | 11,616 |
| SHA-256 precompile | 60 + 12 per word | the same | the same |

The new idea is **state gas** (EIP-8037): permanent state is metered separately from computation. In ordinary
transactions, state charges come first from a reservoir and then from `gas_left`. The reservoir is only filled when the transaction's gas limit
exceeds the 2^24 execution cap. In almost every ordinary transaction it is empty, so state charges come out of the same gas a call
forwards. In EIP-8141 the two budgets are separate for each frame.

This explains an open question in our Sepolia record. The deployment used 24,695,132 gas against 3,487,396 locally; the 15,695 bytes of code
alone now cost 15,695 × 1,530 = 24,013,350 [ARITH].

LMS verification hashes through precompile `0x02` and creates no state, so Amsterdam leaves its execution cost almost alone.
What gets dearer is the data (the 64-gas floor) and each new bitmap word, grant or approval.

## 4. Finding: `CALL_OVERHEAD` was too low for Amsterdam

**The assumption.** `execute` reverts, consuming nothing, unless it can forward the whole signed `callGas`. The last check
before the call reserves `CALL_OVERHEAD` for the call's own charge
(`contracts/src/PQAuthorityAccount.sol`):

| | Cold target | Delegate's code | Value | Opcodes | Total |
|---|---|---|---|---|---|
| Before the fix | 2,600 | 2,600 | 9,000 | 300 | **14,500** |
| Needed at Amsterdam | 3,000 | 3,000 | 11,300 | 300 | **17,600** |

**The effect.** When the call sends value, the check passes with too little gas and the 63/64 rule silently trims what the target receives.
At the lowest gas limit that `execute` accepts, with `callGas` = 500,000 [TEST]:

| Target, call with value | Short by, Osaka | Short by, Amsterdam |
|---|---|---|
| Cold contract | 0 | 36 gas |
| EOA delegated to a contract (EIP-7702) | 0 | 2,990 gas |

A relayer picks the gas limit, so a relayer can cause this. With a delegated target that needs the full amount and reverts early
otherwise, the inner call failed and **the leaf was consumed** [TEST]. That is the attack P8's gas checks are there to stop
([threat-model.md](threat-model.md) T4, "Burning authority with low gas").

**Severity: low.** The relayer gains nothing and no funds move, but a leaf and a use are lost. It needs a call with value and a
target sensitive to a shortfall of about 3,000 gas. If the target simply runs out of gas, the post-check
still reverts and nothing is lost. Calls without value are not affected.

**Fix.** `CALL_OVERHEAD` is now 20,000 (17,600 plus a margin), with a test of the burn itself. Every contract test
passes under both forks [TEST]. The Sepolia account of 2026-12-06 has no upgrade path and keeps 14,500; a fixed one replaced it on 2026-12-29. Any fixed
constant can be overtaken again, so it must be checked at every fork that reprices calls
(assumption A-GAS, [threat-model.md](threat-model.md) §3). The table and runs in this section
describe the code before the fix.

**A second effect: signed `callGas` values go stale.** Under Amsterdam a target that writes three new slots needs 293,760 more gas for
state alone. `test_zero_selector_call_item_does_not_cover_transfer` failed for this reason: its 200,000 `callGas` no longer
covered the target's storage writes (the test helper now signs 500,000). Contract behaviour is as specified: this is an honest failure, so the leaf is consumed. Do not carry an
unexecuted `Execute` signature across the fork; signers need Amsterdam gas estimates from 2027-01-26.

**The full run before the fix**, at `875cd76` (every contract test except `GasBench*` and `*Fork*`):

| | Passed | Failed | Skipped |
|---|---|---|---|
| `--evm-version osaka` | 158 | 0 | 2 |
| `--evm-version amsterdam` | 150 | 6 | 1 |

The six are the four forwarding tests above, the stale-`callGas` test, and `RustXCheck`, whose `setUp` runs out of gas while loading
test vectors into storage. That one is a limit of the test runner: with a higher
per-test gas limit it passes.

```
cd contracts
forge test --evm-version amsterdam --match-contract GasGrief                 # 4 of 10 fail
forge test --evm-version amsterdam --no-match-contract 'GasBench|Fork'
```

Run with Foundry 1.10.1. Its Amsterdam rules are its own implementation. The measured shortfalls match the EELS constants, but
nothing was run on Sepolia or in EELS for this note.

## 5. What to do next

1. ~~Redeploy the Sepolia account.~~ Done on 2026-12-29: `results/2026-12-29-sepolia-de21100/`.
2. ~~Re-measure the v0.1 gas figures under Amsterdam.~~ Done on 2026-12-27: `bench/README.md` §2 and §3. Verification costs the
   same; an H10/W4 `execute` costs 259,282 gas, or 357,202 when it opens a new bitmap word; deployment costs 24.7 Mgas.

## Appendix: notation used most

| Symbol | Meaning |
|---|---|
| σ, σ[a] | World state; the account at address a (n nonce, b balance, s storage root, c code hash) |
| μ | Machine state: gas, program counter, memory, stack, return data |
| Υ(σ, T) | State after transaction T |
| Π(σ, B) | State after the transactions of block B |
| Θ, Λ, Ξ | Message call, contract creation, code execution |
| A | Substate: self-destructs, logs, touched accounts, refunds, warm addresses and slots |
| I | Execution environment: address, origin, caller, value, data, code, depth, write permission |
| S(T) | Sender of T, by ECDSA recovery |
| KEC, RLP, TRIE | Keccak-256, the serialisation format, a trie's root hash |
