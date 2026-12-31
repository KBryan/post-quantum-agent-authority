# The accounts under EIPs #13074 (hashed leanSPHINCS claim key)

Recorded 2026-12-31 with `frame/any_msg_eels.py`. EIPs #13074 is **open** (head `c4450318`); its text can still change.

#13074 puts `keccak256(public key)`, 32 bytes, in a leanSPHINCS claim and moves the 40-byte key into the proof. The msg stays 40
bytes. `PqaaLeanAccountWide` and `PqaaClaimAccountR` take the msg length from the key length (40 for a 40-byte key, otherwise 32), so
with a hashed key they ask for a 32/32 claim, which the verifier never accepts. `controls/` shows it with valid signatures: the
lean account refuses its own key and its recovery reverts; the claim account's LMS transfers work and its recovery reverts.

`frame/any_msg.py` makes both accounts accept a claim with a msg of either length, first 40 bytes, then 32, as the EIP's default code
does. No verifier address, ABI or storage change. The builds are opt-in, `PqaaLeanAccountAnyMsg` and `PqaaClaimAccountRAnyMsg`; every
older file in `frame/out` is unchanged. They work with #13074's claim and with master's 40-byte key.

| Run | leanSPHINCS claim | As expected [TEST] |
|---|---|---|
| `lean-hash/`, `lean-key/`: `lean_account_run.py`'s cases, 26 mutants | #13074; master | **111/111** each |
| `claim-r-hash/`, `claim-r-key/`: `claim_account_r_run.py`'s cases, 27 mutants | #13074; master | **111/111** each |
| `lengths/`: recovery keys with 32-byte msgs, and the change with one line removed | #13074 | **15/15** |
| `controls/`: the builds without the change | #13074 | **4/4** (three of them failures of the account) |
| `verifier.json`: #13074's verifier, 10 malformed or foreign proofs | #13074 | **12/12** |

## Gas, `PqaaLeanAccountAnyMsg`

| | #13074 | Master's 40-byte key |
|---|---|---|
| Transfer, charged (the floor) | 345,832 | 344,424 |
| Rotation by a sponsor, charged | 365,912 | 364,504 |
| The rotation's execution frame | 32,464 | 42,464 |

The hashed key costs 1,408 gas more per transaction, for 32 more bytes. A key then fills one storage slot, which saves 10,000 execution
gas in a rotation (hidden by the floor) and the second slot's 97,920 state gas where that slot was empty. The VERIFY frame uses 6,748
gas with leanSPHINCS; the second claim test adds about 50 with a 32-byte msg (6,797).

## Limits

- No client implements #13074 or lean-sphincs `27c690a` in EELS. The harness replaces EELS's leanSPHINCS verifier, in memory, with the
  function in the EIP's text over the vendored upstream signer. Signatures are real; the keys are test keys.
- The rest is `c1f411a6`: its encoding and signature hash, not the SSZ hashes that master has since #12845. Not run on Nethermind or geth.
- `pqaa-lean` cannot sign for these builds: it finds the revision by key length and pins the runtime's hash, so it refuses them.
  `treehash_builder.py` also still builds master's claim.
- An existing account keeps its code, so this needs a new deployment. A stored 40-byte key also stops working if #13074 activates:
  accounts must be created with the hash.
