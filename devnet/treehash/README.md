# Devnet-1 for EIPs#12845 (SSZ tree hashes)

Etan Kissling posted a Kurtosis recipe for a devnet of
[EIPs#12845](https://github.com/ethereum/EIPs/pull/12845) on 2026-12-20
([comment](https://github.com/ethereum/EIPs/pull/12845#issuecomment-7893564092)). The PR head was `c3fefb29`.
`devnet-1-treehash.yaml` is a verbatim copy of that recipe. In it:

- every execution client is commented out with a `<… build of EIPs#12845>` placeholder;
- the consensus client is `ethpandaops/nimbus-eth2:8141-treehash-minimal`;
- the preset is minimal, with Gloas at epoch 0 and Heze at epoch 2;
- spamoor sends frame transactions of every shape, plus EOA load;
- Dora is the block explorer.

The devnet can run once one execution client publishes a build.

## Is this machine ready?

```sh
devnet/treehash/ready.sh
```

The script checks five things:

- Docker is running;
- Kurtosis is installed, and its engine runs (the script starts it if it is down);
- our `frame/txid.py` reproduces the hash vectors of the pinned head, `30041216`
  (`--profile SSZ-45U-30041216 SSZ-45U-8250 SSZ-45U-mixed`);
- all three images pull;
- what has moved upstream: the PR head, the recipe, and the newest execution-client builds. It searches
  `ethpandaops/*` and `nethermindeth/nethermind` on Docker Hub for `treehash` and `devnet-1-ssz` tags, reads ethrex's
  tag on `ghcr.io`, and marks a build `NEW` if its
  digest is not one we last ran (`LAST_RUN` in the script; update it after each run).

Upstream news never fails the check. `--upstream` runs only the upstream part.

State on 2026-12-20, on an arm64 Mac (15 CPU, 12 GB for Docker):

- **READY:** all three images have arm64 builds and pull.
- **Smoke run:** a stock devnet (geth + nimbus, minimal preset, Dora) came up under Kurtosis 1.23.0 and made blocks,
  then was removed.
- **No execution-client build of #12845 existed yet.**

Update, 2026-12-21: Etan's recipe now names Nethermind `hegota-devnet-1-treehash-02db62f` and nimbus-eth1
`hegota-devnet-1-ssz`, and `devnet-1-treehash.yaml` follows it. Both images have arm64 builds. The first run
(`results/treehash-devnet-1-a33d1465/`) split the chain on our first leanSPHINCS transaction: Nethermind included
all three valid transactions and refused the retired key. nimbus-eth1 rejected the block, because its build still
implements the leanSPHINCS from before lean-sphincs `27c690a` (36-byte key, 5,646-byte signature). `ready.sh` did not
list these builds, because it searched only `ethpandaops/*` for tags containing `treehash` (fixed 2026-12-22).

Update, 2026-12-22: nimbus-eth1 `204f3026` fixes leanSPHINCS and includes our three valid transactions. The re-run
(`results/treehash-devnet-1-204f3026/`) split at the first Heze block instead: nimbus-eth1 charges a frame
transaction's base cost at 12,000 gas, as devnet-1 specifies, and Nethermind `02db62f` charges 9,000, as the EIP says.

Update, 2026-12-22, later: Nethermind `13f3c72` charges 12,000 too, and the split is gone
(`results/treehash-devnet-1-13f3c72/`). The clients also agree on the 1-byte default-code selectors, vouch,
`SELFDESTRUCT` in frame transactions and EIP-4758.

Update, 2026-12-24: Etan's recipe adds ethrex, `ghcr.io/lambdaclass/ethrex:hegota-devnet-1-treehash`. ethrex `e95c8c5`,
Nethermind `13f3c72` and nimbus-eth1 `204f3026` agree on two fresh devnets, whether ethrex builds the blocks with our
transactions or imports them (`results/treehash-devnet-1-ethrex-e95c8c5/`).

## When a build appears

1. Run `ready.sh`. If the PR head or the recipe has moved, re-pin first: add the new vectors to `frame/upstream/`
   and a profile to `frame/identity_vectors.py`.
2. In `devnet-1-treehash.yaml`, uncomment that client's participant and set its `el_image`.
3. Start the devnet:

   ```sh
   kurtosis run --enclave hegota-treehash github.com/ethpandaops/ethereum-package \
       --args-file devnet/treehash/devnet-1-treehash.yaml --image-download always
   ```

4. Watch Dora and spamoor (`kurtosis enclave inspect hegota-treehash` lists their ports). Heze activates at
   epoch 2, which is slot 16 on the minimal preset.
5. Remove the devnet with `kurtosis enclave rm -f hegota-treehash`.

## Our own transactions

`frame/treehash_builder.py` builds `PqaaLeanAccount` transactions under the rules of `1d62dd5e` (test keys only).
Run it with the patched EELS virtualenv and solc 0.8.30, as `frame/lean_account_run.py`:

```sh
python frame/treehash_builder.py build --out results/treehash-builder-1d62dd5e   # plan.json, preload.json, devnet-1-pqaa.yaml
python frame/treehash_builder.py check --plan results/treehash-builder-1d62dd5e/plan.json
python frame/treehash_builder.py send  --plan results/treehash-builder-1d62dd5e/plan.json --rpc http://127.0.0.1:PORT
```

Until 2026-12-21 it was `frame/c3fefb29_builder.py`, for `c3fefb29`. Its output, in `results/c3fefb29-builder/`, is
invalid at `1d62dd5e`: the leanSPHINCS proofs use the old parameters.

The plan holds one account through its whole operational life. The transactions are sent in this order:

1. a transfer signed by operational key 1;
2. a rotation to key 2, signed by the recovery key and sent and paid by a sponsor;
3. a transfer signed by the old key 1, which must be refused;
4. a transfer signed by key 2.

`devnet-1-pqaa.yaml` is Etan's recipe plus two lines: `network_id` and `additional_preloaded_contracts`. The second
holds the account's code and storage, its sponsors and the recipient. Start the devnet with it in place of
`devnet-1-treehash.yaml`, then run `send` against an execution client's RPC port. `send` checks three things for each
transaction:

- the outcome;
- that the node returns our transaction hash;
- the account's storage afterwards.

It writes `devnet-run.json` next to the plan.

### What changed at `a33d1465`

`a33d1465` (2026-12-21) is `1d62dd5e` with master `fe87cdec` merged in. Between the two heads only `eip-8141.md`
and `eip-8298.md` change: #13001 lifts the `SELFDESTRUCT` ban in frame transactions, and EIP-8298 rewords
which accounts count as created in the current transaction. The hash vectors, the mixed-signature vectors and
`frame_tx_hashes.py` are unchanged, so the `1d62dd5e` pins and `PQAA_RULES=1d62dd5e` stand.

`be55bc25` (2026-12-22) merges master again and changes only `eip-4758.md` and `eip-8209.md`, so the same holds.

`0f923526` (2026-12-24) merges master `ab15ef23`. It changes `eip-4758.md`, `eip-8141.md` and `eip-8560.md` and adds
`eip-8571.md`. The hash, mixed-signature and receipt vectors and `frame_tx_hashes.py` are byte-identical, so the pins
stand. In EIP-8141, #13028 changes the public mempool rules: a transaction may again deploy its own sender, through
the EIP-7997 factory, if the sender pays. The client builds above are older than that change.

`30041216` (2026-12-28) changes only `assets/eip-8141/`. `frame_tx_hashes.py` pads chunks earlier, with the same results, and a Lean proof
for `compute_sig_hash_40` is added. The one new hash vector, `two-blob-hashes`, is pinned; the other vectors are unchanged. `frame/txid.py`
matches all of them, 181/181 fields (`results/identity-30041216/`), and `pqaa`'s Rust hash matches the new one. We did not run the Lean proof.

#12845 merged on 2026-12-30 as `b02c5f5f`, from head `751a03da`. Against `30041216`, EIP-8141's text only gains #13016 (`SELFDESTRUCT` keeps
`tx.sender`), and its hash vectors, `mixed-signatures.json` and `frame_tx_hashes.py` are unchanged. The changes to EIP-8250 were
dropped, so the profile `SSZ-45U-8250` checks a draft that did not merge. `ready.sh` tracks `751a03da`.

### What changed at `1d62dd5e`

`1d62dd5e` is `c3fefb29` with master `9d3f9505` merged in. The hash vectors are byte-identical. The fee fields are
now hashed as `uint128`, which gives the same root for any fee below 2^128, and a fee at or above it is invalid.
Through master (EIPs#12932), leanSPHINCS changed to `ethereum/lean-sphincs` @ `27c690a` (20-byte hashes,
FORS 17×10):

| | `c3fefb29` | `1d62dd5e` |
|---|---|---|
| public key | 36 bytes | 40 bytes |
| message | 32-byte signature hash + 4 zero bytes | 40 bytes only: the wide signature hash, unpadded |
| signature | 5,646 bytes | 6,772 bytes |
| verifier gas | 21,200 | 23,500 (our proof frame limit: 23,600) |

Two changes follow from this.

- **Signer:** `frame/leansphincs_27c690a.py` signs with lean-sphincs' own Python signer, vendored unchanged in
  `frame/upstream/lean-sphincs-27c690a/`. Its hashing is swapped for hashlib's after a byte-for-byte check against
  the upstream sponge. It reproduces the public key of #12845's `mixed-signatures` vector (seed zero), and verifies
  that vector's leanSPHINCS signature with both hash implementations.
- **Account:** `PqaaLeanAccount` built every claim with a 32-byte msg. Under `PQAA_RULES=1d62dd5e`,
  `lean_account_run.WIDE_MSG` gives a 40-byte key a 40-byte msg, and every other key keeps 32 bytes. A zero msg then
  stands for the wide signature hash. The 32-byte rotation digest is padded with 8 zero bytes. There is no ABI or
  storage change. The runtime grows from 533 to 571 bytes, and VERIFY uses 6,771 gas of its 8,000 limit. Under
  every other revision the account bytes are unchanged.

### What `check` covers

`check` uses neither `txid.py` nor `rules.py`. It decodes each transaction with #12845's own `tests.py` and hashes it
with that PR's `frame_tx_hashes.py`, pinned in `frame/upstream/eip-8141-pr12845-1d62dd5e/`. It then verifies every
proof against that signature hash:

- leanSPHINCS with lean-sphincs' verifier and its own pure-Python Keccak (no hashlib), and only with a 40-byte key and
  a 40-byte message;
- secp256k1 with EELS's recover.

It also checks the frame rules: explicit targets, no reserved flag bits, a frame that approves execution targets the
sender, and fees below 2^128. The approval rule is EIP-8141's static one: a frame whose flags include
`APPROVE_EXECUTION` must target `tx.sender`, and a payment-only `VERIFY` frame may target a sponsor. Until 2026-12-21
the check required every `VERIFY` frame to target the sender, which refused valid sponsored transactions.

Then it breaks one thing at a time and requires the check to catch each. A control that changes nothing in a given
transaction is skipped. Any change fails the plan's hashes, so the two controls for the approval rule also name the
problem they must or must not produce. The controls break:

- a proof bit;
- a gas limit;
- a target, made null;
- the execution-approving frame, aimed at another account (must report the approval rule);
- that frame, made payment-only and aimed at another account (must not report it);
- `ELIDED_FLAG`, set;
- the signature, made over master `c1f411a6`'s hash;
- the leanSPHINCS signature, made over the 32-byte signature hash zero-padded to 40 bytes (transfer only);
- the leanSPHINCS claim, given a 32-byte msg as `c3fefb29`'s account built it;
- the fee, set to `max_fee` = 2^128.

The result, in `results/treehash-builder-1d62dd5e/check.json`: 4/4 transactions and 19/19 controls. With the
old rule, the payment-only control fails; with no rule, the execution control does.

### Other checks, run 2026-12-21

- **The account change, executed:** `frame/wide_msg_eels.py` runs the patched account on EELS. EELS is at
  `c1f411a6`, which already resolves a zero 40-byte msg to the wide hash. The keys are 40 bytes, at a contract
  verifier that holds every claim. 15/15 as expected (`results/wide-msg-eels/`):
  - transfer, rotation, old key refused, new key;
  - a 32-byte claim for a 40-byte key is refused;
  - an unpadded rotation digest reverts;
  - 32- and 64-byte keys keep a 32-byte msg;
  - the account deployed from `frame/out/PqaaLeanAccountWide.hex` (the patched init code) has the patched runtime,
    and a transfer, a rotation and the new key work on it (added later on 12-21, with the fix below);
  - control: without the zeroing of the msg's last 8 bytes, the rotation reverts.
- **Mutants:** all 26 `lean_account_run.py` mutants apply and compile with the change.
- **Whole case table:** all 99 frame transactions of `lean_account_run.py`'s case table, built with
  `PQAA_RULES=1d62dd5e`, have the reference's transaction hash. All 93 leanSPHINCS proofs in them verify.
- **Default build unchanged:** with the default `PQAA_RULES=c1f411a6`, the case table (111 transactions) is
  byte-identical to the one on main. Its EELS run matches the merged `frame/results/lean-account/eels.json` in every
  outcome and gas figure (111/111).
- **Reproducible:** two builds give byte-identical files.

### Not yet tested

- No client runs `1d62dd5e`, so nothing has executed these transactions. The account change has run only on EELS
  `c1f411a6`, with a verifier contract that accepts every proof.
- The payload hash comes from our `txid.py` alone: the reference module computes no transaction root.
- `send` has not been run against a node.
- Until the later commit of 12-21, the case table's deploy case used the unpatched init code under
  `PQAA_RULES=1d62dd5e`, so it would have deployed the 32-byte-msg account. The builder's transactions do not deploy
  and were not affected. Fixed: `frame/build.py` builds `PqaaLeanAccountWide`, and the deploy case uses it.
- The recovery signer, rust `pqaa-lean`, signs for 27c690a with `--lean-sphincs 27c690a`
  (`docs/lean-recovery-signer.md` §7). Checked offline with real test keys (`frame/lean_signer_offline.py`); not on a node.
- `m = 40 iff k = 40` fits the two protocol verifiers. A contract verifier with a 40-byte key and a 32-byte message
  could not be used with this account.
