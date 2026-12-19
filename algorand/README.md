# Algorand baseline: native Falcon and the same LMS, measured on the AVM

Steps 1–6 of [`specs/algorand-native-pq-baseline.md`](../specs/algorand-native-pq-baseline.md). Test tooling
only: nothing here is deployed, holds value, or changes the Ethereum code.

Evidence tags: **[SIM]** is read from algod's `/v2/transactions/simulate` on the localnet below, with no
override. **[INSP]** is read in go-algorand at the pinned tag. **[ARITH]** is computed from those.

## 1. Result

| On the AVM, per verification | Opcode units | Smallest group | Signature |
|---|---|---|---|
| **Falcon-DET1024, `falcon_verify`** | **1,703–1,704** | 2 transactions (for bytes, not units) | 1,229–1,234 B |
| **LMS H10/W4, N32** (PQAA's set) | 25,285 average; 44,156 worst case | 3 | 2,512 B |
| LMS H10/W4, N24 | 19,771 average; 34,476 worst case | 2 | 1,504 B |
| LMS H10/W2, N24 | 13,795 average; 19,824 worst case | 3 (for bytes) | 2,704 B |
| LMS W8, either width | 156,506–204,598 average | 7–13 observed; **the worst case does not fit 16** | 784–1,456 B |
| LMS W2, N32 | **does not fit** | — | 4,464–4,624 B |

[SIM; worst cases ARITH, from a fit that is exact on all 20 samples of each set]. A logic signature has 20,000
units per transaction in its group, so 320,000 at most. Full table:
[`lms-matrix.csv`](results/v5.1.2-stable/lms-matrix.csv).

- **The native primitive costs about 1/15 of the same chain's contract-code LMS** at H10/W4 N32 (25,285 / 1,704).
  This is not mostly our program: 72% of the LMS units are the `sha256` opcode itself. Those alone are about
  18,000 units, still more than 10 times Falcon [ARITH].
- **LMS does fit the AVM at W4.** PQAA's set needs a group of three, and bytes alone already require three. At
  N24/W4 the group is two, as for Falcon.
- **The limits fall differently from the EVM's.** There, W2 has the cheapest verification. Here W2/N32 cannot
  be computed at all with the `sha256` opcode: the last hash covers 22 + 133 × 32 = 4,278 bytes, and no AVM
  value may exceed 4,096. The signature is also over that limit as one argument. Splitting the argument would not help.
- **W8 is not dependable.** Its cost depends on the message. Typical signatures fit, the worst case (321,264 to
  415,769 units) does not, and the signer learns which only from the digest. A stateful signer that does not count
  hashes first could burn a leaf on a signature that cannot be used.

Units are AVM opcode units. They are not gas, and nothing here converts between them.

**These are v13 costs, the ones live today.** AVM v14 changes several of the conclusions above: see §6.

## 2. What this does not show

- **LMS here is only a signature check.** A logic signature cannot write state, so nothing consumes a leaf or
  binds it to a nonce. A PQAA account on Algorand would need an application for that. Its cost was not measured.
- **Native Falcon accounts were not measured.** They exist (§4) and need no program. [INSP] only.
- **Falcon-DET1024 is not FIPS 206.** It is Algorand's deterministic variant, in compressed format. FN-DSA is
  still a draft.
- **The TEAL is not optimised to the limit.** W2/N24 and W4 chains are unrolled; W8 uses a loop.
- One node implementation, on one localnet.

## 3. Checks behind the numbers

`measure.py` writes no CSV unless all of this passes [SIM]:

- **LMS, 237 cases against `verify_hss` in `frame/lms.py`:** 66 accepted, 157 refused, 14 valid signatures that do not
  fit (W1, and W2/N32). No disagreement. The cases are every LMS vector in `contracts/test/vectors/` (RFC 8554,
  RFC 9858, Rust, Python, hbs-lms), `q` = 0 and 2^H − 1, messages of 0 and 900 bytes, and the plan's refusals for
  four parameter sets. A refusal counts only if the program made it, not a size or budget limit.
- **Mutants:** 6 of 6 caught, including the three the plan names (checksum, truncation, leaf index).
- **One check is redundant.** Removing `q < 2^H` changes no verdict, because a larger `q` needs more path nodes than
  the exact-length signature holds, and the program fails on that read. The check stays, as in Solidity.
- **Falcon:** the control is accepted and 9 of 9 bad inputs are refused.

Units are exactly `base + slope × (chain hashes) + (zero bits in q)`. The last term is one `swap` for each left child.

## 4. Pinned versions and facts

go-algorand **v5.1.2-stable**, commit `395260b9073211c64c0d45d33f4dc9e0c92c2a27`; image `algorand/algod`
`sha256:6b42341b…18d0d5`. Consensus **v43**, the current version (`protocol/consensus.go:293`). Logic signatures go up
to **AVM v13** (`config/consensus.go:1559`; v43 keeps it). `measure.py` refuses any other build or consensus. The
image's own dev template runs the unreleased `future` protocol, so `localnet/template.json` replaces it.

| Fact [INSP] | Value | Source at the tag |
|---|---|---|
| `falcon_verify` | 1,700 units, AVM v12, key of 1,793 bytes | `data/transactions/logic/opcodes.go:860` |
| `falcon_verify` with a 512 variant | AVM v14, **not live** | `opcodes.go:89`, `:861`; `config/consensus.go:1596` |
| `sha256` | 35 units at any length | `opcodes.go:694` |
| Logic signature budget | 20,000 per transaction, pooled over the group | `config/consensus.go:1086`, `:1485` |
| Group size | 16 | `config/consensus.go:1090` |
| Program size | 16,000 bytes; beyond 1,000 per transaction in the group, each byte adds to the fee | `config/consensus.go:1507`, `:1568` |
| Argument size | pool of 1,000 bytes per transaction in the group; more cannot be bought | `config/consensus.go:1084`; `data/transactions/verify/txn.go:355` |
| Longest AVM value | 4,096 bytes | `config/consensus.go:1720` |
| Application call budget | 700 | `config/consensus.go:1209` |
| Application arguments; notes | 16,384 bytes; 4,096 bytes | `config/consensus.go:1567`, `:1565` |
| Native Falcon-1024 account signatures | on since consensus v42; 2 minimum fees on top of the base fee | `config/consensus.go:1563`; `data/transactions/sig_scheme.go:77` |
| Native Falcon-512 and ML-DSA accounts | `future` only, **not live** | `config/consensus.go:1597`, `:1605` |

The plan's two sources disagreed on when native Falcon accounts arrived. The v5.0.0-stable release notes
(2026-08-12) settle the release: it is the consensus upgrade that brings "native Falcon-1024 account signatures".
When mainnet activated it was not checked.

**How the LMS signature is carried:** as one logic signature argument. Notes are part of the transaction ID that the
signature covers, so they cannot hold it. Application arguments have the same problem. The argument pool
therefore sets a minimum group of ⌈signature bytes / 1,000⌉.

Arguments are covered by no signature. In v43 a third party can append an unused one in flight; `future`
forbids it (`config/consensus.go:1599`). It changes neither the transaction ID nor the verdict.

## 5. Reproduce

Needs Docker and Python 3. Nothing is installed on the host.

```
cd algorand
./localnet.sh start                    # tests and builds the Falcon helper, starts algod on 127.0.0.1:4101
python3 -m unittest test_measure       # offline
python3 measure.py --check             # about 6 s
python3 measure.py --measure --out results/v5.1.2-stable   # check, then the CSVs; about 20 s
docker cp vectors/falcon-det1024.json pqaa-algod:/tmp/v.json && docker exec pqaa-algod falcon-vectors --check /tmp/v.json
./localnet.sh stop
```

Signatures cover the transaction ID, which includes the localnet's random genesis hash. A new localnet therefore gives
other samples. Two networks were compared: the fits, worst cases and their group sizes, program sizes, Falcon units
and all refusals were identical; sampled averages and ranges, and Falcon signature sizes, moved.

A Falcon program is 1,801 or 1,804 bytes, and 1,703 or 1,704 units. The assembler adds an `intcblock` when the program's
address would otherwise be a point on the Ed25519 curve (`data/transactions/logic/assembler.go:2298`).

| File | Content |
|---|---|
| `teal/falcon_lsig.teal`, `teal/lms_verify.teal` | the two programs |
| `falcon-vectors/` | deterministic Falcon keys and signatures, with the library go-algorand pins (v0.2.0) |
| `vectors/falcon-det1024.json` | its output |
| `results/v5.1.2-stable/` | `falcon.csv`, `lms-matrix.csv`, `refusals.csv` |
| `results/v14-b0c7623/` | the same three files under AVM v14, and `harness.patch`, which makes this harness produce them |

## 6. AVM v14 (not live)

Measured 2026-12-19 on go-algorand master `b0c76239` (image `sha256:eaaee411…2035efa`), protocol `future`, with the same
checks: 66 accepted, 157 refused, 14 that do not fit, 6 of 6 mutants, 9 of 9 Falcon refusals. v14 can still change.

| Per verification | v13 average (worst case) | v14 average (worst case) [SIM; worst ARITH] |
|---|---|---|
| Falcon-DET1024 | 1,703–1,704 | 1,418–1,419 |
| LMS H10/W4, N32 | 25,285 (44,156) | 13,765 (22,083) |
| LMS H10/W4, N24 | 19,771 (34,476) | 11,263 (17,667) |
| LMS H10/W2, N24 | 13,795 (19,824) | 10,376 (12,935) |
| LMS H10/W8, N32 | 204,598 (415,769, does not fit) | 118,097 (230,328, 12 transactions) |

- **Falcon's lead falls from about 15 times to about 10 times** at H10/W4 N32.
- **W8's worst case fits a group.** The warning in §1 that W8 is not dependable holds for v13 only.
- **W2/N32 still does not fit.** The 4,096-byte value limit is unchanged.
- **Signature bytes no longer set the group size.** `future` lets a group pay for argument bytes beyond 1,000 per
  transaction (`data/transactions/verify/txn.go:303`). Our groups keep two transactions because a separate account pays
  the fee. The extra fee was not measured.
- **Why:** `sha256` goes from 35 units to 8 + 1 per 64 bytes (go-algorand #6817), so 9 for a chain step. `replace2` goes
  from 1 to 3 on our 55-byte buffer (#6805), and a chain step uses it twice. A step costs 17 units instead of 39. Building
  the buffer with `concat` instead costs 14 [SIM]; the program here was not changed to do so.

To reproduce: `git apply algorand/results/v14-b0c7623/harness.patch`, then the commands in §5 with `--out results/v14-b0c7623`.
