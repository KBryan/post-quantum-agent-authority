# chaum-privacy-research (research prototype)

**Not for production. Not a mixnet. Not claimed to be anonymous or post-quantum secure.**

This crate is a small reconstruction of the mechanisms in Chaum's 1979 memorandum
(UCB/ERL M79/9), built with modern primitives. It exists for the experiments of
[`docs/research/`](../../docs/research/README.md), and it shows message transformations and
specific attacks.

Read the tests as **demonstrations under stated conditions**, never as evidence of anonymity:

- the honest-mix condition;
- the batch condition (at least two honest items);
- fixed item size.

## What it contains

| Module | Mechanism | Source |
|---|---|---|
| `layer` | One sealed layer: ML-KEM-768 + HKDF-SHA-256 + ChaCha20-Poly1305. Encapsulation is derandomised with a sender-held `m`, so receipts can be checked by re-sealing | M79/9 `K(R, X)`, p. 2 |
| `cascade` | Mixes in processing order, fixed item size per hop, replay cache, lexicographic batch output, signed accepted and output lists, per-epoch keys announced under the mix's signing key | Equations (2)–(4), receipts p. 3, countermeasures pp. 4–5 |
| `reply` | One-use return addresses | Equations (5)–(8); (6) read with message part `Rₐ(M)` |
| `roster` | Issuer, pseudonyms, signed rosters, and the isolated `AuthorityVerifier` | Rosters and elections, pp. 5–6 |
| `sig` | In-memory LMS H5/W4 signing, using `pqaa_signer::lms` **read-only** | — |

## Dependencies and why

| Crate | Version | Why |
|---|---|---|
| `pqaa-signer` | path `..` | The repository's RFC 8554 code, reused unchanged for pseudonym, issuer and mix signatures |
| `ml-kem` | `=0.3.8`, feature `hazmat` | CP7: unlinkability against a quantum adversary who has recorded traffic needs a PQ KEM in every layer. `hazmat` gives `encapsulate_deterministic`, which the receipts need |
| `chacha20poly1305` | `=0.11.0` | AEAD per layer. It rejects any modification, which the tagging tests rely on |
| `hkdf` | `=0.13.0` | Derives each layer's key and nonce from the KEM shared secret |
| `sha2`, `getrandom` | already in the dependency tree | Hashing; OS randomness |

None of these is reimplemented here. The KEM–DEM composition and its nesting are **not
assessed** (`docs/research/privacy-threat-model.md` CP7).

## Run

```sh
cd rust/chaum-privacy-research
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The crate is its own workspace root (`[workspace]` in `Cargo.toml`). Building it does not
touch the production signer's build or lock file.

## Limitations

- `sig::Signer` keeps its leaf counter in memory. It has none of AP1/AP2's durability, and
  copying or restarting it reuses leaves.
- Fixtures derive keys from public labels. Only `prepare`, `reply::make` and `random32` use OS
  randomness.
- There is no network, timing, dummy traffic or delay. Timing leakage is outside the prototype.
- Receipts cover dropping only. A mix that outputs a wrong but well-formed item for an input it
  accepted can be proven wrong only with the same evidence (the re-sealed input is in the
  accepted list and the expected output is missing).
