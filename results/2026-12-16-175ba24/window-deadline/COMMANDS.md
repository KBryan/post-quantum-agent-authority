# Window deadline study: TLA+ results at `175ba24`

Machine: 15 cores, 24 GiB, macOS 26.6.2. TLC `2026.12.06.191047 (rev: 5073dc5)` on OpenJDK 17.0.21.1.

From the repository root:

```sh
cd tla/privacy
./gen.sh
JAVA=/opt/homebrew/opt/openjdk@17/bin/java ./run.sh PrivacyRoster <Config>
```

Run for all 14 `PR_*` configurations. `tlc/<Config>.out` is a copy of `tla/privacy/results/<Config>.out`.

Budgets: 10 min per expected violation, 30 min per positive run. Every run finished in about a second.

The model is unchanged at `af8c6cd`, which adds only a Rust test.
