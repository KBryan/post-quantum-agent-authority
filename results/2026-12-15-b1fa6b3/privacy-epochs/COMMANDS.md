# Larger-bounds privacy model: raw results at `b1fa6b3`

TLC `2026.12.06.191047 (rev 5073dc5)` on OpenJDK 17.0.21.1. Machine: 15 cores, 24 GiB, macOS 26.6.2.

Commands, from `tla/privacy/`:

```sh
./gen.sh
JAVA=/opt/homebrew/opt/openjdk@17/bin/java ./run.sh PrivacyEpochs <Config>
```

Budgets:

- 10 minutes for each expected violation;
- 30 minutes for each positive run with no earlier result.

`PE_Safe_Big` took 15 min 38 s: 53,554,359 distinct states, depth 18, 0 left on queue. An earlier
exploratory run before the commit gave the same count, in 14 min 28 s. Every other configuration
finished in under 5 s.

Violation state counts depend on the order of TLC's two workers, so they differ slightly from the
exploratory runs. The recorded runs are the ones in `tlc/`.

The first exploratory version of the model had no `SingleBatch` knob. Its counterexample under the
intended-safe configuration (`Submit(s1)`, `Submit(s3)`, `Fire(1)`) is reproduced at this commit by
`PE_Bug_SplitBatch`.
