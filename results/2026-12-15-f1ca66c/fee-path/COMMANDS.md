# Fee path study: raw results at `f1ca66c`

TLC `2026.12.06.191047 (rev 5073dc5)` on OpenJDK 17.0.21.1. Machine: 15 cores, 24 GiB, macOS 26.6.2.

Commands, from `tla/privacy/`:

```sh
./gen.sh
JAVA=/opt/homebrew/opt/openjdk@17/bin/java ./run.sh PrivacyFee <Config>
```

Configurations, each with a 10-minute budget; all finished in under 2 s:

- `PF_Safe`
- `PF_Can_ActBoth`, `PF_Can_Refuse`
- `PF_Bug_Tiered`, `PF_Bug_PerActionBilling`, `PF_Bug_DirectRelay`, `PF_Bug_OwnerPays`

An exploratory run before the commit stopped `PF_Bug_Tiered` at 14 distinct states, not 13. The
first violation reached depends on the order of TLC's two workers. The recorded run is the one in
`tlc/`.
