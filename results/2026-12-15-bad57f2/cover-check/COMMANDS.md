# Cover check study: raw results at `bad57f2`

Machine: 15 cores, 24 GiB, macOS 26.6.2. TLC `2026.12.06.191047 (rev: 5073dc5)` on OpenJDK 17.0.21.1.

From the repository root:

```sh
cd tla/privacy
./gen.sh
JAVA=/opt/homebrew/opt/openjdk@17/bin/java ./run.sh PrivacyRoster <Config>
```

Run for each of `PR_Safe`, `PR_Safe_HonestNoChecks`, `PR_Can_CoverInstall`, `PR_Can_Discard`, `PR_Bug_NoCoverCheck`, `PR_Bug_NoRealCheck`, `PR_Bug_InstallEarly` and `PR_Bug_ShortWindow`. `tlc/<Config>.out` is a copy of `tla/privacy/results/<Config>.out`.

Budgets: 10 min per expected violation, 30 min per positive run. Every run finished in about a second.
