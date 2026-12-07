# Kill the concurrent frame-sign targets at signalled boundaries (Phase 8 stage 2 side PR)

Raw output; commands in `commands.txt`, versions in `env.txt`. Temporary paths replaced by `<tmp>/`.

| Run | Result |
|---|---|
| fmt, clippy `-D warnings` (default and `crash-points` builds) | pass |
| `cargo test --release` (`test.log`) | 132 passed, 0 failed (the moved test is no longer in this suite) |
| Kill tests (`kill.log`) | 4 passed (3 before, plus the moved test) |
| Moved test, 10 runs on an idle host | 10 passed; 159 to 163 requests, 15 to 19 kills, 74 to 85 refused |
| Moved test, 5 runs with 30 busy loops on 15 cores | 5 passed; 161 to 167 requests, 17 to 23 kills, 76 to 85 refused |
| M1: no inter-process lock | fails in 3 of 3 runs: racing state-file writes ("No such file or directory" on a state file's rename) |
| M2: the binary ignores `PQAA_PAUSE_AFTER_OP` | fails: "round 0: the highest nonce's target ended without pausing" |

[TEST]. The idle and loaded runs are on one machine. The former failure mode (the kill landing after the process had
finished) depended on the host; the test now kills at a boundary the process reports, and fails, rather than passing
with less coverage, if the highest nonce's target ends without pausing.
