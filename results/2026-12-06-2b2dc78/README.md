# G5-R design: RecoveryReplay TLC runs at 2b2dc78

TLC `2026.12.06.191047` (rev `5073dc5`), JDK 17, 2 workers (`tla/run.sh`), in a **detached worktree** at `2b2dc78`.
Each run was under the mandate's 30-minute cap (`tlc_cap.py`); each took 2 s or less. The `.out` files were copied
here and to `tla/results/`, where they are new reference outputs (new configurations). The local worktree path is
written `<worktree>`.

Commands, from `tla/` of the detached worktree:

    for c in RV_Fixed RV_Can_RetiredKeySigned RV_Bug_NoPrecheck RV_Bug_No_format RV_Bug_No_current \
             RV_Bug_No_recovery RV_Bug_No_retired RV_Bug_No_gas; do
      TLA2TOOLS=<tla2tools.jar> ./run.sh RecoveryReplay $c      # via tlc_cap.py: 30-minute cap
    done

| Config | Result |
|---|---|
| `RV_Fixed` | holds: 185,384 distinct states, depth 10 |
| `RV_Can_RetiredKeySigned` | violated as intended (canary), trace 6 |
| `RV_Bug_NoPrecheck` | `NoReplay` violated, trace 4 |
| `RV_Bug_No_format`, `_current`, `_recovery`, `_gas` | `NoReplay` violated, trace 4 each |
| `RV_Bug_No_retired` | `NoReplay` violated, trace 6 |

Before this run, a trial run in the branch worktree had the same verdicts. Its outputs were moved out of `tla/results/`
and are not committed. With two workers, the distinct-state counts of violated runs vary between runs.
