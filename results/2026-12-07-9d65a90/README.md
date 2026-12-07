# G3 option A (implementation): checks at 9d65a90

Run in a **detached worktree** at `9d65a90`. `commands.txt` lists every command, and `summary.txt` each exit code.
Local paths are written `<worktree>`, `<scratchpad>`, `<home>` and `<tmp>`.

**CI steps:** all exit 0.
- Rust: `cargo fmt --check`, `clippy -D warnings`, `cargo test --release` (no failure), the kill-boundary test.
- Contracts: `forge fmt --check`, `forge test`, GasBench. The contracts are unchanged.

`g3u_retiring_unreachable_originals_is_refused` and `g3u_recreated_path_is_the_documented_limit` pass.

**Negative control** (`controls/`). `mutant-no-check.py` reverts both checks to the behaviour before the fix: a
retired replica that cannot be reached is matched by the path as given and silently not marked. It must fail, and it
did (exit 101).

| Test | Under the mutant |
|---|---|
| `g3u_retiring_unreachable_originals_is_refused` (the reproduction, flipped) | fails |
| `retiring_the_only_witness_is_refused_even_with_the_opt_in` | fails (its new refusal assertion) |
| `a_witness_can_be_retired_while_another_survives` | fails (its new refusal assertion) |
| `review_f1_retire_a_deleted_witness_and_add_one_is_refused` | fails (its new refusal assertion) |
| `review3_former_primary_cannot_vouch_for_a_retire` | fails (its new refusal assertion) |
| `g3u_recreated_path_is_the_documented_limit` | passes, as expected: the boundary holds under both codes |

The mutant was applied in the detached worktree and reverted afterwards (`git checkout`). No reference output under
`tla/results`, `frame/results` or `bench` changed. The model is unchanged from #67 (`SF_RuleA` holds).
