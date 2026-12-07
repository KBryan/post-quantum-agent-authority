# PR #58: TLC runs of the G1 and G4 design models

Raw output of the 19 new configurations of PR #58 (`tla/README.md` §17): `tla/*.out` and the table `tla/SUMMARY.md`.
B = `b16c05d`; models at `581c177`; `G1_Burn_C3.cfg` added at `043ac13` with no model change. Commands: `commands.txt`;
versions: `env.txt`. All results are [MC], bounded, not proofs.

The same `.out` files are committed under `tla/results/` as the reference output of these new configurations (mandate
§2.3: a PR that adds a configuration commits its new reference output there and names it). No existing reference result
changed: the diff of `tla/results/` against B adds 19 files and 19 rows of `SUMMARY.md`, and changes no other line.

Deviation: the runs were made in a separate worktree of this PR's branch (`git worktree add`), not a detached worktree at
the commit (§2.5). Its tracked files matched the commits above when each run started (`git status` clean apart from the
generated outputs); the main working tree's `tla/results/` stayed clean.
