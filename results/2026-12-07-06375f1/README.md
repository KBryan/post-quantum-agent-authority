# R3 design: model and reproductions

Run in a **detached worktree** at `06375f1`. Local paths are written `<worktree>`, `<eels>`, `<scratchpad>`, `<tmp>` and
`<home>`. `commands.txt` lists every command, and `summary.txt` each result. The TLC outputs are committed as the
reference `tla/results/RBF_*.out`; `tla/results/SUMMARY.md` gains their seven rows.

- **Model** (`tla/RotationBindFrom.tla`, `tla/README.md` §22): an `n0` bound from the `Rotated` log holds; today's
  operator-given `n0` and the rotation transaction's nonce + 1 (under the nonce-free recovery message) violate
  `Usable`.
- **Reproductions**, asserting today's unsafe behaviour: `rust/tests/phase8_r3_wrong_n0.rs` and, on EELS,
  `frame/phase8_r3_wrong_n0.py`. A wrong first `--n0` binds the key; the account rejects its signatures; the
  correction is refused; a control with the right `n0` is included.

Trial runs of the seven configurations, in a scratch copy, gave the same verdicts and state counts; their traces
differed (two TLC workers), and the docs cite the reference traces.
