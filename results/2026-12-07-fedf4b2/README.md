# R3 implementation: CI steps, EELS reproduction, e2e and negative controls

Run in **detached worktrees** at `fedf4b2`. Local paths are written `<worktree>`, `<mutant>`, `<eels>`, `<scratchpad>`,
`<tmp>` and `<home>`. `commands.txt` lists every command, and `summary.txt` each result.

- **CI steps**: fmt, clippy, `cargo test --release` (156 tests) and the kill-boundary test, all exit 0.
- **EELS** (`frame/phase8_r3_wrong_n0.py`, flipped): `--n0` no longer binds; the `Rotated` log from EELS does, and the
  new key's transactions are included.
- **End to end** (`frame/rust_signer_e2e.py`): all ok, and equal to the committed reference apart from key bytes and
  temporary paths, so no new reference is committed.
- **Negative controls** (`controls/`): dropping the log's key check (C1), its account check (C2), or letting `--n0`
  bind again (C3) each fails a flipped test.
