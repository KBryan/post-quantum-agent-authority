"""What n0 a sponsor-sent rotation may install: PqaaFrameAccountR's operational path on EELS.

Such a rotation leaves the account's nonce where it was (frame/results/sponsor-sender). R cannot receive one, so
each case starts from the storage it would leave: the tree T1 with a signed n0, at account nonce 7 or 8. R's code
is unchanged. T1 is H5 with K = 4: 8 windows, for nonces n0 to n0 + 7.

    <eels 52ca492>/.venv/bin/python frame/eels_start_nonce.py      # writes frame/results/eels-start-nonce.csv
"""
import csv
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_rotation as e  # noqa: E402

IN, NO = "included", "rejected"
CASES = [
    # n0, account nonce, [(transaction, outcome)], what it shows
    ("n0 = nonce", 7, 7, [(e.op_tx(e.T1, 0, 7), IN), (e.op_tx(e.T1, 4, 8), IN)]),
    ("n0 = nonce + 1: locked", 8, 7, [(e.op_tx(e.T1, 0, 7), NO), (e.op_tx(e.T1, 0, 8), NO)]),
    ("n0 = nonce + 1: another recovery unlocks it", 8, 7,
     [(e.op_tx(e.T1, 0, 7), NO), (e.rot_tx(e.R, 1, 7, e.rotate_data(e.T2), retiring=e.word0(e.T1)), IN),
      (e.op_tx(e.T2, 0, 8), IN)]),
    ("thief took 2 nonces: two windows are skipped", 5, 7, [(e.op_tx(e.T1, 0, 7), NO), (e.op_tx(e.T1, 8, 7), IN)]),
    ("thief took 7 nonces: the last window", 0, 7, [(e.op_tx(e.T1, 28, 7), IN)]),
    ("thief took 8 nonces: nothing left", 0, 8, [(e.op_tx(e.T1, q, 8), NO) for q in (0, 28, 31)]),
]


def main():
    rows = []
    for name, n0, nonce, txs in CASES:
        steps, post, after = e.run_block([t for t, _ in txs], e.storage(e.T1, e.R, n0=n0, floor=1), nonce)
        got = [s["outcome"] for s in steps]
        want = [w for _, w in txs]
        ok = got == want and all(all(s["frames"]) for s in steps if s["outcome"] == IN)
        rows.append(dict(case=name, n0=n0, account_nonce=nonce, expected=" ".join(want), got=" ".join(got),
                         account_nonce_after=after, n0_after=post[2], ok=ok))
        print("ok " if ok else "BAD", rows[-1], [s.get("error") for s in steps if "error" in s])
    with open(ROOT / "results" / "eels-start-nonce.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    sys.exit(not all(r["ok"] for r in rows))


if __name__ == "__main__":
    main()
