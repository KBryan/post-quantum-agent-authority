"""AP3 differential test (docs/authority-properties.md §4, Phase 4): the Yul range check of the
frame accounts against the window W of the property, on EELS.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_window.py

W(n0, K, h, n) = {q in [0, 2^h) : K(n - n0) <= q < K(n - n0 + 1)} if n >= n0, else {}.

For PqaaFrameAccount (n0 = 0) and PqaaFrameAccountR (n0 in its storage slot 2), at LMS heights 5
and 10, it runs one transaction per (n0, n, q), with the account nonce n and an operational
signature on leaf q, and checks that EELS includes it with VERIFY successful exactly when q is in
W. The nonces are the boundary set of the Phase 2 acceptance: n = n0, the last whole window
n0 + floor(2^h / K) - 1, the first past it, 2^64 - 2 (the largest nonce EELS accepts), and n < n0.
The leaves are each window's edges, lo - 1, lo, hi - 1 and hi, where they exist in the tree, and
leaves 0 and 2^h - 1.

K is a code constant (4) in both accounts, so the K boundaries of the acceptance (K = 1, the
largest K) apply to the Rust signer only (rust/tests/frame_window.rs).

Writes frame/results/eels-window.csv.
"""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_rotation as rot  # noqa: E402
import eels_run as er  # noqa: E402

K = 4
assert rot.K == K and er.K == K
N_MAX = 2**64 - 2  # EELS NonceOverflowError at 2^64 - 1


def w(n0: int, h: int, n: int) -> range:
    if n < n0:
        return range(0)
    lo = K * (n - n0)
    return range(min(lo, 2**h), min(lo + K, 2**h))


def nonces(n0: int, h: int) -> list:
    last = n0 + 2**h // K - 1
    ns = {n0, last, last + 1, N_MAX}
    if n0 > 0:
        ns.add(n0 - 1)
    return sorted(n for n in ns if 0 <= n <= N_MAX)


def leaves(n0: int, h: int, n: int) -> list:
    qs = {0, 2**h - 1}
    if n >= n0:
        lo = K * (n - n0)
        qs |= {lo - 1, lo, lo + K - 1, lo + K}
    return sorted(q for q in qs if 0 <= q < 2**h)


def main():
    rows, bad = [], []
    for lms_type in (5, 6):  # h = 5, 10
        op, rec = rot.tree("op0", lms_type, 2), rot.tree("recovery", lms_type, 2)
        h = op.h
        accounts = [("PqaaFrameAccount", er.ACCOUNT_CODE, 0, er.account_storage(op))]
        for n0 in (0, 3, 2**64 - 4):
            accounts.append(("PqaaFrameAccountR", rot.CODE_R, n0, rot.storage(op, rec, n0=n0)))
        for name, code, n0, st in accounts:
            for n in nonces(n0, h):
                for q in leaves(n0, h, n):
                    steps, _, _ = rot.run_block([rot.op_tx(op, q, n)], st, account_nonce=n, code=code)
                    s = steps[0]
                    accepted = s["outcome"] == "included" and all(f == 1 for f in s["frames"])
                    expected = q in w(n0, h, n)
                    # Outside W the account's VERIFY must be what rejects it, not anything else.
                    why = s.get("error", "")
                    ok = accepted == expected and (accepted or "VERIFY frame failed" in why)
                    rows.append(dict(account=name, h=h, K=K, n0=n0, nonce=n, leaf=q, in_W=expected,
                                     accepted=accepted, ok=ok, outcome=s["outcome"],
                                     error=why))
                    print(("ok  " if ok else "BAD ") + f"{name} h={h} n0={n0} n={n} q={q} W={expected} got={accepted}")
                    if not ok:
                        bad.append(rows[-1])
    results = ROOT / "results"
    results.mkdir(exist_ok=True)
    er.write_csv(results / "eels-window.csv", rows)
    inside = sum(r["in_W"] for r in rows)
    print(f"{len(rows)} cases ({inside} in W, {len(rows) - inside} outside), {len(rows) - len(bad)} ok")
    if bad:
        sys.exit(f"Yul range check differs from W: {bad}")


if __name__ == "__main__":
    main()
