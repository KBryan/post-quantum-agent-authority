"""Phase 6: wall time of one `pqaa frame-sign` process (load key, tree cache and state, sign,
exit), before Phase 4 (189c733) and at H. Usage: python3 p6-cli.py <scratch> <out.csv>"""
import csv, hashlib, os, subprocess, sys, tempfile, time
S, OUT = sys.argv[1], sys.argv[2]
BINS = {"pre4": f"{S}/p6-pre4/rust/target/release/pqaa", "H": f"{S}/p6/rust/target/release/pqaa"}
MEASURE = f"{S}/p6/rust/target/release/examples/measure"
N = 20
rows = []

def sign_calls(binary, d, start, tag):
    out = []
    for i in range(start, start + N):
        h = "0x" + hashlib.sha256(f"{tag}{i}".encode()).hexdigest()
        t = time.perf_counter()
        p = subprocess.run([binary, "frame-sign", "--dir", d, "--nonce", str(i), "--sig-hash", h],
                           capture_output=True, text=True)
        out.append((time.perf_counter() - t) * 1e3)
        assert p.returncode == 0, p.stderr
    return sorted(out)

for lms in ("H10", "H15", "H20"):
    for rnd, order in ((1, ("pre4", "H")), (2, ("H", "pre4"))):
        for name in order:
            with tempfile.TemporaryDirectory(dir=S) as t:
                d, w = f"{t}/primary", f"{t}/witness"
                subprocess.run([BINS[name], "keygen", "--dir", d, "--witness", w, "--lms", lms, "--ots", "W4",
                                "--frame-k", "1"], check=True, capture_output=True)
                v = sign_calls(BINS[name], d, 0, "cli")
                rows.append(dict(commit=name, round=rnd, lms=lms, ots="W4", bound=0, calls=N,
                                 mean_ms=round(sum(v) / N, 3), p50_ms=round(v[N // 2], 3), max_ms=round(v[-1], 3)))
                print(rows[-1], flush=True)
# H only: H20 with a long history (synthetic, measure inject).
with tempfile.TemporaryDirectory(dir=S) as t:
    d, w = f"{t}/primary", f"{t}/witness"
    subprocess.run([BINS["H"], "keygen", "--dir", d, "--witness", w, "--lms", "H20", "--ots", "W4", "--frame-k", "1"],
                   check=True, capture_output=True)
    for bound in (100000, 1048000):
        subprocess.run([MEASURE, "inject", d, str(bound), w], check=True)
        v = sign_calls(BINS["H"], d, bound, "hist")
        rows.append(dict(commit="H", round=1, lms="H20", ots="W4", bound=bound, calls=N,
                         mean_ms=round(sum(v) / N, 3), p50_ms=round(v[N // 2], 3), max_ms=round(v[-1], 3)))
        print(rows[-1], flush=True)
with open(OUT, "w", newline="") as f:
    wr = csv.DictWriter(f, fieldnames=list(rows[0]))
    wr.writeheader(); wr.writerows(rows)
