"""Phase 6: leaves a crash costs. A `pqaa frame-sign` process (crash-points build, H) is
SIGKILLed at every pause point (as tests/kill_boundaries.rs does) on a fresh H5/W2 store with
one witness, frame key K = 4 (nonce 0, window [0,4)) or recovery key (floor 0). Then either the
same request is sent again (retry), or, on another fresh store killed at the same point, a
request for another digest (abandon). The store's `next` afterwards is the number of leaves
consumed. Usage: python3 p6-crash.py <pqaa crash-points binary> <scratch> <out.csv>"""
import csv, json, os, subprocess, sys, tempfile
BIN, S, OUT = sys.argv[1:4]
D1, D2 = "0x" + "11" * 32, "0x" + "22" * 32

def fresh(t, mode):
    d, w = f"{t}/primary", f"{t}/witness"
    extra = ["--frame-k", "4"] if mode == "frame" else ["--recovery"]
    subprocess.run([BIN, "keygen", "--dir", d, "--witness", w, "--lms", "H5", "--ots", "W2", *extra],
                   check=True, capture_output=True, env={k: v for k, v in os.environ.items() if not k.startswith("PQAA_")})
    return d

def request(d, mode, digest, pause=None):
    sel = ["--nonce", "0"] if mode == "frame" else ["--recovery-floor", "0"]
    env = {k: v for k, v in os.environ.items() if not k.startswith("PQAA_")}
    if pause:
        env[pause[0]] = pause[1]
    p = subprocess.Popen([BIN, "frame-sign", "--dir", d, *sel, "--sig-hash", digest], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for line in p.stderr:
        if line.startswith("PQAA_PAUSED "):
            p.kill(); p.wait()
            return ("paused", line.split(" ", 1)[1].strip())
    out = p.stdout.read(); p.wait()
    if p.returncode != 0:
        return ("refused", None)
    v = json.loads(out)
    return ("signed", v["leaf"])

def next_of(d):
    p = subprocess.run([BIN, "status", "--dir", d], capture_output=True, text=True, check=True)
    return json.loads(p.stdout)["next"]

rows = []
for mode in ("frame", "recovery"):
    points = []
    k = 0
    while True:
        with tempfile.TemporaryDirectory(dir=S) as t:
            st = request(fresh(t, mode), mode, D1, ("PQAA_PAUSE_AFTER_OP", str(k)))
        if st[0] != "paused":
            break
        points.append(("PQAA_PAUSE_AFTER_OP", str(k), st[1])); k += 1
    points += [("PQAA_PAUSE_AT", a, a) for a in ("generating", "generated", "released")]
    for var, val, where in points:
        row = dict(mode=mode, killed=where)
        for action, digest in (("retry", D1), ("abandon", D2)):
            with tempfile.TemporaryDirectory(dir=S) as t:
                d = fresh(t, mode)
                assert request(d, mode, D1, (var, val))[0] == "paused"
                res = request(d, mode, digest)
                row[f"{action}_result"] = res[0]
                row[f"{action}_leaf"] = res[1]
                row[f"{action}_leaves_consumed"] = next_of(d)
        rows.append(row); print(row, flush=True)
with open(OUT, "w", newline="") as f:
    wr = csv.DictWriter(f, fieldnames=list(rows[0])); wr.writeheader(); wr.writerows(rows)
