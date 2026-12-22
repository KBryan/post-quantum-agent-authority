#!/usr/bin/env python3
"""One-line mutants of the verifier. Each must make the suite fail. Writes evidence/mutation.json."""
import json, os, pathlib, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
C, A, P = "core.py", "authority.py", "predicates.py"
M = [
    (C, 'k256(b"\\x00", data)', 'k256(b"\\x01", data)'), (C, 'k256(b"\\x01", l, r)', 'k256(b"\\x01", r, l)'),
    (C, 'EMPTY_ROOT = k256(b"\\x02")', 'EMPTY_ROOT = k256(b"")'), (C, 'k256(b"\\x03", k256(message.encode()), k256(signature))', 'k256(b"\\x03", k256(message.encode()))'),
    (C, 'if rcpt["status"] != 1:', 'if False:'), (C, 'e["token"] in tokens and any(', 'any('),
    (C, 'start + 86400:\n        return "fail", "block', 'start + 86401:\n        return "fail", "block'),
    (C, 'if ops and not any(ops):', 'if False:'), (C, 'p["until"] > day)', 'p["until"] >= day)'),
    (C, 'after[0]["publicKey"] if after', 'after[-1]["publicKey"] if after'), (C, 'if want != att["message"]:', 'if False:'),
    (C, 'if a != b:\n        raise RuntimeError', 'if a and not b:\n        raise RuntimeError'),
    (C, 'if rcpt["chainId"] != e["chain"]:', 'if False:'), (C, 'if e["day"] != day:', 'if False:'),
    (A, 'if ident.owner(pos) != who:', 'if False:'), (A, '"end": ident.leaves(who, pos)', '"end": (INF, INF, INF)'),
    (A, 'live = [b for b in binds if b["B"] <= ts]', 'live = [b for b in binds if b["B"] < ts]'),
    (A, 'max(ts, s.get("activated_at", ts))', 'ts'), (A, 'if not verify_sig(s["algorithm"], pk, ca, unhex(d["possession"])):', 'if False:'),
    (A, 'elif out and not verify_sig(', 'elif out and False and not verify_sig('), (A, 'if by != who or low(tx["from"]) != who:', 'if False:'),
    (A, '("true", "") if inside[-1]["key"] == low(key)', '("true", "") if any(b["key"] == low(key) for b in inside)'),
    (A, 'own or tok in tokens', 'own'), (A, 'whole and not (day_wallets & code)', 'whole'), (A, 'h not in cited and w & known', 'False'),
    (A, 'ident.owner(head) != mine[-1]["owner"]', 'False'), (A, 'if key_ok and all(' if False else 'and key_ok and all(', 'and all('),
    (A, '"unknown" if transferred or not ident.ok', '"unknown" if not ident.ok'), (A, 'att["publicKey"], anchor, ev.ts[anchor[0]])', 'att["publicKey"], pos(cited[0]) if cited else anchor, ev.ts[anchor[0]])'),
    (A, 'if log is None:\n        return "unknown", None', 'if log is None:\n        return "true", None'),
    (A, 'if not any(p == sp and to == who for p, _, to in ident.moves) or not out[-1]["pos"] < sp < pos:', 'if False:'),
    (P, '"false" if "false" in values else "unknown" if set(values) != {"true"}', '"unknown" if "unknown" in values else "false" if set(values) != {"true"}'),
    (P, 'if done and all(low(l["address"]) != ev.c["coordinator"] for l in done):', 'if False:'),
    (P, 'int(words(done[0]["data"])[0], 16) != 1 or need != have or not ready', 'int(words(done[0]["data"])[0], 16) != 1 or not ready'),
    (P, 'int(words(done[0]["data"])[0], 16) != 1 or need', 'need'), (P, 'if ts > min(got[0]["expiry"], int(words(ready["data"])[1], 16)):', 'if ts > got[0]["expiry"]:'),
    (P, 'if next(ev.of("coordinator", "cancelled", ih, before=pos), None):', 'if False:'),
    (P, 'if hx(intent_hash(intent)) == ih and payload_hash(p) == intent["payloadHash"]:', 'if True:'),
    (P, 'if k256(rfc8785.dumps(d)) == got[1][3]', 'if True'), (P, 'action["amount"] <= int(m["maxAmount"]) and', ''),
    (P, 'm["notBefore"] <= ts < m["notAfter"]', 'True'), (P, 'l["address"] == ev.c[name] and l["pos"] < pos', 'l["address"] == ev.c[name] and l["pos"][0] <= pos[0]'),
    (P, 'l["address"] == ev.c[name] and l["pos"] < pos', 'l["address"] == ev.c[name] and l["pos"][0] < pos[0]'),
    (P, 'and reg[label[n]] < at for n', 'for n'), (P, '(expiry and expiry <= ts)', 'False'),
    (P, 'elif name == "trust" and t[0] == T["revoked"]:', 'elif False:'), (P, 'if denied or u[0] == 1:', 'if u[0] == 1:'),
    (P, 'if len(path) - 1 >= c["maxPathLength"]:', 'if len(path) > 9:'), (P, 'if ev.block_only:', 'if False:'),
    (P, 'if not all(ev.complete(n) for n in ("trust", "ens", "registrar", "resolver")):', 'if False:'),
    (P, 'if not ident.ok or pos is None:\n        return "unknown"', 'if not ident.ok or pos is None:\n        return "false"'),
    (P, 'else window[1] - 1', 'else window[1]'), (P, 'return ("false", end, None) if end else', 'return ("false", end, None) if True else'),
]
NOTE = {11: "The libraries never disagree on the corpus, so the branch that refuses a disagreement is unreachable here. Accepted survivor."}


def one(i):
    f, old, new = M[i]
    with tempfile.TemporaryDirectory() as t:
        d = pathlib.Path(t) / "erc8547"
        d.mkdir()
        for n in ("tests", "verifier"):
            shutil.copytree(HERE / n, d / n, ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copy(HERE / "run_verifier.py", d)
        for n in ("vectors", "evidence", ".cache"):
            if (HERE / n).exists():
                os.symlink(HERE / n, d / n)
        p = d / "verifier" / f
        s = p.read_text()
        assert s.count(old) == 1, (i, f, old, s.count(old))
        p.write_text(s.replace(old, new))
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", "tests/test_controls.py", "tests/test_upstream.py",
                            "tests/test_corpus.py"], cwd=d, capture_output=True, text=True, timeout=300)
        first = next((l for l in r.stdout.splitlines() if l.startswith(("FAILED", "ERROR"))), "")
        return {"id": i, "file": f, "from": old, "to": new, "killed": r.returncode == 1, "by": first[:160], "note": NOTE.get(i)}


with ThreadPoolExecutor(min(6, max(1, (os.cpu_count() or 2) // 2))) as ex:
    out = list(ex.map(one, range(len(M))))
(HERE / "evidence/mutation.json").write_text(json.dumps(out, indent=1) + "\n")
alive = [m for m in out if not m["killed"]]
print(f"{len(out)} mutants, {len(out) - len(alive)} killed")
for m in alive:
    print("SURVIVED", m["id"], m["file"], m["from"][:90], "|", m["note"] or "UNEXPLAINED")
sys.exit(any(not m["note"] for m in alive))
