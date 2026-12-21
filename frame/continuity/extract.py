#!/usr/bin/env python3
"""Turn a run of frame/continuity/run.sh into the study's machine-readable results.

    python3 frame/continuity/extract.py OUT RESULTS

OUT is the directory run.sh wrote (fixtures/, manifest/, eels-commit.txt, fill.log); RESULTS the directory to write:
    expectations.json   every probe slot: block, label, expected and observed outcome and return word
    blocks.json         every block of every test: label, transactions, receipt gas, header gasUsed, frame receipts
    costs.csv           the blocks of test_lifecycle_costs whose label starts with COST, one transaction each
    fixtures.sha256     the SHA-256 of every fixture file (the fixtures themselves are 26 MB and not committed);
                        the files carry a source URL with a line number, so the hashes change with any edit
    lastblockhash.json  each test's lastblockhash and _info.hash: these depend only on the chain built
    summary.json        counts, the EELS commit and the fill summary line
"""
import csv
import hashlib
import json
import pathlib
import sys


def hx(v):
    return int(v, 16) if isinstance(v, str) else int(v or 0)


def frame_info(tx):
    frames = tx.get("frames") or []
    out = []
    for f in frames:
        data = f.get("data", "0x")
        out.append({"mode": hx(f.get("mode", "0x0")), "target": f.get("target"), "data_bytes": (len(data) - 2) // 2})
    return out


def main():
    out, res = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    res.mkdir(parents=True, exist_ok=True)
    manifests = {}
    for f in sorted((out / "manifest").glob("*.json")):
        m = json.loads(f.read_text())
        manifests[m["test"]] = m
    fixtures = {}
    sums = []
    for f in sorted((out / "fixtures" / "blockchain_tests").rglob("*.json")):
        sums.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.relative_to(out / 'fixtures')}")
        for key, fx in json.loads(f.read_text()).items():
            fixtures[key.split("::")[-1]] = fx
    (res / "fixtures.sha256").write_text("\n".join(sums) + "\n")
    (res / "lastblockhash.json").write_text(json.dumps(
        {k: {"lastblockhash": v["lastblockhash"], "fixture_hash": v["_info"]["hash"]} for k, v in sorted(fixtures.items())},
        indent=1) + "\n")

    expectations, blocks_out, cost_rows = [], {}, []
    for test, m in manifests.items():
        fx = fixtures[test]
        probe = m["addresses"]["probe"].lower()
        post = {k.lower(): v for k, v in fx["postState"].items()}
        storage = {hx(k): hx(v) for k, v in post.get(probe, {}).get("storage", {}).items()}
        for slot, e in sorted(m["slots"].items(), key=lambda kv: int(kv[0])):
            s = int(slot)
            observed = storage.get(s, 0)
            want_ret = e["returns"]
            want_ret = None if want_ret is None else (int(want_ret, 16) if isinstance(want_ret, str) else want_ret)
            got_ret = storage.get(s + 1) if want_ret is not None else None
            ok_obs = {2: True, 1: False}.get(observed)
            expectations.append({
                "test": test, "block": e["block"], "block_label": m["blocks"][e["block"]], "name": e["name"],
                "expected_success": e["ok"], "observed_success": ok_obs, "observed_raw": observed,
                "expected_return": None if want_ret is None else hex(want_ret),
                "observed_return": None if got_ret is None else hex(got_ret),
                "pass": ok_obs == e["ok"] and (want_ret is None or (got_ret or 0) == want_ret)})
        rows = []
        fblocks = fx["blocks"]
        for i, label in enumerate(m["blocks"]):
            b = fblocks[i] if i < len(fblocks) else {}
            if "blockHeader" not in b:
                rows.append({"index": i, "label": label, "rejected": True,
                             "expected_exception": b.get("expectException")})
                continue
            txs, receipts = b.get("transactions", []), b.get("receipts", [])
            prev, txrows = 0, []
            for t, r in zip(txs, receipts):
                cum = hx(r.get("cumulativeGasUsed"))
                txrows.append({"type": hx(t.get("type", "0x0")), "gas_limit": hx(t.get("gasLimit", t.get("gas", 0))),
                               "data_bytes": (len(t.get("data", "0x")) - 2) // 2, "frames": frame_info(t),
                               "receipt_gas": cum - prev,
                               "frame_receipts": [{"status": hx(fr.get("status")), "gas": hx(fr.get("gasUsed")),
                                                   "state_gas": hx(fr.get("stateGasUsed"))}
                                                  for fr in r.get("frameReceipts", [])]})
                prev = cum
            rows.append({"index": i, "label": label, "number": hx(b["blockHeader"]["number"]),
                         "timestamp": hx(b["blockHeader"]["timestamp"]),
                         "header_gas_used": hx(b["blockHeader"]["gasUsed"]), "transactions": txrows})
            if test.startswith("test_lifecycle_costs") and label.startswith("COST") and len(txrows) == 1:
                t = txrows[0]
                proofs = [f for f in t["frames"] if f["mode"] == 3]
                cost_rows.append({
                    "step": label[5:], "tx_type": t["type"], "receipt_gas": t["receipt_gas"],
                    "header_gas_used": rows[-1]["header_gas_used"],
                    "execution_gas_frames": sum(fr["gas"] for fr in t["frame_receipts"]) if t["frames"] else "",
                    "state_gas_frames": sum(fr["state_gas"] for fr in t["frame_receipts"]) if t["frames"] else "",
                    "frames": len(t["frames"]), "proof_frames": len(proofs),
                    "proof_frame_bytes": sum(f["data_bytes"] for f in proofs),
                    "calldata_bytes": t["data_bytes"] if not t["frames"] else sum(
                        f["data_bytes"] for f in t["frames"] if f["mode"] != 3)})
        blocks_out[test] = rows
    (res / "expectations.json").write_text(json.dumps(expectations, indent=1) + "\n")
    (res / "blocks.json").write_text(json.dumps(blocks_out, indent=1) + "\n")
    if cost_rows:
        with open(res / "costs.csv", "w", newline="") as fh:
            wr = csv.DictWriter(fh, fieldnames=list(cost_rows[0]))
            wr.writeheader()
            wr.writerows(cost_rows)
    log = (out / "fill.log").read_text() if (out / "fill.log").exists() else ""
    tail = [ln.strip("= ") for ln in log.splitlines() if " passed" in ln or " failed" in ln][-1:]
    summary = {"eels_commit": (out / "eels-commit.txt").read_text().strip() if (out / "eels-commit.txt").exists()
               else None, "fork": "Bogota (devnets/hegota/0)", "tests": len(manifests),
               "expectations": len(expectations), "expectations_pass": sum(e["pass"] for e in expectations),
               "fill": tail[0] if tail else None}
    (res / "summary.json").write_text(json.dumps(summary, indent=1) + "\n")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
