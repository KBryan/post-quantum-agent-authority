#!/usr/bin/env python3
"""Phase 9 stage 6: transaction gas of each limit strategy in limit-search.csv, at master's intrinsic 9,000.

    <eels venv>/bin/python -I frame/phase9_limit_gas.py > frame/results/phase9-gas/limit-gas.txt

tx gas = max(E0 + L, floor(L)), L = the proof frame's declared limit (charged in full).
  floor(L) = 9,000 + 64 * encoded frame bytes (checked: 306,344 = the EELS #12966 row, H5/W2 D code m32).
  E0 (H5/W4) = EELS #12966 row tx gas - its declared limit (the row is execution-bound).
  E0 (H5/W2) = Nethermind control execution side (232,047 at L = 142,399, without the 6,000 value cost)
               + 6,000 - 142,399 - 3,000 (intrinsic 12,000 -> 9,000).
The execution formula (intrinsic + 475/frame + 6,000 value + 4/token + limits + VERIFY + SENDER used)
reproduces all 240 execution-bound EELS rows; the floor formula all 13 Nethermind transactions.
"""
import csv
import pathlib
import statistics
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import txid  # noqa: E402

R = HERE / "results"


def main():
    rows = [r for r in csv.DictReader(open(R / "eels-claim-z-4209-12958-12966" / "claim-key-frames.csv"))
            if r["pass"] != "probe" and r["design"] == "D" and r["m"] == "32" and r["src"] == "code"
            and r["h"] == "5" and r["w"] in ("2", "4") and r["nonce"] == "2"]
    ls = list(csv.DictReader(open(R / "phase9-gas" / "limit-search.csv")))
    for r in rows:
        w, L0, data = r["w"], int(r["proof_limit"]), int(r["proof_frame_data_bytes"])

        def floor(L):
            fr = [[3, 0, b"\x9b" * 20, [L, 0], 0, b"\x01" * data], [1, 3, b"", [10000, 400000], 0, b""],
                  [2, 0, b"\x9a" * 20, [30000, 400000], 1, b""]]
            return 9000 + 64 * sum(len(txid.rlp(x)) for x in fr)

        e0 = int(r["tx_gas"]) - L0 if w == "4" else 232_047 + 6_000 - 142_399 - 3_000
        print(f"H5/W{w}: EELS tx gas at declared {L0:,} = {int(r['tx_gas']):,}; floor {floor(L0):,}; E0 {e0:,}")
        for cap in (100_000, 300_000):
            for st in ("cap", "ascend", "nocount"):
                g = [x for x in ls if x["set"] == f"H5/W{w}" and x["cap"] == str(cap) and x["strategy"] == st
                     and x["admitted"] == "True"]
                if not g:
                    continue
                tx = [max(e0 + int(x["limit"]), floor(int(x["limit"]))) for x in g]
                print(f"  cap {cap:,} {st:8} admitted {len(g)}/2000  tx gas mean {statistics.mean(tx):,.0f} "
                      f"min {min(tx):,} max {max(tx):,}")


if __name__ == "__main__":
    main()
