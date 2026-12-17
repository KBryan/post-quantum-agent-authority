"""Summarise frame/eels_claim_key.py results: design D against design A, paired.

    python3 -I frame/claim_key_summary.py DIR     # reads DIR/claim-key-frames.csv, prints the summary

Pairs are taken at the same (H, W, nonce, m, source) from the declared-worst-case pass, so the leaf
q and its Merkle path are the same in both designs; only the signed hash, and so the chain-hash
count, differs. Verifier fixed costs (needed - 267 * chain hashes) are paired from the probe pass.
"""

import csv
import pathlib
import statistics
import sys

PER_HASH = 267


def main():
    rows = list(csv.DictReader(open(pathlib.Path(sys.argv[1]) / "claim-key-frames.csv")))
    for r in rows:
        for k in ("m", "h", "w", "nonce", "chain_hashes", "proof_limit", "proof_limit_needed", "tx_gas",
                  "verify_gas", "proof_frame_data_bytes", "sig_bytes"):
            if r.get(k) not in (None, ""):
                r[k] = int(r[k])
    probe = [r for r in rows if r["pass"] == "probe"]
    dec = [r for r in rows if r["pass"] == "declared_worst_case"]
    sets = sorted({(r["h"], r["w"]) for r in rows})

    print("1. Verifier fixed cost (needed - 267 * chain hashes), probe pass, D - A paired by (H, W, m, nonce)")
    for h, w in sets:
        for m in (32, 40):
            fa = {r["nonce"]: r["proof_limit_needed"] - PER_HASH * r["chain_hashes"] for r in probe
                  if (r["design"], r["m"], r["h"], r["w"]) == ("A", m, h, w)}
            fd = {r["nonce"]: r["proof_limit_needed"] - PER_HASH * r["chain_hashes"] for r in probe
                  if (r["design"], r["m"], r["h"], r["w"]) == ("D", m, h, w)}
            diffs = sorted({fd[n] - fa[n] for n in fa})
            print(f"  H{h}/W{w} m{m}: A {min(fa.values())}-{max(fa.values())}, D {min(fd.values())}-{max(fd.values())}, "
                  f"D - A = {diffs}")
    m40 = sorted({
        r40["proof_limit_needed"] - PER_HASH * r40["chain_hashes"]
        - (r32["proof_limit_needed"] - PER_HASH * r32["chain_hashes"])
        for r40 in probe if r40["m"] == 40
        for r32 in probe if r32["m"] == 32 and all(r32[k] == r40[k] for k in ("design", "h", "w", "nonce"))
    })
    print(f"  m40 - m32 fixed cost, same design and leaf: {m40}")

    print("\n2. Encoded proof-frame data bytes and VERIFY gas")
    for d in "AD":
        for m in (32, 40):
            for src in ("storage", "code"):
                sel = [r for r in dec if (r["design"], r["m"], r["src"]) == (d, m, src)]
                over = sorted({r["proof_frame_data_bytes"] - r["sig_bytes"] for r in sel})
                ver = sorted({r["verify_gas"] for r in sel})
                print(f"  {d} m{m} {src:7}: data - signature = {over} bytes; VERIFY gas {ver}")

    print("\n3. Transaction gas at the declared worst-case limit: D - A, paired by (H, W, nonce, m, source)")
    print("   (median, min..max over the samples; tx gas of A for scale)")
    for h, w in sets:
        for m in (32, 40):
            for src in ("storage", "code"):
                a = {r["nonce"]: r for r in dec if (r["design"], r["m"], r["src"], r["h"], r["w"]) == ("A", m, src, h, w)}
                d = {r["nonce"]: r for r in dec if (r["design"], r["m"], r["src"], r["h"], r["w"]) == ("D", m, src, h, w)}
                diffs = [d[n]["tx_gas"] - a[n]["tx_gas"] for n in a]
                med_a = statistics.median(r["tx_gas"] for r in a.values())
                print(f"  H{h:<2}/W{w} m{m} {src:7}: D - A {statistics.median(diffs):+8.0f} ({min(diffs):+} .. {max(diffs):+}); "
                      f"A median {med_a:,.0f}; limits A {a[min(a)]['proof_limit']:,} D {d[min(d)]['proof_limit']:,}")

    print("\n4. Key in code against key in storage, same design and m: tx gas, code - storage (paired)")
    for d_ in "AD":
        for m in (32, 40):
            for h, w in sets:
                diffs = sorted({
                    rc["tx_gas"] - rs["tx_gas"]
                    for rc in dec if (rc["design"], rc["m"], rc["src"], rc["h"], rc["w"]) == (d_, m, "code", h, w)
                    for rs in dec if (rs["design"], rs["m"], rs["src"]) == (d_, m, "storage")
                    and all(rs[k] == rc[k] for k in ("h", "w", "nonce"))
                })
                print(f"  {d_} m{m} H{h}/W{w}: {diffs}")

    print("\n5. 40-byte against 32-byte signature hash, same design and source: tx gas, m40 - m32 (paired)")
    for d_ in "AD":
        for src in ("storage", "code"):
            for h, w in sets:
                diffs = sorted({
                    r40["tx_gas"] - r32["tx_gas"]
                    for r40 in dec if (r40["design"], r40["m"], r40["src"], r40["h"], r40["w"]) == (d_, 40, src, h, w)
                    for r32 in dec if (r32["design"], r32["m"], r32["src"], r32["h"], r32["w"]) == (d_, 32, src, h, w)
                    and r32["nonce"] == r40["nonce"]
                })
                print(f"  {d_} {src:7} H{h}/W{w}: {diffs}")


if __name__ == "__main__":
    main()
