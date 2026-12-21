"""Transaction cost of leanSPHINCS against LMS H10/W4 on EIP-8141 master `cb3cde07` (EIPs #12919) [ARITH], and of
leanSPHINCS at master `9d3f9505` (EIPs #12932, lean-sphincs 27c690a: 40-byte key and msg, 6,772-byte signature).

#12919 prices a protocol verifier's proof bytes at 48 gas in the calldata floor, and leaves every other byte,
with a contract verifier's proof, at 64. No EELS revision we have implements it, so this is arithmetic: the EIP's
floor formula on frame lengths measured on EELS, checked first against the transactions EELS ran under the old
formula. LMS rows: results/eels-claim-z-4209-12958-12966 (executed at FRAME_TX_INTRINSIC_COST 9,000).

At `9d3f9505` the floor formula is that of `cb3cde07`; only the claim and the signature grow. Its RLP length prefixes
keep their size (asserted), so the frame grows by exactly the bytes added.

Run: python3 frame/phase9_floor_12919.py
"""
import csv
import pathlib

R = pathlib.Path(__file__).resolve().parent / "results"
SIG, PK = 5_646, 36  # lean-sphincs e03316df, pinned by 2a8d5a46 to c1f411a6
SIG_9D3F, PK_9D3F, MSG_9D3F = 6_772, 40, 40  # lean-sphincs 27c690a, pinned by 9d3f9505


def floor(intrinsic, frame_bytes, proof=0):
    return intrinsic + 64 * (frame_bytes - proof) + 48 * proof


lean, lean_9d3f = {}, {}
for r in csv.DictReader(open(R / "eels-leansphincs-4175" / "eels-leansphincs.csv")):
    if r["status"] != "included":
        continue
    n = int(r["frame_rlp_total"])
    assert floor(12_000, n) == int(r["tx_gas"]), "the old formula must give what EELS charged"
    # Then: key 32 || msg 32 || pk 36 || signature. Since 17e50434: k || m || pk 36 || msg 32 || signature.
    n += (2 + PK + 32 + SIG) - (32 + 32 + PK + SIG)
    lean[r["sender_frame"]] = floor(9_000, n, SIG)
    n9 = n + (2 + PK_9D3F + MSG_9D3F + SIG_9D3F) - (2 + PK + 32 + SIG)
    assert 256 <= 2 + PK + 32 + SIG and 2 + PK_9D3F + MSG_9D3F + SIG_9D3F < 65_536 - 200, "same RLP prefix sizes"
    lean_9d3f[r["sender_frame"]] = floor(9_000, n9, SIG_9D3F)
    print(f"leanSPHINCS {r['sender_frame']:9} EELS at 2a8d5a46 {int(r['tx_gas']):,}; "
          f"d2bd6d42 {floor(9_000, n):,}; cb3cde07 {lean[r['sender_frame']]:,}; 9d3f9505 {lean_9d3f[r['sender_frame']]:,}")

rows = [r for r in csv.DictReader(open(R / "eels-claim-z-4209-12958-12966" / "claim-key-frames.csv"))
        if (r["h"], r["w"], r["m"]) == ("10", "4", "32") and r["status"] == "included"]
for design, src in (("A", "storage"), ("D", "code")):
    exact = []
    for r in rows:
        if (r["design"], r["src"]) == (design, src):
            # The frame is charged its declared limit, so an exact limit saves the difference, down to the floor.
            data = int(r["proof_frame_data_bytes"])
            t = int(r["tx_gas"]) - int(r["proof_limit"]) + int(r["proof_limit_needed"])
            assert t > floor(9_000, data + 100), "execution binds, not the floor"
            exact.append(t)
    lo, hi = min(exact), max(exact)
    print(f"LMS H10/W4 design {design}, key in {src:7}: exact limit {lo:,}-{hi:,} ({len(exact)} rows); "
          f"leanSPHINCS transfer / LMS = {lean['transfer'] / hi:.2f}-{lean['transfer'] / lo:.2f} (cb3cde07), "
          f"{lean_9d3f['transfer'] / hi:.2f}-{lean_9d3f['transfer'] / lo:.2f} (9d3f9505)")
p9999 = 265_443 - 3_000  # results/eels-proof-4ac9c0fd, limit at the 99.99th percentile; intrinsic cost 12,000 to 9,000
print(f"LMS H10/W4 at the p99.99 limit: {p9999:,}; leanSPHINCS transfer / LMS = {lean['transfer'] / p9999:.2f} (cb3cde07), "
      f"{lean_9d3f['transfer'] / p9999:.2f} (9d3f9505)")
