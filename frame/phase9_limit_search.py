#!/usr/bin/env python3
"""Phase 9 stage 6: the cost of counting chain hashes before signing, so that a wallet can declare an
exact proof-frame limit at EIP-8141 master d2bd6d42 (proof frames are charged their full limit, and the
mempool counts declared limits against MAX_VERIFY_GAS).

    python3 -I frame/phase9_limit_search.py frame/results/phase9-gas

No leaf is used by the search: every candidate's LM-OTS digest Q (and so the verifier's chain hashes) is
computed from the candidate transaction alone; only the accepted candidate would be bound and signed.
Needed gas uses the model of phase9_verify_budget.py, with the fixed cost measured on EELS 4209+12958
(design D, key in code, m = 32): needed = fixed + 267 * chain hashes. VERIFY's limit is its measured gas.

Strategies, each over N transactions that differ in nonce:
  cap      declare L = cap - VERIFY; if the signature would need more, raise max_fee by 1 wei and retry.
  ascend   for L = floor, floor + 267, ... up to cap - VERIFY: accept the first L that covers the
           signature it produces; if none does, raise max_fee by 1 wei and restart.
  nocount  declare the p99.99 bound for the set (phase9_verify_budget.py); no search, and a signature
           above it would be refused on chain and cost its leaf.
Outputs limit-search.csv (one row per transaction and strategy) and limit-search.md.
"""
import csv
import hashlib
import json
import pathlib
import statistics
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import txid  # noqa: E402
from lms import LmsKey  # noqa: E402

PER_HASH = 267
VERIFY_D_CODE = 771
SETS = {  # (lmsType, otsType): (fixed cost D m32, signature bytes, p99.99 proof limit, caps) from frame/results
    (5, 2): (35_866, 4_464, 101_518 - VERIFY_D_CODE, (100_000, 300_000)),
    (5, 3): (22_232, 2_352, 195_218 - VERIFY_D_CODE, (300_000,)),  # no H5/W4 signature fits 100k
}
N = 2_000
K = 4


def key_of(lt, ot):
    tag = f"pqaa-frame-{lt}-{ot}".encode()  # the keys of eels_claim_key.make_key
    return LmsKey(hashlib.sha256(tag).digest(), hashlib.sha256(tag + b"-id").digest()[:16], lt, ot)


def base_tx():
    v = json.load(open(HERE / "upstream" / "eip-8141-d2bd6d42-transaction-hash-vectors.json"))
    raw = next(x["rawTransaction"] for x in v if x["name"] == "variable-sighash")
    return txid.RlpTx.decode(bytes.fromhex(raw[2:]))


def make(tx0, nonce, limit, fee_bump, sig_bytes):
    t = txid.RlpTx(tx0.chain_id, tx0.nonce_keys, nonce, tx0.sender, [list(f) for f in tx0.frames],
                   [tx0.fees[0] + fee_bump, tx0.fees[1]], tx0.blobs)
    p = t.frames[0]
    p[3] = [limit, 0]
    p[5] = p[5][:txid.claim_length(p[5])] + bytes(sig_bytes)  # proof bytes are elided: only the length counts
    t.frames[1][3] = [VERIFY_D_CODE, 0]
    return t


def needed(key, fixed, q, t):
    d = txid.rlp_sig_hash_40(t)[:32]
    return fixed + PER_HASH * key.chain_hashes(q, d, key.randomiser(q))


def search(strategy, key, fixed, sig, p9999, cap, tx0, nonce):
    q = K * nonce
    top = cap - VERIFY_D_CODE
    attempts = 0
    if strategy == "nocount":
        t = make(tx0, nonce, p9999, 0, sig)
        attempts = 1
        ok = needed(key, fixed, q, t) <= p9999 and p9999 + VERIFY_D_CODE <= cap
        return dict(limit=p9999, attempts=attempts, admitted=ok, bumps=0)
    for bump in range(10_000):
        if strategy == "cap":
            attempts += 1
            if needed(key, fixed, q, make(tx0, nonce, top, bump, sig)) <= top:
                return dict(limit=top, attempts=attempts, admitted=True, bumps=bump)
        else:
            lim = fixed
            while lim <= top:
                attempts += 1
                if needed(key, fixed, q, make(tx0, nonce, lim, bump, sig)) <= lim:
                    return dict(limit=lim, attempts=attempts, admitted=True, bumps=bump)
                lim += PER_HASH
    raise RuntimeError("no candidate")


def main():
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    tx0 = base_tx()
    rows = []
    for (lt, ot), (fixed, sig, p9999, caps) in SETS.items():
        key = key_of(lt, ot)
        for cap in caps:
            for strategy in ("cap", "ascend", "nocount"):
                for nonce in range(N):
                    t0 = time.perf_counter()
                    r = search(strategy, key, fixed, sig, p9999, cap, tx0, nonce)
                    rows.append(dict(set=f"H{5 if lt == 5 else 10}/W{ {2: 2, 3: 4}[ot]}", cap=cap, strategy=strategy,
                                     nonce=nonce, seconds=round(time.perf_counter() - t0, 6), **r))
    with open(out / "limit-search.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    lines = [f"# Count-before-sign limit search ({N} transactions per row; Python {sys.version.split()[0]})", "",
             "| set | cap | strategy | admitted | mean proof limit charged | attempts mean / p99 / max "
             "| fee bumps (txs needing one) | search time mean / max |", "|---|---|---|---|---|---|---|---|"]
    groups = {}
    for r in rows:
        groups.setdefault((r["set"], r["cap"], r["strategy"]), []).append(r)
    for (s, cap, st), g in groups.items():
        a = sorted(r["attempts"] for r in g)
        adm = [r for r in g if r["admitted"]]
        lim = statistics.mean(r["limit"] for r in adm) if adm else float("nan")
        secs = [r["seconds"] for r in g]
        lines.append(f"| {s} | {cap:,} | {st} | {len(adm)}/{len(g)} | {lim:,.0f} | {statistics.mean(a):.1f} / "
                     f"{a[int(0.99 * len(a))]} / {a[-1]} | {sum(1 for r in g if r['bumps'])} | "
                     f"{statistics.mean(secs) * 1e3:.2f} ms / {max(secs) * 1e3:.2f} ms |")
    (out / "limit-search.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
