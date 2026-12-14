"""Strategy B on EIP-8141 proof frames on geth (hegota-devnet-0), dev mode (specs/proof-frame-strategy-b.md
step 10, ticket 5).

Run with the EELS virtualenv of a forks/bogota checkout (it provides eels_proof_b.py's imports):
    docker run --rm IMAGE --dev dumpgenesis > DEV_GENESIS
    <eels>/.venv/bin/python frame/geth_proof_b.py genesis --dev-genesis DEV_GENESIS --run-dir DIR
    docker run ... init; docker run ... --dev (both printed by the command above)
    <eels>/.venv/bin/python frame/geth_proof_b.py run --run-dir DIR [--rpc http://127.0.0.1:8547]

Transactions are built by eels_proof_b.py (PqaaProofAccountB, v3 digest D, signed fee cap) at geth's
dev chain id and sent as execution_testing encodes them; geth_proof.py found that encoding byte-
identical to geth's for strategy A. The pool budget is MAX_VERIFY_GAS = 100,000 (a Go constant in
core/txpool/framepool/prefix.go); the prefix is the declared proof limit plus the VERIFY limit,
6,298 here, which D commits.

Cases, one genesis account each:
- exact: the step-8 samples of H5/W2 and H10/W2 (all of them), and of H5/W4 and H10/W1 (the first
  three), each signed once and declared at exactly the gas its signature needs (`needed`, from an
  EELS run of the same signature at a probe limit). Expected admitted and included when
  needed + 6,298 <= 100,000, refused otherwise.
- boundary: one H5/W2 signature whose needed is at most 93,702, sent three times from one account,
  the same LMS bytes each time: at a proof limit of 93,703 (prefix 100,001: refused by the budget),
  at needed - 1 (prefix within budget, claim does not hold: refused), then at 93,702 (prefix exactly
  100,000: included). One leaf, three declared limits.

No grinding: unlike geth_proof.py, no fee field is varied to place a signature; the declared limit
is simply set after signing, which is what strategy B allows.

Included transactions are re-run in EELS (same bytes, same pre-state) and the transaction gas and
per-frame gas are compared. Writes DIR/genesis.json (genesis) and DIR/geth-proof-b.json (run).
"""

import argparse
import json
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_proof as ep  # noqa: E402
import eels_proof_b as eb  # noqa: E402
import geth_proof as gp  # noqa: E402

CHAIN_ID = gp.CHAIN_ID  # 1337, geth --dev
MAX_VERIFY_GAS = gp.MAX_VERIFY_GAS
VERIFY_LIMIT = 6_298  # calibrated by eels_proof_b.py --measure; D commits it
BOUNDARY_PROOF = MAX_VERIFY_GAS - VERIFY_LIMIT  # 93,702: prefix exactly 100,000


def plan() -> list:
    """Every case: one account each, deterministic, shared by genesis and run."""
    cases, seq = [], 0

    def add(label, group, h, w, n, q=None):
        nonlocal seq
        seq += 1
        cases.append(dict(label=label, group=group, h=h, w=w, lt=ep.LMS_OF_H[h], ot=ep.OTS_OF_W[w], nonce=n,
                          q=ep.K * n + (n % ep.K) if q is None else q, window=n,
                          account=ep.Address(0x9F9E000000000000000000000000000000000000 + seq)))

    for h, w, ns in [(5, 2, range(1, 8)), (10, 2, range(1, 9)), (5, 4, range(1, 4)), (10, 1, range(1, 4))]:
        for n in ns:
            add(f"H{h}/W{w} n={n} exact", "exact", h, w, n)
    add("H5/W2 boundary", "boundary", 5, 2, 2, q=8)
    return cases


def params(c, limit: int) -> "eb.P":
    return eb.P(sender=c["account"], nonce=c["nonce"], chain_id=CHAIN_ID, verify_limit=VERIFY_LIMIT,
                proof_limit=limit)


def account_entry(c) -> dict:
    key = ep.make_key(c["lt"], c["ot"])
    return {"balance": hex(10**21), "nonce": hex(c["nonce"]), "code": "0x" + eb.ACCOUNT_B_CODE.hex(),
            "storage": {"0x" + "00" * 32: "0x" + ep.pk_hash(key).hex(),
                        "0x" + "00" * 31 + "01": "0x" + bytes(ep.VERIFIER).rjust(32, b"\0").hex()}}


def genesis(dev_genesis: pathlib.Path, run_dir: pathlib.Path, rpc_port: int) -> None:
    g = json.loads(dev_genesis.read_text())
    alloc = g["alloc"]
    alloc[str(ep.VERIFIER)] = {"balance": "0x0", "code": "0x" + ep.VERIFIER_CODE.hex()}
    alloc[str(ep.RECIPIENT)] = {"balance": "0x1"}
    for c in plan():
        alloc[str(c["account"])] = account_entry(c)
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "genesis.json").write_text(json.dumps(g, indent=1) + "\n")
    print("wrote", run_dir / "genesis.json")
    vol = f"-v {run_dir}:/pqaa:ro -v pqaa-geth-proof-b-data:/data"
    print(f"docker run --rm {vol} {gp.IMAGE} --datadir /data init /pqaa/genesis.json")
    print(f"docker run --rm -d --name pqaa-geth-proof-b -p 127.0.0.1:{rpc_port}:8545 {vol} {gp.IMAGE} --dev "
          "--datadir /data --http --http.addr 0.0.0.0 --http.vhosts '*' --http.api eth,net,web3,txpool,debug")


def eels_block(entries):
    """eels_proof_b.run_block at geth's chain id. entries: (tx, case)."""
    return eb.run_block([(tx, c["account"], c["nonce"], ep.make_key(c["lt"], c["ot"]), eb.ACCOUNT_B_CODE)
                         for tx, c in entries])


def sign_and_measure(cases):
    """Signs each case once; needed from one EELS block at the probe limit."""
    sigs = {}
    for c in cases:
        sigs[c["label"]] = eb.sign(ep.make_key(c["lt"], c["ot"]), c["q"], c["window"], params(c, eb.PROBE_LIMIT))
    res, runs = eels_block([(eb.assemble(sigs[c["label"]], params(c, eb.PROBE_LIMIT)), c) for c in cases])
    needs = {}
    for c, r in zip(cases, res):
        assert r["got"] == "included", (c["label"], r)
        needs[c["label"]] = eb.needed_from(runs, sigs[c["label"]], eb.PROBE_LIMIT)
    return sigs, needs


def send(url, tx):
    raw = bytes(tx.rlp())
    t0 = time.perf_counter()
    resp = gp.rpc(url, "eth_sendRawTransaction", ["0x" + raw.hex()])
    ms = round((time.perf_counter() - t0) * 1000, 1)
    if "error" in resp:
        return dict(pool="refused", error=resp["error"].get("message"), raw_bytes=len(raw), send_ms=ms)
    return dict(pool="admitted", tx_hash=resp["result"], raw_bytes=len(raw), send_ms=ms)


def run(url: str, run_dir: pathlib.Path) -> None:
    client = gp.rpc(url, "web3_clientVersion", [])["result"]
    assert int(gp.rpc(url, "eth_chainId", [])["result"], 16) == CHAIN_ID
    ep.CHAIN_ID = CHAIN_ID  # eels_proof_b.run_block reads it
    cases = plan()
    sigs, needs = sign_and_measure(cases)
    rows = []
    for c in cases:
        sig, need = sigs[c["label"]], needs[c["label"]]
        if c["group"] == "exact":
            attempts = [("exact", need, "included" if need + VERIFY_LIMIT <= MAX_VERIFY_GAS else "refused")]
        else:
            assert need <= BOUNDARY_PROOF, f"boundary signature needs {need}"
            attempts = [("prefix 100,001", BOUNDARY_PROOF + 1, "refused"),
                        ("needed - 1", need - 1, "refused"),
                        ("prefix 100,000", BOUNDARY_PROOF, "included")]
        for step, limit, expect in attempts:
            tx = eb.assemble(sig, params(c, limit))
            row = dict(label=c["label"], group=c["group"], step=step, h=c["h"], w=c["w"], nonce=c["nonce"], q=c["q"],
                       account=str(c["account"]), chain_hashes=sig.hashes, needed=need, proof_limit=limit,
                       prefix=limit + VERIFY_LIMIT, expect=expect, d="0x" + sig.d.hex(),
                       lms_bytes_sha="0x" + ep.keccak(sig.proof).hex())
            row.update(send(url, tx))
            if row["pool"] == "admitted":
                r = gp.wait_receipt(url, row["tx_hash"])
                if r is None:
                    row["got"] = "not included"
                else:
                    fr = r.get("frameReceipts", [])
                    row.update(got="included" if int(r["status"], 16) == 1 else "failed",
                               block=int(r["blockNumber"], 16), tx_gas=int(r["gasUsed"], 16),
                               frames=[int(f["executionGasUsed"], 16) for f in fr],
                               frame_status=[int(f["status"], 16) for f in fr])
                    eres, _ = eels_block([(tx, c)])
                    e = eres[0]
                    row.update(eels_got=e["got"], eels_tx_gas=e.get("tx_gas"))
                    row["gas_matches_eels"] = e.get("tx_gas") == row["tx_gas"]
            else:
                row["got"] = "refused"
            row["ok"] = row["got"] == row["expect"]
            rows.append(row)
    same_leaf = {r["lms_bytes_sha"] for r in rows if r["group"] == "boundary"}
    out = dict(client=client, geth_commit=gp.GETH_COMMIT, image=gp.IMAGE, chain_id=CHAIN_ID, rpc=url,
               max_verify_gas=MAX_VERIFY_GAS, verify_limit=VERIFY_LIMIT,
               boundary_same_lms_bytes=len(same_leaf) == 1, cases=rows)
    (run_dir / "geth-proof-b.json").write_text(json.dumps(out, indent=1) + "\n")
    print(client)
    for r in rows:
        extra = f"tx {r.get('tx_gas')} eels {r.get('eels_tx_gas')}" if r["got"] == "included" else r.get("error", "")
        print(f"{'ok ' if r['ok'] else 'BAD'} {r['label']:22} {r['step']:15} needed {r['needed']:>7,} "
              f"prefix {r['prefix']:>8,} {r['got']:9} {extra}")
    inc = [r for r in rows if r["got"] == "included"]
    print(f"\n{sum(r['ok'] for r in rows)}/{len(rows)} as expected; "
          f"{sum(1 for r in inc if r.get('gas_matches_eels'))}/{len(inc)} included with EELS's gas; "
          f"boundary used one set of LMS bytes: {out['boundary_same_lms_bytes']}")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("genesis")
    g.add_argument("--dev-genesis", required=True, type=pathlib.Path)
    g.add_argument("--run-dir", required=True, type=pathlib.Path)
    g.add_argument("--rpc-port", type=int, default=8547)
    r = sub.add_parser("run")
    r.add_argument("--run-dir", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    args = ap.parse_args()
    if args.cmd == "genesis":
        genesis(args.dev_genesis, args.run_dir.resolve(), args.rpc_port)
    else:
        run(args.rpc, args.run_dir.resolve())


if __name__ == "__main__":
    main()
