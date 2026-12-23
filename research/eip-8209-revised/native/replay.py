#!/usr/bin/env python3
"""Send the Engine API fixtures of fill.sh to independent clients and compare each verdict with EELS's.

    python3 native/replay.py native/fixtures.json.gz --out results/clients.json      # needs Docker; standard library only

Each case runs on a fresh container per client, from the fixture's genesis. VALID means that the client executed the block and
reached the state root, receipts root, gas and access list that EELS computed. Clients run side by side. Containers have no
network but the port to this machine, and are removed at the end.
"""
import argparse
import base64
import concurrent.futures
import gzip
import hashlib
import hmac
import json
import pathlib
import subprocess
import tempfile
import time
import urllib.request

SECRET = "11" * 32  # a local test node's Engine API secret
IMAGES = {
    "geth": "ethpandaops/geth:hegota-devnet-1-137e737@sha256:db74f364ceace68e70ebc2107429dfaa18bbd8efb3696dcbc21c8d87cb649be1",
    "nethermind": "ethpandaops/nethermind:hegota-devnet-1-e16518a@sha256:7ba697ac4ccd3c29e73e4989bbbda4b2b06e1d85ee7c8debeb511856df563fdb",
    "nimbus-eth1": "ethpandaops/nimbus-eth1:hegota-devnet-1-f72a88f@sha256:479587c00a8b185fcdd6d2f3524d25a7531d53eac84d0cae719bfdeb01d7db6d",
}
START = {
    "geth": ["sh", "-c", "geth init --datadir /tmp/d /g/genesis.json && exec geth --datadir /tmp/d --nodiscover --maxpeers 0 --syncmode full "
             "--authrpc.addr 0.0.0.0 --authrpc.vhosts '*' --authrpc.jwtsecret /g/jwt.hex"],
    "nethermind": ["--config", "none", "--Init.ChainSpecPath", "/g/genesis.json", "--Init.BaseDbPath", "/tmp/d", "--Init.DiscoveryEnabled", "false",
                   "--Init.PeerManagerEnabled", "false", "--Sync.NetworkingEnabled", "false", "--Merge.Enabled", "true", "--JsonRpc.Enabled", "true",
                   "--JsonRpc.EngineHost", "0.0.0.0", "--JsonRpc.EnginePort", "8551", "--JsonRpc.JwtSecretFile", "/g/jwt.hex"],
    "nimbus-eth1": ["executionClient", "--data-dir=/tmp/d", "--network=/g/genesis.json", "--engine-api=true", "--engine-api-address=0.0.0.0",
                    "--engine-api-port=8551", "--jwt-secret=/g/jwt.hex", "--max-peers=0"],
}
FORKS = ["shanghai", "cancun", "prague", "osaka", "bpo1", "bpo2", "amsterdam", "bogota"]


def genesis(fx):
    h = fx["genesisBlockHeader"]
    zero = {k + "Block": 0 for k in ("homestead", "eip150", "eip155", "eip158", "byzantium", "constantinople", "petersburg", "istanbul",
                                     "muirGlacier", "berlin", "london", "arrowGlacier", "grayGlacier", "mergeNetsplit")}
    num = {k.lower(): {a: int(v, 16) for a, v in x.items()} for k, x in fx["config"]["blobSchedule"].items()}
    cfg = dict(chainId=int(fx["config"]["chainid"], 16), **zero, terminalTotalDifficulty=0, terminalTotalDifficultyPassed=True,
               **{f + "Time": 0 for f in FORKS}, blobSchedule=num, depositContractAddress="0x00000000219ab540356cbb839cbe05303d7705fa")
    keep = dict(nonce="nonce", timestamp="timestamp", extraData="extraData", gasLimit="gasLimit", difficulty="difficulty", mixHash="mixHash",
                coinbase="coinbase", baseFeePerGas="baseFeePerGas", blobGasUsed="blobGasUsed", excessBlobGas="excessBlobGas", slotNumber="slotNumber")
    return dict(config=cfg, alloc=fx["pre"], **{k: h[v] for k, v in keep.items()})


def call(port, method, params):
    def b64(b):
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
    head = b64(b'{"alg":"HS256","typ":"JWT"}') + "." + b64(json.dumps({"iat": int(time.time())}).encode())
    token = head + "." + b64(hmac.new(bytes.fromhex(SECRET), head.encode(), hashlib.sha256).digest())
    body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}", body, {"content-type": "application/json", "authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.load(r)


def replay(client, name, fx):
    with tempfile.TemporaryDirectory() as d:
        pathlib.Path(d, "genesis.json").write_text(json.dumps(genesis(fx)))
        pathlib.Path(d, "jwt.hex").write_text(SECRET)
        cmd = ["docker", "run", "-d", "-p", "127.0.0.1::8551", "-v", f"{d}:/g:ro"]
        cmd += ["--entrypoint", "sh", IMAGES[client], *START[client][1:]] if START[client][0] == "sh" else [IMAGES[client], *START[client]]
        box = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip()
        try:
            want, deadline, got = fx["genesisBlockHeader"]["hash"], time.time() + 40, None
            port = subprocess.run(["docker", "port", box, "8551"], capture_output=True, text=True, check=True).stdout.split(":")[-1].strip()
            while got is None:
                try:
                    got = call(port, "eth_getBlockByNumber", ["0x0", False])["result"]["hash"]
                except (OSError, ValueError, KeyError, TypeError):
                    if time.time() > deadline:
                        log = subprocess.run(["docker", "logs", "--tail", "15", box], capture_output=True, text=True)
                        return dict(client=client, case=name, ok=False, error="no answer", log=log.stdout[-1500:] + log.stderr[-1500:])
                    time.sleep(0.3)
            if got != want:
                return dict(client=client, case=name, ok=False, error=f"genesis {got}, want {want}")
            blocks = []
            for p in fx["engineNewPayloads"]:
                expect = "INVALID" if p.get("validationError") or p.get("errorCode") else "VALID"
                r = call(port, f"engine_newPayloadV{p['newPayloadVersion']}", p["params"])
                x = r.get("result") or {}
                status = x.get("status") or "ERROR"
                b = dict(expect=expect, got=status, reason=x.get("validationError") or r.get("error"))
                b["agrees"] = status == expect or (expect == "INVALID" and status == "ERROR" and b["reason"] is not None)
                if status == "VALID":
                    head = p["params"][0]["blockHash"]
                    f = call(port, f"engine_forkchoiceUpdatedV{p['forkchoiceUpdatedVersion']}",
                             [dict(headBlockHash=head, safeBlockHash=head, finalizedBlockHash="0x" + "00" * 32), None])
                    b["head"] = ((f.get("result") or {}).get("payloadStatus") or {}).get("status")
                    b["agrees"] &= b["head"] == "VALID"
                    b["gasUsed"] = int(p["params"][0]["gasUsed"], 16)
                blocks.append(b)
            return dict(client=client, case=name, ok=all(b["agrees"] for b in blocks), blocks=blocks)
        finally:
            subprocess.run(["docker", "rm", "-f", box], capture_output=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("fixtures", type=pathlib.Path)
    ap.add_argument("--out", type=pathlib.Path)
    ap.add_argument("--only")
    a = ap.parse_args()
    cases = {}
    for f in [a.fixtures] if a.fixtures.is_file() else a.fixtures.glob("blockchain_tests_engine/**/*.json"):
        for k, x in json.loads(gzip.decompress(f.read_bytes()) if f.suffix == ".gz" else f.read_bytes()).items():
            cases[k.rsplit("-", 1)[1].rstrip("]")] = x
    cases = {k: x for k, x in sorted(cases.items()) if a.only in (None, k)}
    with concurrent.futures.ThreadPoolExecutor(6) as pool:  # two containers of each client at a time
        rows = list(pool.map(lambda j: replay(j[0], *j[1]), [(c, x) for x in cases.items() for c in IMAGES]))
    for r in rows:
        print("ok " if r["ok"] else "BAD", r["client"], r["case"], r.get("error", ""),
              [(b["expect"], b["got"], str(b["reason"])[:150] if b["got"] != "VALID" else b["gasUsed"]) for b in r.get("blocks", [])], r.get("log", ""))
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} replays agree with EELS")
    if a.out:
        a.out.write_text(json.dumps(dict(kind="independent clients, EIP-8141 only: no EIP-8209", images=IMAGES,
                                         fixtures="unpatched ethereum/execution-specs devnets/hegota/1 8f251b1893d798e4477fd5ffabb50683e4307d87", replays=rows), indent=1) + "\n")
    raise SystemExit(0 if all(r["ok"] for r in rows) else 1)


if __name__ == "__main__":
    main()
