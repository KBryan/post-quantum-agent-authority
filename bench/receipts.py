#!/usr/bin/env python3
"""Transaction receipts of the v0.1 account on anvil forks, under Osaka (BPO2) and Amsterdam rules.

    python3 bench/receipts.py mainnet --rpc $ARCHIVE_RPC    # writes bench/fork-receipts-<fork>.csv
    python3 bench/receipts.py sepolia --rpc $SEPOLIA_RPC    # replays our Sepolia transactions, compares gas

`mainnet` forks block 26,535,569 and runs contracts/script/BenchFork.s.sol. Each signed call is then sent
twice more, with the leaf's bitmap word set by hand: to zero (the first use of a word, a check that the
resend costs the same) and to another leaf's bit (a later use of a word). The three transactions have the
same calldata, so the same digest and the same number of hashes. Needs anvil, forge and cast. Nothing is
sent to a public network: every transaction goes to the local anvil. A rate-limited RPC makes it slow.
"""
import argparse, csv, json, os, subprocess, sys, time, urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MAINNET_BLOCK = 26_535_569
FORKS = {"osaka": "bpo2", "amsterdam": "amsterdam"}
# anvil's public test key 0
PK = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
LEAF = 3          # BenchFork signs with leaf 3
USED_SLOT = 5     # `_used` in PQAuthorityAccount (forge inspect ... storageLayout)
SEPOLIA_TXS = {   # results/2026-12-06-sepolia-2884c03/README.md
    "deployment": "0x56af812412ef4f6942e0123955a0652c5299970d7d8afecb91fc3a01751ee663",
    "execute (H10/W4)": "0xef3ea05f840554f795f3c5d292cc1459352ef77f4fd9f0cdc3010ab10e905d7d",
}


def rpc(url, method, *params):
    req = urllib.request.Request(
        url,
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        {"content-type": "application/json", "user-agent": "bench"},
    )
    out = json.load(urllib.request.urlopen(req, timeout=120))
    if "error" in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out["result"]


class Anvil:
    def __init__(self, upstream, block, hardfork, port):
        self.url = f"http://127.0.0.1:{port}"
        self.p = subprocess.Popen(
            ["anvil", "--fork-url", upstream, "--fork-block-number", str(block), "--hardfork", hardfork,
             "--port", str(port), "--silent"])
        for _ in range(120):
            if self.p.poll() is not None:
                sys.exit(f"anvil exited with {self.p.returncode} (port {port} in use?)")
            try:
                rpc(self.url, "eth_blockNumber")
                return
            except OSError:
                time.sleep(0.5)
        self.p.kill()
        sys.exit("anvil did not start")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.p.terminate()
        self.p.wait()

    def send(self, tx):
        h = rpc(self.url, "eth_sendTransaction", tx)
        for _ in range(2400):  # anvil waits when the upstream RPC limits its rate
            r = rpc(self.url, "eth_getTransactionReceipt", h)
            if r:
                assert r["status"] == "0x1", f"{h} failed"
                return int(r["gasUsed"], 16)
            time.sleep(0.05)
        sys.exit(f"no receipt for {h}")


def cast(*a):
    return subprocess.run(["cast", *a], check=True, capture_output=True, text=True).stdout.strip()


def floor_gas(fork, data, recipient_value=0):
    if fork == "osaka":  # EIP-7623
        nz = sum(b != 0 for b in data)
        return 21_000 + 10 * (len(data) - nz + 4 * nz)
    assert recipient_value == 0
    return 12_000 + 3_000 + 64 * len(data)  # EIP-2780 base and cold recipient, EIP-7976


def mainnet(url, fork, port, tmp):
    with Anvil(url, MAINNET_BLOCK, FORKS[fork], port) as a:
        env = dict(os.environ, BENCH_PK=PK, FOUNDRY_BROADCAST=str(tmp / "broadcast"),
                   FOUNDRY_OUT=str(tmp / "out"), FOUNDRY_CACHE_PATH=str(tmp / "cache"))
        # --skip-simulation: the node, not forge's local run, estimates the gas.
        out = subprocess.run(
            ["forge", "script", "script/BenchFork.s.sol", "--rpc-url", a.url, "--broadcast", "--slow",
             "--skip-simulation", "--evm-version", "osaka"],
            cwd=ROOT / "contracts", env=env, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        if out.returncode:
            sys.exit(out.stdout[-3000:])
        run = json.load(open(next((tmp / "broadcast").rglob("run-latest.json"))))
        rec = {r["transactionHash"]: r for r in run["receipts"]}
        rows, deploy = [], {}
        for t in run["transactions"]:
            r = rec[t["hash"]]
            assert int(r["status"], 16) == 1, t["hash"]
            if t["transactionType"] == "CREATE":
                deploy[t["contractAddress"].lower()] = int(r["gasUsed"], 16)
                continue
            tx = rpc(a.url, "eth_getTransactionByHash", t["hash"])
            data = bytes.fromhex(tx["input"][2:])
            if not data:
                continue  # funding
            to = tx["to"].lower()
            master = rpc(a.url, "eth_getStorageAt", to, "0x2", "latest")
            slot = cast("index", "uint256", "0", cast("index", "bytes32", master, str(USED_SLOT)))
            assert int(rpc(a.url, "eth_getStorageAt", to, slot, "latest"), 16) == 1 << LEAF, "bitmap slot"
            gas = {}
            for name, word in (("first", 0), ("later", 1)):
                rpc(a.url, "anvil_setStorageAt", to, slot, f"0x{word:064x}")
                if "approve" in t["function"]:  # a second approval would replace the first one: clear it
                    clear_approval(a, to, data)
                gas[name] = a.send({"from": tx["from"], "to": to, "data": tx["input"], "gas": hex(16_000_000)})
            used = int(r["gasUsed"], 16)
            assert gas["first"] == used, (gas, used)
            i = len(rows) % 9
            floor = floor_gas(fork, data)
            rows.append([t["function"].split("(")[0], (10, 15, 20)[i // 3], (2, 4, 8)[i % 3], len(data),
                         sum(b != 0 for b in data), gas["first"], gas["later"], floor,
                         "yes" if gas["later"] == floor else "no", deploy[to]])
        assert len(rows) == 18
    with open(ROOT / "bench" / f"fork-receipts-{fork}.csv", "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow("op,lms_h,ots_w,calldata_bytes,nonzero_bytes,gas_first_use_of_word,gas_later_use_of_word,"
                   "calldata_floor,later_use_pays_floor,deploy_gas".split(","))
        w.writerows(rows)


def clear_approval(a, to, data):
    """`_approvals[digest]` (slot 7) of the approval in `data`: two words."""
    logs = rpc(a.url, "eth_getLogs", {"address": to, "fromBlock": hex(MAINNET_BLOCK + 1)})
    topic = cast("keccak", "TypedApproval(bytes32,uint256,uint64)")
    digest = next(l["topics"][1] for l in logs if l["topics"][0] == topic)
    base = int(cast("index", "bytes32", digest, "7"), 16)
    assert int(rpc(a.url, "eth_getStorageAt", to, f"0x{base + 1:064x}", "latest"), 16) != 0, "approval slot"
    for i in (0, 1):
        rpc(a.url, "anvil_setStorageAt", to, f"0x{base + i:064x}", "0x" + "00" * 32)


def sepolia(url, port):
    ok = True
    for name, h in SEPOLIA_TXS.items():
        tx, real = rpc(url, "eth_getTransactionByHash", h), rpc(url, "eth_getTransactionReceipt", h)
        assert not tx.get("accessList"), "replay does not carry an access list"
        for fork in FORKS:
            with Anvil(url, int(real["blockNumber"], 16) - 1, FORKS[fork], port) as a:
                rpc(a.url, "anvil_impersonateAccount", tx["from"])
                req = {k: tx[k] for k in ("from", "to", "value", "gas") if tx.get(k)}
                try:
                    got = a.send({**req, "data": tx["input"]})
                except RuntimeError as e:
                    got = f"rejected: {str(e)[:120]}"
            want = int(real["gasUsed"], 16)
            print(f"{name:18} {fork:10} anvil {got}  Sepolia {want}  {'EQUAL' if got == want else 'differs'}")
            ok &= fork != "amsterdam" or got == want
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["mainnet", "sepolia"])
    ap.add_argument("--rpc", required=True)
    ap.add_argument("--fork", choices=list(FORKS), help="mainnet: one fork only")
    ap.add_argument("--port", type=int, default=8547)
    ap.add_argument("--tmp", type=Path, help="mainnet: directory for forge's output")
    o = ap.parse_args()
    if o.what == "sepolia":
        sepolia(o.rpc, o.port)
    import tempfile
    for f in [o.fork] if o.fork else FORKS:
        with tempfile.TemporaryDirectory(dir=o.tmp) as d:
            mainnet(o.rpc, f, o.port, Path(d))
