#!/usr/bin/env python3
"""What an agent card payment costs on layer 2 networks, and what batching saves (docs/agent-card-cost.md).

Nothing is sent. Each network's own node simulates the whole sequence (eth_simulateV1): it deploys the account and the
cards, creates the grants and makes the payments, with real LMS signatures from throwaway keys and that network's own
USDC. The card's USDC balance is written into the simulated state. The layer 1 data fee comes from the network's fee
contract, for the exact transaction bytes. Sepolia is the control: its gas must match the live demo of 2026-12-30.

  (cd contracts && forge build) && (cd rust && cargo build --release --locked)
  python3 bench/agent_card_cost.py            # about two minutes; writes bench/agent-card-cost.json
"""
import concurrent.futures as cf
import json
import os
import pathlib
import statistics as st
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
BIN = str(ROOT / "rust/target/release/pqaa")
CHAINS = {
    "base": ("https://mainnet.base.org", 8453, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", 2),
    "optimism": ("https://mainnet.optimism.io", 10, "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", 2),
    "arbitrum": ("https://arbitrum-one-rpc.publicnode.com", 42161, "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", 0.25),
    "ethereum": ("https://ethereum-rpc.publicnode.com", 1, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", 12),
    "sepolia": ("https://ethereum-sepolia-rpc.publicnode.com", 11155111, None, 12),
}
ETH_USD = "0x5f4eC3Df9cbd43714FE2740f5E3616155c5b8419"  # Chainlink, on Ethereum
ORACLE, L1BLOCK = "0x420000000000000000000000000000000000000F", "0x4200000000000000000000000000000000000015"
NODE_INTERFACE = "0x00000000000000000000000000000000000000C8"
EXECUTE = "execute((uint256,uint256,address,uint256,bytes,uint256,uint64),(bytes,bytes,bytes32[][]))"
GRANT = ("grant((uint256,uint256,bytes32,bytes32,uint256,uint256,uint32,uint64,uint64,uint64),"
         "(bytes,bytes,bytes32[][]))")
PAY, MANY, INVOICES = ("pay(address,uint256,bytes32)", "payMany((address,uint256,bytes32)[])",
                       "payInvoices(address,(uint256,bytes32)[])")
BATCHES = (1, 2, 5, 10, 20)
AMOUNT = 100_000  # 0.10 USDC


def run(*cmd):
    p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
    if p.returncode:
        raise RuntimeError(f"{' '.join(map(str, cmd[:3]))}: {(p.stderr or p.stdout)[:400]}")
    return p.stdout.strip()


cast = lambda *a: run("cast", *a)
pq = lambda *a: json.loads(run(BIN, *a))
address = lambda name: "0x" + cast("keccak", "0x" + name.encode().hex())[-40:]


def rpc(url, *calls):
    """A JSON-RPC batch. Public endpoints limit the rate, so a refused batch is tried again."""
    body = json.dumps([dict(jsonrpc="2.0", id=i, method=m, params=p) for i, (m, p) in enumerate(calls)])
    for wait in (2, 4, 8, 16, 0):
        p = subprocess.run(["curl", "-s", "-m", "90", "-H", "content-type: application/json", url, "-d", "@-"],
                           input=body, capture_output=True, text=True)
        try:
            out = json.loads(p.stdout)
            if isinstance(out, list) and len(out) == len(calls) and all("result" in x and x["result"] for x in out):
                return [x["result"] for x in sorted(out, key=lambda x: x["id"])]
        except ValueError:
            pass
        time.sleep(wait)
    raise RuntimeError(f"{url}: {p.stdout[:400]}")


def read(url, to, sig, *args):
    return cast("call", to, sig, *args, "--rpc-url", url)


class Key:
    def __init__(self, d, name, ots="W4"):
        self.dir = d / name
        k = pq("keygen", "--dir", self.dir, "--witness", d / (name + "-w"), "--lms", "H10", "--ots", ots)
        self.id, self.public = k["keyId"], k["publicKey"]

    def sign(self, chain, account, grant, op, fields):
        leaf = pq("reserve", "--dir", self.dir)["leaf"]
        digest = pq("digest", op, "--chain-id", chain, "--account", account, "--grant-id", grant, "--nonce", leaf,
                    *[x for k, v in fields.items() for x in ("--" + k, v)])["digest"]
        s = pq("sign", "--dir", self.dir, "--leaf", leaf, "--digest", digest)["signature"]
        return leaf, f"({self.public},{s},{'[[]]' if grant else '[]'})"


def measure(name, d):
    url, chain, usdc, block_time = CHAINS[name]
    d = d / name
    d.mkdir()
    code = lambda f, c: json.loads((ROOT / f"contracts/out/{f}.sol/{c}.json").read_text())["bytecode"]["object"]
    head = rpc(url, ("eth_getBlockByNumber", ["latest", False]))[0]
    if int(cast("chain-id", "--rpc-url", url)) != chain:
        raise RuntimeError(f"{url} is not chain {chain}")
    now = int(head["timestamp"], 16)
    sender = "0x" + os.urandom(20).hex()  # a fresh address, so the contracts' addresses are fresh too
    created = lambda n: cast("compute-address", sender, "--nonce", n).split()[-1]
    account, card, batch = created(0), created(1), created(2)
    token = usdc or created(1)
    if not usdc:
        card = created(2)
    shop = address("pqaa.cost.shop." + sender)
    master, w4, w2 = Key(d, "master"), Key(d, "w4"), Key(d, "w2", "W2")
    calls = []  # (label, to, data, gas)

    def add(label, to, data, gas=5_000_000):
        calls.append((label, to, data, gas))

    config = (f"({account},{token},[{shop},{address('pqaa.cost.data')},{address('pqaa.cost.api')}],5000000,1000000000,"
              f"604800,2000000000,{now + 30 * 86400})")
    ctor = cast("abi-encode", "f((address,address,address[],uint256,uint256,uint256,uint256,uint256))", config)[2:]
    add("deploy account", None, code("PQAuthorityAccount", "PQAuthorityAccount") + master.id[2:], 30_000_000)
    if not usdc:
        add("deploy token", None, code("DeployAgentCard.s", "DemoToken") + cast("abi-encode", "f(address)", card)[2:], 15_000_000)
    add("deploy card", None, code("AgentCard", "AgentCard") + ctor, 15_000_000)
    if usdc:
        add("deploy batch card", None, code("AgentCardBatchPrototype", "AgentCardBatchPrototype") + ctor, 15_000_000)

    grants = [0]

    def grant(key, target, sig):
        item = cast("abi-encode", "f(bytes32,address,bytes4)", cast("keccak", "0x" + b"pqaa.scope.call".hex()), target,
                    cast("sig", sig))
        root, until, dl = cast("keccak", cast("keccak", item)), now + 30 * 86400, now + 3600
        leaf, auth = master.sign(chain, account, 0, "grant", {
            "delegate-key-id": key.id, "scope-root": root, "max-value-per-call": 0, "value-budget": 0, "max-uses": 1000,
            "valid-after": now, "valid-until": until, "deadline": dl})
        add("grant", account, cast("calldata", GRANT, f"(0,{leaf},{key.id},{root},0,0,1000,{now},{until},{dl})", auth))
        grants[0] += 1
        return grants[0]

    def execute(label, key, gid, target, data, gas=800_000):
        leaf, auth = key.sign(chain, account, gid, "execute",
                              {"target": target, "value": 0, "data": data, "call-gas": gas, "deadline": now + 3600})
        add(label, account, cast("calldata", EXECUTE, f"({gid},{leaf},{target},0,{data},{gas},{now + 3600})", auth), gas + 2_000_000)

    refs = iter(range(1, 10**6))
    ref = lambda: "0x" + (next(refs) << 128 | 0xABCDEF).to_bytes(32, "big").hex()
    pay = lambda: cast("calldata", PAY, shop, AMOUNT, ref())

    g = grant(w4, card, PAY)
    if usdc:
        transfer = lambda to: cast("calldata", "transfer(address,uint256)", to, AMOUNT)
        add("plain USDC transfer, new holder", token, transfer(address("pqaa.cost.other." + sender)))
        add("plain USDC transfer", token, transfer(address("pqaa.cost.other." + sender)))
    execute("pay, first", w4, g, card, pay())
    for _ in range(8 if usdc else 6):
        execute("pay", w4, g, card, pay())
    if usdc:
        g2, gm, gi = grant(w2, card, PAY), grant(w4, batch, MANY), grant(w4, batch, INVOICES)
        for _ in range(8):
            execute("pay, W2 key", w2, g2, card, pay())
        execute("warm the batch card", w4, gm, batch, cast("calldata", MANY, f"[({shop},{AMOUNT},{ref()})]"))
        for n in BATCHES:
            for _ in range(3):
                execute(f"payMany {n}", w4, gm, batch,
                        cast("calldata", MANY, "[" + ",".join(f"({shop},{AMOUNT},{ref()})" for _ in range(n)) + "]"), 400_000 + n * 120_000)
                execute(f"payInvoices {n}", w4, gi, batch,
                        cast("calldata", INVOICES, shop, "[" + ",".join(f"({AMOUNT},{ref()})" for _ in range(n)) + "]"), 400_000 + n * 120_000)

    overrides = {}
    if usdc:
        slot = lambda a: cast("index", "address", a, 9)  # FiatToken's balances
        amount = "0x" + (10**10).to_bytes(32, "big").hex()
        overrides = {token: {"stateDiff": {slot(a): amount for a in (card, batch, sender)}}}
    blocks = [{"calls": [dict({"from": sender, "input": data, "gas": hex(gas)}, **({"to": to} if to else {}))]}
              for _, to, data, gas in calls]
    blocks[0]["stateOverrides"] = overrides
    sim = rpc(url, ("eth_simulateV1", [{"blockStateCalls": blocks}, head["number"]]))[0]
    executed, paid = (cast("keccak", "0x" + e.encode().hex()) for e in
                      ("Executed(uint256,address,uint256,bool)", "Paid(address,uint256,bytes32)"))
    rows = {}
    price, base_fee = (int(x, 16) for x in (rpc(url, ("eth_gasPrice", []))[0], head["baseFeePerGas"]))
    for (label, to, data, _), b in zip(calls, sim):
        r = b["calls"][0]
        ok = r["status"] == "0x1"
        if data.startswith(cast("sig", EXECUTE)):
            n = int(label.split()[-1]) if label.startswith(("payMany", "payInvoices")) else 1
            topics = [x["topics"][0] for x in r["logs"]]
            ok = ok and topics.count(paid) == n and int(next(x["data"] for x in r["logs"] if x["topics"][0] == executed)[-64:], 16) == 1
        if not ok:
            raise RuntimeError(f"{name}: {label} failed: {json.dumps(r)[:300]}")
        rows.setdefault(label, []).append(dict(gas=int(r["gasUsed"], 16), bytes=len(data) // 2 - 1, to=to, data=data))

    for label, rs in rows.items():
        if label.startswith(("deploy", "grant", "warm")):
            continue
        for r in rs[:3]:  # the data fee depends on the size, which hardly varies
            r["dataFee"] = data_fee(name, url, chain, sender, r)
    fees = history(url, int(head["number"], 16), block_time)
    out = dict(chainId=chain, block=int(head["number"], 16), timestamp=now, baseFee=base_fee, gasPrice=price, token=token,
               baseFee30d=fees, rows={k: dict(
                   gas=round(st.mean(r["gas"] for r in v)), gasMin=min(r["gas"] for r in v), gasMax=max(r["gas"] for r in v),
                   samples=len(v), calldataBytes=round(st.mean(r["bytes"] for r in v)),
                   dataFeeWei=round(st.mean([r["dataFee"] for r in v if "dataFee" in r] or [0]))) for k, v in rows.items()})
    print(f"{name}: done", file=sys.stderr, flush=True)
    return out


def data_fee(name, url, chain, sender, r):
    """What the network adds for publishing this transaction on layer 1, in wei."""
    if name in ("base", "optimism"):
        tx = cast("mktx", "--raw-unsigned", "--from", sender, "--chain", chain, "--nonce", 0, "--gas-limit", 1_000_000, "--gas-price",
                  10**8, "--priority-gas-price", 10**6, r["to"], r["data"], "--rpc-url", url)
        fee = int(read(url, ORACLE, "getL1Fee(bytes)(uint256)", tx).split()[0])
        scalar, constant = (int(read(url, L1BLOCK, f)[2:] or "0", 16) for f in ("operatorFeeScalar()", "operatorFeeConstant()"))
        if scalar or constant:
            raise RuntimeError(f"{name} charges an operator fee, which this script does not count")
        return fee
    if name == "arbitrum":
        gas, base, _ = read(url, NODE_INTERFACE, "gasEstimateL1Component(address,bool,bytes)(uint64,uint256,uint256)",
                            r["to"], "false", r["data"]).splitlines()
        return int(gas.split()[0]) * int(base.split()[0])
    return 0


def history(url, head, block_time, days=30, samples=120):
    """The base fee at evenly spaced blocks of the last 30 days."""
    step = int(days * 86400 / block_time / samples)
    nums = [head - i * step for i in range(samples)]
    fees = []
    for i in range(0, samples, 10):  # small batches: public endpoints refuse large ones
        fees += [int(b["baseFeePerGas"], 16) for b in
                 rpc(url, *[("eth_getBlockByNumber", [hex(n), False]) for n in nums[i:i + 10]])]
    fees.sort()
    return dict(samples=samples, median=fees[samples // 2], p95=fees[int(samples * .95)], max=fees[-1])


def main():
    only = sys.argv[1:] or list(CHAINS)
    with tempfile.TemporaryDirectory() as t, cf.ThreadPoolExecutor(len(only)) as ex:
        futures = {n: ex.submit(measure, n, pathlib.Path(t)) for n in only}
        chains, errors = {}, []
        for n, f in futures.items():
            try:
                chains[n] = f.result()
            except Exception as e:  # report every chain's failure, then fail
                errors.append(f"{n}: {e}")
    if errors:
        sys.exit("\n".join(errors))
    usd = int(read(CHAINS["ethereum"][0], ETH_USD, "latestAnswer()(int256)").split()[0]) / 1e8
    if not sys.argv[1:]:
        (ROOT / "bench/agent-card-cost.json").write_text(json.dumps(dict(ethUsd=usd, chains=chains), indent=1) + "\n")
    report(usd, chains)


def report(usd, chains):
    for n, c in chains.items():
        h = c["baseFee30d"]
        print(f"\n## {n}  block {c['block']}, gas price {c['gasPrice'] / 1e9:.6f} gwei; 30 days: median {h['median'] / 1e9:.6f}, "
              f"p95 {h['p95'] / 1e9:.6f}, max {h['max'] / 1e9:.6f}; ETH ${usd:,.0f}")
        print(f"{'':34}{'gas':>10}{'min':>10}{'max':>10}{'bytes':>7}{'data fee':>11}{'now':>11}{'median':>11}{'p95':>11}{'/invoice':>11}")
        for k, r in c["rows"].items():
            if k.startswith(("deploy", "grant", "warm")):
                continue
            f = lambda p: (r["gas"] * p + r["dataFeeWei"]) / 1e18 * usd
            m = int(k.split()[-1]) if k.startswith(("payMany", "payInvoices")) else 1
            print(f"{k:34}{r['gas']:>10,}{r['gasMin']:>10,}{r['gasMax']:>10,}{r['calldataBytes']:>7}{r['dataFeeWei'] / 1e18 * usd:>11.6f}"
                  f"{f(c['gasPrice']):>11.6f}{f(h['median']):>11.6f}{f(h['p95']):>11.6f}{f(c['gasPrice']) / m:>11.6f}")


if __name__ == "__main__":
    main()
