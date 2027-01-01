"""Offchain identity checks: what an agent reads before it proposes an order.

ERC-8107 is checked onchain by the desk. This module adds the two things that the chain does not check for us: that the service's published
terms match the deal, and that the ENS registration behind a name is still the one that was endorsed. Missing evidence gives "unknown",
never "active".
"""
import json
import pathlib
import subprocess
import urllib.error
import urllib.request

RECORD = "pqaa.agent-service"  # an application text record of this experiment, not a standard ENS key
FIELDS = {"name", "category", "models", "pricing", "paymentAsset", "chainId", "endpoint", "termsVersion", "orderContract"}


class Unavailable(Exception):
    pass


class Chain:
    def __init__(self, url):
        self.url, self._words = url, {}

    def rpc(self, method, *params):
        body = json.dumps(dict(jsonrpc="2.0", id=1, method=method, params=params)).encode()
        try:
            with urllib.request.urlopen(urllib.request.Request(self.url, body, {"content-type": "application/json"}), timeout=30) as r:
                x = json.load(r)
        except (OSError, ValueError) as e:
            raise Unavailable(str(e))
        if "error" in x:
            raise Unavailable(f"{method}: {x['error'].get('message')} {x['error'].get('data', '')}")
        return x["result"]

    def cast(self, *a):
        """Pure encoding and hashing, remembered: cast starts a process each time."""
        key = tuple(map(str, a))
        if key not in self._words:
            p = subprocess.run(["cast", *key], capture_output=True, text=True)
            if p.returncode:
                raise SystemExit(f"cast {key[0]}: {p.stderr.strip()[:500]}")
            self._words[key] = p.stdout.strip()
        return self._words[key]

    def read(self, to, sig, *args, block="latest"):
        data = self.cast("calldata", sig.split(")(")[0] + ")" if ")(" in sig else sig, *args)
        out = self.rpc("eth_call", {"to": to, "data": data}, block)
        return json.loads(self.cast("decode-abi", "--json", sig, out))["data"] if ")(" in sig else out

    def node(self, name):
        return self.cast("namehash", name)

    def label(self, text):
        return self.cast("keccak", text)


def same(a, b):
    return str(a).lower() == str(b).lower()


def service(chain, ens, name):
    """The address, controller and service record of a name. Everything here is a claim by the name's controller."""
    node = chain.node(name)
    resolver = chain.read(ens, "resolver(bytes32)(address)", node)[0]
    controller = chain.read(ens, "owner(bytes32)(address)", node)[0]
    if int(resolver, 16) == 0:
        return dict(name=name, node=node, controller=controller, address=None, record=None, problem="no resolver")
    address = chain.read(resolver, "addr(bytes32)(address)", node)[0]
    # Decoded here: cast would parse a string that is itself JSON
    raw = bytes.fromhex(chain.read(resolver, "text(bytes32,string)", node, RECORD)[2:])
    text = raw[64:64 + int.from_bytes(raw[32:64], "big")]
    try:
        record = json.loads(text)
        problem = None if FIELDS <= set(record) else f"missing {sorted(FIELDS - set(record))}"
    except ValueError:
        record, problem = None, "no service record"
    return dict(name=name, node=node, controller=controller, address=address, record=record, problem=problem)


def mismatches(found, **wanted):
    """Which published fields differ from what this buyer needs. A category that matches is no proof of the service's quality."""
    r = found["record"] or {}
    return [k for k, v in wanted.items() if not same(r.get(k), v)] if not found["problem"] else [found["problem"]]


def continuity(chain, c, trustor, trustee, scope):
    """Is the ENS registration behind `trustee` the one that `trustor` endorsed?

    active   the same registration, unexpired, and the same controller as at the endorsement
    ended    registered again since, or expired past its grace period
    moved    the same registration, and another controller than at the endorsement
    unknown  the evidence could not be read, or there is no endorsement in the logs
    """
    try:
        node, label = chain.node(trustee), trustee.split(".")[-2]
        token = chain.label(label)
        logs = lambda at, topics, since: chain.rpc("eth_getLogs", dict(address=at, fromBlock=since, toBlock="latest", topics=topics))
        set_topic = chain.cast("keccak", "TrustSet(bytes32,bytes32,uint8,bytes32,uint64,uint64)")
        endorsed = logs(c["registry"], [set_topic, chain.node(trustor), node, scope], "0x0")
        if not endorsed:
            return "unknown", "no endorsement in the logs"
        last = endorsed[-1]
        place = lambda l: (int(l["blockNumber"], 16), int(l["logIndex"], 16))
        again = logs(c["registrar"], [chain.cast("keccak", "NameRegistered(uint256,address,uint256)"), token], last["blockNumber"])
        if any(place(l) > place(last) for l in again):
            return "ended", f"{label}.eth was registered again after the endorsement"
        expires = int(str(chain.read(c["registrar"], "nameExpires(uint256)(uint256)", token)[0]).split()[0])
        grace = int(str(chain.read(c["registrar"], "GRACE_PERIOD()(uint256)")[0]).split()[0])
        if expires + grace < int(chain.rpc("eth_getBlockByNumber", "latest", False)["timestamp"], 16):
            return "ended", f"{label}.eth has expired"
        then = chain.read(c["ens"], "owner(bytes32)(address)", node, block=last["blockNumber"])[0]
        now = chain.read(c["ens"], "owner(bytes32)(address)", node)[0]
        if not same(then, now):
            return "moved", f"controller {then} became {now}"
        return "active", "the registration and the controller are those of the endorsement"
    except Unavailable as e:
        return "unknown", str(e)[:200]
