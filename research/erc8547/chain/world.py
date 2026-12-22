"""A private Anvil chain with ERC-8004, ERC-8001, ERC-8107, ENS and an ERC-8547 anchor. Synthetic accounts only
(Anvil's public test mnemonic); it refuses any chain id other than 31337. Never used by the verifier."""
import hashlib
import json
import pathlib
import socket
import subprocess
import time

import rfc8785
from dilithium_py.ml_dsa import ML_DSA_65
from eth_abi import encode
from eth_account import Account
from eth_account.messages import encode_typed_data
from web3 import HTTPProvider, Web3

Account.enable_unaudited_hdwallet_features()
ART = json.loads((pathlib.Path(__file__).parent / "artifacts.json").read_text())
MNEMONIC = "test test test test test test test test test test test junk"
NAMES = ["deployer", "A", "B", "V", "C", "R", "M", "payee", "val1", "val2", "S", "SK2", "G", "X", "payee2"]
DAY = "2026-12-10"
D0 = 1796860800                                   # 2026-12-10T00:00:00Z
H = 3600
GENESIS = D0 - 500 * 86400
YEAR = 365 * 86400
k = Web3.keccak
Z32 = bytes(32)
ETH_NODE = k(Z32 + k(text="eth"))
node = lambda label: k(ETH_NODE + k(text=label))


class Key:
    """An ML-DSA-65 key from a fixed seed; deterministic signatures (synthetic keys only)."""

    def __init__(self, n):
        self.pk, self.sk = ML_DSA_65.key_derive(bytes([n]) * 32)
        self.hex = "0x" + self.pk.hex()

    def sign(self, msg):
        return ML_DSA_65.sign(self.sk, msg, deterministic=True)


class World:
    def __init__(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.proc = subprocess.Popen(
            ["anvil", "--port", str(port), "--host", "127.0.0.1", "--mnemonic", MNEMONIC, "--accounts", str(len(NAMES)),
             "--timestamp", str(GENESIS), "--order", "fifo", "--no-mining", "--hardfork", "prague", "--silent"])
        self.w3 = Web3(HTTPProvider(f"http://127.0.0.1:{port}", request_kwargs={"timeout": 30}))
        for _ in range(200):
            try:
                if self.w3.is_connected():
                    break
            except Exception:
                pass
            time.sleep(0.05)
        assert self.w3.eth.chain_id == 31337, "local chain only"
        self.acct = {n: Account.from_mnemonic(MNEMONIC, account_path=f"m/44'/60'/0'/0/{i}") for i, n in enumerate(NAMES)}
        self.addr = {n: a.address for n, a in self.acct.items()}
        self.nonce = {n: 0 for n in NAMES}
        self.now = GENESIS
        self.c, self.deployed_at, self.reads = {}, {}, []
        self.queue = []
        self.deploy_all()

    def close(self):
        self.proc.terminate()
        self.proc.wait()

    # --- transactions ---
    def send(self, who, to, data="0x", **extra):
        tx = {"chainId": 31337, "nonce": self.nonce[who], "gas": 6_000_000, "maxFeePerGas": 10**11, "maxPriorityFeePerGas": 0,
              "value": 0, "data": data, **extra}
        if to is not None:
            tx["to"] = to
        self.nonce[who] += 1
        h = self.w3.eth.send_raw_transaction(self.acct[who].sign_transaction(tx).raw_transaction)
        self.queue.append(h)
        return h

    def mine(self, ts):
        assert ts > self.now, (ts, self.now)
        self.w3.provider.make_request("evm_setNextBlockTimestamp", [ts])
        self.w3.provider.make_request("evm_mine", [])
        self.now = ts
        out = [self.w3.eth.get_transaction_receipt(h) for h in self.queue]
        assert len({r["blockNumber"] for r in out}) <= 1
        assert [r["transactionIndex"] for r in out] == list(range(len(out))), "order"
        self.queue = []
        return out

    def do(self, ts, *calls, ok=True):
        """Mine these (who, contract, fn, args) calls in one block, in this order."""
        for who, c, fn, args in calls:
            self.send(who, c.address, c.encode_abi(fn, args=args))
        out = self.mine(ts)
        if ok is not None:
            assert all(r["status"] == int(ok) for r in out), [(c[2], r["status"]) for c, r in zip(calls, out)]
        return out

    def deploy(self, name, *args, key=None):
        c = self.w3.eth.contract(abi=ART[name]["abi"], bytecode=ART[name]["bytecode"])
        self.send("deployer", None, c.constructor(*args).data_in_transaction)
        r = self.mine(self.now + 12)[0]
        assert r["status"] == 1, name
        if key:
            self.deployed_at[key] = r["blockNumber"]
        return self.w3.eth.contract(address=r["contractAddress"], abi=ART[name]["abi"])

    def deploy_all(self):
        c, step = self.c, lambda *calls: self.do(self.now + 12, *calls)
        for key, impl in (("identity", "IdentityRegistryUpgradeable"), ("validation", "ValidationRegistryUpgradeable")):
            base, target = self.deploy("HardhatMinimalUUPS"), self.deploy(impl)
            first = c["identity"].address if key == "validation" else "0x" + "00" * 20
            proxy = self.deploy("ERC1967Proxy", base.address, base.encode_abi("initialize", args=[first]), key=key)
            c[key] = self.w3.eth.contract(address=proxy.address, abi=ART[impl]["abi"])
            init = [first] if key == "validation" else []
            step(("deployer", c[key], "upgradeToAndCall", [target.address, target.encode_abi("initialize", args=init)]))
        c["token"] = self.deploy("StudyToken", key="token")
        c["digest"] = self.deploy("DigestAnchor", key="digest")
        c["anchor"] = self.deploy("LogAnchor", [self.addr["val1"], self.addr["val2"]], 2, key="anchor")
        c["ens"] = self.deploy("ENSRegistry", key="ens")
        c["registrar"] = self.deploy("BaseRegistrarImplementation", c["ens"].address, ETH_NODE, key="registrar")
        c["resolver"] = self.deploy("StudyResolver", c["ens"].address, key="resolver")
        step(("deployer", c["ens"], "setSubnodeOwner", [Z32, k(text="eth"), c["registrar"].address]),
             ("deployer", c["registrar"], "addController", [self.addr["deployer"]]))
        c["trust"] = self.deploy("TrustRegistry", c["ens"].address, "0x" + "00" * 20, key="trust")
        self.policy = {"maxPathLength": 3, "minEdgeTrust": 2, "scope": "0x" + "00" * 32, "enforceExpiry": True}
        params = (3, 2, Z32, True, [])
        c["coordinator"] = self.deploy("PayingCoordination", key="coordinator")
        c["gated"] = self.deploy("GatedPayingCoordination", c["trust"].address, node("validator"), params)
        c["other"] = self.deploy("PayingCoordination")
        self.trust_nonce = {}

    # --- ENS and trust ---
    def register(self, ts, label, who, expires, addr=None, setup=True):
        r, e, s = self.c["registrar"], self.c["ens"], self.c["resolver"]
        self.do(ts, ("deployer", r, "register", [int.from_bytes(k(text=label)), self.addr[who], expires - ts]))
        if setup:
            self.do(ts + 12, (who, e, "setResolver", [node(label), s.address]), (who, s, "setAddr", [node(label), addr or self.addr[who]]))

    def trust_call(self, who, frm, to, level=3, expiry=0):
        n = self.trust_nonce[frm] = self.trust_nonce.get(frm, 0) + 1
        msg = {"trustorNode": node(frm), "trusteeNode": node(to), "level": level, "scope": Z32, "expiry": expiry, "nonce": n}
        d = self.c["trust"].functions.hashAttestation(tuple(msg.values())).call()
        sig = self.acct[who].unsafe_sign_hash(d).signature
        return ("R", self.c["trust"], "setTrust", [tuple(msg.values()), sig])

    def revoke_call(self, who, frm, to):
        return (who, self.c["trust"], "revokeTrust", [node(frm), node(to), Z32, Z32])

    # --- ERC-8001 ---
    def propose(self, ts, who, participants, data, conditions, expiry, coord="coordinator", via=None, signer=None):
        c = self.c[coord]
        proposer = via.address if via else self.addr[who]
        ctype = k(text="erc8547-study.payment")
        payload = (k(text="1"), ctype, data, k(rfc8785.dumps(conditions)) if conditions else Z32, ts, b"")
        ph = c.functions.getPayloadHash(payload).call()
        parts = sorted(participants, key=lambda a: int(a, 16))
        intent = (ph, expiry, ts, proposer, ctype, 0, parts)
        ih = c.functions.getIntentHash(intent).call()
        sig = self.acct[signer or who].unsafe_sign_hash(c.functions.getTypedDataDigest(ih).call()).signature
        call = (who, c, "proposeCoordination", [intent, sig, payload])
        self.do(ts, self.wrap(call, via))
        return {"hash": ih, "payload": payload, "coord": c, "expiry": expiry}

    def wrap(self, call, via):
        who, c, fn, args = call
        return (who, via, "execute", [c.address, c.encode_abi(fn, args=args)]) if via else call

    def accept_call(self, i, participant, signer, relayer="R", expiry=None):
        att = (i["hash"], participant, 1, expiry or i["expiry"], Z32, b"")
        c = i["coord"]
        d = c.functions.getTypedDataDigest(c.functions.getAcceptanceHash(att).call()).call()
        return (relayer, c, "acceptCoordination", [i["hash"], (*att[:5], self.acct[signer].unsafe_sign_hash(d).signature)])

    def execute_call(self, who, i, payload=None, data=b"", via=None):
        return self.wrap((who, i["coord"], "executeCoordination", [i["hash"], payload or i["payload"], data]), via)

    # --- ERC-8373 ---
    def statement(self, owner, key, prev=None, transfer=None, prev_key=None):
        s = {"schema": "erc8547-study.pq_key_binding.v1", "secp256k1_pubkey": self.addr[owner], "pq_pubkey": key.pk.hex(),
             "algorithm": "ML-DSA-65"}
        if prev:
            s["predecessor_content_address"] = prev["ca"].hex()
        if transfer:
            s["succession_transfer"] = dict(zip(("chainId", "blockNumber", "transactionIndex", "logIndex"), (31337, *transfer)))
        ca = hashlib.sha256(rfc8785.dumps(s)).digest()
        doc = {"statement": s, "possession": "0x" + key.sign(ca).hex()}
        if prev_key:
            doc["continuity"] = "0x" + prev_key.sign(ca).hex()
        return {"ca": ca, "doc": doc}

    def anchor_call(self, owner, st):
        return (owner, self.c["digest"], "anchor", [st["ca"]])

    # --- evidence ---
    def dump(self, wallets, finalized=None):
        w3, blocks, code = self.w3, [], {}
        head = w3.eth.block_number
        for n in range(1, head + 1):
            b, txs = w3.eth.get_block(n, True), []
            for t in b["transactions"]:
                r = w3.eth.get_transaction_receipt(t["hash"])
                data = "0x" + bytes(t["input"]).hex()
                if t.get("to") is None:
                    data = "0x"                   # creation code is in artifacts.json
                txs.append({"transactionHash": "0x" + t["hash"].hex().removeprefix("0x"), "transactionIndex": t["transactionIndex"],
                            "type": t["type"], "from": t["from"].lower(), "to": (t.get("to") or r["contractAddress"]).lower(),
                            "status": r["status"], "input": data,
                            "logs": [{"address": l["address"].lower(), "topics": ["0x" + x.hex().removeprefix("0x") for x in l["topics"]],
                                      "data": "0x" + bytes(l["data"]).hex(), "logIndex": l["logIndex"]} for l in r["logs"]]})
            blocks.append({"number": n, "timestamp": b["timestamp"], "transactions": txs})
        base = next(b["number"] for b in blocks if b["timestamp"] >= D0 - 3 * 86400)
        for a in wallets:                         # spans of time during which the address has code
            has = [b["timestamp"] for b in blocks if b["number"] >= base and len(w3.eth.get_code(Web3.to_checksum_address(a), b["number"]))]
            code[a.lower()] = [[has[0], blocks[-1]["timestamp"]]] if has else []
        return {"chainId": 31337, "finalized": finalized or head, "contracts": {n: c.address for n, c in self.c.items()},
                "deployed": self.deployed_at, "coverage": dict(self.deployed_at), "code": code, "blocks": blocks, "stateReads": self.reads}

    def read_gate(self, label, path, who, block):
        """What an archive node answers for this gate at the end of a block: for comparison, not used as evidence."""
        got = self.c["trust"].functions.validateParticipantAddress(
            self.c["gated"].address, k(text="erc8547-study.payment"), Web3.to_checksum_address(who), ([node(x) for x in path],)).call(block_identifier=block)
        self.reads.append({"label": label, "block": block, "path": path, "participant": who.lower(), "admitted": got})


def pay(w, to="payee", amount=500):
    return encode(["address", "address", "uint256"], [w.c["token"].address, w.addr[to], amount])


__all__ = ["World", "Key", "pay", "node", "encode_typed_data", "D0", "DAY", "H", "YEAR", "NAMES"]
