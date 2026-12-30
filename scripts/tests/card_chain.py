"""A local chain with an account, a card and its LMS keys, and a running watcher, for the tests beside this file."""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import card_watcher as cw  # noqa: E402

DEV = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"  # anvil's first account, unlocked
PAY = "pay(address,uint256,bytes32)"
GRANT = ("grant((uint256,uint256,bytes32,bytes32,uint256,uint256,uint32,uint64,uint64,uint64),"
         "(bytes,bytes,bytes32[][]))")
SHOP, THIEF = "0x" + "54" * 20, "0x" + "ba" * 20
DAY, LIMIT, PASSWORD = 86400, 8_000_000, "test"
cast = cw.cast


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class CardChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cw.load_selectors()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.dir = pathlib.Path(cls.tmp.name)
        port = free_port()
        cls.url = f"http://127.0.0.1:{port}"
        cls.anvil = subprocess.Popen(["anvil", "--hardfork", os.environ.get("CARD_EVM", "osaka"), "--port", str(port),
                                      "--gas-limit", "60000000", "--block-time", "1", "--silent"])
        cls.addClassCleanup(cls.anvil.wait)
        cls.addClassCleanup(cls.anvil.kill)
        cls.node = cw.Node(cls.url)
        for _ in range(100):
            try:
                cls.node.rpc("eth_chainId")
                break
            except OSError:
                time.sleep(0.1)
        cls.now = int(cls.node.rpc("eth_getBlockByNumber", "latest", False)["timestamp"], 16)

        code = lambda n: json.loads((ROOT / f"contracts/out/{n}.sol/{n}.json").read_text())["bytecode"]["object"]
        cls.keys = {k: cls.key(k) for k in ("master", "agent", "freezer")}
        cls.account = cls.create(code("PQAuthorityAccount") + cls.keys["master"]["keyId"][2:])
        token = json.loads((ROOT / "contracts/out/AgentCardBase.sol/TestToken.json").read_text())["bytecode"]["object"]
        cls.token = cls.create(token)
        config = f"({cls.account},{cls.token},[{SHOP}],5000000,{LIMIT},{DAY},200000000,{cls.now + 30 * DAY})"
        cls.card = cls.create(code("AgentCard") + cast(
            "abi-encode", "f((address,address,address[],uint256,uint256,uint256,uint256,uint256))", config)[2:])
        cls.tx(cls.token, cast("calldata", "mint(address,uint256)", cls.card, 200_000_000))
        cls.agent_grant, cls.freeze_grant = cls.grant("agent", PAY), cls.grant("freezer", "freeze()")

        cls.keystore = cls.dir / "keystores"
        cls.keystore.mkdir()
        cast("wallet", "new", cls.keystore, "gas", "--unsafe-password", PASSWORD)
        cls.password = cls.dir / "password"
        cls.password.write_text(PASSWORD)
        cls.gas = cast("wallet", "address", "--keystore", cls.keystore / "gas", "--password", PASSWORD)
        cls.node.rpc("anvil_setBalance", cls.gas, hex(10**18))
        cls.count = 0

    @classmethod
    def key(cls, name):
        return json.loads(cw.run(cw.BIN, "keygen", "--dir", cls.dir / name, "--witness", cls.dir / (name + "-w"), "--lms", "H5",
                                 "--ots", "W4"))

    @classmethod
    def tx(cls, to, data, wait=True):
        h = cls.node.rpc("eth_sendTransaction", dict({"from": DEV, "data": data, "gas": hex(30_000_000)}, **({"to": to} if to else {})))
        while wait:
            r = cls.node.rpc("eth_getTransactionReceipt", h)
            if r:
                assert r["status"] == "0x1", r
                return r
            time.sleep(0.1)

    @classmethod
    def create(cls, code):
        return cls.tx(None, code)["contractAddress"]

    @classmethod
    def grant(cls, key, sig):
        item = cast("abi-encode", "f(bytes32,address,bytes4)", cast("keccak", "0x" + b"pqaa.scope.call".hex()), cls.card,
                    cast("sig", sig))
        root, until = cast("keccak", cast("keccak", item)), cls.now + 30 * DAY
        pq = lambda *a: json.loads(cw.run(cw.BIN, *a))
        d, kid = cls.dir / "master", cls.keys[key]["keyId"]
        leaf = pq("reserve", "--dir", d)["leaf"]
        digest = pq("digest", "grant", "--chain-id", 31337, "--account", cls.account, "--grant-id", 0, "--nonce", leaf,
                    "--delegate-key-id", kid, "--scope-root", root, "--max-value-per-call", 0, "--value-budget", 0, "--max-uses", 1000,
                    "--valid-after", cls.now, "--valid-until", until, "--deadline", until)["digest"]
        s = pq("sign", "--dir", d, "--leaf", leaf, "--digest", digest)["signature"]
        cls.tx(cls.account, cast("calldata", GRANT, f"(0,{leaf},{kid},{root},0,0,1000,{cls.now},{until},{until})",
                                 f"({cls.keys['master']['publicKey']},{s},[])"))
        return leaf + 1

    # ── each test starts from the same chain, with its own ledger and freeze ──

    def setUp(self):
        type(self).count += 1
        self.snap = self.node.rpc("evm_snapshot")
        self.ledger = self.dir / f"ledger-{self.count}.jsonl"
        self.ledger.write_text("")
        self.freeze = self.dir / f"freeze-{self.count}.json"
        self.watchers = []

    def tearDown(self):
        for w in self.watchers:
            w.kill()
            w.wait()
            w.stdout.close()
            w.stderr.close()
        self.node.rpc("evm_setIntervalMining", 1)
        self.node.rpc("evm_revert", self.snap)

    def sign_freeze(self, grant=None):
        return subprocess.run([sys.executable, ROOT / "scripts/card_watcher.py", "sign", "--rpc", self.url, "--card", self.card, "--grant",
                               str(grant or self.freeze_grant), "--key-dir", self.dir / "freezer", "--out", self.freeze],
                              capture_output=True, text=True)

    def start(self, *rpcs, expect="watching", **options):
        if not self.freeze.exists():
            p = self.sign_freeze()
            self.assertEqual(p.returncode, 0, p.stderr)
        o = dict({"interval": 0.3, "resend": 4}, **options)
        w = subprocess.Popen(
            [sys.executable, str(ROOT / "scripts/card_watcher.py"), "watch", *[x for u in rpcs or [self.url] for x in ("--rpc", u)],
             "--card", self.card, "--agent-grant", str(self.agent_grant), "--ledger", str(self.ledger), "--freeze", str(self.freeze),
             "--from-block", "0", "--sender", str(self.keystore / "gas"), "--password-file", str(self.password),
             *[x for k, v in o.items() for x in ("--" + k.replace("_", "-"), str(v))]],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.watchers.append(w)
        self.events = []
        threading.Thread(target=self.collect, args=(w, self.events), daemon=True).start()
        if expect:
            self.wait_for(expect, w)
        return w

    @staticmethod
    def collect(w, events):
        try:
            for line in w.stdout:
                events.append(json.loads(line))
        except ValueError:  # closed at the end of a test
            pass

    def wait_for(self, event, w, seconds=40):
        end = time.time() + seconds
        while time.time() < end:
            for e in list(self.events):
                if e["event"] == event:
                    return e
            if w.poll() is not None and w.returncode:
                self.fail(f"the watcher stopped: {w.stderr.read()}")
            time.sleep(0.05)
        self.fail(f"no {event} in {self.events}")

    def pay(self, amount=1_000_000, payee=SHOP, record=True, recorded=None, wait=True):
        """The agent's key signs a payment. `recorded` is what the ledger says, if not the truth."""
        type(self).ref = getattr(self, "ref", 0) + 1
        ref = "0x" + self.ref.to_bytes(32, "big").hex()
        leaf, data = cw.sign_execute(self.dir / "agent", 31337, self.account, self.agent_grant, self.card,
                                     cast("calldata", PAY, payee, amount, ref), 800_000, self.now + 29 * DAY)
        if record:
            with open(self.ledger, "a") as f:
                f.write(json.dumps(dict(dict(leaf=leaf, payee=payee, amount=amount, ref=ref), **(recorded or {}))) + "\n")
        return self.tx(self.account, data, wait)

    def frozen(self):
        return self.node.number(self.card, "frozen()") == 1

    def assert_frozen(self, w):
        self.wait_for("frozen", w)
        self.assertEqual(w.wait(10), 0)
        self.assertTrue(self.frozen())

    def shop(self):
        return int(self.node.call(self.token, cast("calldata", "balanceOf(address)", SHOP)), 16)
