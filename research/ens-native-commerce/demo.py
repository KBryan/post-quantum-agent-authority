#!/usr/bin/env python3
"""Two agents buy and sell inference on a local chain, with real transactions and real signatures (README.md).

usage: demo.py --out FILE [--mode conventional|pqaa] [--policy verum|reference] [--port N] [--hardfork osaka]

conventional: the owner, the agent and the provider are plain accounts. pqaa: each is a PQAuthorityAccount, and every authorisation is an LMS
signature made by `pqaa`; the validator stays a plain account. Local anvil only, with its public test keys. Nothing here has any value.
"""
import argparse
import atexit
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

import identity
from identity import Chain, same

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
C = ROOT / "contracts"
PQAA = os.environ.get("PQAA_BIN", str(ROOT / "rust/target/release/pqaa"))
FIXTURE = json.loads((HERE / "fixtures/commerce.json").read_text())
T0, DAY, MONTH = 1_800_000_000, 86_400, 30 * 86_400  # 2027-01-15 08:00 UTC
KEYS = ["0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80", "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
        "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
        "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a", "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba"]
ZERO, Z32 = "0x" + "0" * 40, "0x" + "0" * 64
TERMS = "(bytes32,bytes32,uint256,uint64)"
PAYLOAD = "(bytes32,bytes32,bytes,bytes32,uint256,bytes)"
ACCEPT = "acceptCoordination(bytes32,(bytes32,address,uint64,uint64,bytes32,bytes))"
ACCEPT_TYPE = "AcceptanceAttestation(bytes32 intentHash,address participant,uint64 nonce,uint64 expiry,bytes32 conditionsHash)"
TRUST_TYPE = "TrustAttestation(bytes32 trustorNode,bytes32 trusteeNode,uint8 level,bytes32 scope,uint64 expiry,uint64 nonce)"
DOMAIN = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
EXECUTE = "execute((uint256,uint256,address,uint256,bytes,uint256,uint64),(bytes,bytes,bytes32[][]))"
GRANT = "grant((uint256,uint256,bytes32,bytes32,uint256,uint256,uint32,uint64,uint64,uint64),(bytes,bytes,bytes32[][]))"
APPROVE = "approveTyped((uint256,uint256,bytes32,bytes32,bytes,uint64,uint64),(bytes,bytes,bytes32[][]))"
SOURCES = dict(
    PQAuthorityAccount="src/PQAuthorityAccount.sol", TestToken="test/agent-card/AgentCardBase.sol", CommerceDesk="extensions/agent-commerce/CommerceDesk.sol",
    CommercePolicy="verum/agent-commerce/generated/CommercePolicy.main.sol", CommercePolicyReference="extensions/agent-commerce/CommercePolicyReference.sol",
    TrustRegistry="external/agent-commerce/erc8107/TrustRegistry.sol", AgentCoordination="external/agent-commerce/erc8001/AgentCoordination.sol",
    AgentOrderAmendments="external/agent-commerce/erc8448/AgentOrderAmendments.sol")
CONTRACTS = dict(TestToken="TestToken", CommercePolicy="ReachContract")  # where the contract is not named after its file
PROPOSE = f"proposeOrder(address,bytes32,{TERMS},uint64,(bytes32[]))"
OPEN = f"openOrder(bytes32,{PAYLOAD},(bytes32[]))"
AMEND = f"proposeAmendment(bytes32,{TERMS},uint64,(bytes32[]))"
DESK_SCOPE = [PROPOSE, OPEN, AMEND, "reconcile(bytes32)", "settle(bytes32,bytes32)"]
GAS = 16_000_000, 100_000_000  # from Amsterdam, gas for new state does not count towards the limit of a transaction
STAGES = {0: "none", 1: "offered", 2: "active", 3: "submitted", 4: "cancelled", 5: "settled", 6: "refunded"}
PARAMS, FULL = "(uint8,uint8,bytes32,bool,bytes32[])", 3


def tup(*a):
    return "(" + ",".join(tup(*x) if isinstance(x, tuple) else "[" + ",".join(map(str, x)) + "]" if isinstance(x, list) else str(x) for x in a) + ")"


class Demo:
    def __init__(self, a):
        self.a, self.steps, self.checks = a, [], []
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="commerce-"))
        atexit.register(shutil.rmtree, self.tmp, True)
        node = subprocess.Popen(["anvil", "--port", str(a.port), "--timestamp", str(T0), "--hardfork", a.hardfork, "--gas-limit", "400000000", "--silent"])
        atexit.register(node.kill)
        self.x = Chain(f"http://127.0.0.1:{a.port}")
        for _ in range(100):
            try:
                self.chain_id = int(self.x.rpc("eth_chainId"), 16)
                break
            except identity.Unavailable:
                time.sleep(0.1)
        if self.chain_id != 31337 or node.poll() is not None:
            sys.exit("demo.py: this is not our local chain")
        self.eoa = [self.x.cast("wallet", "address", k) for k in KEYS]
        self.admin, self.owner, self.agent, self.validator, self.a_, self.b_ = self.eoa
        self.pq = {}

    def kec(self, text):
        return self.x.cast("keccak", text)

    def check(self, what, ok, detail=""):
        self.checks.append(dict(check=what, ok=bool(ok), **({"detail": str(detail)} if detail != "" else {})))
        if not ok:
            sys.exit(f"demo.py: FAILED: {what}: {detail}")

    # ── transactions ──
    def tx(self, what, phase, sender, to, data, ok=True):
        t = {"from": sender, "data": data, "gas": hex(GAS[self.a.hardfork == "amsterdam"])}
        if to:
            t["to"] = to
        h = self.x.rpc("eth_sendTransaction", t)
        for _ in range(200):
            r = self.x.rpc("eth_getTransactionReceipt", h)
            if r:
                break
            time.sleep(0.02)
        why = None
        if r["status"] != "0x1":
            try:
                self.x.rpc("eth_call", t, hex(int(r["blockNumber"], 16) - 1))
            except identity.Unavailable as e:
                why = str(e)[:300]
        self.check(f"{what}: transaction {'succeeds' if ok else 'reverts'}", (r["status"] == "0x1") == ok, why or h)
        raw = bytes.fromhex(data[2:])
        self.steps.append(dict(step=what, phase=phase, tx=h, block=int(r["blockNumber"], 16), gasUsed=int(r["gasUsed"], 16),
                               calldataBytes=len(raw), calldataZeros=raw.count(0)))
        return r

    def deploy(self, name, types="", *args, code=None):
        code = code or self.artifact(SOURCES[name], CONTRACTS.get(name, name))
        enc = self.x.cast("abi-encode", f"f({types})", *args)[2:] if types else ""
        return self.tx(f"deploy {name}", "deployment", self.admin, None, code + enc)["contractAddress"]

    def send(self, what, phase, who, to, sig, *args):
        """`who` acts: by a plain transaction, or by a signed request to its PQAuthorityAccount."""
        data = self.x.cast("calldata", sig, *args)
        if who not in self.pq:
            return self.tx(what, phase, who, to, data)
        k = self.pq[who]
        key = k.get("session") if k.get("session") and to == self.desk else k["master"]
        until = self.now() + 3600
        proof = []
        if key["grant"]:
            proof = self.proof(DESK_SCOPE.index(sig))
        fields = {"target": to, "value": 0, "data": data, "call-gas": 6_000_000, "deadline": until}
        leaf, auth = self.lms(who, key, "execute", fields, proof)
        r = self.tx(what, phase, self.admin, who, self.x.cast("calldata", EXECUTE, tup(key["grant"], leaf, to, 0, data, 6_000_000, until), auth))
        done = [l for l in r["logs"] if same(l["address"], who) and l["topics"][0] == self.executed]
        self.check(f"{what}: the inner call succeeds", len(done) == 1 and int(done[0]["data"][-64:], 16) == 1, r["transactionHash"])
        return r

    def now(self):
        return int(self.x.rpc("eth_getBlockByNumber", "latest", False)["timestamp"], 16)

    def refused(self, sender, to, sig, *args):
        """The error that this call would end with, from eth_call; None if it would succeed."""
        try:
            self.x.rpc("eth_call", {"from": sender, "to": to, "data": self.x.cast("calldata", sig, *args)}, "latest")
        except identity.Unavailable as e:
            return str(e)

    # ── post-quantum accounts ──
    def key(self, name, lms="H5"):
        d = self.tmp / name
        subprocess.run([PQAA, "keygen", "--dir", d, "--witness", self.tmp / (name + "-witness"), "--lms", lms, "--ots", "W4"],
                       check=True, capture_output=True)
        p = json.loads(subprocess.run([PQAA, "pubkey", "--dir", d], check=True, capture_output=True, text=True).stdout)
        return dict(dir=d, id=p["keyId"], public=p["publicKey"], grant=0)

    def lms(self, account, key, op, fields, proof=()):
        run = lambda *c: json.loads(subprocess.run([PQAA, *map(str, c)], check=True, capture_output=True, text=True).stdout)
        leaf = run("reserve", "--dir", key["dir"])["leaf"]
        digest = run("digest", op, "--chain-id", self.chain_id, "--account", account, "--grant-id", key["grant"], "--nonce", leaf,
                     *[x for k, v in fields.items() for x in ("--" + k, v)])["digest"]
        s = run("sign", "--dir", key["dir"], "--leaf", leaf, "--digest", digest)["signature"]
        return leaf, f"({key['public']},{s},{'[[' + ','.join(proof) + ']]' if key['grant'] else '[]'})"

    def leaves(self):
        items = [self.x.cast("abi-encode", "f(bytes32,address,bytes4)", self.kec("pqaa.scope.call"), self.desk, self.x.cast("sig", s)) for s in DESK_SCOPE]
        return [self.kec(self.kec(i)) for i in items]

    def levels(self):
        out = [self.leaves()]
        while len(out[-1]) > 1:
            l = out[-1]
            out.append([self.kec("0x" + "".join(x[2:] for x in sorted(l[i:i + 2]))) if i + 1 < len(l) else l[i] for i in range(0, len(l), 2)])
        return out

    def proof(self, i):
        out = []
        for l in self.levels()[:-1]:
            if i ^ 1 < len(l):
                out.append(l[i ^ 1])
            i //= 2
        return out

    def typed(self, what, phase, account, separator, type_text, types, *fields):
        """An ERC-1271 approval of one EIP-712 message, by the account's master key."""
        k, until = self.pq[account]["master"], self.now() + 3600
        data = self.x.cast("abi-encode", f"f({types})", *fields)
        leaf, auth = self.lms(account, k, "approve", {"domain-separator": separator, "type-hash": self.kec(type_text), "encoded-data": data,
                                                      "approval-expiry": until, "deadline": until})
        self.tx(what, phase, self.admin, account, self.x.cast("calldata", APPROVE, tup(0, leaf, separator, self.kec(type_text), data, until, until), auth))

    # ── EIP-712 ──
    def separator(self, name, at):
        return self.kec(self.x.cast("abi-encode", "f(bytes32,bytes32,bytes32,uint256,address)", self.kec(DOMAIN), self.kec(name), self.kec("1"), self.chain_id, at))

    def signature(self, what, phase, who, separator, type_text, types, *fields):
        """Empty for a PQAuthorityAccount, which approves onchain. Otherwise ECDSA."""
        if who in self.pq:
            self.typed(what + " (ERC-1271 approval)", phase, who, separator, type_text, types, *fields)
            return "0x"
        struct = self.kec(self.x.cast("abi-encode", f"f(bytes32,{types})", self.kec(type_text), *fields))
        return self.x.cast("wallet", "sign", "--no-hash", "--private-key", KEYS[self.eoa.index(who)], self.kec("0x1901" + separator[2:] + struct[2:]))

    # ── set-up ──
    def setup(self):
        x, a = self.x, self.a
        self.executed = self.kec("Executed(uint256,address,uint256,bool)")
        ens = lambda n: json.loads((C / f"external/agent-commerce/ens/{n}.json").read_text())["bytecode"]
        eth = x.node("eth")
        if a.mode == "pqaa":
            for role in ("owner", "agent", "a_"):
                k = self.key(role)
                account = self.deploy("PQAuthorityAccount", "bytes32", k["id"])
                self.pq[account] = dict(master=k)
                setattr(self, role, account)
        self.ens = self.deploy("ENSRegistry", code=ens("ENSRegistry"))
        self.registrar = self.deploy("BaseRegistrar", "address,bytes32", self.ens, eth, code=ens("BaseRegistrarImplementation"))
        do = lambda what, to, sig, *args, phase="local network": self.send(what, phase, self.admin, to, sig, *args)
        do("root gives .eth to the registrar", self.ens, "setSubnodeOwner(bytes32,bytes32,address)", Z32, self.kec("eth"), self.registrar)
        do("registrar controller", self.registrar, "addController(address)", self.admin)
        reverse = self.deploy("ReverseRegistrar", "address", self.ens, code=ens("ReverseRegistrar"))
        do(".reverse", self.ens, "setSubnodeOwner(bytes32,bytes32,address)", Z32, self.kec("reverse"), self.admin)
        do(".addr.reverse", self.ens, "setSubnodeOwner(bytes32,bytes32,address)", x.node("reverse"), self.kec("addr"), reverse)
        self.resolver = self.deploy("PublicResolver", "address,address,address,address", self.ens, ZERO, ZERO, ZERO, code=ens("PublicResolver"))
        self.registry = self.deploy("TrustRegistry", "address,address,uint256", self.ens, ZERO, 50_000)
        self.coordinator = self.deploy("AgentCoordination")
        self.orders = self.deploy("AgentOrderAmendments")
        self.token = self.deploy("TestToken")
        self.ai = self.kec("ai-inference")

        nonce = int(x.rpc("eth_getTransactionCount", self.admin, "latest"), 16)
        self.desk = re.search("0x[0-9a-fA-F]{40}", x.cast("compute-address", self.admin, "--nonce", nonce + 1)).group()
        m = FIXTURE["mandate"]
        limits = (self.owner, self.desk, self.ai, m["budget"], m["maxPayment"], m["maxOrder"], m["periodDays"] * DAY, T0 + m["expiresAfterDays"] * DAY)
        if a.policy == "verum":
            self.policy = self.deploy("CommercePolicy", "(uint256,address,address,bytes32,uint256,uint256,uint256,uint256,uint256)", tup(0, *limits))
        else:
            self.policy = self.deploy("CommercePolicyReference", "(address,address,bytes32,uint256,uint256,uint256,uint256,uint256)", tup(*limits))
        trust = tup(2, FULL, self.ai, "true", [x.node("validator.3ei.eth")])
        desk = self.deploy("CommerceDesk", f"(address,address,address,address,address,address,address,bytes32,{PARAMS})",
                           tup(self.owner, self.agent, self.token, self.coordinator, self.orders, self.registry, self.policy, x.node("treasury.3ei.eth"), trust))
        self.check("the desk is where the mandate expects it", same(desk, self.desk))
        if a.mode == "pqaa":
            s = self.key("session")
            self.pq[self.agent]["session"] = s
            root, now = self.levels()[-1][0], self.now()
            f = {"delegate-key-id": s["id"], "scope-root": root, "max-value-per-call": 0, "value-budget": 0, "max-uses": 32, "valid-after": now,
                 "valid-until": now + 60 * DAY, "deadline": now + 3600}
            leaf, auth = self.lms(self.agent, self.pq[self.agent]["master"], "grant", f)
            r = self.tx("grant the agent's key five functions of the desk", "authority", self.admin, self.agent, x.cast(
                "calldata", GRANT, tup(0, leaf, s["id"], root, 0, 0, 32, now, now + 60 * DAY, now + 3600), auth))
            s["grant"] = int(self.topic(r, self.agent, "GrantCreated(uint256,uint256,bytes32,bytes32)")["topics"][1], 16)

        for label in ("3ei", "provider"):
            do(f"register {label}.eth", self.registrar, "register(uint256,address,uint256)", self.kec(label), self.admin, 365 * DAY, phase="identity")
        names = [("treasury.3ei.eth", self.owner, self.owner, False), ("purchasing.3ei.eth", self.owner, self.desk, False),
                 ("research.3ei.eth", self.owner, self.agent, False), ("validator.3ei.eth", self.validator, self.validator, False),
                 ("audit.3ei.eth", self.owner, self.owner, False),
                 ("inference-a.provider.eth", self.a_, self.a_, True),
                 ("inference-b.provider.eth", self.b_, self.b_, True)]
        for name, controller, target, rec in names:
            label, parent = name.split(".", 1)
            n = x.node(name)
            do(f"{name}: create", self.ens, "setSubnodeRecord(bytes32,bytes32,address,address,uint64)", x.node(parent), self.kec(label), self.admin, self.resolver, 0, phase="identity")
            do(f"{name}: address", self.resolver, "setAddr(bytes32,address)", n, target, phase="identity")
            if rec:
                do(f"{name}: service record", self.resolver, "setText(bytes32,string,string)", n, identity.RECORD, self.record(name), phase="identity")
            do(f"{name}: hand over", self.ens, "setOwner(bytes32,address)", n, controller, phase="identity")
        self.endorse("the owner endorses its validator", "treasury.3ei.eth", "validator.3ei.eth", self.owner, 0)
        self.endorse("the validator endorses A", "validator.3ei.eth", "inference-a.provider.eth", self.validator, T0 + 90 * DAY)
        for p in (self.a_, self.b_):
            self.send("the owner approves a merchant", "authority", self.owner, self.policy, "Owner_approveMerchant(address)", p)
        do("fund the desk with test tokens", self.token, "mint(address,uint256)", self.desk, 1000, phase="authority")

    def artifact(self, source, name):
        """Two sources can have a contract of one name, so ask the metadata for the source."""
        for f in sorted((C / "out").glob(f"**/{name}.json")):
            j = json.loads(f.read_text())
            if source in j.get("metadata", {}).get("settings", {}).get("compilationTarget", {}):
                return j["bytecode"]["object"]
        sys.exit(f"demo.py: no artifact of {source}: run forge build in contracts/")

    def record(self, name):
        return json.dumps(dict(name=name, category="ai-inference", **FIXTURE["services"][name], paymentAsset=self.token, chainId=self.chain_id,
                               orderContract=self.orders), separators=(",", ":"))

    def endorse(self, what, trustor, trustee, who, expiry, nonce=1, scope=None):
        x = self.x
        f = (x.node(trustor), x.node(trustee), FULL, scope or self.ai, expiry, nonce)
        types = "bytes32,bytes32,uint8,bytes32,uint64,uint64"
        s = self.signature(what, "trust", who, self.separator("TrustRegistry", self.registry), TRUST_TYPE, types, *f)
        # Anyone may bring the attestation: the validator signs and never pays for gas.
        self.tx(what, "trust", self.admin, self.registry, x.cast("calldata", "setTrust((bytes32,bytes32,uint8,bytes32,uint64,uint64),bytes)", tup(*f), s))

    # ── reads ──
    def book(self):
        reserved, settled, period, status = map(lambda v: int(str(v), 0), self.x.read(self.policy, "Mandate_book()(uint256,uint256,uint256,uint256)"))
        return dict(total=500, reserved=reserved, settled=settled, available=500 - reserved - settled, status=["active", "frozen", "revoked"][status])

    def order(self, oid):
        s = self.x.read(self.orders, f"getAmendmentState(bytes32)(address,address,address,uint64,bytes32,uint256,{TERMS},bool)", oid)
        o = self.x.read(self.orders, "getOrder(bytes32)(uint8,uint256,bytes32)", oid)
        terms = s[6] if isinstance(s[6], list) else re.findall(r"0x[0-9a-f]+|\d+", str(s[6]))
        return dict(buyer=s[0], provider=s[1], asset=s[2], revision=int(s[3]), termsHash=s[4], nonce=int(s[5]), price=int(terms[2]), deadline=int(terms[3]),
                    status=STAGES[int(o[0])], escrow=int(o[1]), delivery=o[2])

    def balance(self, who):
        return int(self.x.read(self.token, "balanceOf(address)(uint256)", who)[0])

    def accounting(self, oid=None):
        b = self.book()
        out = dict(mandate=b, tokens=dict(desk=self.balance(self.desk), orderContract=self.balance(self.orders), provider=self.balance(self.a_)))
        if oid:
            out["order"] = {k: v for k, v in self.order(oid).items() if k in ("status", "revision", "price", "escrow")}
            out["orderAtMandate"] = dict(zip(("merchant", "price", "revision", "pending", "stage"),
                                             self.x.read(self.policy, "Mandate_order(bytes32)(address,uint256,uint256,uint256,uint256)", oid)))
            self.check("the mandate reserves what is in escrow", b["reserved"] == out["order"]["escrow"] == out["tokens"]["orderContract"], out)
        self.check("no token is lost", sum(out["tokens"].values()) == 1000, out)
        return out

    def path(self, name):
        return f"([{self.x.node('treasury.3ei.eth')},{self.x.node('validator.3ei.eth')},{self.x.node(name)}])"

    def trusted(self, name, who):
        return self.x.read(self.desk, "isTrusted(address,(bytes32[]))(bool)", who, self.path(name))[0] in (True, "true")

    def scope(self, n):
        """A document that both parties keep; only its hash is onchain."""
        doc = FIXTURE["orders"][n]["scope"]
        return doc, self.kec(json.dumps(doc, sort_keys=True, separators=(",", ":")))

    def topic(self, r, at, event):
        return next(l for l in r["logs"] if same(l["address"], at) and l["topics"][0] == self.kec(event))

    def accept(self, what, phase, at, intent, until):
        s = self.signature(what, phase, self.a_, self.separator("ERC-8001", at), ACCEPT_TYPE, "bytes32,address,uint64,uint64,bytes32", intent, self.a_, 0, until, Z32)
        return self.send(what, phase, self.a_, at, ACCEPT, intent, tup(intent, self.a_, 0, until, Z32, s))

    def intent_of(self, r, at):
        """The intent that the desk built, recomputed from its event and its public payload; needed as evidence later."""
        return self.topic(r, at, "CoordinationProposed(bytes32,address,bytes32,uint256,uint256)")

    def payload(self, r, kind, version, data):
        return dict(version=self.kec(version), coordinationType=self.kec(kind), coordinationData=data, conditionsHash=Z32,
                    timestamp=str(int(self.x.rpc("eth_getBlockByNumber", r["blockNumber"], False)["timestamp"], 16)), metadata="0x")

    def preimage(self, r, at, p, expiry):
        l = self.intent_of(r, at)
        members = tup(p["version"], p["coordinationType"], p["coordinationData"], p["conditionsHash"], p["timestamp"], p["metadata"])
        h = self.kec(self.x.cast("abi-encode", "f(bytes32,bytes32,bytes,bytes32,uint256,bytes)", p["version"], p["coordinationType"],
                                 p["coordinationData"], p["conditionsHash"], p["timestamp"], p["metadata"]))
        nonce = int(self.x.read(at, "getAgentNonce(address)(uint64)", self.desk)[0])
        intent = dict(payloadHash=h, expiry=str(expiry), nonce=str(nonce), agentId=self.desk.lower(), coordinationType=p["coordinationType"],
                      coordinationValue="0", participants=sorted([self.desk.lower(), self.a_.lower()]))
        return l["topics"][1], members, dict(intent=intent, payload=p)

    # ── the story ──
    def story(self):
        x, out = self.x, {}
        A, B = "inference-a.provider.eth", "inference-b.provider.eth"
        who = dict(registry=self.registry, registrar=self.registrar, ens=self.ens)
        # A: discovery
        found = {}
        for name in (A, B):
            s = identity.service(x, self.ens, name)
            s["mismatches"] = identity.mismatches(s, name=name, category="ai-inference", paymentAsset=self.token, chainId=self.chain_id, orderContract=self.orders)
            s["trusted"] = self.trusted(name, s["address"])
            s["continuity"] = identity.continuity(x, who, "validator.3ei.eth", name, self.ai)
            s["eligible"] = s["trusted"] and not s["mismatches"] and s["continuity"][0] == "active"
            found[name] = s
        self.check("A is eligible", found[A]["eligible"], found[A])
        self.check("B publishes a valid, cheaper service, and nobody vouches for it", not found[B]["mismatches"] and not found[B]["trusted"])
        doc, scope = self.scope(0)
        until, deadline = T0 + DAY, T0 + MONTH
        first = tup(scope, self.kec("synthetic delivery test"), 100, deadline)
        why = self.refused(self.agent, self.desk, PROPOSE, self.b_, self.ai, first, until, self.path(B))
        self.check("the desk refuses B onchain", why and x.cast("sig", "NotTrusted(address)")[2:] in why, why)
        out["discovery"] = dict(services=found, refusedOnchain=dict(provider=B, error="NotTrusted(address)"))
        ask = x.cast("calldata", "isTrusted(address,(bytes32[]))", self.a_, self.path(A))
        out["trustEvaluation"] = dict(measuredWith="eth_estimateGas of desk.isTrusted, a view: the intrinsic 21,000 and calldata included",
                                      gas=int(x.rpc("eth_estimateGas", {"from": self.admin, "to": self.desk, "data": ask}), 16))
        out["accountingBefore"] = self.accounting()

        # B: the first order
        r = self.send("propose the order, and accept it for the buyer", "order", self.agent, self.desk, PROPOSE, self.a_, self.ai, first, until, self.path(A))
        data = x.cast("abi-encode", f"f((address,address,address,address,bytes32,{TERMS}))", tup(self.orders, self.desk, self.a_, self.token, self.ai, first))
        p = self.payload(r, "pqaa.commerce.SERVICE_ORDER_V1", "pqaa.commerce.SERVICE_ORDER_PAYLOAD_V1", data)
        oid, members, pre1 = self.preimage(r, self.coordinator, p, until)
        self.check("nothing is reserved before both accept", self.book()["reserved"] == 0)
        self.accept("the provider accepts", "order", self.coordinator, oid, until)
        r1 = self.send("execute the agreement and fund the order", "order", self.agent, self.desk, OPEN, oid, members, self.path(A))
        self.send("the provider agrees at the order contract", "order", self.a_, self.orders, "agreeOrder(bytes32,bytes32)", oid, self.order(oid)["termsHash"])
        out["order"] = dict(orderId=oid, document=doc, terms=dict(totalPrice=100, deadline=deadline), accounting=self.accounting(oid))
        self.check("after the first order 400 are available", self.book()["available"] == 400)

        # C: more work for more money
        doc2, scope2 = self.scope(1)
        o = self.order(oid)
        terms2 = tup(scope2, self.kec("synthetic delivery test"), 220, deadline)
        r = self.send("propose the amendment, reserve 120, and accept it for the buyer", "amendment", self.agent, self.desk, AMEND, oid, terms2, until, self.path(A))
        new_hash = x.read(self.orders, f"hashTerms({TERMS})(bytes32)", terms2)[0]
        data = x.cast("abi-encode", f"f((address,bytes32,uint64,bytes32,uint256,bytes32,{TERMS},uint64))",
                      tup(self.orders, oid, o["revision"], o["termsHash"], o["nonce"], new_hash, terms2, until))
        p = self.payload(r, "ORDER_AMENDMENT_V1", "ORDER_AMENDMENT_PAYLOAD_V1", data)
        intent, members, pre2 = self.preimage(r, self.orders, p, until)
        b = self.book()
        self.check("the supplement is reserved before the provider accepts", b["reserved"] == 220 and self.order(oid)["price"] == 100, b)
        self.accept("the provider accepts the amendment", "amendment", self.orders, intent, until)
        r2 = self.send("anyone applies the amendment", "amendment", self.admin, self.orders, f"executeCoordination(bytes32,{PAYLOAD},bytes)", intent, members, "0x")
        after = self.order(oid)
        self.check("the order is at revision 1, for 220", (after["revision"], after["price"], after["escrow"]) == (1, 220, 220), after)
        self.check("the order is the same one", all(after[k] == o[k] for k in ("buyer", "provider", "asset")))
        self.send("bring the mandate in line", "amendment", self.agent, self.desk, "reconcile(bytes32)", oid)
        again = self.refused(self.admin, self.orders, f"executeCoordination(bytes32,{PAYLOAD},bytes)", intent, members, "0x")
        self.check("the amendment cannot be applied twice", again)
        out["amendment"] = dict(intentHash=intent, document=doc2, supplement=120, revision=after["revision"], accounting=self.accounting(oid))
        self.check("after the amendment 280 are available", self.book()["available"] == 280)

        # D: refused by the policy
        refusals = []
        for what, price in (("a total of 320, over the limit of 300 for an order", 320), ("a total of 200, lower than the agreed 220", 200)):
            why = self.refused(self.agent, self.desk, AMEND, oid, tup(scope2, Z32, price, deadline), until, self.path(A))
            self.check(f"refused: {what}", why)
            refusals.append(dict(attempt=what, newPrice=price, error=self.explain(why)))
        why = self.refused(self.agent, self.desk, PROPOSE, self.b_, self.ai, first, until, self.path(B))
        refusals.append(dict(attempt="an order from B, which nobody endorsed", error="NotTrusted(address)"))
        out["refusals"] = dict(refusals=refusals, accountingUnchanged=self.accounting(oid))
        self.check("the refusals changed nothing", out["refusals"]["accountingUnchanged"] == out["amendment"]["accounting"])

        # E: delivery and payment
        evidence = FIXTURE["delivery"]
        result = self.kec(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
        self.send("the provider submits its work", "settlement", self.a_, self.orders, "submitWork(bytes32,uint64,bytes32,bytes32)", oid, 1, after["termsHash"], result)
        r3 = self.send("the agent accepts the work, and the escrow pays", "settlement", self.agent, self.desk, "settle(bytes32,bytes32)", oid, result)
        end = self.accounting(oid)
        self.check("paid once, and counted once", end["tokens"]["provider"] == 220 and end["mandate"] == dict(total=500, reserved=0, settled=220, available=280, status="active"), end)
        self.check("it cannot be paid twice", self.refused(self.agent, self.desk, "settle(bytes32,bytes32)", oid, result))
        out["settlement"] = dict(evidence=evidence, resultHash=result, tx=r3["transactionHash"], accounting=end)
        out["coordination"] = [dict(what="initial agreement", coordinator=self.coordinator.lower(), intentHash=oid, tx=r1["transactionHash"]),
                               dict(what="amendment", coordinator=self.orders.lower(), intentHash=intent, tx=r2["transactionHash"])]
        out["evidence"] = self.audit(out["coordination"], [pre1, pre2], r3)
        out["registrationAgain"] = self.reregistered(who)
        return out

    def explain(self, text):
        """The policy's own words for a refusal. Verum reverts with a number, and verumc writes the list of messages."""
        m = re.search(self.x.cast("sig", "ReachError(uint256)") + r"[: ]*([0-9a-f]{64})", text or "")
        if m:
            f = C / "verum/agent-commerce/generated/CommercePolicy.main.errors.json"
            return next(e["message"] for e in json.loads(f.read_text())["errors"] if e["number"] == int(m.group(1), 16))
        return re.sub(r"\s+", " ", text or "")[:160]

    def audit(self, coordinations, pre, paid):
        """ERC-8547's optional profile, read from the chain by the unchanged read.mjs/check.mjs."""
        x = self.x
        x.rpc("anvil_mine", "0x60")  # only finalized blocks count
        stamp = lambda tx: int(x.rpc("eth_getBlockByNumber", x.rpc("eth_getTransactionReceipt", tx)["blockNumber"], False)["timestamp"], 16)
        iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
        entry = lambda tx, c, i: f"{iso(stamp(tx))}|erc8001|eip155:{self.chain_id}|{tx}|{c}|{i}|"
        entries = [entry(c["tx"], c["coordinator"], c["intentHash"]) for c in coordinations]
        entries.append(entry(paid["transactionHash"], self.orders.lower(), coordinations[1]["intentHash"]))  # a wrong claim: this one only paid
        unlisted = entry(coordinations[0]["tx"], "0x" + "11" * 20, coordinations[0]["intentHash"])
        entries.append(unlisted)
        run = dict(day=iso(stamp(coordinations[0]["tx"]))[:10], wallets=[self.desk.lower()], entries=entries,
                   coordinators=[dict(address=c["coordinator"], payloadHash="abi", formats=[]) for c in coordinations],
                   preimages={c["intentHash"]: p for c, p in zip(coordinations, pre)})
        f = self.tmp / "run.json"
        f.write_text(json.dumps(run))
        p = subprocess.run(["node", HERE / "evidence.mjs", x.url, f], capture_output=True, text=True)
        self.check("the ERC-8547 profile's program runs", p.returncode == 0, p.stderr[-500:])
        r = json.loads(p.stdout)
        got = [(e["outcome"], e.get("reason")) for e in r["withPreimages"]]
        self.check("both coordinations are confirmed, the false entry is refuted, and the unlisted coordinator is unknown",
                   got == [("confirmed", None), ("confirmed", None), ("refuted", "not_executed"), ("unknown", "coordinator_not_recognised")], got)
        alone = [e.get("reason") for e in r["fromChainOnly"][:2]]
        self.check("without the agent's preimages the two are unknown, since the desk builds its intents onchain", alone == ["intent_not_available"] * 2, alone)
        return dict(entries=entries, preimages=run["preimages"], **r)

    def reregistered(self, c):
        """On a copy of the chain: a name expires, a stranger registers it, and the old endorsement still counts onchain."""
        x, name = self.x, "lapsed.eth"
        keep, steps, checks = x.rpc("evm_snapshot"), len(self.steps), {}
        node, admin = x.node(name), self.admin
        self.send("register lapsed.eth", "x", admin, self.registrar, "register(uint256,address,uint256)", self.kec("lapsed"), admin, DAY)
        bind = lambda who: [self.send("bind lapsed.eth", "x", who, to, sig, node, arg) for to, sig, arg in (
            (self.ens, "setResolver(bytes32,address)", self.resolver), (self.resolver, "setAddr(bytes32,address)", who))]
        bind(admin)
        self.endorse("endorse lapsed.eth", "validator.3ei.eth", name, self.validator, 0, nonce=2)
        checks["endorsed"] = dict(offchain=identity.continuity(x, c, "validator.3ei.eth", name, self.ai), onchain=self.trusted(name, admin))
        x.rpc("evm_increaseTime", 92 * DAY)
        x.rpc("evm_mine")
        checks["expired"] = dict(offchain=identity.continuity(x, c, "validator.3ei.eth", name, self.ai), onchain=self.trusted(name, admin))
        stranger = self.b_
        self.send("register lapsed.eth again", "x", admin, self.registrar, "register(uint256,address,uint256)", self.kec("lapsed"), stranger, DAY)
        bind(stranger)
        checks["registeredByAStranger"] = dict(offchain=identity.continuity(x, c, "validator.3ei.eth", name, self.ai), onchain=self.trusted(name, stranger))
        checks["nodeUnavailable"] = dict(offchain=identity.continuity(Chain("http://127.0.0.1:1"), c, "validator.3ei.eth", name, self.ai), onchain=None)
        x.rpc("evm_revert", keep)
        del self.steps[steps:]
        got = [v["offchain"][0] for v in checks.values()]
        self.check("onchain, the stranger has the trust that somebody else was given", checks["registeredByAStranger"]["onchain"], checks)
        self.check("the offchain check tells these apart", got == ["active", "ended", "ended", "unknown"], got)
        return checks


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--out", required=True)
    p.add_argument("--mode", choices=["conventional", "pqaa"], default="conventional")
    p.add_argument("--policy", choices=["verum", "reference"], default="verum")
    p.add_argument("--port", type=int, default=18545)
    p.add_argument("--hardfork", default="osaka")
    d = Demo(p.parse_args())
    d.setup()
    story = d.story()
    a = d.a
    out = dict(mode=a.mode, policy=a.policy, hardfork=a.hardfork, chainId=d.chain_id,
               contracts={k: getattr(d, k) for k in ("ens", "registrar", "resolver", "registry", "coordinator", "orders", "token", "policy", "desk")},
               parties=dict(owner=d.owner, agent=d.agent, validator=d.validator, providerA=d.a_, providerB=d.b_), **story, steps=d.steps, checks=d.checks)
    pathlib.Path(a.out).write_text(json.dumps(out, indent=1) + "\n")
    print(f"{a.mode}, {a.policy} policy: {len(d.checks)} checks passed, {len(d.steps)} transactions, available {story['settlement']['accounting']['mandate']['available']}")


if __name__ == "__main__":
    main()
