"""Chain evidence: blocks, transactions, receipts and logs as recorded, ordered by canonical position."""
import json

from .core import k256, low, topic, unhex, word_addr

INF = float("inf")
T = {n: topic(s) for n, s in {
    "nft": "Transfer(address,address,uint256)", "meta": "MetadataSet(uint256,string,string,bytes)",
    "anchored": "Anchored(address,bytes32)", "day": "DayAnchored(uint32,bytes32,uint32,address[])",
    "proposed": "CoordinationProposed(bytes32,address,bytes32,uint256,uint256)",
    "accepted": "CoordinationAccepted(bytes32,address,bytes32,uint256,uint256)",
    "ready": "CoordinationReady(bytes32,uint256,uint64)",
    "executed": "CoordinationExecuted(bytes32,address,bool,uint256,bytes)",
    "cancelled": "CoordinationCancelled(bytes32,address,string,uint8)",
    "trust": "TrustSet(bytes32,bytes32,uint8,bytes32,uint64,uint64)", "revoked": "TrustRevoked(bytes32,bytes32,bytes32,bytes32)",
    "denial": "DenialSet(bytes32,bytes32,bytes32,bool,bytes32)",
    "newowner": "NewOwner(bytes32,bytes32,address)", "ensowner": "Transfer(bytes32,address)",
    "resolver": "NewResolver(bytes32,address)", "addr": "AddrChanged(bytes32,address)",
    "registered": "NameRegistered(uint256,address,uint256)"}.items()}


class Evidence:
    """`coverage[address]` is the first block from which the verifier holds every log of that contract. A history that
    starts after the contract's deployment, or that is not declared, is incomplete, and so is any history with a block
    missing. `finalized` is the last block the verifier may use. A transaction or log left out of a block that is present
    cannot be seen offline: that needs the receipts root, which this format does not carry (limitations.md)."""

    def __init__(self, d):
        self.d, self.chain_id, self.finalized = d, d["chainId"], d["finalized"]
        self.c = {k: low(v) for k, v in d["contracts"].items()}
        self.blocks = [b for b in d["blocks"] if b["number"] <= self.finalized]
        self.ts = {b["number"]: b["timestamp"] for b in self.blocks}
        self.txs = {}
        self.logs = []
        for b in self.blocks:
            for t in b["transactions"]:
                # A log without topics (LOG0) gets one that matches nothing, so that callers can read topics[0].
                t = dict(t, logs=[l if l["topics"] else dict(l, topics=["0x"]) for l in t["logs"]], block=b["number"], blockTimestamp=b["timestamp"], chainId=self.chain_id)
                self.txs[t["transactionHash"]] = t
                for l in t["logs"]:
                    self.logs.append(dict(l, pos=(b["number"], t["transactionIndex"], l["logIndex"]), tx=t["transactionHash"],
                                          address=low(l["address"])))
        self.contiguous = [b["number"] for b in self.blocks] == list(range(self.blocks[0]["number"], self.blocks[-1]["number"] + 1))
        self.block_only = {low(a) for a in d.get("blockPrecision", [])}

    def complete(self, name):
        c, d = self.d["coverage"].get(name), self.d["deployed"].get(name)
        return self.contiguous and None not in (c, d) and c <= d and self.blocks[0]["number"] <= d

    def of(self, name, kind, *topics, before=None):
        a, t0 = self.c[name], T[kind]
        for l in self.logs:
            if l["address"] == a and l["topics"][0] == t0 and len(l["topics"]) > len(topics) and all(x is None or l["topics"][i + 1] == x for i, x in enumerate(topics)):
                if before is None or l["pos"] < before:
                    yield l

    def covers(self, t0, t1):
        """Every block of [t0, t1) is present and final."""
        return self.last_before(t0) is not None and self.last_before(t1) is not None

    def last_before(self, ts):
        """Position after everything in blocks whose timestamp is below ts, or None if ts is not covered by final blocks."""
        if not self.contiguous or self.blocks[-1]["timestamp"] < ts or self.blocks[0]["timestamp"] >= ts:
            return None
        return (max(n for n, t in self.ts.items() if t < ts), INF, INF)


words = lambda data: [data[2 + i:2 + i + 64] for i in range(0, len(data) - 2, 64)]
b32 = lambda n: "0x" + format(n, "064x")
pad = lambda a: "0x" + "0" * 24 + low(a)[2:]
load = lambda p: Evidence(json.loads(p.read_text()))
namehash = lambda label: "0x" + k256(namehash_eth, k256(label.encode())).hex()
namehash_eth = k256(bytes(32), k256(b"eth"))
labelhash = lambda label: "0x" + k256(label.encode()).hex()
__all__ = ["Evidence", "INF", "T", "words", "b32", "pad", "load", "namehash", "labelhash", "word_addr", "unhex"]
