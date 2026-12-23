#!/usr/bin/env python3
"""ERC-8001 execution inside an EIP-8209 reveal. REFERENCE MODEL, as run.py; a secondary, small feasibility test.

The coordinator is the vendored ERC-8001 reference (contracts/external/erc8001) with a stub trust switch. Same environment as
run.py, and solc 0.8.30:
    ... python research/eip-8209-revised/model/agents.py --results DIR      # DIR/agents.json
"""
import argparse
import json
import logging
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import run as m  # noqa: E402
import build as yul  # noqa: E402
import nethermind_recovery_floor as rf  # noqa: E402
from eth_abi import encode  # noqa: E402
from execution_testing import EOA, Transaction  # noqa: E402

k = m.txid.keccak
word = m.la.word
PAYLOAD_T = "(bytes32,bytes32,bytes,bytes32,uint256,bytes)"
INTENT_T = "(bytes32,uint64,uint64,address,bytes32,uint256,address[])"
ACCEPT_T = "(bytes32,address,uint64,uint64,bytes32,bytes)"
READY, EXECUTED, CANCELLED = 2, 3, 4
LIMITS = [150_000, 97_920]
FAR = m.lr.FAR


def compile_():
    contracts = m.REPO / "contracts"
    cmd = [str(yul.DEFAULT_SOLC), "--bin", "--optimize", "--via-ir", "--evm-version", "osaka", "--base-path", str(contracts),
           "--allow-paths", str(m.HERE), str(m.HERE / "GatedCoordination.sol")]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return bytes.fromhex(out.split("GatedCoordination.sol:GatedCoordination")[1].split("Binary:")[1].split()[0])


class Raw:
    """An ordinary type 2 transaction."""

    def __init__(self, tag, nonce, to, data, gas):
        t = Transaction(ty=2, chain_id=m.lr.pf.CHAIN_ID, nonce=nonce, to=to, value=0, data=data, gas_limit=gas, max_fee_per_gas=3 * 10**9,
                        max_priority_fee_per_gas=10**9, sender=EOA(key=rf.Secp(tag).d))
        self.raw = bytes(t.rlp())

    def encode(self):
        return self.raw


def call(sig, types, values):
    return k(sig.encode())[:4] + encode(types, values)


class Coordination(m.Chain):
    """Two agents, P and Q, that are the two funded accounts. Blocks 1 and 2 deploy, propose and accept."""

    def __init__(self, w, code, label="", acceptance=FAR):
        super().__init__(w, label=label)
        self.tags = [f"pqaa-lean-sponsor-0-{j}" for j in range(2)]
        self.agents = [s.address for s in self.c.sponsors]
        self.at = k(m.txid.rlp([self.agents[0], 0]))[12:]
        self.payload = (word(1), k(b"PAY"), b"pay 5 to C", bytes(32), 0, b"")
        r, = self.block(("deploy", self.send(0, None, code, 30_000_000), "ok"))
        assert r["ok"], r
        phash = k(encode(["bytes32", "bytes32", "bytes", "bytes32", "uint256", "bytes"], self.payload))
        who = sorted(self.agents)
        intent = (phash, FAR, 1, self.agents[0], self.payload[1], 0, who)
        T = "AgentIntent(bytes32 payloadHash,uint64 expiry,uint64 nonce,address agentId,bytes32 coordinationType,uint256 coordinationValue,address[] participants)"
        self.intent = k(encode(["bytes32"] * 2 + ["uint64"] * 2 + ["address", "bytes32", "uint256", "bytes32"],
                               (k(T.encode()), *intent[:6], k(b"".join(bytes(12) + a for a in who)))))
        txs = [("propose", self.send(0, self.at, call(f"proposeCoordination({INTENT_T},bytes,{PAYLOAD_T})", [INTENT_T, "bytes", PAYLOAD_T],
                                                      (intent, self.sign(0, self.intent), self.payload))), "ok")]
        A = k(b"AcceptanceAttestation(bytes32 intentHash,address participant,uint64 nonce,uint64 expiry,bytes32 conditionsHash)")
        for j, a in enumerate(self.agents):
            h = k(encode(["bytes32", "bytes32", "address", "uint64", "uint64", "bytes32"], (A, self.intent, a, 0, acceptance, bytes(32))))
            txs.append((f"acceptance {j}", self.send(j, self.at, call(f"acceptCoordination(bytes32,{ACCEPT_T})", ["bytes32", ACCEPT_T],
                                                                      (self.intent, (self.intent, a, 0, acceptance, bytes(32), self.sign(j, h))))), "ok"))
        self.block(*txs)
        self.status(READY)

    def send(self, j, to, data, gas=1_500_000):
        self.nonce[j] += 1
        return Raw(self.tags[j], self.nonce[j] - 1, to, data, gas)

    def sign(self, j, struct_hash):
        D = k(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
        sep = k(encode(["bytes32", "bytes32", "bytes32", "uint256", "address"], (D, k(b"ERC-8001-Core"), k(b"1"), m.lr.pf.CHAIN_ID, self.at)))
        s = rf.Secp(self.tags[j]).sign(k(b"\x19\x01" + sep + struct_hash))
        return s[1:] + bytes([27 + s[0]])

    def execution(self, extra=b""):
        return call(f"executeCoordination(bytes32,{PAYLOAD_T},bytes)", ["bytes32", PAYLOAD_T, "bytes"], (self.intent, self.payload, extra))

    def hidden(self, extra=b""):
        return self.reveal([[m.REVEAL, 0, self.at, LIMITS, 0, self.execution(extra)]])

    def status(self, want):
        slot = int.from_bytes(k(self.intent + word(1)), "big") + 2
        st = {int(a): int(b) for a, b in self.account(self.at).storage.root.items()}
        got = st.get(slot, 0) & 0xFF
        self.check(f"the coordination's status is {want}", got == want, status=got)


def tests(w, code):
    def new(label, **kw):
        s = Coordination(w, code, label, **kw)
        out.append(s)
        return s
    out = []
    s = new("AC-01 a reveal executes a ready coordination; the other agent pays")
    t = s.hidden()
    s.block(("commit", s.commit(t, j=1), "ok"))
    s.block(("reveal", t, "ok"))
    s.status(EXECUTED)
    s = new("AC-02 the proposer cancels after the commit")
    t = s.hidden()
    s.block(("commit", s.commit(t, j=1), "ok"), ("cancel", s.send(0, s.at, call("cancelCoordination(bytes32,string)", ["bytes32", "string"], (s.intent, "stop"))), "ok"))
    s.block(("reveal", t, "reverted", "account"))
    s.status(CANCELLED)
    s = new("AC-03 an acceptance expires between commit and reveal", acceptance=m.START_TIME + 3 * m.SLOT)
    t = s.hidden()
    s.block(("commit", s.commit(t, j=1), "ok"))
    s.block(("reveal", t, "reverted", "account"))
    s.status(READY)
    s = new("AC-04 trust is withdrawn after the commit (stub gate)")
    t = s.hidden()
    s.block(("commit", s.commit(t, j=1), "ok"), ("trust withdrawn", s.send(0, s.at, k(b"revokeTrust()")[:4]), "ok"))
    s.block(("reveal", t, "reverted", "account"))
    s.status(READY)
    s = new("AC-05 what an observer knows after the acceptances")
    seen = s.reveal([[m.REVEAL, 0, s.at, LIMITS, 0, s.execution()]])  # built from the proposal's calldata and usual limits
    s.check("the commitment is found from public data", s.hash(seen) == s.hash(s.hidden()))
    salt = k(b"unpublished")
    s.check("32 unknown bytes in executionData change that", s.hash(seen) != s.hash(s.hidden(salt)))
    t = s.hidden(salt)
    s.block(("commit, salted", s.commit(t, j=1), "ok"))
    s.block(("reveal, salted", t, "ok"))
    s.status(EXECUTED)
    s = new("AC-06 anyone executes in public after the commit")
    t = s.hidden()
    s.block(("commit", s.commit(t, j=1), "ok"), ("public execution", s.send(0, s.at, s.execution()), "ok"))
    s.block(("reveal", t, "reverted", "account"))
    s.status(EXECUTED)
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", type=pathlib.Path, required=True)
    a = ap.parse_args()
    logging.disable(logging.WARNING)
    rows = [dict(label=s.label, ok=all(r["ok"] for r in s.rows), steps=s.rows) for s in tests(m.lr.World(), compile_())]
    for r in rows:
        print("ok " if r["ok"] else "BAD", r["label"])
        for x in r["steps"]:
            if not x["ok"]:
                print("    ", x)
    a.results.mkdir(parents=True, exist_ok=True)
    m.dump(a.results / "agents.json", dict(kind="reference model, not a client; the trust gate is a stub", tests=rows))
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} agent tests")
    sys.exit(not all(r["ok"] for r in rows))


if __name__ == "__main__":
    main()
