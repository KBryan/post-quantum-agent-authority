#!/usr/bin/env python3
"""The recovery signer (rust `pqaa-lean`) end to end on Nethermind: it signs, a sponsor submits, PqaaLeanAccount rotates.

    prepare --spaceneth SPACENETH --run-dir DIR       # then run the printed docker command
    run --run-dir DIR --pqaa-lean rust/target/release/pqaa-lean     # DIR/signer-e2e.json

Run with the patched EELS virtualenv of frame/rules.py. Test keys only. The development
chain finalises nothing, so its genesis block stands for the final one. Expected: each step in STEPS, in order.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import lean_account as la  # noqa: E402
import lean_account_run as run  # noqa: E402
import lean_state  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import rules  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent
STEPS = ["the signer's proof rotates the account", "the new key sends a transaction", "the old key is refused",
         "the same request returns the same signature", "a further rotation is refused until the first is final",
         "--replace signs for both epochs at once", "its second signature installs the third key", "the third key sends a transaction"]


def world():
    w = run.World()
    return w, w.case("rotation signed by pqaa-lean")


class Proof:
    """What pqaa-lean printed, as a signer for Case._finish."""
    limit = run.ss.LEAN_LIMIT

    def __init__(self, out, i=0):
        s = out["signed"][i]
        self.call = bytes.fromhex(s["calldata"][2:])
        claim, self.sig = bytes.fromhex(s["claim"][2:]), bytes.fromhex(s["proof"][2:])
        self.verifier, self.key, self.digest = bytes.fromhex(out["verifier"][2:]), claim[2:38], claim[38:]
        assert claim[:2] == bytes([36, 32])
        self.size = len(self.sig)

    def sign(self, msg):
        assert msg == self.digest
        return self.sig


def prepare(a):
    d = a.run_dir.resolve()
    d.mkdir(parents=True, exist_ok=True)
    c = world()[1].rec
    c.update(balance=hex(c["balance"]), initial=[hex(x) for x in c["initial"]])
    run.write_chainspec(d, a.spaceneth, [c])


def main(a):
    d, (w, c) = a.run_dir.resolve(), world()
    account = "0x" + c.account.hex()
    signer = d / "test-signer"
    signer.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{ROOT}/lean_test_signer.py" "$@"\n')
    signer.chmod(0o755)
    results = []

    def cli(tag, *args, typed=""):
        p = subprocess.run([a.pqaa_lean, *map(str, args), "--test-signer", signer], input=typed, text=True, capture_output=True,
                           env=dict(os.environ, PQAA_TEST_KEY=tag))
        return p, json.loads(p.stdout) if p.returncode == 0 else json.loads(p.stderr.splitlines()[-1])

    def send():
        r = nz.rpc(a.rpc, "eth_sendRawTransaction", [c.txs[-1]["raw"]])
        if "error" in r:
            return "refused", r["error"]["message"]
        rc = nz.wait_receipt(a.rpc, r["result"])
        fr = rc.get("frameReceipts")
        return run.outcome(int(rc["status"], 16), [int(f["status"], 16) for f in fr] if fr else None), int(rc["gasUsed"], 16)

    def check(ok, detail):
        results.append(dict(step=STEPS[len(results)], ok=bool(ok), detail=detail))
        print("ok " if ok else "BAD", results[-1]["step"], "|", detail)

    def state():
        (d / "state.json").write_text(json.dumps(lean_state.fetch(a.rpc, account, final_tag="earliest")))

    def prove(name, tag):
        p, _ = cli(tag, "init", "--dir", d / name, "--role", "operational")
        assert p.returncode == 0, p.stderr
        p, out = cli(tag, "prove-key", "--dir", d / name, "--chain-id", w.p.chain_id, "--account", account)
        assert p.returncode == 0, p.stderr
        (d / f"{name}.json").write_text(json.dumps(out))
        return p.stderr.split()[-1]

    c.pay(1, "ok")  # a recent head: the genesis block is old
    assert send()[0] == "ok"
    p, _ = cli("pqaa-lean-recovery", "init", "--dir", d / "recovery", "--role", "recovery")
    assert p.returncode == 0, p.stderr
    sign = ["sign", "--dir", d / "recovery", "--state", d / "state.json", "--new-key"]
    fingerprint = prove("op-2", "pqaa-lean-op-2")
    state()
    p, out = cli("pqaa-lean-recovery", *sign, d / "op-2.json", typed=fingerprint + "\n")
    assert p.returncode == 0, p.stderr
    print(p.stderr)
    proof = Proof(out)
    p, again = cli("pqaa-lean-recovery", *sign, d / "op-2.json")

    def rotate(proof, key, epoch):
        c.submit(proof.call[4:], (proof, proof.digest), "ok", new=(key.verifier, key.key), calldata=proof.call)
        got, gas = send()
        slots = [int(nz.rpc(a.rpc, "eth_getStorageAt", [account, hex(i), "latest"])["result"], 16) for i in range(3)]
        check(got == "ok" and slots == la.slots(key.verifier, key.key, epoch), dict(gas=gas))

    rotate(proof, w.k2, 2)
    c.transfer(w.k2, "ok")
    got, gas = send()
    check(got == "ok", dict(gas=gas))
    c.transfer(w.k1, "refused")
    got, why = send()
    check(got == "refused", why)
    check(p.returncode == 0 and again["repeated"] and again["signed"] == out["signed"], dict(used=again.get("used")))
    fingerprint = prove("op-3", "pqaa-lean-op-3")
    state()
    p, out = cli("pqaa-lean-recovery", *sign, d / "op-3.json")
    check(p.returncode != 0 and "not final yet" in out["error"], out)
    p, out = cli("pqaa-lean-recovery", *sign, d / "op-3.json", "--replace", typed=fingerprint + "\n")
    print(p.stderr)
    check(p.returncode == 0 and [x["rotation"]["epoch"] for x in out["signed"]] == [1, 2], dict(used=out.get("used"), lastOtherEpoch=out.get("lastOtherEpoch")))
    rotate(Proof(out, 1), w.k3, 3)
    c.transfer(w.k3, "ok")
    got, gas = send()
    check(got == "ok", dict(gas=gas))
    (d / "signer-e2e.json").write_text(json.dumps(dict(client=nz.rpc(a.rpc, "web3_clientVersion", [])["result"], image=rules.IMAGE,
                                                       steps=results), indent=1) + "\n")
    sys.exit(not (len(results) == len(STEPS) and all(r["ok"] for r in results)))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n, r = sub.add_parser("prepare"), sub.add_parser("run")
    n.add_argument("--spaceneth", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    r.add_argument("--pqaa-lean", required=True, type=pathlib.Path)
    for x in (n, r):
        x.add_argument("--run-dir", required=True, type=pathlib.Path)
    a = ap.parse_args()
    (prepare if a.cmd == "prepare" else main)(a)
