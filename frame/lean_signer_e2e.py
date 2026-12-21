#!/usr/bin/env python3
"""The recovery signer (rust `pqaa-lean`) end to end on Nethermind: it signs, a sponsor submits, PqaaLeanAccount rotates.

    prepare --spaceneth SPACENETH --run-dir DIR       # then run the printed docker command
    run --run-dir DIR --pqaa-lean rust/target/release/pqaa-lean     # DIR/signer-e2e.json

    prepare --run-dir DIR; devnet/finality/run.sh up DIR             # a chain that finalises
    run --run-dir DIR --pqaa-lean ... --final-tag finalized          # DIR/signer-e2e-finality.json

Run with the patched EELS virtualenv of frame/rules.py. Test keys only. The development chain finalises nothing,
so there its genesis block stands for the final one (--final-tag earliest, the default). On a chain that finalises,
FINALITY_STEPS follow: the signer waits for the rotations to become final. Expected: each step, in order.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import time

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
FINALITY_STEPS = ["the state shows the third key at the head, not yet in the final block",
                  "the signer still refuses a plain rotation while that is so",
                  "the third key becomes final", "then the signer signs a plain rotation",
                  "its signature installs the fourth key", "the fourth key sends a transaction"]


def world():
    w = run.World()
    return w, w.case("rotation signed by pqaa-lean")


REVISION = "27c690a" if rules.D1 else "e03316df"  # pqaa-lean --lean-sphincs, and lean_test_signer.py's PQAA_TEST_LEAN
KEY, MSG = (40, 40) if rules.D1 else (36, 32)


class Proof:
    """What pqaa-lean printed, as a signer for Case._finish."""
    limit = run.ss.LEAN_LIMIT_27C690A if rules.D1 else run.ss.LEAN_LIMIT

    def __init__(self, out, i=0):
        s = out["signed"][i]
        assert out["leanSphincs"] == REVISION
        self.call = bytes.fromhex(s["calldata"][2:])
        claim, self.sig = bytes.fromhex(s["claim"][2:]), bytes.fromhex(s["proof"][2:])
        assert claim[:2] == bytes([KEY, MSG]) and len(claim) == 2 + KEY + MSG
        self.verifier, self.key, self.msg = bytes.fromhex(out["verifier"][2:]), claim[2:2 + KEY], claim[2 + KEY:]
        self.digest, self.msg_len, self.size = bytes.fromhex(s["digest"][2:]), MSG, len(self.sig)
        assert self.msg == self.digest.ljust(MSG, b"\0")

    def claim_msg(self, m):
        assert m == self.digest
        return self.msg

    def message(self, m, h, wide):
        return m

    def sign(self, msg):
        assert msg == self.msg
        return self.sig


def prepare(a):
    d = a.run_dir.resolve()
    d.mkdir(parents=True, exist_ok=True)
    c = world()[1].rec
    c.update(balance=hex(c["balance"]), initial=[hex(x) for x in c["initial"]])
    if a.spaceneth:
        run.write_chainspec(d, a.spaceneth, [c])
    # The same accounts in ethereum-genesis-generator's ADDITIONAL_PRELOADED_CONTRACTS form, for devnet/finality/run.sh
    (d / "preload.json").write_text(json.dumps({"0x" + addr.hex(): dict(
        balance=hex(bal), code="0x" + code.hex(), nonce=hex(nonce), storage={"0x" + la.word(i).hex(): "0x" + la.word(v).hex() for i, v in st.items()})
        for addr, (code, nonce, bal, st) in run.genesis([c]).items()}) + "\n")


def main(a):
    d, (w, c) = a.run_dir.resolve(), world()
    account = "0x" + c.account.hex()
    signer = d / "test-signer"
    signer.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{ROOT}/lean_test_signer.py" "$@"\n')
    signer.chmod(0o755)
    results = []

    def cli(tag, *args, typed=""):
        p = subprocess.run([a.pqaa_lean, *map(str, args), "--test-signer", signer], input=typed, text=True, capture_output=True,
                           env=dict(os.environ, PQAA_TEST_KEY=tag, PQAA_TEST_LEAN=REVISION))
        return p, json.loads(p.stdout) if p.returncode == 0 else json.loads(p.stderr.splitlines()[-1])

    def send():
        r = nz.rpc(a.rpc, "eth_sendRawTransaction", [c.txs[-1]["raw"]])
        if "error" in r:
            return "refused", r["error"]["message"]
        rc = nz.wait_receipt(a.rpc, r["result"])
        fr = rc.get("frameReceipts")
        return run.outcome(int(rc["status"], 16), [int(f["status"], 16) for f in fr] if fr else None), int(rc["gasUsed"], 16)

    steps = STEPS + (FINALITY_STEPS if a.final_tag != "earliest" else [])

    def check(ok, detail):
        results.append(dict(step=steps[len(results)], ok=bool(ok), detail=detail))
        print("ok " if ok else "BAD", results[-1]["step"], "|", detail)

    def state():
        s = lean_state.fetch(a.rpc, account, final_tag=a.final_tag)
        (d / "state.json").write_text(json.dumps(s))
        return s

    def epochs(s):  # the epoch in slot 2 at the head and in the final block
        return [int(s[b]["slot2"], 16) & (1 << 64) - 1 for b in ("head", "finalized")]

    def prove(name, tag):
        p, _ = cli(tag, "init", "--dir", d / name, "--role", "operational", "--lean-sphincs", REVISION)
        assert p.returncode == 0, p.stderr
        p, out = cli(tag, "prove-key", "--dir", d / name, "--chain-id", w.p.chain_id, "--account", account)
        assert p.returncode == 0, p.stderr
        (d / f"{name}.json").write_text(json.dumps(out))
        return p.stderr.split()[-1]

    c.pay(1, "ok")  # a recent head: the genesis block is old
    assert send()[0] == "ok"
    p, _ = cli("pqaa-lean-recovery", "init", "--dir", d / "recovery", "--role", "recovery", "--lean-sphincs", REVISION)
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
    if a.final_tag != "earliest":
        k4 = run.ss.Signer("leanSPHINCS", "pqaa-lean-op-4", w.p)
        fingerprint = prove("op-4", "pqaa-lean-op-4")
        s = state()
        rotated = time.time()
        check(epochs(s)[0] == 3 and epochs(s)[1] < 3,
              dict(epochs=epochs(s), head=s["head"]["number"], finalized=s["finalized"]["number"]))
        p, out = cli("pqaa-lean-recovery", *sign, d / "op-4.json")
        check(p.returncode != 0 and "not final yet" in out["error"], out)
        while epochs(s)[1] < 3:
            assert time.time() - rotated < 600, "no finality in 10 minutes"
            time.sleep(6)
            s = state()
        check(epochs(s) == [3, 3], dict(waited=round(time.time() - rotated), head=s["head"]["number"], finalized=s["finalized"]["number"]))
        p, out = cli("pqaa-lean-recovery", *sign, d / "op-4.json", typed=fingerprint + "\n")
        print(p.stderr)
        check(p.returncode == 0 and [x["rotation"]["epoch"] for x in out["signed"]] == [3], dict(used=out.get("used")))
        rotate(Proof(out), k4, 4)
        c.transfer(k4, "ok")
        got, gas = send()
        check(got == "ok", dict(gas=gas))
    name = "signer-e2e.json" if a.final_tag == "earliest" else "signer-e2e-finality.json"
    meta = dict(client=nz.rpc(a.rpc, "web3_clientVersion", [])["result"], image=rules.IMAGE, finalTag=a.final_tag)
    if a.final_tag != "earliest":
        meta.update(consensus=a.consensus, chain="devnet/finality/run.sh: minimal preset, Gloas at genesis, 6 s slots, 64 validators")
    (d / name).write_text(json.dumps(dict(meta, steps=results), indent=1) + "\n")
    sys.exit(not (len(results) == len(steps) and all(r["ok"] for r in results)))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n, r = sub.add_parser("prepare"), sub.add_parser("run")
    n.add_argument("--spaceneth", type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    r.add_argument("--pqaa-lean", required=True, type=pathlib.Path)
    r.add_argument("--final-tag", default="earliest", help="earliest on the development chain, finalized on devnet/finality")
    r.add_argument("--consensus", default="ethpandaops/nimbus-eth2:8141-treehash-minimal", help="recorded with the results")
    for x in (n, r):
        x.add_argument("--run-dir", required=True, type=pathlib.Path)
    a = ap.parse_args()
    (prepare if a.cmd == "prepare" else main)(a)
