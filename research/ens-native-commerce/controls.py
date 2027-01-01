#!/usr/bin/env python3
"""Can the checks fail? Removes one rule at a time and expects the verifier or the tests to notice.

usage: controls.py [--out FILE] [--jobs N]     needs forge; for the Verum rules also verumc ($VERUMC), z3 and solc

Each change is made in a copy. "proof" means that verumc refuses the changed program; "native test" that it verifies and a test in
CommercePolicy.test.verum fails; "forge test" that a Solidity test fails.
"""
import argparse, concurrent.futures as cf, json, os, pathlib, re, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
C = ROOT / "contracts"
DESK, REF = "extensions/agent-commerce/CommerceDesk.sol", "extensions/agent-commerce/CommercePolicyReference.sol"
VERUM = "verum/agent-commerce/CommercePolicy.verum"
# (name, file, old, new)
SOLIDITY = [
    ("desk: no trust check at funding", DESK, "        _requireTrust(o.provider, path);\n", ""),
    ("desk: no trust check at an amendment", DESK, "        _requireTrust(provider, path);\n        uint256 supplement", "        uint256 supplement"),
    ("desk: freeze leaves the allowance", DESK, "policy.Mandate_book().status == 0 ? pendingSupplements : 0", "pendingSupplements"),
    ("desk: reconcile releases an open amendment", DESK, "if (!dead) revert StillOpen();", "dead;"),
    ("desk: anyone may settle", DESK, "function settle(bytes32 orderId, bytes32 resultHash) external only(msg.sender == agent || msg.sender == owner)",
     "function settle(bytes32 orderId, bytes32 resultHash) external only(true)"),
    ("desk: anyone may propose", DESK, "only(msg.sender == agent)", "only(true)"),
    ("desk: the delivery is not compared", DESK, "if (resultHash == 0 || delivered != resultHash) revert WrongDelivery();", "delivered;"),
    ("desk: a standing approval", DESK, "        _consent = 0;\n", ""),
    ("desk: an agreement funds twice", DESK, "        delete proposed[intentHash];\n", ""),
    ("desk: an expired agreement is funded", DESK, "if (block.timestamp >= expiry) revert NotReady();", "expiry;"),
    ("reference: what was settled never counts", REF, "_book.settled += amount;", ""),
    ("reference: a settled period never ends", REF, "if (current != _book.period) (_book.period, _book.settled) = (current, 0);", "current;"),
]
POLICY = [
    ("policy: over the budget", "          enforce(price <= budget - reserved - paid, \"over the available budget\")\n", ""),
    ("policy: a payment over its limit", "price > 0 and price <= maxPayment", "price > 0"),
    ("policy: an unapproved merchant", '            check(isMerchant(merchant), "the owner has not approved this merchant")\n', ""),
    ("policy: a failed amendment stays reserved", "next (total, settled, last, status)", "next (reserved, settled, last, status)"),
    ("policy: not the next revision", '          enforce(revision == o.revision + 1, "not the next revision")\n', ""),
    ("policy: the agent's desk approves merchants", "on api Owner.approveMerchant(m) allowing this == owner", "on api Owner.approveMerchant(m) allowing this == desk"),
    ("policy: refunds a settled order", '          let o = orderOf(id)\n          enforce(o.stage == OPEN, "the order is not open")\n          enforce(o.pending == 0, "an amendment is pending")\n          enforce(amount == o.price and heldBy(id) == o.price, "not the price of the order")\n          enforce(amount <= reserved, "it was reserved")\n          orders[id] = { ..o, pending: 0, stage: REFUNDED }',
     '          let o = orderOf(id)\n          enforce(o.pending == 0, "an amendment is pending")\n          enforce(amount == o.price and heldBy(id) == o.price, "not the price of the order")\n          enforce(amount <= reserved, "it was reserved")\n          orders[id] = { ..o, pending: 0, stage: REFUNDED }'),
    ("policy: the agent settles while frozen", 'check(status == ACTIVE or byOwner, "only the owner settles now")', 'check(status != REVOKED or byOwner, "only the owner settles now")'),
]

# The verifier accepts these programs: they keep the invariants, and only a test knows that the rule was wanted
BY_TEST = {"policy: the agent's desk approves merchants", "policy: refunds a settled order", "policy: the agent settles while frozen"}


def change(path, old, new):
    s = path.read_text()
    if old not in s:
        raise SystemExit(f"{path.name} no longer contains: {old[:80]}")
    path.write_text(s.replace(old, new, 1))


def solidity(m):
    name, file, old, new = m
    # Only the suite that covers this file, so that the rest is not compiled again
    suite, contract = ("test/agent-commerce/Commerce.t.sol", "CommerceReferenceTest") if file == DESK else ("test/agent-commerce/PolicyDifferential.t.sol", ".*")
    with tempfile.TemporaryDirectory() as t:
        d = pathlib.Path(t) / "contracts"
        d.mkdir()
        for x in ("src", "external", "extensions", "test", "verum", "foundry.toml", "out", "cache"):
            if (C / x).is_dir():
                shutil.copytree(C / x, d / x)
            elif (C / x).exists():
                shutil.copy2(C / x, d / x)
        (d / "lib").symlink_to(C / "lib")
        change(d / file, old, new)
        p = subprocess.run(["forge", "test", "--match-path", suite, "--match-contract", contract], cwd=d, capture_output=True, text=True)
        failed = sorted({re.search(r"(\w+)\([^()]*\) \(", l + " (").group(1) for l in re.findall(r"^\[FAIL.*\] (\w+\(.*)$", p.stdout, re.M)})
        if p.returncode and not failed:
            return name, "broken", (p.stdout + p.stderr)[-500:]
        return name, "forge test" if failed else "NOT NOTICED", failed


def verum(m):
    name, old, new = m
    expected = "native test" if name in BY_TEST else "proof"
    exe = os.environ.get("VERUMC", "verumc")
    with tempfile.TemporaryDirectory() as t:
        d = pathlib.Path(t)
        for x in ("CommercePolicy.verum", "CommercePolicy.test.verum"):
            shutil.copy2(C / "verum/agent-commerce" / x, d / x)
        change(d / "CommercePolicy.verum", old, new)
        # --test proves the program first and then runs the tests. Where a proof should fail, one failed claim is enough.
        if expected == "proof":
            p = subprocess.run([exe, "--sol", "--no-smt-cache", "--verum-only", "--verify-fail-once", "--diagnostics", "d.json", "-o", "out",
                                "CommercePolicy.verum"], cwd=d, capture_output=True, text=True)
            x = json.loads((d / "d.json").read_text())["outcome"]
            return name, "proof" if x == "rejected" else "NOT NOTICED" if x == "success" else "broken", re.findall(r'msg: "?([^\n"]+)', p.stdout + p.stderr)[:1]
        p = subprocess.run([exe, "--test", "CommercePolicy.test.verum"], cwd=d, capture_output=True, text=True)
        failed = [l.split()[1] for l in p.stdout.splitlines() if l.startswith("FAIL")]
        return name, "native test" if p.returncode == 1 and failed else "NOT NOTICED" if p.returncode == 0 else "broken", failed or (p.stdout + p.stderr)[-500:]


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--out")
    a.add_argument("--only", choices=["verum", "solidity"])
    a.add_argument("--jobs", type=int, default=max(2, (os.cpu_count() or 4) * 2 // 3))
    a = a.parse_args()
    subprocess.run(["forge", "build", "--quiet"], cwd=C, check=True)
    with cf.ThreadPoolExecutor(a.jobs) as pool:
        jobs = []
        if a.only == "solidity":
            pass
        elif shutil.which(os.environ.get("VERUMC", "verumc")):
            jobs = [pool.submit(verum, m) for m in POLICY]  # first: each takes longest
        else:
            print("SKIPPED: the Verum rules (no verumc: set VERUMC)")
        jobs += [pool.submit(solidity, m) for m in SOLIDITY if a.only != "verum"]
        rows = []
        for j in jobs:
            rows.append(dict(zip(("rule", "noticedBy", "detail"), j.result())))
            print(f"{rows[-1]['noticedBy']:12} {rows[-1]['rule']}", flush=True)
    bad = [r for r in rows if r["noticedBy"] in ("NOT NOTICED", "broken")]
    for r in bad:
        print(r)
    if a.out:
        pathlib.Path(a.out).write_text(json.dumps(rows, indent=1) + "\n")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
