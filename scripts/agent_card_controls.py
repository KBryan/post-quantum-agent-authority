#!/usr/bin/env python3
"""Negative controls for the agent spending card: remove one rule at a time; something must notice.

A Solidity mutant is caught by a failing test. A Verum mutant is caught by the verifier, which then emits no
Solidity, or by a failing test. The unchanged sources must pass. Works on copies in a temporary folder.

    python3 scripts/agent_card_controls.py [--jobs 4]     # needs forge, and reach-sol 0.1.19 for the Verum half
"""
import argparse
import concurrent.futures as cf
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent / "contracts"
SOL, VERUM = "src/AgentCard.sol", "verum/agent-card/AgentCard.verum"
GENERATED = "verum/agent-card/generated"

MUTANTS = [
    (SOL, "unchanged", "", ""),
    (SOL, "anyone may act", "if (msg.sender != account) revert NotAccount();", ""),
    (SOL, "frozen", "if (frozen) revert CardFrozen();", ""),
    (SOL, "expiry", "if (block.timestamp >= expiry) revert CardExpired();", ""),
    (SOL, "expiry one second late", "block.timestamp >= expiry) revert", "block.timestamp > expiry) revert"),
    (SOL, "payee list", "if (!isPayee[payee]) revert NotPayee();", ""),
    (SOL, "zero amount", "amount == 0 || amount > maxPerPayment", "amount > maxPerPayment"),
    (SOL, "payment limit", "amount == 0 || amount > maxPerPayment", "amount == 0"),
    (SOL, "invoice paid once", "if (isPaid[payee][ref]) revert AlreadyPaid();", ""),
    (SOL, "period limit", "if (amount > maxPerPeriod - before) revert PeriodLimit();", ""),
    (SOL, "total limit", "if (amount > maxTotal - total) revert TotalLimit();", ""),
    (SOL, "period spending forgotten", "inPeriod = before + amount;", "inPeriod = amount;"),
    (SOL, "period never resets", "current == lastPeriod ? inPeriod : 0", "inPeriod"),
    (SOL, "token called before the state is written",
     "        isPaid[payee][ref] = true;", "        token.safeTransfer(payee, 0);\n        isPaid[payee][ref] = true;"),
    (SOL, "close does not freeze", "frozen = true;\n        uint256 amount", "uint256 amount"),
    (VERUM, "unchanged", "", ""),
    (VERUM, "anyone may pay", "on api Card.pay(payee, amount, ref)\n          allowing this == account",
     "on api Card.pay(payee, amount, ref)\n          allowing true"),
    (VERUM, "anyone may freeze", "on api Card.freeze()\n          allowing this == account",
     "on api Card.freeze()\n          allowing true"),
    (VERUM, "anyone may close", "on api Card.close()\n          allowing this == account",
     "on api Card.close()\n          allowing true"),
    (VERUM, "frozen", 'check(not frozen, "frozen")', ""),
    (VERUM, "expiry", "now >= start and now < expiry", "now >= start"),
    (VERUM, "payee list", 'check(isSome(listed[payee]), "not a listed payee")', ""),
    (VERUM, "zero amount", "amount > 0 and amount <= maxPerPayment", "amount <= maxPerPayment"),
    (VERUM, "payment limit", "amount > 0 and amount <= maxPerPayment", "amount > 0"),
    (VERUM, "invoice paid once", 'check(isNone(used[digest(payee, ref)]), "already paid")', ""),
    (VERUM, "period limit", 'enforce(amount <= maxPerPeriod - before, "over the limit for this period")', ""),
    (VERUM, "total limit", 'enforce(amount <= maxTotal - total, "over the limit for the card")', ""),
    (VERUM, "period spending forgotten", "current, before + amount,", "current, amount,"),
    (VERUM, "more than the card holds", 'enforce(amount <= have, "not enough on the card")', ""),
    (VERUM, "close does not freeze", "next (0, last, inPeriod, total, true)", "next (0, last, inPeriod, total, frozen)"),
]


def run(mutant, base):
    path, name, old, new = mutant
    d = pathlib.Path(tempfile.mkdtemp(dir=base))
    for sub in ("src", "test/utils", "test/agent-card", "verum"):
        shutil.copytree(ROOT / sub, d / sub)
    shutil.copy(ROOT / "foundry.toml", d)
    (d / "lib").symlink_to(ROOT / "lib")
    (d / "test/vectors").mkdir()
    f = d / path
    text = f.read_text()
    if old:
        if text.count(old) != 1:
            return mutant, "BROKEN: the text to change is there %d times" % text.count(old)
        f.write_text(text.replace(old, new))
    if path == VERUM:
        shutil.rmtree(d / GENERATED)
        p = subprocess.run(["reach-sol", "--verum-only", "--no-smt-cache", "-o", str(d / GENERATED), "AgentCard.verum"],
                           cwd=f.parent, capture_output=True, text=True)
        out = p.stdout + p.stderr
        if p.returncode:
            return mutant, "verifier" if "theorems;" in out else "compiler: " + out.strip()[:200]
    p = subprocess.run(["forge", "test", "--match-path", "test/agent-card/*"], cwd=d, capture_output=True, text=True)
    # A failed invariant prints its call sequence between "[FAIL" and its name.
    after = p.stdout.split("[FAIL")[1:]
    failed = sorted({m.group() for m in (re.search(r"\b(test|testFuzz|invariant)_\w+", t) for t in after) if m})
    if p.returncode and not failed:
        return mutant, "BROKEN: " + (p.stdout + p.stderr)[-300:]
    return mutant, "tests: " + ", ".join(failed) if failed else ""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=4)
    a = ap.parse_args()
    todo = MUTANTS
    if not shutil.which("reach-sol"):
        print("reach-sol is not on PATH: the Verum half is SKIPPED")
        todo = [m for m in MUTANTS if m[0] == SOL]
    bad = 0
    with tempfile.TemporaryDirectory() as base, cf.ThreadPoolExecutor(a.jobs) as ex:
        for (path, name, old, _), by in ex.map(lambda m: run(m, base), todo):
            want_caught = bool(old)
            ok = bool(by) == want_caught and not by.startswith(("BROKEN", "compiler"))
            bad += not ok
            print(f"{'ok ' if ok else 'BAD'} {pathlib.Path(path).suffix[1:]:5} {name}: {by or 'passes'}")
    print(f"{len(todo) - bad}/{len(todo)} as expected")
    sys.exit(bad != 0)


if __name__ == "__main__":
    main()
