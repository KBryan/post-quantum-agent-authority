#!/usr/bin/env python3
"""PqaaLeanAccount and PqaaClaimAccountR with any_msg.py, on EELS with real leanSPHINCS signatures (test keys only).

EELS implements neither lean-sphincs 27c690a nor EIPs #13074. This harness replaces its native LEANSPHINCS_VERIFIER, in
memory only, with the function in the EIP's text, over leansphincs_27c690a.py, at 23,500 gas:
- `hash`: #13074 @ c4450318, claim 32 || 40 || keccak256(pk) || msg, proof pk || signature;
- `key`: master, claim 40 || 40 || pk || msg, proof signature.
Everything else is c1f411a6 (its transaction encoding and signature hash), so this tests the claims the accounts ask for
and the verifier, not #12845's hashes. The cases and mutants are those of lean_account_run.py and claim_account_r_run.py.

    lean --claim hash|key --run-dir DIR       # DIR/plan.json, DIR/eels.json
    claim-r --claim hash|key --run-dir DIR
    verifier --run-dir DIR                    # the replacement verifier's own negative cases; DIR/verifier.json
    controls --run-dir DIR                    # the accounts without any_msg.py under #13074; DIR/{lean,claim-r}/
    lengths --run-dir DIR                     # recovery keys with 32-byte msgs, and any_msg.py with a line removed

Needs the patched EELS virtualenv, solc 0.8.30, and frame/out built by build.py.
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import claim_account_r_run as cr  # noqa: E402
import lean_account_run as lr  # noqa: E402
import leansphincs_27c690a as lean  # noqa: E402
import nethermind_proof_floor as pf  # noqa: E402
import rules  # noqa: E402
import sponsor_sender as ss  # noqa: E402
import txid  # noqa: E402

assert rules.RULES == "c1f411a6", "runs on EELS with c1f411a6 rules"


def verify_hash(data):
    """leansphincs_verifier of EIP-8141 in EIPs #13074 @ c4450318."""
    if len(data) != 6886 or data[:2] != bytes([32, 40]):
        return False
    key, msg, pk, signature = data[2:34], data[34:74], data[74:114], data[114:]
    return txid.keccak(pk) == key and lean.verify(pk, msg, signature)


def verify_key(data):
    """leansphincs_verifier of EIP-8141 on master (b02c5f5f)."""
    if len(data) != 6854 or data[:2] != bytes([40, 40]):
        return False
    return lean.verify(data[2:42], data[42:82], data[82:])


VERIFY = {"hash": verify_hash, "key": verify_key}
CALLS = []  # the verifier's answers: shows that EELS called the replacement


def install(claim):
    from ethereum.forks.bogota.vm.protocol_verifiers import LEANSPHINCS_VERIFIER_ADDRESS, mapping
    from ethereum_types.numeric import Uint
    old = mapping.PROTOCOL_VERIFIERS[LEANSPHINCS_VERIFIER_ADDRESS]
    assert bytes(LEANSPHINCS_VERIFIER_ADDRESS) == pf.LEAN

    def verify(data):
        CALLS.append(VERIFY[claim](bytes(data)))
        return CALLS[-1]
    mapping.PROTOCOL_VERIFIERS[LEANSPHINCS_VERIFIER_ADDRESS] = mapping.ProtocolVerifier(
        gas_cost=type(old.gas_cost)(Uint(23_500)), verify=verify)


def signer(claim, tag):
    s = ss.Signer("secp256k1", tag, ss.Profile("nethermind", pf.CHAIN_ID))
    sk = lean.SecretKey.from_tag(tag)
    s.pk, s.sk = sk.public_key, sk
    s.verifier, s.limit, s.msg_len = pf.LEAN, ss.LEAN_LIMIT_27C690A, lean.MSG_LEN
    front = sk.public_key if claim == "hash" else b""
    s.key = txid.keccak(sk.public_key) if claim == "hash" else sk.public_key
    s.size, s._sign = len(front) + lean.SIG_LEN, lambda m: front + sk.sign(m)
    return s


def lean_world(claim, wide):
    w = lr.World(wide=wide)
    w.k1, w.k2, w.k3, w.rec, w.stranger = (signer(claim, f"pqaa-lean-{t}") for t in ("op-1", "op-2", "op-3", "recovery", "stranger"))
    w.two_words = signer("key", "pqaa-lean-op-2")  # only stored, never used to sign
    return w


def run(claim, module, world, d):
    d.mkdir(parents=True, exist_ok=True)
    install(claim)
    module.write_plan(d, world)
    lr.deadline_boundary = lambda: True  # lean_account_run's own run covers it; nothing here changes it
    code = 0
    try:
        module.run_eels(argparse.Namespace(run_dir=d))
    except SystemExit as e:
        code = int(e.code or 0)
    print(f"native leanSPHINCS checks: {len(CALLS)}, of them {CALLS.count(True)} valid")
    assert CALLS.count(True)
    return code == 0


def verifier(d):
    """The function of #13074 itself, also against the upstream code with its own Keccak."""
    d.mkdir(parents=True, exist_ok=True)
    a, b = signer("hash", "pqaa-any-msg-a"), signer("hash", "pqaa-any-msg-b")
    m = txid.keccak(b"msg") + bytes(8)
    good = bytes([32, 40]) + a.key + m + a.sign(m)
    sig = good[114:]

    def flip(i):
        return good[:i] + bytes([good[i] ^ 1]) + good[i + 1:]
    rows = [("valid", good, True), ("another key's hash", bytes([32, 40]) + b.key + good[34:], False),
            ("another key in the proof", good[:74] + b.pk + sig, False), ("a stranger's key and signature under our hash", good[:74] + b.sign(m), False),
            ("another msg", flip(34), False), ("the msg's padding changed", flip(73), False), ("a signature byte changed", flip(3000), False),
            ("one byte short", good[:-1], False), ("one byte long", good + b"\0", False),
            ("master's claim (40-byte key)", bytes([40, 40]) + a.pk + m + sig, False),
            ("32-byte msg", bytes([32, 32]) + a.key + m[:32] + a.pk + sig, False)]
    out = [dict(case=n, expect=e, got=verify_hash(x)) for n, x, e in rows]
    out.append(dict(case="valid, upstream code with its own Keccak", expect=True, got=lean.verify(a.pk, m, sig, reference=True)))
    (d / "verifier.json").write_text(json.dumps(out, indent=1) + "\n")
    for r in out:
        print("ok " if r["got"] == r["expect"] else "BAD", r["case"], "|", r["got"])
    return all(r["got"] == r["expect"] for r in out)


def controls_lean(w):
    """The builds without any_msg.py: every use of a leanSPHINCS key fails under #13074."""
    c = w.case("control: transfer")
    c.transfer(w.k1, "refused")
    c = w.case("control: rotation by the recovery key")
    c.rotate(w.k2, "reverted")
    return w.out


def controls_claim_r(w):
    c = w.case("control: transfer (LMS, not affected)")
    c.transfer(w.k1, "ok")
    c = w.case("control: rotation by the recovery key")
    c.rotate(w.k2, "reverted")
    return w.out


def controls(d):
    return small(d, (("lean", lr, controls_lean, lean_world("hash", True)),
                     ("claim-r", cr, controls_claim_r, cr.World(make=lambda t: signer("hash", t)))))


# any_msg.py's own lines, each removed; the texts are those of the patched bodies
LEAN_40_ONLY, LEAN_32_ONLY, LEAN_DIRTY = "a 40-byte msg only", "a 32-byte msg only", "the msg's last 8 bytes not zeroed"
CLAIM_40_ONLY = "a 40-byte msg only"


def lengths_lean(w):
    lean_rec, secp_rec = w.rec, ss.Signer("secp256k1", "pqaa-any-msg-secp-recovery", w.p)
    c = w.case("leanSPHINCS recovery key, secp256k1 operational key", op=w.secp)
    c.transfer(w.secp, "ok")
    c.rotate(w.k2)
    c.transfer(w.k2, "ok", what="transfer, new key")
    w.case("[mutant] " + LEAN_DIRTY, LEAN_DIRTY).rotate(w.k2, "reverted")
    w.case("[mutant] " + LEAN_40_ONLY + ": secp256k1", LEAN_40_ONLY, op=w.secp).transfer(w.secp, "refused")
    w.case("[mutant] " + LEAN_40_ONLY + ": leanSPHINCS", LEAN_40_ONLY).transfer(w.k1, "ok")
    w.case("[mutant] " + LEAN_32_ONLY + ": leanSPHINCS", LEAN_32_ONLY).transfer(w.k1, "refused")
    w.case("[mutant] " + LEAN_32_ONLY + ": secp256k1", LEAN_32_ONLY, op=w.secp).transfer(w.secp, "ok")
    w.rec = secp_rec
    c = w.case("secp256k1 recovery key")
    c.rotate(w.k2)
    c.transfer(w.k2, "ok", what="transfer, new key")
    w.case("[mutant] " + LEAN_40_ONLY + ": secp256k1 recovery key", LEAN_40_ONLY).rotate(w.k2, "reverted")
    w.rec = lean_rec
    return w.out


def lengths_claim_r(w):
    w.rec = ss.Signer("secp256k1", "pqaa-any-msg-secp-recovery", w.p)
    c = w.case("secp256k1 recovery key")
    c.rotate(w.k2)
    c.transfer(w.k2, "ok", what="transfer, new key")
    w.case("[mutant] " + CLAIM_40_ONLY + ": secp256k1 recovery key", CLAIM_40_ONLY).rotate(w.k2, "reverted")
    w.rec = signer("hash", "pqaa-claim-r-recovery")
    w.case("[mutant] 32-byte msg only: leanSPHINCS recovery key", "32-byte msg for a 40-byte key").rotate(w.k2, "reverted")
    return w.out


def lengths(d):
    lr.MUTANTS.update({LEAN_DIRTY: [("mstore(add(0x122, k), 0) // the last 8 bytes of a 40-byte msg", "")],
                       LEAN_40_ONLY: [("if iszero(proves(verifier, 0x100, add(42, k))) {",
                                       "if iszero(proves(verifier, 0x100, add(42, k))) { revert(0, 0) } if 0 {")],
                       LEAN_32_ONLY: [("if iszero(proves(verifier, 0x100, add(42, k))) {", "if 1 {")]})
    cr.MUTANTS[CLAIM_40_ONLY] = [("            m := 32\n", "")]
    return small(d, (("lean", lr, lengths_lean, lean_world("hash", lr.ANY)),
                     ("claim-r", cr, lengths_claim_r, cr.World(any_length=True, make=lambda t: signer("hash", t)))))


def small(d, runs):
    """Runs a short list of cases per account instead of the module's own table."""
    ok = True
    for name, module, f, world in runs:
        sub = d / name
        sub.mkdir(parents=True, exist_ok=True)
        out = f(world)
        for c in out:
            c.update(initial=[hex(x) for x in c["initial"]], balance=hex(c["balance"]))
        module.write_plan = lambda p, w, out=out: (p / "plan.json").write_text(json.dumps(dict(chain_id=pf.CHAIN_ID, cases=out), indent=1) + "\n")
        ok &= run("hash", module, world, sub)
    return ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=("lean", "claim-r", "verifier", "controls", "lengths"))
    ap.add_argument("--claim", choices=tuple(VERIFY), default="hash")
    ap.add_argument("--run-dir", type=pathlib.Path, required=True)
    a = ap.parse_args()
    if a.cmd == "verifier":
        good = verifier(a.run_dir)
    elif a.cmd == "controls":
        good = controls(a.run_dir)
    elif a.cmd == "lengths":
        good = lengths(a.run_dir)
    elif a.cmd == "lean":
        good = run(a.claim, lr, lean_world(a.claim, lr.ANY), a.run_dir)
    else:
        good = run(a.claim, cr, cr.World(any_length=True, make=lambda t: signer(a.claim, t)), a.run_dir)
    sys.exit(not good)
