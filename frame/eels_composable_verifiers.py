"""Tests of EIPs #13055 @ c6152ca8 (verifiers that can be composed and called) on EELS #4209 @ 23830a199.

EELS needs the four patches of rules.py and then eels-patches/eels-4209-eips13055.patch, our reading of the PR.

    <patched eels-4209>/.venv/bin/python frame/eels_composable_verifiers.py --results DIR

upstream/eip-8571-858ff987/GroupVerifier.yul is the example of the EIP-8571 draft (derekchiang/EIPs @ 858ff987), unchanged;
the .hex next to it is `solc 0.8.26 --strict-assembly --optimize --bin`. This EELS pins an older leanSPHINCS (36-byte key,
32-byte msg, 5,646-byte signature). Expectations were written before running and hold for the patched rules. On an EELS
without the fifth patch the same cases run as a control, and the results go to results-unpatched.csv.
"""
import argparse
import csv
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import eels_claim_key as base
from ethereum.forks.bogota.vm.instructions import PURE_CONTEXT_ADMITTED_OPS, Ops
from execution_testing import EOA, Op
from execution_testing.test_types.account_types import LeanSphincsKey
from eels_claim_key import Account, Address, Bytes, Frame, Transaction, CHAIN_ID, keccak

PATCHED = Ops.HASCLAIM in PURE_CONTEXT_ADMITTED_OPS
INIT = bytes.fromhex((HERE / "upstream" / "eip-8571-858ff987" / "GroupVerifier.hex").read_text().strip())
GROUP_CODE = INIT[INIT.index(b"\xfe") + 1:]
SECP, LEAN = Address(0x81A1), Address(0x81A3)
GROUP, SILENT, CALLER, NOCODE = (Address(0xC0DE00 + i) for i in range(4))
SELF, ZEROTEST, PAIR_A, PAIR_B = (Address(0xC0DE10 + i) for i in range(4))
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
MSG = keccak(b"a login message")
b32 = lambda x: int(x).to_bytes(32, "big")
pad = lambda b: bytes(b).rjust(32, b"\0")

# calldata = verifier (32) || input. Logs success | returndatasize | first returned word | gas used by the call.
caller = (Op.CALLDATACOPY(0, 32, Op.SUB(Op.CALLDATASIZE, 32)) + Op.MSTORE(0x4060, Op.GAS)
          + Op.MSTORE(0x4000, Op.STATICCALL(Op.GAS, Op.CALLDATALOAD(0), 0, Op.SUB(Op.CALLDATASIZE, 32), 0x4040, 32))
          + Op.MSTORE(0x4060, Op.SUB(Op.MLOAD(0x4060), Op.GAS)) + Op.MSTORE(0x4020, Op.RETURNDATASIZE)
          + Op.LOG0(0x4000, 128) + Op.STOP)
def jump_if(cond, ok):
    """Run `ok` if `cond` pushes nonzero, else revert."""
    head = bytes(cond)
    dest = len(head) + 3 + 1 + 5
    return head + b"\x61" + dest.to_bytes(2, "big") + b"\x57" + b"\x60\x00\x60\x00\xfd" + b"\x5b" + bytes(ok)
# A verifier that is correct under EIP-8141: it reverts on a bad signature and returns nothing on a good one.
silent = jump_if(Op.CALLDATACOPY(0, 0, Op.CALLDATASIZE)
                 + Op.POP(Op.STATICCALL(Op.GAS, 0x81A1, 0, Op.CALLDATASIZE, 0x200, 32)) + Op.MLOAD(0x200), Op.STOP)
def claim_test(verifier, clear_msg=False):
    """Verifier: accepts iff `verifier` has the claim in this frame's own calldata (k=m=32), optionally with msg zeroed."""
    pre = Op.CALLDATACOPY(0, 0, 66)
    if clear_msg:
        pre = pre + Op.MSTORE(34, 0)
    return jump_if(pre + Op.HASCLAIM(verifier, 0, 66), Op.STOP)

alice, bob, carol, mallory = (EOA(key=0xA11CE + i) for i in range(4))
lean = LeanSphincsKey(b"\x07" * 32)

def secp_sig(eoa, msg):
    return bytes(eoa.sign_message(base.Hash(msg)))
def signer(verifier, key, m=32):
    return bytes(verifier) + bytes([len(key), m]) + bytes(key)
def secp_input(eoa, msg, sig): return bytes([32, 32]) + pad(eoa) + msg + sig
def lean_input(msg, sig): return bytes([len(lean), 32]) + bytes(lean) + msg + sig
def group(threshold, *signers):
    s = sorted(signers, key=keccak)
    members = bytes([threshold]) + b"".join(s)
    return keccak(members), members, s
def forge_zero(public_point):
    """A secp256k1 signature of the zero hash, from the public key alone."""
    from ethereum.crypto.elliptic_curve import SECP256K1P as P
    p = int(P)
    def add(a, b):
        if a is None: return b
        if b is None: return a
        if a[0] == b[0]:
            if (a[1] + b[1]) % p == 0: return None
            l = 3 * a[0] * a[0] * pow(2 * a[1], -1, p) % p
        else: l = (b[1] - a[1]) * pow(b[0] - a[0], -1, p) % p
        x = (l * l - a[0] - b[0]) % p
        return x, (l * (a[0] - x) - a[1]) % p
    t, k, q, R = 0x1234567, 0x1234567, public_point, None
    while k:
        if k & 1: R = add(R, q)
        q, k = add(q, q), k >> 1
    r = R[0]; s = r * pow(t, -1, N) % N; v = R[1] & 1
    if s > N // 2: s, v = N - s, v ^ 1
    return bytes([v]) + b32(r) + b32(s)
def public_point(eoa, msg=MSG):
    """The key as an observer gets it: recovered from any signature the owner has published."""
    from ethereum.crypto.elliptic_curve import secp256k1_recover
    from ethereum.crypto.hash import Hash32
    from ethereum_types.numeric import U256
    sig = secp_sig(eoa, msg)
    pk = secp256k1_recover(U256.from_be_bytes(sig[1:33]), U256.from_be_bytes(sig[33:]), U256(sig[0]), Hash32(msg))
    return int.from_bytes(pk[:32], "big"), int.from_bytes(pk[32:], "big")

def run(tx, extra):
    pre = {GROUP: Account(code=GROUP_CODE), SILENT: Account(code=silent), CALLER: Account(code=caller),
           SELF: Account(code=claim_test(SELF)), ZEROTEST: Account(code=claim_test(SECP, clear_msg=True)),
           PAIR_A: Account(code=claim_test(PAIR_B)), PAIR_B: Account(code=claim_test(PAIR_A)), **extra}
    for e in (alice, bob, carol, mallory):
        pre.setdefault(Address(e), Account(balance=10**19))
    tool = base.ExecutionSpecsTransitionTool()
    data = base.TransitionTool.TransitionToolData(
        alloc=base.Alloc(pre), txs=[tx],
        env=base.Environment(number=1, block_hashes={0: base.Hash(b"\x11" * 32)}).set_fork_requirements(base.Bogota),
        fork=base.Bogota, chain_id=CHAIN_ID, reward=0, blob_schedule=base.Bogota.blob_schedule(), state_test=False)
    res = base.T8N(data, cache=tool.fork_cache, tracers=base.GroupTracer(), exception_mapper=tool.exception_mapper).run().result
    if res.rejected_transactions:
        return "rejected", str(res.rejected_transactions[0].error), []
    logs = [bytes(l.data) for f in (getattr(res.receipts[0], "frame_receipts", None) or []) for l in f.logs] or \
           [bytes(l.data) for l in (res.receipts[0].logs or [])]
    return "included", "", [l for l in logs if len(l) == 128]

def frame_tx(frames, sender):
    return Transaction(chain_id=CHAIN_ID, sender=sender, nonce=0, frames=frames, max_fee=10**17, max_priority_fee_per_gas=1)

rows = []
def record(section, name, expect, got, note=""):
    rows.append(dict(section=section, case=name, expect=expect, got=got, ok=expect == got, note=note))

# ---- 1 and 2: calls from EVM code, from a frame transaction and from a type-2 transaction ----
def call(name, section, target, inp, expect):
    data = pad(target) + inp
    for kind in ("frame", "type2"):
        if kind == "frame":
            tx = frame_tx([Frame.proof(carol), Frame.verify(target=Address(carol)),
                           Frame.sender(target=CALLER, data=data, gas_limit=300_000)], Address(carol)); tx.sign()
        else:
            tx = Transaction(ty=2, chain_id=CHAIN_ID, sender=carol, nonce=0, to=CALLER, data=data, gas_limit=2_000_000,
                             max_fee_per_gas=10**9, max_priority_fee_per_gas=1)
            tx = tx.with_signature_and_sender()
        st, err, logs = run(tx, {})
        if st == "included" and logs:
            w = [int.from_bytes(logs[0][i:i + 32], "big") for i in range(0, 128, 32)]
            got = f"success={w[0]} size={w[1]} word={w[2]}"; note = f"gas {w[3]}"
        else: got, note = f"{st} without a log", err
        record(section, f"{name} [{kind}]", expect, got, note)

good, bad = secp_sig(alice, MSG), secp_sig(mallory, MSG)
YES, EMPTY, FAIL = "success=1 size=32 word=1", "success=1 size=0 word=0", "success=0 size=0 word=0"
lsig = bytes(lean.sign_message(base.Hash(MSG)))
call("secp256k1 precompile, valid", "return", SECP, secp_input(alice, MSG, good), YES)
call("secp256k1 precompile, signed by another key", "return", SECP, secp_input(alice, MSG, bad), EMPTY)
call("secp256k1 precompile, truncated input", "return", SECP, secp_input(alice, MSG, good)[:40], EMPTY)
call("leanSPHINCS precompile, valid", "return", LEAN, lean_input(MSG, lsig), YES)
call("leanSPHINCS precompile, one byte changed", "return", LEAN, lean_input(MSG, lsig[:99] + bytes([lsig[99] ^ 1]) + lsig[100:]), EMPTY)
call("silent contract verifier, valid", "return", SILENT, secp_input(alice, MSG, good), EMPTY)
call("silent contract verifier, signed by another key", "return", SILENT, secp_input(alice, MSG, bad), FAIL)
call("address without code", "return", NOCODE, secp_input(alice, MSG, bad), EMPTY)

forged = forge_zero(public_point(alice))
call("forged signature of the zero hash", "zero", SECP, secp_input(alice, bytes(32), forged), YES)
call("same forged signature, msg = 1", "zero", SECP, secp_input(alice, b32(1), forged), EMPTY)
g2 = group(1, signer(SECP, pad(alice)))
def inline(sigs): return b"".join(len(s).to_bytes(3, "big") + s for s in sigs)
def group_input(g, msg40, sigs=b""): return bytes([32, 40]) + g[0] + msg40 + len(g[1]).to_bytes(2, "big") + g[1] + sigs
call("GroupVerifier (draft, has a guard), zero hash, forged member signature", "zero", GROUP,
     group_input(g2, bytes(40), inline([forged])), FAIL)
call("GroupVerifier, inline member signature, valid", "return", GROUP, group_input(g2, MSG + bytes(8), inline([good])), YES)

# ---- proof frames ----
def included(name, section, expect, frames, sender=carol, extra={}, late=()):
    """`late` holds (frame index, function of the 40-byte signature hash returning the frame's final data)."""
    tx = frame_tx([*frames, Frame.proof(carol), Frame.verify(target=Address(carol))], Address(sender))
    h = bytes(tx.signature_hash_40)
    for i, fn in late: tx.frames[i].data = Bytes(fn(h))
    assert bytes(tx.signature_hash_40) == h
    tx.sign(); st, err, _ = run(tx, extra)
    record(section, name, expect, st, err)

def contract_proof(target, key, msg=None, proof=b"", m=32):
    return Frame.proof(key=key, target=target, proof=proof, gas_limit=200_000, **({"msg": msg} if msg else {"msg_length": m}))
included("silent verifier in a proof frame, valid", "return", "included", [contract_proof(SILENT, pad(alice), MSG, good)])
included("silent verifier in a proof frame, bad", "return", "rejected", [contract_proof(SILENT, pad(alice), MSG, bad)])
included("forged zero-hash signature in a proof frame (msg resolves)", "zero", "rejected",
         [Frame.proof(key=pad(alice), target=SECP, proof=forged, gas_limit=10_000)])
included("control: no extra proof frame", "group", "included", [])

A, L = signer(SECP, pad(alice)), signer(LEAN, bytes(lean))
B = signer(SECP, pad(bob))
g = group(2, A, L)
def gf(g, sigs=b""): return contract_proof(GROUP, g[0], proof=len(g[1]).to_bytes(2, "big") + g[1] + sigs, m=40)
pa, pb, pl = (lambda: Frame.proof(alice)), (lambda: Frame.proof(bob)), (lambda: Frame.proof(lean))
G = "group"
included("2-of-2 secp256k1 + leanSPHINCS", G, "included", [pa(), pl(), gf(g)])
included("2-of-2, leanSPHINCS member missing", G, "rejected", [pa(), gf(g)])
included("2-of-2, secp256k1 member missing", G, "rejected", [pl(), gf(g)])
included("2-of-2, secp256k1 claim proven twice, other missing", G, "rejected", [pa(), pa(), gf(g)])
included("2-of-2, group frame before both members", G, "rejected", [gf(g), pa(), pl()])
included("2-of-2, group frame between the members", G, "rejected", [pa(), gf(g), pl()])
included("2-of-2, a member signed another message", G, "rejected", [pa(), Frame.proof(lean, msg=MSG), gf(g)])
included("2-of-2, same member listed twice", G, "rejected", [pa(), gf(group(2, A, A))])
included("1-of-2, one member signed", G, "included", [pa(), gf(group(1, A, B))])
included("1-of-2, only an outsider signed", G, "rejected", [pl(), gf(group(1, A, B))])
included("threshold 0", G, "rejected", [pa(), gf(group(0, A, B))])
wrong = group(1, A)
included("member list does not match the key", G, "rejected", [pa(), gf((g[0], wrong[1], None))])
inner = group(2, A, L); outer = group(2, signer(GROUP, inner[0], 40), B)
included("nested group", G, "included", [pa(), pl(), gf(inner), pb(), gf(outer)])
included("nested group, inner group after the outer one", G, "rejected", [pa(), pl(), pb(), gf(outer), gf(inner)])
K = b32(5)
included("claim that rests on itself", G, "rejected", [contract_proof(SELF, K, MSG)])
included("same claim twice, each could rest on the other", G, "rejected", [contract_proof(SELF, K, MSG)] * 2)
included("two verifiers that rest on each other", G, "rejected", [contract_proof(PAIR_A, K, MSG), contract_proof(PAIR_B, K, MSG)])
included("HASCLAIM with a zero msg in a proof frame is literal", "zero", "rejected", [pa(), contract_proof(ZEROTEST, pad(alice))])

# Member signatures inside the group's proof. The draft says this form does not work in a proof frame.
def inline_case(name, g, expect, breaker=lambda s: s):
    size = {bytes(A): 65, bytes(L): 5646}
    frame = gf(g, inline([bytes(size[bytes(s)]) for s in g[2]]))
    def data(h):
        sigs = [secp_sig(alice, h[:32]) if s == A else bytes(lean.sign_message(base.Hash(h[:32]))) for s in g[2]]
        sigs = [breaker(s) for s in sigs]
        return bytes([32, 40]) + g[0] + bytes(40) + len(g[1]).to_bytes(2, "big") + g[1] + inline(sigs)
    included(name, "inline", expect, [frame], late=[(0, data)])
inline_case("2-of-2, both signatures inside the group's proof", g, "included")
inline_case("same, signatures corrupted", g, "rejected", lambda s: s[:-1] + bytes([s[-1] ^ 1]))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", type=pathlib.Path, required=True)
    out = parser.parse_args().results / ("results.csv" if PATCHED else "results-unpatched.csv")
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, rows[0].keys(), lineterminator="\n"); w.writeheader(); w.writerows(rows)
    for r in rows:
        print("ok  " if r["ok"] else "DIFF", r["section"].ljust(6), r["case"].ljust(74), r["got"], r["note"][:90])
    print(sum(r["ok"] for r in rows), "of", len(rows), "as expected")
    sys.exit(0 if not PATCHED or all(r["ok"] for r in rows) else 1)
