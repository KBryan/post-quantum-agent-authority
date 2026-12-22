#!/usr/bin/env python3
"""Targeted devnet-1 cases: default-code selectors, vouch, SELFDESTRUCT in frames, EIP-4758. TEST KEYS ONLY.
usage: build.py OUT_DIR BASE_YAML. Expected frame statuses, logs and state come from EIP-8141/8565/4758 @ be55bc25."""
import json, os, pathlib, sys
os.environ["PQAA_RULES"] = "1d62dd5e"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "frame"))
import treehash_builder as tb, sponsor_sender as ss, nethermind_recovery_floor as rf, txid
from execution_testing import EOA, Transaction

CHAIN, ETH, PRIO = tb.CHAIN_ID, 10**18, 10**9
P = ss.Profile("nethermind", CHAIN); P.fees = [10**17, PRIO]
DEFAULT, VERIFY, SENDER, BATCH = 0, 1, 2, 4
EXEC, STATE = 300_000, 600_000
KEY_SLOT = 0x4CF110AF0614B7ABFDF5BFD60516D2AF6541BC1D8BEA938B4179B8D8C495C500
DEF_ACC = (0x8141).to_bytes(20, "big")
w32 = lambda x: x.to_bytes(32, "big") if isinstance(x, int) else bytes(x).rjust(32, b"\0")
hx = lambda b: "0x" + bytes(b).hex()
OK, FAIL = 1, 0

CHECK = bytes.fromhex("365f5f37" "602060a060805f60015afa50" "3d60c052" "604060a0a0" "00")   # log ecRecover output || returndatasize
VOUCHER = bytes.fromhex("6020355f35a5" "6040361160" "0e" "5700" "5b5f5ffd")                  # VOUCH(key, value); reverts if calldata > 64
SENDALL = bytes.fromhex("5f35ff")
REVERTER = bytes.fromhex("5f5ffd")
WALLET = bytes.fromhex("305f5260205fa000")                                                    # log ADDRESS
FACTORY = bytes.fromhex("6020360380" "60205f37" "5f905f34f5" "805f52" "5f35602052" "5f5f602060205f855af150" "3b602052" "60405fa0" "00")
CHILD_INIT = bytes.fromhex("602a5f55" "625f35ff5f52" "6003601df3")                            # storage[0] = 42; runtime = SENDALL

preload, cases, state = {}, [], []

def pre(addr, code=b"", balance=0, nonce=1, storage=None):
    preload[hx(addr)] = dict(balance=f"{balance}ETH", code=hx(code), nonce=nonce, storage={hx(w32(k)): hx(w32(v)) for k, v in (storage or {}).items()})
    return addr

def frame(target, data=b"", mode=SENDER, flags=0, ex=EXEC, st=STATE, value=0):
    return [mode, flags, target, [ex, st], value, data]

def frame_tx(sender, nonce, signers, rest, verify=12_000):
    heads = [[txid.PROOF, 0, s.verifier, [s.limit, 0], 0, P.claim(s.key, s.claim_msg(bytes(32)))] for s in signers]
    body = [[VERIFY, 3, sender, [verify, 0], 0, b""]] + rest
    mk = lambda ps: P.tx(nonce, sender, [h[:5] + [h[5] + p] for h, p in zip(heads, ps)] + body)
    blank = mk([bytes(s.size) for s in signers])
    h, wide = P.sig_hash(blank), ss.rules.sig_hash_40(blank)
    return mk([s.sign(s.message(s.claim_msg(bytes(32)), h, wide)) for s in signers])

def ecdsa(tag, what):
    """A 128-byte ecRecover input signed by a tagged key, and its vouch key."""
    h = txid.keccak(what.encode()); sig = rf.Secp(tag).sign(h)
    inp = h + w32(27 + sig[0]) + sig[1:33] + sig[33:65]
    assert tb.recover(h, sig) == rf.Secp(tag).address
    return inp, txid.keccak(inp)

def add(copy, stage, name, raw, frames=None, logs=None, status=None, txhash=None):
    cases.append(dict(copy=copy, stage=stage, name=name, raw=hx(raw), frames=frames, logs=logs, status=status, txHash=txhash))

def addf(copy, stage, name, tx, spec, logs):
    """spec: expected status of each frame after the proofs and VERIFY."""
    n = sum(f[0] == txid.PROOF for f in tx.frames)
    assert len(spec) == len(tx.frames) - n - 1
    s40 = txid.c3_sig_hash_40(tx)
    want = dict(sigHash=hx(s40[:32]), wideSigHash=hx(s40), txHash=hx(txid.c3_tx_hash(tx)))
    bad = tb.verify_tx(tx.encode(), want, REF); assert not bad, (name, bad)
    add(copy, stage, name, tx.encode(), [1] * (n + 1) + spec, [hx(x) for x in logs], txhash=want["txHash"])

def st(copy, addr, **want): state.append(dict(copy=copy, address=hx(addr), **want))

REF = tb.reference()
vouch = lambda k, v=1: b"\x02" + k + w32(v)

for ci, c in enumerate("ab"):
    at = lambda n: (0x9FF0 << 144 | ci << 16 | n).to_bytes(20, "big")
    acct = lambda tag: (lambda s: (pre(s.address, balance=10, nonce=0), s)[1])(ss.Signer("secp256k1", f"r4-{c}-{tag}", P))
    lean = ss.Signer("leanSPHINCS", f"r4-{c}-lean", P)
    chk, rev, wal = pre(at(1), CHECK), pre(at(2), REVERTER), pre(at(3), WALLET)
    good = lambda a: w32(a) + w32(32)      # CHECK's log when ecRecover returns a
    none = w32(0) + w32(0)                 # and when it returns nothing

    # --- 1-byte selectors
    s, other = acct("sel"), acct("other")
    unknown = [b"\x03", b"\xff" + bytes(20), b"", bytes.fromhex("0b35b183") + w32(1) * 2, bytes.fromhex("ca5eb5e1") + wal,
               bytes.fromhex("327ef592") + s.verifier + s.key]
    fr = [frame(s.address, d) for d in unknown] + [frame(other.address, vouch(w32(1))), frame(other.address, b"\x00" + wal),
          frame(s.address, b"\x00" + wal, mode=DEFAULT)]
    addf(c, 1, "selectors: unknown and old 4-byte forms, other target, DEFAULT mode are no-ops", frame_tx(s.address, 0, [s], fr), [OK] * len(fr), [])
    st(c, s.address, code="0x", nonce=1); st(c, other.address, code="0x", nonce=0)

    b = acct("bad"); nk = ss.Signer("secp256k1", f"r4-{c}-unproven", P)
    fr = [frame(b.address, d) for d in (b"\x00", b"\x00" + wal[:19], b"\x00" + wal + b"\0", b"\x00" + bytes(20), b"\x00" + DEF_ACC, b"\x01",
          b"\x01" + b.verifier + b.key[:31], b"\x01" + b.verifier + b.key + bytes(33), b"\x01" + nk.verifier + nk.key, b"\x02",
          vouch(w32(1))[:-1], vouch(w32(1)) + b"\0")]
    addf(c, 1, "selectors: 12 malformed or unproven operations revert", frame_tx(b.address, 0, [b], fr), [FAIL] * len(fr), [])
    st(c, b.address, code="0x", nonce=1)

    # --- set-delegate
    d = acct("deleg"); inp, k = ecdsa(f"r4-{c}-deleg", "deleg")
    addf(c, 1, "set-delegate, then the delegate's code runs; ecRecover of the account is empty", frame_tx(d.address, 0, [d], [
        frame(chk, inp), frame(d.address, b"\x00" + wal), frame(d.address, mode=DEFAULT), frame(chk, inp)]), [OK] * 4, [good(d.address), w32(d.address), none])
    st(c, d.address, code=hx(bytes.fromhex("ef0101") + wal), nonce=1)

    # --- set-key and vouch on a keyed account
    a = acct("keyed"); k2 = ss.Signer("secp256k1", f"r4-{c}-keyed-2", P)
    inp, k = ecdsa(f"r4-{c}-keyed", "keyed 1"); inp2, _ = ecdsa(f"r4-{c}-keyed", "keyed 2")
    def key_words(sg):
        r = sg.verifier + bytes([len(sg.key)]) + sg.key; r = r.ljust(64, b"\0"); return {hex(KEY_SLOT): hx(r[:32]), hex(KEY_SLOT + 1): hx(r[32:])}
    addf(c, 1, "set-key to leanSPHINCS, vouch with the new key in the same transaction", frame_tx(a.address, 0, [a, lean], [
        frame(a.address, b"\x01" + lean.verifier + lean.key), frame(chk, inp), frame(a.address, vouch(k)), frame(chk, inp)]), [OK] * 4, [none, good(a.address)])
    addf(c, 2, "vouch: set, other input, cleared, unrolled with its batch", frame_tx(a.address, 1, [lean], [
        frame(chk, inp), frame(a.address, vouch(k)), frame(chk, inp), frame(chk, inp2), frame(a.address, vouch(k, 0)), frame(chk, inp),
        frame(a.address, vouch(k), flags=BATCH), frame(rev), frame(chk, inp)]), [OK] * 7 + [FAIL, OK],
        [none, good(a.address), none, none, none])
    addf(c, 3, "vouch is gone in the next transaction; key replaced by secp256k1", frame_tx(a.address, 2, [lean, k2], [
        frame(chk, inp), frame(a.address, b"\x01" + k2.verifier + k2.key)]), [OK] * 2, [none])
    addf(c, 4, "vouch gas on a keyed account: 399 halts, 400 suffices", frame_tx(a.address, 3, [k2], [
        frame(a.address, vouch(k), ex=399, st=0), frame(chk, inp), frame(a.address, vouch(k, 2**255), ex=400, st=0), frame(chk, inp)]),
        [FAIL, OK, OK, OK], [none, good(a.address)])
    st(c, a.address, code=hx(bytes.fromhex("ef0101") + DEF_ACC), nonce=4, slots=key_words(k2))

    e = acct("plain"); inp, k = ecdsa(f"r4-{c}-plain", "plain")
    addf(c, 1, "vouch gas on an account without code: 199 halts, 200 suffices", frame_tx(e.address, 0, [e], [
        frame(e.address, vouch(k), ex=199, st=0), frame(e.address, vouch(k), ex=200, st=0), frame(chk, inp)]), [FAIL, OK, OK], [good(e.address)])

    # --- VOUCH instruction, by a contract at the address of a known key
    v = acct("vop"); W = pre(rf.Secp(f"r4-{c}-W").address, VOUCHER); inp, k = ecdsa(f"r4-{c}-W", "W"); inp2, _ = ecdsa(f"r4-{c}-W", "W2")
    stat = pre(at(4), bytes.fromhex("365f5f37" "5f5f365f73") + W + bytes.fromhex("61c350fa" "5f5260205fa000"))
    q = k + w32(7)
    addf(c, 1, "VOUCH: set, other input, cleared, reverted, static, DEFAULT mode", frame_tx(v.address, 0, [v], [
        frame(chk, inp), frame(W, q), frame(chk, inp), frame(chk, inp2), frame(W, k + w32(0)), frame(chk, inp),
        frame(W, q + b"\0"), frame(chk, inp), frame(stat, q), frame(chk, inp), frame(W, q, mode=DEFAULT), frame(chk, inp)]),
        [OK] * 6 + [FAIL] + [OK] * 5, [none, good(W), none, none, none, w32(0), none, good(W)])

    # --- SELFDESTRUCT inside frames
    f = acct("sd"); bombs = [pre(at(0x10 + i), SENDALL, balance=1, storage={0: 42}) for i in range(6)]; ben = [at(0x20 + i) for i in range(6)]
    addf(c, 1, "SELFDESTRUCT in frames: new beneficiary, DEFAULT mode to a verifier address, itself, twice, unrolled batch", frame_tx(f.address, 0, [f], [
        frame(bombs[0], w32(ben[0])), frame(bombs[1], w32(tb.SECP), mode=DEFAULT), frame(bombs[2], w32(bombs[2])),
        frame(bombs[0], w32(ben[0]), value=5), frame(bombs[3], w32(ben[3]), flags=BATCH), frame(rev)]), [OK] * 5 + [FAIL], [])
    cases[-1]["logs"] = None  # EIP-7708 transfer logs: compared between the clients only
    for i, bal in ((0, 0), (1, 0), (2, ETH), (3, ETH)): st(c, bombs[i], code=hx(SENDALL), nonce=1, balance=bal, slots={"0x0": hx(w32(42))})
    st(c, ben[0], balance=ETH + 5); st(c, ben[3], balance=0)

    fac = [pre(at(5 + i), FACTORY) for i in range(2)]
    child = [txid.keccak(b"\xff" + x + bytes(32) + txid.keccak(CHILD_INIT))[12:] for x in fac]
    call = lambda i: w32(ben[4 + i]) + CHILD_INIT
    g = acct("fac")
    addf(c, 1, "EIP-4758 in frames: create, destroy, destroy again in a later frame", frame_tx(g.address, 0, [g], [
        frame(fac[1], call(1), value=9, ex=1_000_000), frame(child[1], w32(ben[5]), value=3)]), [OK, OK], [])
    cases[-1]["logs"] = None
    cases[-1]["lastlog"] = {hx(fac[1]): hx(w32(child[1]) + w32(3))}
    addf(c, 2, "EIP-4758 in frames: the same CREATE2 address is still taken", frame_tx(g.address, 1, [g], [frame(fac[1], call(1), ex=1_000_000)]), [OK], [w32(0) + w32(0)])
    st(c, child[1], code=hx(SENDALL), nonce=1, balance=0, slots={"0x0": hx(w32(42))}); st(c, ben[5], balance=12)

    # --- the same in ordinary transactions
    def t2(tag, nonce, to, data, value=0):
        return bytes(Transaction(ty=2, chain_id=CHAIN, nonce=nonce, to=to, value=value, data=data, gas_limit=3_000_000, max_fee_per_gas=10**11,
                                 max_priority_fee_per_gas=PRIO, sender=EOA(key=rf.Secp(f"r4-{c}-{tag}").d)).rlp())
    o = acct("t2")
    add(c, 1, "EIP-4758, type 2: SELFDESTRUCT of an old contract", t2("t2", 0, bombs[4], w32(ben[1])), status=1)
    add(c, 2, "EIP-4758, type 2: the contract still runs, sends again", t2("t2", 1, bombs[4], w32(ben[1]), 5), status=1)
    st(c, bombs[4], code=hx(SENDALL), nonce=1, balance=0, slots={"0x0": hx(w32(42))}); st(c, ben[1], balance=ETH + 5)
    acct("t2f")
    add(c, 1, "EIP-4758, type 2: created and destroyed in one transaction", t2("t2f", 0, fac[0], call(0), 9), status=1)
    cases[-1]["lastlog"] = {hx(fac[0]): hx(w32(child[0]) + w32(3))}
    add(c, 2, "EIP-4758, type 2: the same CREATE2 address is still taken", t2("t2f", 1, fac[0], call(0)), status=1, logs=[hx(w32(0) + w32(0))])
    st(c, child[0], code=hx(SENDALL), nonce=1, balance=0, slots={"0x0": hx(w32(42))}); st(c, ben[4], balance=9)
    i = acct("init")
    add(c, 1, "EIP-4758, type 2: SELFDESTRUCT in init code", t2("init", 0, None, bytes.fromhex("33ff"), 7), status=1)
    st(c, txid.keccak(txid.rlp([i.address, 0]))[12:], code="0x", nonce=1, balance=0)

out = pathlib.Path(sys.argv[1]); base = pathlib.Path(sys.argv[2]).read_text()
(out / "plan.json").write_text(json.dumps(dict(cases=cases, state=state, preload=preload), indent=1))
assert base.count("\nnetwork_params:\n") == 1
(out / "devnet.yaml").write_text(base.replace("\nnetwork_params:\n", "\nnetwork_params:\n  network_id: \"%d\"\n  additional_preloaded_contracts: '%s'\n" % (CHAIN, json.dumps(preload)), 1))
print(len(cases), "transactions,", len(state), "state checks,", len(preload), "preloaded accounts")
for x in cases:
    if x["copy"] == "a": print(x["stage"], x["name"], len(x["raw"]) // 2, "B")
