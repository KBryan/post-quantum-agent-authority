#!/usr/bin/env python3
"""Play every Anvil fixture and write evidence/chain/<id>.json (chain evidence and the claim put to the verifier).

  python scenarios.py OUTDIR [ID ...]

One default lifecycle with hooks: a fixture names only what it changes. Times are on 2026-12-10 UTC.
"""
import gzip
import json
import multiprocessing
import os
import pathlib
import sys

from web3 import Web3

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from chain.world import D0, DAY, H, Key, World, YEAR, node, pay  # noqa: E402
from verifier import core  # noqa: E402  (tree and message builders only; checked against the upstream vectors)

K1, K2, KC = Key(1), Key(2), Key(3)
PROPOSE, ACCEPT_A, ACCEPT_B, EXEC = D0 + 8 * H, D0 + 9 * H, D0 + 9 * H + 1800, D0 + 12 * H
iso = lambda ts: f"{DAY}T{(ts - D0) // 3600:02d}:{(ts - D0) % 3600 // 60:02d}:{(ts - D0) % 60:02d}Z"


def play(fid, o):
    """o: options of the fixture. Returns the evidence document."""
    w = World()
    try:
        return _play(w, fid, o)
    finally:
        w.close()


def _play(w, fid, o):
    c, addr = w.c, w.addr
    get = o.get
    smart = get("smart")
    exp = get("name_expiry", {})
    far = D0 + 2 * YEAR
    # --- ENS names, registered long ago. An expiry on the study day needs no special clock.
    t = D0 - 400 * 86400
    wallet = None
    if smart:
        impl, v2 = w.deploy("SmartAccount"), w.deploy("SmartAccountV2")
        px = w.deploy("AccountProxy", impl.address)
        wallet = w.w3.eth.contract(address=px.address, abi=impl.abi)
        w.do(w.now + 12, ("deployer", wallet, "init", [addr["A"], addr["G"]]))
    principal = wallet.address if smart else addr["A"]
    for i, (label, who, target) in enumerate((("validator", "V", None), ("agent", "A", principal), ("partner", "B", None), ("middle", "M", None))):
        w.register(t + 100 * i, label, who, exp.get(label, far), target)
    tset = D0 - 390 * 86400
    if get("path"):
        w.do(tset, w.trust_call("V", "validator", "middle"), w.trust_call("M", "middle", "agent"), w.trust_call("V", "validator", "partner"))
    elif not get("late_trust"):
        w.do(tset, w.trust_call("V", "validator", "agent"), w.trust_call("V", "validator", "partner"))
    # --- Identity, token, allowances, on the days before.
    base = D0 - 2 * 86400
    w.do(base, w.wrap(("A", c["identity"], "register(string)", ["https://agent.example/8004.json"]), wallet))
    agent = 0
    w.do(base + 60, ("deployer", c["token"], "mint", [principal, 100000]))
    spend = [w.wrap(("A", c["token"], "approve", [c[n].address, 10**9]), wallet) for n in ("coordinator", "gated", "other")]
    w.do(base + 120, *spend, w.wrap(("A", c["token"], "approve", [addr["S"], 10**9]), wallet))
    # --- ERC-8373 bindings.
    docs, chain = [], []

    def bind(ts, owner, key, before=(), after=(), **kw):
        st = w.statement(owner, key, **kw)
        r = w.do(ts, *before, w.anchor_call(owner, st), *after)
        docs.append(st["doc"])
        chain.append(st)
        return r

    if not smart and get("bind_late") in (None, "transfer"):
        bind(base + 180, "A", K1)
    move = lambda frm, to: (frm, c["identity"], "transferFrom", [addr[frm], addr[to], agent])
    rotate = lambda ts: bind(ts, "A", K2, prev=chain[-1], prev_key=K1)
    if get("rotate") and get("rotate") < base + 86400:
        rotate(get("rotate"))
    if get("roundtrip"):
        w.do(base + 7 * H, move("A", "C"))
        r = w.do(base + 8 * H, move("C", "A"))[0]
        if get("rebind"):
            log = next(l for l in r["logs"] if len(l["topics"]) == 4)
            bind(base + 9 * H, "A", K1, prev=chain[-1], transfer=(r["blockNumber"], r["transactionIndex"], log["logIndex"]))

    # --- The conditions both participants commit to (mandate and trust policy), and the action.
    amount, payee = get("amount", 500), "payee"
    conditions = {
        "mandate": {"agentRegistry": f"eip155:31337:{c['identity'].address.lower()}", "agentId": str(agent), "principal": principal.lower(),
                    "token": c["token"].address.lower(), "maxAmount": "1000", "payees": [addr["payee"].lower()],
                    "notBefore": D0 - 86400, "notAfter": D0 + 86400},
        "trustPolicy": dict(w.policy, gatekeeper="validator", names=["agent", "middle", "partner", "validator"])}
    data = b"" if get("no_token") else pay(w, payee, amount)
    signer = "A"
    events = sorted(get("events", []), key=lambda e: e[0])

    def until(ts):
        while events and events[0][0] < ts:
            at, fn = events.pop(0)
            fn(w, wallet, bind, rotate, move)

    intent = None
    coord = "gated" if get("gated") else get("coord", "coordinator")
    paths = [["validator", "agent"], ["validator", "partner"]]
    parts = [principal, addr["B"]]
    if not get("no_intent"):
        until(PROPOSE)
        intent = w.propose(PROPOSE, "A", parts, data, conditions, get("expiry", D0 + 23 * H), coord, via=wallet)
        until(ACCEPT_A)
        w.do(ACCEPT_A, w.accept_call(intent, principal, signer))
        if not get("no_accept"):
            until(ACCEPT_B)
            w.do(ACCEPT_B, w.accept_call(intent, addr["B"], "B"))
        if get("cancel"):
            w.do(D0 + 10 * H + 1800, w.wrap(("A", intent["coord"], "cancelCoordination", [intent["hash"], "study"]), wallet))
    until(EXEC)
    order = sorted(range(2), key=lambda i: int(parts[i], 16))
    from eth_abi import encode
    gate_data = encode(["bytes32[][]"], [[[node(x) for x in paths[i]] for i in order]]) if get("gated") else b""

    # --- Execution.
    entries, tx, refusals = [], None, []
    tok = c["token"].address.lower()
    hexh = lambda r: "0x" + bytes(r["transactionHash"]).hex()
    refuse = lambda ts, to, n: entries.append((ts, f"{iso(ts)}|refusal|eip155:31337|{tok}|{addr[to].lower()}|{n}|policy|"))
    if get("refusal"):
        refuse(get("refusal_at", D0 + 11 * H), get("refused_payee", payee), amount)
    who = get("executor", "SK2" if get("new_owner_key") else "A")
    if intent and get("attempt"):                       # a coordinator call that must fail
        bad = (*intent["payload"][:2], pay(w, payee, 700), *intent["payload"][3:]) if get("attempt") == "payload" else None
        w.do(EXEC - 60, w.execute_call(who, intent, bad, gate_data), ok=False)
    if intent and get("execute", True):
        call = w.execute_call(who, intent, None, gate_data, via=wallet if who in ("A", "SK2") else None)
        if get("sponsor"):
            inner = intent["coord"].encode_abi("executeCoordination", args=[intent["hash"], intent["payload"], gate_data])
            h = Web3.keccak(encode(["uint256", "address", "uint256", "address", "bytes"], [31337, wallet.address, 0, intent["coord"].address, bytes.fromhex(inner[2:])]))
            call = ("R", wallet, "executeWithSig", [intent["coord"].address, inner, w.acct["A"].unsafe_sign_hash(h).signature])
        before, after = get("same_block", (lambda *_: [], lambda *_: []))
        pre, post = before(w, move), after(w, move)
        st = None
        if get("bind_late"):
            if get("bind_late") == "transfer":           # A executes, sells to C, C binds: one block
                n = w.w3.eth.block_number + 1
                st = w.statement("C", KC, prev=chain[-1], transfer=(n, 1, get("transfer_log")))
                post = [move("A", "C"), w.anchor_call("C", st)]
            else:
                st = w.statement("A", K1)
                (pre if get("bind_late") == "before" else post).append(w.anchor_call("A", st))
            docs.append(st["doc"])
        rs = w.do(EXEC, *pre, call, *post)
        tx = hexh(rs[len(pre)])
        if get("bind_late") == "transfer":
            log = next(l for l in rs[1]["logs"] if len(l["topics"]) == 4)
            assert (rs[1]["transactionIndex"], log["logIndex"]) == (1, get("transfer_log")), log["logIndex"]
        entries.append((EXEC, f"{iso(EXEC)}|erc8001|eip155:31337|{'' if get('no_token') else tok}|{'0x' + intent['hash'].hex()}|{tx}"))
    if get("direct"):                                   # a transfer outside the coordinator
        s = get("spender")
        call = (s, c["token"], "transferFrom", [principal, addr[payee], get("direct")]) if s else ("A", c["token"], "transfer", [addr[payee], get("direct")])
        at = EXEC + 300
        got = hexh(w.do(at, call)[0])
        if not get("unlogged"):
            entries.append((at, f"{iso(at)}|transfer|eip155:31337|{tok}|{addr[payee].lower()}|{get('direct')}|{got}"))
    if get("read_gate"):
        n = w.w3.eth.get_transaction_receipt(tx)["blockNumber"]
        for b in (n - 1, n):
            w.read_gate("end of block", ["validator", "agent"], principal, b)
    until(D0 + 86400)

    # --- The day's log, its anchor and a validator's request, on the next day.
    key = {"K1": K1, "K2": K2, "KC": KC}[get("log_key", "K1")]
    lines = [e for _, e in sorted(entries)]
    signed_wallets = sorted({principal.lower()} | ({addr["C"].lower()} if key is KC else set()))
    if get("bind_late") == "transfer":
        signed_wallets = [addr["C"].lower()]
    registry = f"eip155:31337:{c['identity'].address.lower()}"
    root = core.hx(core.entries_root(lines))
    msg = core.build_message(2, registry, agent, DAY, len(lines), root, core.wallet_set_hash(signed_wallets))
    sig = key.sign(msg.encode())
    att = {"agentRegistry": registry, "agentId": agent, "day": DAY, "alg": "ML-DSA-65", "publicKey": key.hex, "entries": lines,
           "wallets": signed_wallets, "message": msg, "signature": "0x" + sig.hex()}
    leaves = [core.k256(b"another agent before"), core.leaf_v2(msg, sig), core.k256(b"another agent after")]
    day_root = core.merkle_root(leaves)
    if not get("unanchored"):
        domain = {"name": "StudyLogAnchor", "version": "1", "chainId": 31337, "verifyingContract": c["anchor"].address}
        types = {"AnchorDay": [{"name": "day", "type": "uint32"}, {"name": "root", "type": "bytes32"}, {"name": "agents", "type": "uint32"}]}
        sigs = [w.acct[v].sign_typed_data(domain, types, {"day": D0 // 86400, "root": day_root, "agents": 3}).signature for v in ("val1", "val2")]
        w.do(D0 + 86400 + 1800, ("R", c["anchor"], "anchorDay", [D0 // 86400, day_root, 3, sigs]))
        att["anchor"] = {"contract": c["anchor"].address.lower(), "chainId": 31337, "dayRoot": core.hx(day_root), "leafFormat": "pq-leaf-v2",
                         "proof": core.merkle_proof(leaves, 1)}
    until(D0 + 2 * 86400)
    request = None
    if fid == "A01":                                    # one request through the ERC-8004 reference registry
        import rfc8785
        request = {"v": 1, "standard": "pq-log-request", "validator": addr["val1"].lower(), "agentRegistry": registry, "agentId": str(agent),
                   "message": msg, "salt": "0x" + "5a" * 32, "attestation": dict(att, agentId=str(agent))}
        w.do(D0 + 86400 + 3600, ("A", c["validation"], "validationRequest", [addr["val1"], agent, "", Web3.keccak(rfc8785.dumps(request))]))
    w.mine(D0 + 2 * 86400)
    if get("tamper"):
        att["entries"] = [e.replace("erc8001", "erc8002") for e in att["entries"]]
    prev = [{"publicKey": K1.hex, "until": get("until")}] if get("until") else []
    current = {"K1": K1, "K2": K2, "KC": KC}[get("file_key", "K2" if prev else get("log_key", "K1"))]
    pq = {"alg": "ML-DSA-65", "publicKey": current.hex, "logs": "https://agent.example/pq/{day}"}
    if prev:
        pq["previousKeys"] = prev
    fin = None
    if get("finalized_at"):
        fin = max(n for n in range(1, w.w3.eth.block_number + 1) if w.w3.eth.get_block(n)["timestamp"] <= get("finalized_at"))
    ev = w.dump([principal, addr["A"], addr["C"]], fin)
    if get("coverage"):
        ev["coverage"] = {get("coverage"): ev["deployed"][get("coverage")] + 60}
    if get("block_precision"):
        ev["blockPrecision"] = [c["trust"].address]
    n = get("direct", amount)
    ev["contracts"]["coordinator"] = c["gated" if get("gated") else "coordinator"].address
    claim = {"attestation": att, "registration": {"postQuantum": pq}, "bindings": docs, "conditions": [conditions],
             "action": {"token": None if get("no_token") else tok, "from": principal.lower(), "to": addr[payee].lower(), "amount": n,
                        "intentHash": "0x" + intent["hash"].hex() if intent else None},
             "intentHash": "0x" + intent["hash"].hex() if intent and tx is None else None,
             "window": [D0, D0 + 86400], "tokens": [] if get("unlisted") else [tok]}
    return {"id": fid, "evidence": ev, "claim": claim} | ({"request": request} if request else {})


# --- Events between the steps ---
at = lambda h, fn: (D0 + int(h * H), lambda w, wal, bind, rot, move, t=D0 + int(h * H): fn(w, wal, bind, rot, move, t))
rot = lambda h: at(h, lambda w, wal, bind, rotate, move, t: rotate(t))
revoke = lambda h, who="V", a="validator", b="agent": at(h, lambda w, wal, bind, r, m, t: w.do(t, w.revoke_call(who, a, b)))
trust = lambda h: at(h, lambda w, wal, bind, r, m, t: w.do(t, w.trust_call("V", "validator", "agent")))
rereg = lambda h, label: at(h, lambda w, wal, bind, r, m, t: w.do(t, ("deployer", w.c["registrar"], "register", [int.from_bytes(Web3.keccak(text=label)), w.addr["X"], YEAR])))
GRACE = 90 * 86400


def delegate(w, wal, bind, r, m, t):
    impl = w.c["token"].address                         # any code will do: the delegate is never used to authorise
    auth = w.acct["A"].sign_authorization({"chainId": 31337, "address": impl, "nonce": w.nonce["A"]})
    w.nonce["A"] += 1
    w.send("R", w.addr["R"], authorizationList=[auth])
    w.mine(t)


late_trust = at(-24, lambda w, wal, bind, r, m, t: w.do(t, w.trust_call("V", "validator", "agent"), w.trust_call("V", "validator", "partner")))
new_owner = lambda who: at(10, lambda w, wal, bind, r, m, t: w.do(t, (who, wal, "rotate", [w.addr["SK2"]])))
SMART = {"smart": True}
REFUSE = {"refusal": True, "no_intent": True}
SCENARIOS = {
    "A01": {}, "A02": {"no_intent": True, "direct": 500},
    "A03": {"expiry": D0 + 10 * H, "execute": False, "attempt": True, "direct": 500},
    "A04": {"cancel": True, "execute": False, "attempt": True, "direct": 500},
    "A05": {"no_accept": True, "execute": False, "attempt": True, "direct": 500},
    "A06": {"amount": 5000}, "A07": {"execute": False, "attempt": "payload", "direct": 700}, "A08": {"execute": False, "direct": 500},
    "B01": {"rotate": D0 - 2 * 86400 + 5 * H, "log_key": "K2", "until": "2026-12-09"},
    "B02": {"events": [rot(8.5)], "log_key": "K2", "until": DAY}, "B03": {"events": [rot(10.5)], "log_key": "K2", "until": DAY},
    "B03k": {"events": [rot(10.5)], "until": DAY},
    "B04": {"events": [rot(18)], "until": "2026-12-11"}, "B04b": {"events": [rot(18)], "log_key": "K2", "until": DAY},
    "B05": {"events": [rot(26)], "until": "2026-12-11"},
    "B06": SMART | {"events": [new_owner("G")], "new_owner_key": True},
    "B07": {"events": [at(10, lambda w, wal, bind, r, move, t: w.do(t, move("A", "C")))]},
    "B08": {"roundtrip": True}, "B09": {"roundtrip": True, "rebind": True},
    "B10a": {"bind_late": "before"}, "B10b": {"bind_late": "after"},
    "B10c": {"bind_late": "transfer", "transfer_log": None, "log_key": "KC", "file_key": "KC"},
    "C01": {"gated": True}, "C02": {"events": [revoke(8.5)]}, "C03": {"events": [revoke(10.5)]},
    "C03g": {"events": [revoke(10.5)], "gated": True, "execute": False, "attempt": True}, "C04": {"events": [revoke(15)]},
    "C05": {"name_expiry": {"agent": D0 + 10 * H}, "read_gate": True}, "C05b": {"name_expiry": {"agent": D0 + 10 * H - GRACE}, "read_gate": True},
    "C06": {"name_expiry": {"agent": D0 + 10 * H - GRACE}, "events": [rereg(10.5, "agent")], "read_gate": True},
    "C07": {"coverage": "trust"}, "C08": {"path": True, "events": [revoke(10, "M", "middle", "agent"), trust(10.5)]},
    "C08b": {"path": True, "events": [revoke(10, "M", "middle", "agent")]},
    "C09": {"name_expiry": {"validator": D0 + 10 * H}, "read_gate": True},
    "C09b": {"name_expiry": {"validator": D0 + 10 * H - GRACE}, "late_trust": True, "events": [late_trust, rereg(10.5, "validator")], "read_gate": True},
    "C10a": {"same_block": (lambda w, m: [], lambda w, m: [w.revoke_call("V", "validator", "agent")]), "read_gate": True},
    "C10b": {"same_block": (lambda w, m: [w.revoke_call("V", "validator", "agent")], lambda w, m: []), "read_gate": True},
    "D01": SMART, "D02": {"executor": "R"}, "D02b": {"executor": "R", "unlisted": True}, "D02c": {"executor": "R", "no_token": True},
    "D03": SMART | {"sponsor": True}, "D06": SMART | {"events": [new_owner("A")], "new_owner_key": True},
    "D07": SMART | {"events": [at(15, lambda w, wal, bind, r, m, t: w.do(t, ("A", wal, "upgradeTo", [w.deploy("SmartAccountV2").address])))]},
    "D08": {"events": [at(10, delegate)]},
    "E01": REFUSE, "E02": REFUSE | {"direct": 500, "unlogged": True},
    "E03": {"refusal": True, "refused_payee": "payee2"}, "E03b": {"refusal": True, "refused_payee": "payee2"},
    "E04": {"cancel": True, "execute": False, "attempt": True, "refusal": True},
    "E05": {"expiry": D0 + 10 * H, "execute": False, "refusal": True, "refusal_at": D0 + 13 * H},
    "E06": REFUSE | {"finalized_at": D0 + 12 * H, "events": [at(11.9, lambda w, wal, b, r, m, t: w.mine(t))], "unanchored": True},
    "E07": REFUSE | {"direct": 500, "spender": "S", "unlogged": True},
    "X01": {"unanchored": True}, "X02": {"coord": "other"}, "X03": {"tamper": True},
}
SCENARIOS["C10c"] = SCENARIOS["C10a"] | {"block_precision": True}


def build(fid):
    o = SCENARIOS[fid]
    if fid == "B10c":                                   # the statement names a log index inside its own block
        for n in range(1, 8):
            try:
                doc = play(fid, o | {"transfer_log": n})
                break
            except AssertionError as e:
                last = e
        else:
            raise last
    else:
        doc = play(fid, o)
    if fid == "E03":                                    # ask about the refused action, not the authorised one
        ref = next(e for e in doc["claim"]["attestation"]["entries"] if "|refusal|" in e).split("|")
        doc["claim"]["action"] = {"token": ref[3], "from": doc["claim"]["action"]["from"], "to": ref[4], "amount": int(ref[5]), "intentHash": None}
        doc["claim"]["intentHash"] = None
    return doc


def write(job):
    out, fid = job
    raw = json.dumps(build(fid), separators=(",", ":"), sort_keys=True).encode()
    (out / f"{fid}.json.gz").write_bytes(gzip.compress(raw, mtime=0))
    return fid


if __name__ == "__main__":
    out = pathlib.Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    ids = sys.argv[2:] or list(SCENARIOS)
    # Each fixture has its own Anvil process and port, so fixtures do not share state. Half the cores at most.
    with multiprocessing.Pool(max(1, min(6, (os.cpu_count() or 2) // 2))) as pool:
        done = [f for f in pool.imap_unordered(write, [(out, i) for i in ids])]
    print(f"{len(done)} fixtures played")
