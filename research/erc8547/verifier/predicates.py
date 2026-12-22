"""Seven separate predicates over positions, and their composition. Values: 'true', 'false', 'unknown'."""
import rfc8785
from eth_abi import decode

from .authority import key_authority
from .core import hx, k256, low, transfers, unhex, word_addr
from .evidence import INF, T, labelhash, namehash, words

INTENT_TYPE = k256(b"AgentIntent(bytes32 payloadHash,uint64 expiry,uint64 nonce,address agentId,bytes32 coordinationType,"
                   b"uint256 coordinationValue,address[] participants)")
PAYLOAD_ABI = "(bytes32,bytes32,bytes,bytes32,uint256,bytes)"
INTENT_ABI = "(bytes32,uint64,uint64,address,bytes32,uint256,address[])"
PROPOSE = k256(f"proposeCoordination({INTENT_ABI},bytes,{PAYLOAD_ABI})".encode())[:4]
Z32 = "0x" + "0" * 64


def k_and(values):
    """Kleene conjunction: one false decides, otherwise one unknown does."""
    return "false" if "false" in values else "unknown" if set(values) != {"true"} else "true"


def w256(*xs):
    return b"".join(x if isinstance(x, bytes) else int(x).to_bytes(32, "big") for x in xs)


def intent_hash(i):
    parts = b"".join(bytes(12) + unhex(p) for p in i["participants"])
    return k256(w256(INTENT_TYPE, i["payloadHash"], i["expiry"], i["nonce"], bytes(12) + unhex(i["agentId"]),
                     i["coordinationType"], i["coordinationValue"], k256(parts)))


def payload_hash(p):
    from eth_abi import encode
    return k256(encode(["bytes32", "bytes32", "bytes", "bytes32", "uint256", "bytes"], p))


def intent_from_chain(ev, ih):
    """The intent and payload, read from the proposal's calldata and checked against intentHash. None if the proposal
    was not a direct call (a wrapped call needs the preimage from elsewhere)."""
    for l in ev.of("coordinator", "proposed", ih):
        data = unhex(ev.txs[l["tx"]]["input"])
        at = data.find(PROPOSE)                              # also inside a smart account's execute(...)
        if at < 0:
            return None
        try:
            i, _, p = decode([INTENT_ABI, "bytes", PAYLOAD_ABI], data[at + 4:])
        except Exception:
            return None
        intent = dict(zip(("payloadHash", "expiry", "nonce", "agentId", "coordinationType", "coordinationValue", "participants"), i))
        if hx(intent_hash(intent)) == ih and payload_hash(p) == intent["payloadHash"]:
            return intent, p
    return None


def effects(ev, tx, action):
    """Log indexes in this transaction of exactly the described effect: the transfer, or, for an action without a token,
    the coordinator's own execution event. Any contract can emit either, so only the named ones count."""
    if tx["status"] != 1:
        return []
    if action["token"] is None:
        return [l["logIndex"] for l in tx["logs"] if l["topics"][0] == T["executed"] and len(l["topics"]) == 3 and low(l["address"]) == ev.c["coordinator"]
                and l["topics"][1] == action["intentHash"] and int(words(l["data"])[0], 16)]
    want = (low(action["token"]), low(action["from"]), low(action["to"]), action["amount"])
    return [i for t, f, to, n, i in transfers(tx) if (t, f, to, n) == want]


def executions(ev, action, window):
    """Every matching effect in the window [ts0, ts1): (position, tx hash). `action["tx"]`, when given, selects one."""
    return [((tx["block"], tx["transactionIndex"], i), h) for h, tx in ev.txs.items()
            if window[0] <= tx["blockTimestamp"] < window[1] and action.get("tx") in (None, h) for i in effects(ev, tx, action)]


def identity_at(ident, principal, pos):
    if not ident.ok or pos is None:
        return "unknown"
    return "true" if low(principal) in (ident.owner(pos), ident.agent_wallet(pos)) else "false"


def covered(got, action):
    """Is this action the one the intent's payload describes? The payload's data is this study's format, the ABI encoding
    of (token, to, amount), paid by the proposer. None when the data is in another format."""
    intent, p = got
    if low(intent["agentId"]) != low(action["from"]):
        return False
    if action["token"] is None:
        return True                                          # the action is the coordination itself, named by its hash
    try:
        token, to, n = decode(["address", "address", "uint256"], p[2])
    except Exception:
        return None
    return len(p[2]) == 96 and (low(token), low(to), n) == (low(action["token"]), low(action["to"]), action["amount"])


def coordinations_of(ev, tx, action):
    """The recognised coordinator's executions in this transaction that cover the action; without one, an execution whose
    intent cannot be read; then any other; else [None]."""
    done = [l for l in tx["logs"] if l["topics"][0] == T["executed"] and len(l["topics"]) == 3 and low(l["address"]) == ev.c["coordinator"]
            and (action["token"] is not None or l["topics"][1] == action["intentHash"])]
    match = [(got := intent_from_chain(ev, l["topics"][1])) and covered(got, action) for l in done]
    for want in (True, None, False):
        if some := [l for l, m in zip(done, match) if m is want]:
            return some if want else some[:1]
    return [None]


def coordination_consent(ev, ih, tx, pos, ts, action, done=None):
    """Did every participant consent to this action, and did the coordinator execute it under that consent? The
    coordinator is one the verifier recognises: events of any other contract prove nothing."""
    if pos is None or not ev.complete("coordinator"):
        return "unknown", "history"
    if tx is not None:
        if done is None and any(l["topics"][0] == T["executed"] for l in tx["logs"]):
            return "unknown", "coordinator_not_recognised"
        if done:
            ih = done["topics"][1]
            got = intent_from_chain(ev, ih)
            if not got:
                return "unknown", "intent preimage unavailable"
            match = covered(got, action)
            if match is None:
                return "unknown", "payload format not known"
            if not match:
                return "false", "the coordination covers another action"
            # The transfer log does not say who caused it: with more matching transfers than consented executions, one is not covered.
            runs = [l for l in tx["logs"] if l["topics"][0] == T["executed"] and len(l["topics"]) == 3 and low(l["address"]) == ev.c["coordinator"]
                    and int(words(l["data"])[0], 16) and (g := intent_from_chain(ev, l["topics"][1])) and covered(g, action)]
            if len(effects(ev, tx, action)) > max(1, len(runs)):
                return "unknown", "more matching transfers than consented executions"
            here = (pos[0], pos[1], done["logIndex"])
            need = {low(p) for p in got[0]["participants"]}
            have = {word_addr(l["topics"][2]) for l in ev.of("coordinator", "accepted", ih, before=here)}
            ready = next(ev.of("coordinator", "ready", ih, before=here), None)
            if int(words(done["data"])[0], 16) != 1 or need != have or not ready:
                return "false", "not executed under full acceptance"
            if ts > min(got[0]["expiry"], int(words(ready["data"])[1], 16)):
                return "false", "expired"
            return "true", ""
    if ih is None:
        return "false", "no coordination"
    if next(ev.of("coordinator", "proposed", ih, before=pos), None) is None:
        if any(l["topics"][:2] == [T["proposed"], ih] for l in ev.logs):
            return "unknown", "coordinator_not_recognised"
        return "false", "unknown intent"
    if next(ev.of("coordinator", "cancelled", ih, before=pos), None):
        return "false", "cancelled"
    got = intent_from_chain(ev, ih)
    if got and ts > got[0]["expiry"]:
        return "false", "expired"
    if next(ev.of("coordinator", "ready", ih, before=pos), None) is None:
        return "false", "insufficient acceptance"
    return "false", "not executed by the coordinator"


def well_formed(d):
    """This study's format for the conditions document. Anything else is not understood, so it decides nothing."""
    try:
        m, t = d["mandate"], d["trustPolicy"]
        return (all(isinstance(m[k], str) for k in ("agentRegistry", "agentId", "principal", "token")) and str(int(m["maxAmount"])) == m["maxAmount"]
                and all(isinstance(p, str) for p in m["payees"]) and all(type(m[k]) is int for k in ("notBefore", "notAfter"))
                and all(type(t[k]) is int for k in ("maxPathLength", "minEdgeTrust")) and type(t["enforceExpiry"]) is bool
                and len(unhex(t["scope"])) == 32 and all(isinstance(n, str) for n in [*t["names"], *t.get("requiredAnchors", [])])
                and t["gatekeeper"] in t["names"])
    except (KeyError, TypeError, ValueError, AttributeError):
        return False


def conditions_for(ev, ih, docs):
    """The mandate and trust policy the participants committed to: the document whose hash is the payload's
    conditionsHash. No signed field is added to any ERC for this."""
    got = intent_from_chain(ev, ih) if ih else None
    if not got:
        return None
    return next((d for d in docs if k256(rfc8785.dumps(d)) == got[1][3] and well_formed(d)), None)


def mandate_satisfied(cond, action, agent, ts, registry, data=b""):
    """`data` is the payload's own effect: an action described only by its intent hash is held to what it moved."""
    if cond is None:
        return "unknown"
    m = cond["mandate"]
    if low(m["agentRegistry"]) != registry or (m["agentId"], low(m["principal"])) != (str(agent), low(action["from"])):
        return "false"
    token, to, amount = action["token"], action["to"], action["amount"]
    if token is None and data:
        try:
            token, to, amount = decode(["address", "address", "uint256"], data)
        except Exception:
            return "unknown"
    ok = m["notBefore"] <= ts < m["notAfter"]
    if token is not None:
        ok = ok and low(m["token"]) == low(token) and amount <= int(m["maxAmount"]) and low(to) in [low(p) for p in m["payees"]]
    return "true" if ok else "false"


def trust_state(ev, pos, scope):
    """ERC-8107 records and ENS state at a position, replayed from logs in canonical order."""
    logs = []
    for name in ("trust", "ens", "registrar", "resolver"):
        logs += [(l["pos"], name, l) for l in ev.logs if l["address"] == ev.c[name] and l["pos"] < pos]
    rec, deny, owner, res, addr, reg = {}, {}, {}, {}, {}, {}
    for p, name, l in sorted(logs, key=lambda x: x[0]):
        t, d = l["topics"], words(l["data"])
        if name == "trust" and t[0] == T["trust"]:
            rec[t[1], t[2], t[3]] = (int(d[0], 16), int(d[1], 16), p)
        elif name == "trust" and t[0] == T["revoked"]:
            rec[t[1], t[2], t[3]] = (1, 0, p)
        elif name == "trust" and t[0] == T["denial"]:
            deny[t[1], t[2], t[3]] = int(d[0], 16) == 1
        elif name == "ens" and t[0] == T["newowner"]:
            owner[hx(k256(unhex(t[1]), unhex(t[2])))] = word_addr(l["data"])
        elif name == "ens" and t[0] == T["ensowner"]:
            owner[t[1]] = word_addr(l["data"])
        elif name == "ens" and t[0] == T["resolver"]:
            res[t[1]] = word_addr(l["data"])
        elif name == "resolver" and t[0] == T["addr"]:
            addr[t[1]] = word_addr(l["data"])
        elif name == "registrar" and t[0] == T["registered"]:
            reg[t[1]] = p

    def edge(a, b):
        denied = deny.get((a, b, Z32)) or deny.get((a, b, scope))
        u, s = rec.get((a, b, Z32), (0, 0, None)), rec.get((a, b, scope), (0, 0, None))
        if denied or u[0] == 1:
            return (1, 0, None)
        return s if scope != Z32 and s[0] else u
    return edge, owner, res, addr, reg, deny


def trust_satisfied(ev, cond, participants, pos, ts):
    """Exists a path from the gatekeeper to every participant that satisfies the policy at this position."""
    if cond is None or pos is None:
        return "unknown", "policy or position unknown"
    if not all(ev.complete(n) for n in ("trust", "ens", "registrar", "resolver")):
        return "unknown", "history incomplete"
    if ev.block_only:
        same = [l for l in ev.logs if l["address"] in ev.block_only and l["pos"][0] == pos[0]]
        if same:
            a = _trust(ev, cond, participants, (pos[0], -1, -1), ts)
            b = _trust(ev, cond, participants, (pos[0], INF, INF), ts)
            return (a, "") if a == b else ("unknown", "order within the block unknown")
    return _trust(ev, cond, participants, pos, ts), ""


def _trust(ev, cond, participants, pos, ts):
    c = cond["trustPolicy"]
    if not (1 <= c["maxPathLength"] <= 10 and c["minEdgeTrust"] >= 2 and participants):
        return "unknown"                                     # ERC-8107 rejects these parameters: there is no answer
    edge, owner, res, addr, reg, deny = trust_state(ev, pos, c["scope"])
    # The policy commits to the names a path may use. A node hash cannot be turned back into a name.
    label = {namehash(n): labelhash(n) for n in c["names"]}
    gate, anchors = namehash(c["gatekeeper"]), {namehash(n) for n in c.get("requiredAnchors", [])}

    def ok_edge(a, b):
        level, expiry, at = edge(a, b)
        if level < c["minEdgeTrust"] or (c["enforceExpiry"] and expiry and expiry <= ts):
            return False
        # Registration boundary: neither name registered again after this endorsement.
        return all(reg.get(label[n]) is not None and reg[label[n]] < at for n in (a, b))

    def reach(path, goal):
        if len(path) - 1 >= c["maxPathLength"]:
            return False
        for n in label:
            if n in path or not ok_edge(path[-1], n) or deny.get((gate, n, Z32)) or deny.get((gate, n, c["scope"])):
                continue
            if n == goal and (not anchors or anchors & set(path[1:])) or n != goal and reach(path + [n], goal):
                return True
        return False

    out = []
    for p in participants:
        reachable = [n for n in label if owner.get(n, Z32[:42]) != Z32[:42] and reach([gate], n)]
        if any(res.get(n) == ev.c["resolver"] and addr.get(n) == low(p) for n in reachable):
            out.append("true")
        else:                                                # a name whose resolver we hold no logs of may still point here
            out.append("unknown" if any(res.get(n, Z32[:42]) not in (Z32[:42], ev.c["resolver"]) for n in reachable) else "false")
    return k_and(out)


def evaluate_at(ev, claim, ident, binds, executed, pos, h, done):
    action, tx = claim["action"], ev.txs.get(h)
    ts = tx["blockTimestamp"] if tx else claim["window"][1] - 1       # the last instant inside the window
    # An execution names its intent itself.
    ih = done["topics"][1] if done else claim.get("intentHash") or (action["intentHash"] if action["token"] is None else None)
    got = intent_from_chain(ev, ih) if ih else None
    cond = conditions_for(ev, ih, claim["conditions"])
    out, registry = {"executed": executed, "identity": identity_at(ident, action["from"], pos)}, f"eip155:{ev.chain_id}:{ev.c['identity']}"
    out["signing"] = key_authority(ev, ident, binds, claim["attestation"]["publicKey"], pos, ts)[0]
    out["trust"], t_why = trust_satisfied(ev, cond, got[0]["participants"] if got else [], pos, ts)
    out["consent"], c_why = coordination_consent(ev, ih, tx, pos, ts, action, done)
    out["mandate"] = mandate_satisfied(cond, action, claim["attestation"]["agentId"], ts, registry, got[1][2] if got else b"") if pos else "unknown"
    # Neither the log nor the log-signing key authorises an execution: they are reported, not composed.
    out["authorised"] = k_and([out[k] for k in ("executed", "identity", "trust", "consent", "mandate")])
    return out, {"trust": t_why, "consent": c_why, "position": pos and [x if x != INF else "end" for x in pos], "tx": h}


def evaluate(ev, claim, ident, binds, attested):
    """All seven predicates at the action's position, or at the end of the window when nothing was observed. When several
    effects match and the claim names no transaction, or several coordinations could have caused one, a value is reported
    only if it is the same for every pairing."""
    found = executions(ev, claim["action"], claim["window"])
    if found:
        rows = [evaluate_at(ev, claim, ident, binds, "true", pos, h, c) for pos, h in found for c in coordinations_of(ev, ev.txs[h], claim["action"])]
    else:
        end = ev.last_before(claim["window"][1]) if ev.covers(*claim["window"]) else None
        spoof = claim["action"]["token"] is None and any(l["topics"][:2] == [T["executed"], claim["action"]["intentHash"]] for l in ev.logs)
        rows = [evaluate_at(ev, claim, ident, binds, "false" if end and not spoof else "unknown", end, None, None)]
    out = {k: v if all(r[0][k] == v for r in rows) else "unknown" for k, v in rows[0][0].items()}
    return out | {"attested": attested}, rows[0][1] | {"matches": len(found)}
