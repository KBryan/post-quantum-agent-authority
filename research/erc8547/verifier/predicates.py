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


def action_of(tx, action):
    """Does this transaction carry exactly the described effect?"""
    if tx["status"] != 1:
        return False
    if action["token"] is None:
        return any(l["topics"][0] == T["executed"] and l["topics"][1] == action["intentHash"] and int(words(l["data"])[0], 16) for l in tx["logs"])
    return any((t, f, to, n) == (low(action["token"]), low(action["from"]), low(action["to"]), action["amount"])
               for t, f, to, n, _ in transfers(tx))


def execution_observed(ev, action, window):
    """Position of the first matching effect in the window [ts0, ts1), or false over a complete final window."""
    for h, tx in ev.txs.items():
        if window[0] <= tx["blockTimestamp"] < window[1] and action_of(tx, action):
            return "true", (tx["block"], tx["transactionIndex"], -1), h
    end = ev.last_before(window[1])
    return ("false", end, None) if end else ("unknown", None, None)


def identity_at(ident, principal, pos):
    if not ident.ok or pos is None:
        return "unknown"
    return "true" if low(principal) in (ident.owner(pos), ident.agent_wallet(pos)) else "false"


def coordination_consent(ev, ih, tx, pos, ts):
    """Did every participant consent to this action, and did the coordinator execute it under that consent? The
    coordinator is one the verifier recognises: events of any other contract prove nothing."""
    if pos is None or not ev.complete("coordinator"):
        return "unknown", "history"
    if tx is not None:
        done = [l for l in tx["logs"] if l["topics"][0] == T["executed"]]
        if done and all(low(l["address"]) != ev.c["coordinator"] for l in done):
            return "unknown", "coordinator_not_recognised"
        done = [l for l in done if low(l["address"]) == ev.c["coordinator"] and (ih is None or l["topics"][1] == ih)]
        if done:
            ih = done[0]["topics"][1]
            got = intent_from_chain(ev, ih)
            if not got:
                return "unknown", "intent preimage unavailable"
            here = (pos[0], pos[1], done[0]["logIndex"])
            need = {low(p) for p in got[0]["participants"]}
            have = {word_addr(l["topics"][2]) for l in ev.of("coordinator", "accepted", ih, before=here)}
            ready = next(ev.of("coordinator", "ready", ih, before=here), None)
            if int(words(done[0]["data"])[0], 16) != 1 or need != have or not ready:
                return "false", "not executed under full acceptance"
            if ts > min(got[0]["expiry"], int(words(ready["data"])[1], 16)):
                return "false", "expired"
            return "true", ""
    if ih is None:
        return "false", "no coordination"
    if next(ev.of("coordinator", "proposed", ih, before=pos), None) is None:
        return "false", "unknown intent"
    if next(ev.of("coordinator", "cancelled", ih, before=pos), None):
        return "false", "cancelled"
    got = intent_from_chain(ev, ih)
    if got and ts > got[0]["expiry"]:
        return "false", "expired"
    if next(ev.of("coordinator", "ready", ih, before=pos), None) is None:
        return "false", "insufficient acceptance"
    return "false", "not executed by the coordinator"


def conditions_for(ev, ih, docs):
    """The mandate and trust policy the participants committed to: the document whose hash is the payload's
    conditionsHash. No signed field is added to any ERC for this."""
    got = intent_from_chain(ev, ih) if ih else None
    if not got:
        return None
    return next((d for d in docs if k256(rfc8785.dumps(d)) == got[1][3]), None)


def mandate_satisfied(cond, action, agent, ts):
    if cond is None:
        return "unknown"
    m = cond["mandate"]
    ok = (m["agentId"], low(m["principal"])) == (str(agent), low(action["from"])) and m["notBefore"] <= ts < m["notAfter"]
    if action["token"] is not None:
        ok = ok and low(m["token"]) == low(action["token"]) and action["amount"] <= int(m["maxAmount"]) and low(
            action["to"]) in [low(p) for p in m["payees"]]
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
    edge, owner, res, addr, reg, deny = trust_state(ev, pos, c["scope"])
    label = {namehash(n): labelhash(n) for n in c["names"]}
    gate = namehash(c["gatekeeper"])

    def ok_edge(a, b):
        level, expiry, at = edge(a, b)
        if level < c["minEdgeTrust"] or level < 2 or (expiry and expiry <= ts):
            return False
        # Registration boundary: neither name registered again after this endorsement.
        return all(reg.get(label[n]) is not None and reg[label[n]] < at for n in (a, b))

    def reach(path, goal):
        if len(path) - 1 >= c["maxPathLength"]:
            return False
        for n in label:
            if n in path or not ok_edge(path[-1], n) or deny.get((gate, n, Z32)) or deny.get((gate, n, c["scope"])):
                continue
            if n == goal or reach(path + [n], goal):
                return True
        return False

    for p in participants:
        nodes = [n for n in label if res.get(n) == ev.c["resolver"] and addr.get(n) == low(p) and owner.get(n, Z32[:42]) != Z32[:42]]
        if not any(n == gate or reach([gate], n) for n in nodes):
            return "false"
    return "true"


def evaluate(ev, claim, ident, binds, attested):
    """All seven predicates at the action's position, or at the end of the window when nothing was observed."""
    action = claim["action"]
    window = claim["window"]
    executed, pos, h = execution_observed(ev, action, window)
    tx = ev.txs.get(h)
    ts = tx["blockTimestamp"] if tx else window[1] - 1       # the last instant inside the window
    ih = claim.get("intentHash")
    if tx is not None and ih is None:                        # an execution names its intent itself
        ih = next((l["topics"][1] for l in tx["logs"] if l["topics"][0] == T["executed"] and low(l["address"]) == ev.c["coordinator"]), None)
    cond = conditions_for(ev, ih, claim["conditions"])
    got = intent_from_chain(ev, ih) if ih else None
    out = {"executed": executed, "identity": identity_at(ident, action["from"], pos)}
    out["signing"] = key_authority(ev, ident, binds, claim["attestation"]["publicKey"], pos, ts)[0]
    out["trust"], t_why = trust_satisfied(ev, cond, got[0]["participants"] if got else [], pos, ts)
    out["consent"], c_why = coordination_consent(ev, ih, tx, pos, ts)
    out["mandate"] = mandate_satisfied(cond, action, claim["attestation"]["agentId"], ts) if pos else "unknown"
    out["attested"] = attested
    # Neither the log nor the log-signing key authorises an execution: they are reported, not composed.
    out["authorised"] = k_and([out[k] for k in ("executed", "identity", "trust", "consent", "mandate")])
    return out, {"trust": t_why, "consent": c_why, "position": pos and [x if x != INF else "end" for x in pos], "tx": h}
