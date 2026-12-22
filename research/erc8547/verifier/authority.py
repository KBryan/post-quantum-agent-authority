"""The six ERC-8547 results, plus the ERC-8373 subset they need: genesis, rotation and succession bindings, no
terminal records and no revocations (none occur in the corpus; a statement that needs them is refused)."""
import json

from .core import (content_address, fold, hx, integrity, k256, key_for_day, leaf, leaf_v2, low, parse_entry, parse_time,
                   step4, transfers, unhex, user_ops, verify_sig, word_addr)
from .evidence import INF, b32

Z = "0x" + "0" * 40


class Identity:
    """Ownership and agentWallet history of one agent, from the Identity Registry's own events."""

    def __init__(self, ev, agent_id):
        self.ev, self.ok = ev, ev.complete("identity")
        self.moves = [(l["pos"], word_addr(l["topics"][1]), word_addr(l["topics"][2]))
                      for l in ev.of("identity", "nft", None, None, b32(agent_id))]
        self.ok = self.ok and bool(self.moves) and self.moves[0][1] == Z and all(
            a[2] == b[1] for a, b in zip(self.moves, self.moves[1:]))
        self.wallets = []
        key = "0x" + k256(b"agentWallet").hex()
        for l in ev.of("identity", "meta", b32(agent_id), key):
            n = int(l["data"][2 + 64:2 + 128], 16)          # offset of the second dynamic argument
            v = l["data"][2 + 2 * n:]
            size = int(v[:64], 16)
            self.wallets.append((l["pos"], low("0x" + v[64:64 + 40]) if size == 20 else None))

    def owner(self, pos):
        o = None
        for p, _, to in self.moves:
            if p < pos:
                o = to
        return o

    def agent_wallet(self, pos):
        """ERC-8004: a transfer clears agentWallet. Applied here whether or not the registry emitted an event for it."""
        w = None
        for p, a in self.wallets:
            if p < pos:
                w = None if any(p < q < pos and frm != Z for q, frm, _ in self.moves) else a
        return w

    def leaves(self, owner, after):
        """Position of the first transfer away from owner after a position."""
        return next((p for p, frm, _ in self.moves if p > after and frm == owner), (INF, INF, INF))

    def in_day(self, ts0, ts1):
        """Every owner or agentWallet at any block of [ts0, ts1), and whether a transfer lies in the day."""
        a = self.ev.last_before(ts0)
        if a is None:                                                  # the evidence does not reach back to the day's start
            return set(), True
        out = {self.owner(a), self.agent_wallet(a)}
        inside = lambda p: ts0 <= self.ev.ts[p[0]] < ts1
        out |= {to for p, _, to in self.moves if inside(p)} | {w for p, w in self.wallets if inside(p)}
        return out - {None}, any(inside(p) and frm != Z for p, frm, _ in self.moves)


class Chain(list):
    """Admitted bindings. From `withheld` (a time) on, the chain holds a digest the owner anchored whose statement was not
    supplied, or was supplied with a signature that fails (signatures are outside the digest, so a claimant can spoil one):
    it may be a rotation, so no later position can be decided. From `malformed` on, ERC-8373 calls the chain
    unverifiable; only a key whose owner has sold the identity is still decided, by ERC-8547's own rule."""
    withheld = malformed = INF


def bindings(ev, ident, docs):
    """Admitted bindings in anchor order: dicts with owner, key, anchor position, start time B and end position."""
    out = Chain()
    if not ev.complete("digest"):
        out.withheld = -INF
    anchored = {}
    for l in ev.of("digest", "anchored"):
        anchored.setdefault(l["topics"][2], (l["pos"], word_addr(l["topics"][1]), ev.txs[l["tx"]]))
    given = {hx(content_address(d["statement"])) for d in docs}
    gaps = [ev.ts[p[0]] for ca, (p, by, _) in anchored.items() if ca not in given and ident.owner(p) == by]
    out.withheld = min([out.withheld, *gaps])
    cands = []
    for d in docs:
        s, ca = d["statement"], content_address(d["statement"])
        if hx(ca) in anchored:
            cands.append((anchored[hx(ca)], s, ca, d))
    for (pos, by, tx), s, ca, d in sorted(cands, key=lambda c: c[0][0]):
        who, ts = low(s["secp256k1_pubkey"]), ev.ts[pos[0]]
        pk = bytes.fromhex(s["pq_pubkey"])
        if by != who or low(tx["from"]) != who:                        # anchored by the bound address itself
            continue
        if not verify_sig(s["algorithm"], pk, ca, unhex(d["possession"])):
            out.withheld = min(out.withheld, ts if ident.owner(pos) == who else INF)
            continue
        if ident.owner(pos) != who:                                    # ERC-8547: owner at the anchoring position
            continue
        prev = s.get("predecessor_content_address")
        if (out[-1]["ca"].hex() if out else None) != prev:             # linear chain
            continue
        if out and "succession_transfer" in s:
            st = s["succession_transfer"]
            sp = (st["blockNumber"], st["transactionIndex"], st["logIndex"])
            if not any(p == sp and to == who for p, _, to in ident.moves) or not out[-1]["pos"] < sp < pos:
                continue
        elif out and not verify_sig(out[-1]["alg"], bytes.fromhex(out[-1]["key"][2:]), ca, unhex(d["continuity"])):
            out.withheld = min(out.withheld, ts)
            continue
        start = max(ts, s.get("activated_at", ts))
        # ERC-8373 Resolution: B not before the anchor or the predecessor's B, anchors strictly later; else malformed.
        if s.get("activated_at", ts) < ts or out and (ts <= ev.ts[out[-1]["pos"][0]] or start < out[-1]["B"]):
            out.malformed = ts
            break
        out.append({"owner": who, "key": "0x" + s["pq_pubkey"], "alg": s["algorithm"], "pos": pos, "B": start, "ca": ca,
                    "end": ident.leaves(who, pos)})
    return out


def key_authority(ev, ident, binds, key, pos, ts):
    """(value, reason). Position decides ownership and the end of a binding; block timestamp decides activation."""
    if not ident.ok or pos is None:
        return "unknown", "history incomplete"
    if ts >= binds.withheld:
        return "unknown", "a digest the owner anchored was not supplied"
    if ts >= binds.malformed:
        mine = [b for b in binds if b["key"] == low(key)]
        return ("false", "the owner changed") if mine and all(b["end"] <= pos for b in mine) else ("unknown", "malformed chain")
    if not binds:
        return "unknown", "never bound"
    owner = ident.owner(pos)
    live = [b for b in binds if b["B"] <= ts]
    inside = [b for b in live if pos < b["end"]]
    # A binding made later in this block by an address that owns the identity only later in this block: the timestamp
    # rule covers this position, the owner-at-the-time rule does not.
    if any(b["owner"] != owner and b["pos"][0] == pos[0] for b in inside) and len({b["owner"] for b in inside}) > 1:
        return "unknown", "ambiguous: timestamp rule against owner-at-the-time rule"
    inside = [b for b in inside if b["owner"] == owner]
    if inside:
        return ("true", "") if inside[-1]["key"] == low(key) else ("false", "another key governs")
    if any(b["key"] == low(key) for b in binds):
        return "false", "the binding is not yet, or no longer, in force"
    return "unknown", "no binding governs, and this key was never bound"


def completeness(ev, owners_known, signed, chain_wallets, day_wallets, tokens, day, entries):
    """transfer-from over the day. `signed` is the signed wallet set, None for a version 1 message; then only wallets
    the registry shows during the day count as the agent's. Returns (value, report object)."""
    t0 = parse_time(day + "T00:00:00Z")[1]
    code = {low(a) for a, spans in ev.d["code"].items() if any(x < t0 + 86400 and y >= t0 for x, y in spans)}
    known = chain_wallets if signed is None else signed
    cited = {p["tx"] for p in (entry(e, ev.chain_id) for e in entries) if p} - {None}
    found = {}
    for h, t in ev.txs.items():
        if t["status"] != 1 or not t0 <= t["blockTimestamp"] < t0 + 86400:
            continue
        own = low(t["from"]) in day_wallets or any(user_ops(t, day_wallets))
        for tok, frm, _, _, _ in transfers(t):
            if frm in day_wallets and (own or tok in tokens):
                found.setdefault(h, set()).add(frm)
    missing = sorted(h for h, w in found.items() if h not in cited and w & known)
    disputed = sorted(h for h, w in found.items() if h not in cited and not w & known)
    whole = owners_known and ev.covers(t0, t0 + 86400) and day_wallets <= {low(a) for a in ev.d["code"]}
    evidence = "available" if whole and not (day_wallets & code) else "partial"
    unsigned = sorted(day_wallets - known)
    value = "false" if missing else "true" if evidence == "available" and not disputed else "unknown"
    return value, {"source": f"eip155:{ev.chain_id}/transfer-from", "tokens": sorted(tokens), "from": day + "T00:00:00Z",
                   "to": parse_day_after(day), "wallets": sorted(day_wallets), "removedWallets": None,
                   "rules": "non-zero Transfer from a listed wallet, in a transaction it executed or of a listed token",
                   "exclusions": [], "evidence": evidence, "missing": missing, "unsignedWallets": unsigned, "disputed": disputed}


def entry(e, chain):
    """The parsed entry, or None when it is malformed (step 4 then fails for it)."""
    try:
        return parse_entry(e, chain)
    except ValueError:
        return None


def own_registry(ev, att):
    return low(att["agentRegistry"]) == f"eip155:{ev.chain_id}:{ev.c['identity']}"


def current_authority(ident, binds, reg_key, key):
    """The registration file as read now. The draft has two rules for a sold agent whose file still lists the old key:
    "the current registration file" (true) and "from the transfer on, that key is false". We apply the second."""
    listed, mine = low(reg_key) == low(key), [b for b in binds if b["key"] == low(key)]
    head = (INF, INF, INF)
    if listed and mine and ident.owner(head) != mine[-1]["owner"]:
        return "false", "the owner changed; read by the file alone it would be true"
    if listed and mine and mine[-1]["end"] != head:
        return "unknown", "ambiguous: ended binding, same owner, still listed in the file"
    return ("true" if listed else "false"), ""


def parse_day_after(day):
    import datetime as dt
    return (dt.date.fromisoformat(day) + dt.timedelta(days=1)).isoformat() + "T00:00:00Z"


def six_results(ev, claim, tokens):
    """All ERC-8547 outputs for one attestation. `claim` carries the attestation, the registration file as read and the
    ERC-8373 statements; `tokens` is the validator's list."""
    att, reg = claim["attestation"], claim["registration"]["postQuantum"]
    agent, day = int(att["agentId"]), att["day"]
    why = {}
    ident = Identity(ev, agent)
    binds = bindings(ev, ident, claim["bindings"])
    res = {}
    res["integrity"], why["integrity"] = integrity(att)
    if not own_registry(ev, att):                                      # step 2: "for this agent"
        res = dict.fromkeys(("integrity", "completeness", "historicalAttribution", "actionTimeAuthority", "anchorTimeAuthority", "currentAuthority"), "unknown")
        return res | {"response": 0}, {"integrity": "names another registry: not evaluated"}, None, ident, binds, "unknown"
    t0 = parse_time(day + "T00:00:00Z")[1]
    owners, transferred = ident.in_day(t0, t0 + 86400)
    signed = set(att["wallets"]) if res["integrity"] == "true" and json.loads(att["message"])["v"] >= 2 else None
    wallets = owners | (signed or set()) | {low(w) for w in reg.get("wallets", [])}
    parsed = [entry(e, ev.chain_id) for e in att["entries"]]
    steps = [step4(e, day, ev.txs.get(p["tx"]) if p else None, wallets, tokens, ev.chain_id) for e, p in zip(att["entries"], parsed)]
    key_ok = low(key_for_day(reg, day)) == low(att["publicKey"])
    res["response"] = 100 if res["integrity"] == "true" and key_ok and all(s[0] != "fail" for s in steps) else 0
    why["response"] = [f"{a}: {b}" for a, b in steps] + ([] if key_ok else ["not the registration file's key for the day"])
    res["completeness"], comp = completeness(ev, ident.ok, signed, owners, wallets, tokens, day, att["entries"])

    cited = [ev.txs[p["tx"]] for p in parsed if p and p["cited"] and p["tx"] in ev.txs]
    if not cited:
        res["historicalAttribution"] = res["actionTimeAuthority"] = "unknown"
        why["actionTimeAuthority"] = "no cited action: the draft gives no position to evaluate"
    else:
        res["historicalAttribution"] = "unknown" if transferred or not ident.ok else "true"
        # An entry cites a transaction, not a log. If the answer changes inside the transaction, it is not decided.
        v = []
        for t in cited:
            a, b = (key_authority(ev, ident, binds, att["publicKey"], (t["block"], t["transactionIndex"], i), t["blockTimestamp"]) for i in (-1, INF))
            v.append(a if a[0] == b[0] else ("unknown", "changes inside the cited transaction"))
        vals = {x for x, _ in v}
        res["actionTimeAuthority"] = next(x for x in ("false", "unknown", "true") if x in vals)
        why["actionTimeAuthority"] = "; ".join(sorted({y for _, y in v if y}))

    if res["integrity"] != "true":                                     # unauthenticated entries and wallets decide nothing
        res["completeness"] = res["historicalAttribution"] = res["actionTimeAuthority"] = "unknown"
    att_ok, anchor = attested(ev, att)
    if anchor is None:
        res["anchorTimeAuthority"], why["anchorTimeAuthority"] = "unknown", "not anchored"
    else:
        res["anchorTimeAuthority"], why["anchorTimeAuthority"] = key_authority(
            ev, ident, binds, att["publicKey"], anchor, ev.ts[anchor[0]])
    res["currentAuthority"], why["currentAuthority"] = current_authority(ident, binds, reg["publicKey"], att["publicKey"])
    return res, why, comp, ident, binds, att_ok


def attested(ev, att):
    """AttestationVerified at the final head, and the anchoring position."""
    v, _ = integrity(att)
    if v != "true":
        return v, None
    day_n = parse_time(att["day"] + "T00:00:00Z")[1] // 86400
    log = next(ev.of("anchor", "day", b32(day_n)), None)
    if log is None:
        return "unknown", None
    root, a = "0x" + log["data"][2:66], att.get("anchor")
    if not a or low(a["contract"]) != ev.c["anchor"] or a["chainId"] != ev.chain_id:
        return "unknown", None
    lf = leaf_v2(att["message"], unhex(att["signature"])) if a["leafFormat"] == "pq-leaf-v2" else leaf(att["message"].encode())
    return ("true", log["pos"]) if hx(fold(lf, a["proof"])) == root == a["dayRoot"] else ("false", None)
