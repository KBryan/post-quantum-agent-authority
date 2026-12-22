"""The six ERC-8547 results, plus the ERC-8373 subset they need: genesis, rotation and succession bindings, no
terminal records and no revocations (none occur in the corpus; a statement that needs them is refused)."""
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
        w = None
        for p, a in self.wallets:
            if p < pos:
                w = a
        return w

    def leaves(self, owner, after):
        """Position of the first transfer away from owner after a position."""
        return next((p for p, frm, _ in self.moves if p > after and frm == owner), (INF, INF, INF))

    def in_day(self, ts0, ts1):
        """Every owner or agentWallet at any block of [ts0, ts1), and whether a transfer lies in the day."""
        a, b = self.ev.last_before(ts0), None
        out = {self.owner(a), self.agent_wallet(a)}
        inside = lambda p: ts0 <= self.ev.ts[p[0]] < ts1
        out |= {to for p, _, to in self.moves if inside(p)} | {w for p, w in self.wallets if inside(p)}
        return out - {None}, any(inside(p) and frm != Z for p, frm, _ in self.moves)


def bindings(ev, ident, docs):
    """Admitted bindings in anchor order: dicts with owner, key, anchor position, start time B and end position."""
    out = []
    anchored = {}
    for l in ev.of("digest", "anchored"):
        anchored.setdefault(l["topics"][2], (l["pos"], word_addr(l["topics"][1]), ev.txs[l["tx"]]))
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
            continue
        start = max(ts, s.get("activated_at", ts))
        out.append({"owner": who, "key": "0x" + s["pq_pubkey"], "alg": s["algorithm"], "pos": pos, "B": start, "ca": ca,
                    "end": ident.leaves(who, pos)})
    return out


def key_authority(ev, ident, binds, key, pos, ts):
    """(value, reason). Position decides ownership and the end of a binding; block timestamp decides activation."""
    if not ident.ok or pos is None:
        return "unknown", "history incomplete"
    if not binds:
        return "unknown", "never bound"
    owner = ident.owner(pos)
    live = [b for b in binds if b["B"] <= ts]
    inside = [b for b in live if pos < b["end"]]
    # A binding made later in this block by an address that owns the identity only later in this block: the timestamp
    # rule covers this position, the owner-at-the-time rule does not.
    if any(b["owner"] != owner and b["pos"][0] == pos[0] for b in inside) and len({b["owner"] for b in inside}) > 1:
        return "ambiguous", "timestamp rule against owner-at-the-time rule"
    inside = [b for b in inside if b["owner"] == owner]
    if inside:
        return ("true", "") if inside[-1]["key"] == low(key) else ("false", "another key governs")
    if live or any(b["key"] == low(key) for b in binds):
        return "false", "the binding is not yet, or no longer, in force"
    return "unknown", "no binding governs"


def completeness(ev, att_wallets, day_wallets, tokens, day, entries):
    """transfer-from over the day. Returns (value, report object)."""
    t0 = parse_time(day + "T00:00:00Z")[1]
    code = {low(a) for a, spans in ev.d["code"].items() if any(x < t0 + 86400 and y >= t0 for x, y in spans)}
    signed = set(att_wallets)
    known = signed if signed else day_wallets
    cited = {parse_entry(e, ev.chain_id)["tx"] for e in entries} - {None}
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
    whole = ev.blocks[-1]["timestamp"] >= t0 + 86400
    evidence = "available" if whole and not (day_wallets & code) else "partial"
    unsigned = sorted(day_wallets - known)
    value = "false" if missing else "true" if evidence == "available" and not disputed else "unknown"
    return value, {"source": f"eip155:{ev.chain_id}/transfer-from", "tokens": sorted(tokens), "from": day + "T00:00:00Z",
                   "to": parse_day_after(day), "wallets": sorted(day_wallets), "removedWallets": None,
                   "rules": "non-zero Transfer from a listed wallet, in a transaction it executed or of a listed token",
                   "exclusions": [], "evidence": evidence, "missing": missing, "unsignedWallets": unsigned, "disputed": disputed}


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
    t0 = parse_time(day + "T00:00:00Z")[1]
    owners, transferred = ident.in_day(t0, t0 + 86400)
    wallets = owners | set(att.get("wallets", [])) | {low(w) for w in reg.get("wallets", [])}
    parsed = [parse_entry(e, ev.chain_id) for e in att["entries"]]
    steps = [step4(e, day, ev.txs.get(p["tx"]), wallets, tokens, ev.chain_id) for e, p in zip(att["entries"], parsed)]
    key_ok = low(key_for_day(reg, day)) == low(att["publicKey"])
    res["response"] = 100 if res["integrity"] == "true" and key_ok and all(s[0] != "fail" for s in steps) else 0
    why["response"] = [f"{a}: {b}" for a, b in steps] + ([] if key_ok else ["not the registration file's key for the day"])
    res["completeness"], comp = completeness(ev, att.get("wallets", []), wallets, tokens, day, att["entries"])

    cited = [ev.txs[p["tx"]] for p in parsed if p["cited"] and p["tx"] in ev.txs]
    pos = lambda t: (t["block"], t["transactionIndex"], -1)
    if not cited:
        res["historicalAttribution"] = res["actionTimeAuthority"] = "unknown"
        why["actionTimeAuthority"] = "no cited action: the draft gives no position to evaluate"
    else:
        res["historicalAttribution"] = "unknown" if transferred or not ident.ok else "true"
        v = [key_authority(ev, ident, binds, att["publicKey"], pos(t), t["blockTimestamp"]) for t in cited]
        vals = {x for x, _ in v}
        res["actionTimeAuthority"] = next(x for x in ("false", "ambiguous", "unknown", "true") if x in vals)
        why["actionTimeAuthority"] = "; ".join(sorted({y for _, y in v if y}))

    att_ok, anchor = attested(ev, att)
    if anchor is None:
        res["anchorTimeAuthority"], why["anchorTimeAuthority"] = "unknown", "not anchored"
    else:
        res["anchorTimeAuthority"], why["anchorTimeAuthority"] = key_authority(
            ev, ident, binds, att["publicKey"], anchor, ev.ts[anchor[0]])
    # Current authority: the registration file as read now; a sale ends the previous owner's key by itself.
    head = (INF, INF, INF)
    listed = low(reg["publicKey"]) == low(att["publicKey"])
    mine = [b for b in binds if b["key"] == low(att["publicKey"])]
    if listed and mine and ident.owner(head) != mine[-1]["owner"]:
        res["currentAuthority"], why["currentAuthority"] = "false", "the owner changed"
    elif listed and mine and mine[-1]["end"] != (INF, INF, INF):
        res["currentAuthority"], why["currentAuthority"] = "ambiguous", "ended binding, same owner, still listed in the file"
    else:
        res["currentAuthority"] = "true" if listed else "false"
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
