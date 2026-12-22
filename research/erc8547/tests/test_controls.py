"""Negative controls on altered evidence, for safeguards the 57 fixtures do not reach by themselves."""
import copy, hashlib, json, pathlib
import pytest, rfc8785
from dilithium_py.ml_dsa import ML_DSA_65
from run_verifier import load, run
from verifier import core
from verifier.authority import Identity, bindings, current_authority, key_authority
from verifier.evidence import Evidence, T, b32, pad
from verifier.predicates import _trust, coordination_consent, coordinations_of, intent_from_chain, mandate_satisfied

ROOT = pathlib.Path(__file__).resolve().parents[1]


def each_log(doc, kind):
    for b in doc["evidence"]["blocks"]:
        for t in b["transactions"]:
            for l in t["logs"]:
                if l["topics"][0] == T[kind]:
                    yield t, l


# --- bindings ---
def test_binding_controls():
    base = load("B03")
    assert run(base)[0]["signing"] == "true"
    for field, i in (("possession", 0), ("possession", 1), ("continuity", 1)):
        d = copy.deepcopy(base)
        s = d["claim"]["bindings"][i][field]
        d["claim"]["bindings"][i][field] = s[:-1] + ("0" if s[-1] != "0" else "1")
        assert run(d)[0]["signing"] != "true", field
    d = copy.deepcopy(base)                                       # anchored by somebody else's transaction
    for t, _ in each_log(d, "anchored"):
        t["from"] = "0x" + "99" * 20
    assert run(d)[0]["signing"] == "unknown"
    d = copy.deepcopy(base)                                       # an altered statement has another content address
    d["claim"]["bindings"][1]["statement"]["activated_at"] = 1
    assert run(d)[0]["signing"] != "true"


def test_wrong_succession_transfer_is_not_admitted():
    d = load("B09")
    assert run(d)[0]["signing"] == "true"
    ev = Evidence(d["evidence"])
    ident = Identity(ev, 0)
    docs = copy.deepcopy(d["claim"]["bindings"])
    assert len(bindings(ev, ident, docs)) == 2
    ident.moves = ident.moves[:2]                                 # as if the return to A had not happened
    assert len(bindings(ev, ident, docs)) == 1


# --- TMerlini's 17 pinned binding cases, through the real binding code on synthetic evidence ---
def merlini():
    p = ROOT / ".cache/independent-runs/runs/2026-12-07-erc8547-binding-authority-candidates/binding-authority-candidates.json"
    return json.loads(p.read_text())["cases"] if p.exists() else []


KEYS = {}
WHO = lambda n: "0x" + hashlib.sha256(n.encode()).hexdigest()[:40]


def synth(inp):
    """One block per event, at the case's own times; bindings are real ERC-8373 statements signed with real keys."""
    from collections import defaultdict
    at, docs = defaultdict(list), []
    ident_c, digest_c = "0x" + "01" * 20, "0x" + "02" * 20
    prev_owner = "0x" + "0" * 40
    owners = [(t, WHO(o)) for t, o in inp["owners"]]
    for t, o in owners:
        at[t].append((ident_c, [T["nft"], pad(prev_owner), pad(o), b32(1)], "0x", prev_owner))
        prev_owner = o
    prev = None
    for b in (inp.get("binding"), inp.get("new_owner_binding")):
        if not b:
            continue
        who = WHO(b.get("anchored_by") or [o for t, o in inp["owners"] if t <= b["anchor"]][-1])
        pk, sk = KEYS.setdefault(b["key"], ML_DSA_65.key_derive(hashlib.sha256(b["key"].encode()).digest()))
        s = {"schema": "x", "secp256k1_pubkey": who, "pq_pubkey": pk.hex(), "algorithm": "ML-DSA-65"}
        if b.get("activated_at") is not None:
            s["activated_at"] = b["activated_at"]
        if prev:
            s["predecessor_content_address"] = prev[0].hex()
            tr = [t for t, o in owners if o == who and prev[1] < t <= b["anchor"]]
            if tr:
                s["succession_transfer"] = {"chainId": 1, "blockNumber": tr[-1] + 1 + inp.get("shift", 0), "transactionIndex": 0, "logIndex": 0}
        ca = hashlib.sha256(rfc8785.dumps(s)).digest()
        cont = ML_DSA_65.sign(prev[2], ca, deterministic=True) if prev and "succession_transfer" not in s else b"\0"
        docs.append({"statement": s, "possession": "0x" + ML_DSA_65.sign(sk, ca, deterministic=True).hex(), "continuity": "0x" + cont.hex()})
        at[b["anchor"]].append((digest_c, [T["anchored"], pad(who), "0x" + ca.hex()], "0x", who))
        prev = (ca, b["anchor"], sk)
    blocks = [{"number": t + 1, "timestamp": t, "transactions": [
        {"transactionHash": b32(t * 100 + i), "transactionIndex": i, "from": frm, "to": a, "status": 1, "input": "0x",
         "logs": [{"address": a, "topics": tp, "data": dt, "logIndex": 0}]} for i, (a, tp, dt, frm) in enumerate(at.get(t, []))]} for t in range(max(at) + 1)]
    ev = Evidence({"chainId": 1, "finalized": 10**9, "contracts": {"identity": ident_c, "digest": digest_c}, "coverage": {"identity": 1, "digest": 1}, "deployed": {"identity": 1, "digest": 1},
                   "blocks": blocks, "code": {}})
    ident = Identity(ev, 1)
    return ev, ident, bindings(ev, ident, docs)


@pytest.mark.parametrize("c", merlini() or [None], ids=lambda c: c["id"] if c else "not-fetched")
def test_against_merlini_binding_cases(c):
    if c is None:
        pytest.skip("run fetch.py first")
    inp = c["input"]
    ev, ident, binds = synth(inp)
    ask = inp.get("key", "K")
    pk = "0x" + KEYS.setdefault(ask, ML_DSA_65.key_derive(hashlib.sha256(ask.encode()).digest()))[0].hex()
    n = 0
    for out, t in (("actionTimeAuthority", inp.get("action_time")), ("anchorTimeAuthority", inp.get("anchored_at"))):
        if out in c["expected"] and t is not None:
            assert key_authority(ev, ident, binds, pk, (t + 1, 50, 0), t)[0] == c["expected"][out], (out, c["derivation"])
            n += 1
    if "currentAuthority" in c["expected"]:
        got = current_authority(ident, binds, "0x" + KEYS.setdefault(inp["registration_key"], ML_DSA_65.key_derive(
            hashlib.sha256(inp["registration_key"].encode()).digest()))[0].hex(), pk)[0]
        if c["id"] == "transfer-pre-activation-after-transfer":
            assert (got, c["expected"]["currentAuthority"]) == ("false", "true")   # known disagreement: findings.md, F5
        else:
            assert got == c["expected"]["currentAuthority"]
        n += 1
    assert n


def test_sellers_activation_time_binds_the_buyer():
    """Finding F1. K is bound with activated_at = 2000, the identity is sold at 1500, the buyer binds N at 1600. Under
    ERC-8373 the buyer's B (1600) precedes its predecessor's (2000), so the chain is malformed from 1600 on."""
    inp = {"owners": [[0, "A"], [1500, "C"]], "binding": {"key": "K", "anchor": 1000, "anchored_by": "A"},
           "new_owner_binding": {"key": "N", "anchor": 1600, "anchored_by": "C"}}
    key = lambda k: "0x" + KEYS[k][0].hex()
    ev, ident, binds = synth(inp)
    assert key_authority(ev, ident, binds, key("N"), (1701, 0, 0), 1700)[0] == "true"
    for at in (1700, 2500):                                       # still unverifiable once the seller's time has passed
        inp["binding"]["activated_at"] = 2000
        inp["owners"] = [[0, "A"], [1500, "C"], [2600, "D"]]      # only to extend the chain past 2500
        ev, ident, binds = synth(inp)
        assert key_authority(ev, ident, binds, key("N"), (at + 1, 0, 0), at)[0] == "unknown"
        assert key_authority(ev, ident, binds, key("K"), (at + 1, 0, 0), at)[0] == "false"
    inp["new_owner_binding"]["activated_at"] = 2000               # the buyer's only way out: wait as long as the seller chose
    ev, ident, binds = synth(inp)
    assert key_authority(ev, ident, binds, key("N"), (1701, 0, 0), 1700)[0] == "false"
    assert key_authority(ev, ident, binds, key("N"), (2501, 0, 0), 2500)[0] == "true"


def test_malformed_rotation_leaves_no_key_in_force():
    """ERC-8373 Resolution: B not earlier than the predecessor's, anchors strictly later; otherwise unverifiable."""
    key = lambda k: "0x" + KEYS[k][0].hex()
    for first, second, old in (({"anchor": 1000}, {"anchor": 1600}, "false"), ({"anchor": 1000, "activated_at": 2000}, {"anchor": 1600}, "unknown"),
                               ({"anchor": 1600}, {"anchor": 1600}, "unknown")):
        inp = {"owners": [[0, "A"], [2600, "C"]], "binding": {"key": "K", "anchored_by": "A"} | first, "new_owner_binding": {"key": "N", "anchored_by": "A"} | second}
        ev, ident, binds = synth(inp)
        got = [key_authority(ev, ident, binds, key(k), (2501, 0, 0), 2500)[0] for k in "KN"]
        assert got == [old, "true" if old == "false" else "unknown"]


def test_succession_must_name_the_transfer_that_made_the_binder_owner():
    inp = {"owners": [[0, "A"], [1500, "C"]], "binding": {"key": "K", "anchor": 1000, "anchored_by": "A"},
           "new_owner_binding": {"key": "N", "anchor": 1600, "anchored_by": "C"}}
    assert len(synth(inp)[2]) == 2
    assert len(synth(inp | {"shift": 7})[2]) == 1


# --- consent ---
def test_consent_reasons():
    want = {"A02": "no coordination", "A03": "expired", "A04": "cancelled", "A05": "insufficient acceptance",
            "A07": "not executed by the coordinator", "A08": "not executed by the coordinator", "X02": "coordinator_not_recognised"}
    assert {f: run(load(f))[1]["consent"] for f in want} == want


def test_consent_needs_every_acceptance_and_a_successful_execution():
    d = load("A01")
    for t, l in each_log(d, "accepted"):
        l["topics"][0] = "0x" + "00" * 32
        break
    assert run(d)[0]["consent"] == "false"
    d = load("A01")
    for t, l in each_log(d, "executed"):
        l["data"] = "0x" + "0" * 64 + l["data"][66:]              # success = false in a transaction with status 1
    assert run(d)[0]["consent"] == "false"
    d = load("A01")
    for t, l in each_log(d, "proposed"):                          # calldata that does not hash to intentHash
        t["input"] = t["input"][:-2] + "01"
    got = run(d)[0]
    assert got["consent"] in ("true", "unknown")
    d = load("A01")
    for t, l in each_log(d, "proposed"):
        t["input"] = t["input"][:10] + t["input"][10:].replace("%064x" % 500, "%064x" % 501)
    assert run(d)[0]["consent"] == "unknown"


def test_consent_acceptance_expiry_is_read_from_ready():
    d = load("A01")
    for t, l in each_log(d, "ready"):
        l["data"] = l["data"][:66] + "%064x" % (d["claim"]["window"][0] + 11 * 3600)
    ev = Evidence(d["evidence"])
    tx = next(t for t in ev.txs.values() if any(l["topics"][0] == T["executed"] for l in t["logs"]))
    pos = (tx["block"], tx["transactionIndex"], -1)
    assert coordination_consent(ev, None, tx, pos, tx["blockTimestamp"], d["claim"]["action"], coordinations_of(ev, tx, d["claim"]["action"])[0]) == ("false", "expired")


# --- mandate ---
def test_mandate_limits():
    d = load("A01")
    cond, act = d["claim"]["conditions"][0], d["claim"]["action"]
    ts = d["claim"]["window"][0] + 1
    reg = cond["mandate"]["agentRegistry"]
    assert mandate_satisfied(cond, act, 0, ts, reg) == "true"
    assert mandate_satisfied(cond, dict(act, amount=1000), 0, ts, reg) == "true"
    assert mandate_satisfied(cond, act, 0, ts, reg.replace("31337", "1")) == "false"
    for a, agent, t in ((dict(act, amount=1001), 0, ts), (dict(act, to="0x" + "12" * 20), 0, ts), (dict(act, token="0x" + "12" * 20), 0, ts),
                        (act, 1, ts), (dict(act, **{"from": "0x" + "12" * 20}), 0, ts), (act, 0, cond["mandate"]["notAfter"]),
                        (act, 0, cond["mandate"]["notBefore"] - 1)):
        assert mandate_satisfied(cond, a, agent, t, reg) == "false"


# --- trust ---
def trust_case(doc, **policy):
    ev, c = Evidence(doc["evidence"]), copy.deepcopy(doc["claim"]["conditions"][0])
    c["trustPolicy"].update(policy)
    tx = next(t for t in ev.txs.values() if any(l["topics"][0] == T["executed"] for l in t["logs"]))
    ih = next(l["topics"][1] for l in tx["logs"] if l["topics"][0] == T["executed"])
    return _trust(ev, c, intent_from_chain(ev, ih)[0]["participants"], (tx["block"], tx["transactionIndex"], -1), tx["blockTimestamp"])


def test_trust_parameters():
    assert trust_case(load("A01")) == trust_case(load("C08")) == trust_case(load("A01"), maxPathLength=1) == "true"
    assert trust_case(load("A01"), minEdgeTrust=3) == "true" and trust_case(load("A01"), minEdgeTrust=4) == "false"
    d = load("C08")
    for t, l in list(each_log(d, "revoked")):                     # keep validator -> middle -> agent as the only path
        l["topics"][0] = "0x" + "00" * 32
    seen = [l for _, l in each_log(d, "trust")]
    seen[-1]["topics"][0] = "0x" + "00" * 32
    assert trust_case(d) == "true" and trust_case(d, maxPathLength=1) == "false"


def test_denial_by_an_intermediary_voids_its_edge():
    d = load("C08")
    for t, l in list(each_log(d, "revoked")):
        l["topics"][0] = "0x" + "00" * 32
    sets = list(each_log(d, "trust"))
    sets[-1][1]["topics"][0] = "0x" + "00" * 32                   # leave validator -> middle -> agent
    assert trust_case(d) == "true"
    t, l = sets[1]                                                # middle -> agent
    t["logs"].append({"address": l["address"], "topics": [T["denial"], *l["topics"][1:]], "data": "0x" + "%064x" % 1 + "0" * 64, "logIndex": 99})
    assert trust_case(d) == "false"


def test_trust_expiry_denial_and_address_record():
    d = load("A01")
    when = next(b["timestamp"] for b in d["evidence"]["blocks"] for t in b["transactions"] for l in t["logs"] if l["topics"][0] == T["executed"])
    for expiry, want in ((when, "false"), (when + 1, "true")):
        e = copy.deepcopy(d)
        for _, l in each_log(e, "trust"):
            l["data"] = l["data"][:66] + "%064x" % expiry + l["data"][130:]
        assert trust_case(e) == want
    e = copy.deepcopy(d)                                          # a denial recorded after the endorsement
    t, l = next(each_log(e, "trust"))
    t["logs"].append({"address": l["address"], "topics": [T["denial"], *l["topics"][1:]], "data": "0x" + "%064x" % 1 + "0" * 64, "logIndex": 99})
    assert trust_case(e) == "false"
    e = copy.deepcopy(d)
    for _, l in each_log(e, "addr"):
        l["data"] = pad("0x" + "77" * 20)
    assert trust_case(e) == "false"


# --- step 4 and completeness boundaries ---
def test_day_boundaries():
    rc = {"chainId": 1, "status": 1, "from": "0x" + "11" * 20, "to": "0x" + "22" * 20, "logs": [], "transactionHash": b32(1)}
    e = f"2026-12-08T09:00:00Z|x|{b32(1)}"
    t0 = 1796688000
    for ts, want in ((t0, "pass"), (t0 - 1, "fail"), (t0 + 86399, "pass"), (t0 + 86400, "fail")):
        assert core.step4(e, "2026-12-08", dict(rc, blockTimestamp=ts), {"0x" + "11" * 20}, set(), 1)[0] == want


def test_failed_execution_in_a_successful_transaction_passes_step4():
    """Step 4 reads the receipt status. An ERC-8001 CoordinationExecuted with success = false does not fail it."""
    d = load("A01")
    for t, l in each_log(d, "executed"):
        l["data"] = "0x" + "0" * 64 + l["data"][66:]
    got, _ = run(d)
    assert got["response"] == 100 and got["authorised"] == "false"


def test_an_entry_that_puts_the_coordinator_after_the_chain_names_it_as_the_token():
    good = core.parse_entry(f"2026-12-10T12:00:00Z|erc8001|eip155:1|0x{'33' * 20}|{b32(5)}|{b32(1)}", 1)
    trap = core.parse_entry(f"2026-12-10T12:00:00Z|erc8001|eip155:1|0x{'c0' * 20}|{b32(5)}|{b32(1)}", 1)
    blank = core.parse_entry(f"2026-12-10T12:00:00Z|erc8001|eip155:1||0x{'c0' * 20}|{b32(5)}|{b32(1)}", 1)
    assert (good["token"], trap["token"], blank["token"]) == ("0x" + "33" * 20, "0x" + "c0" * 20, None)
