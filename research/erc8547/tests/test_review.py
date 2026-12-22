"""Defects found by an independent review of the first version of the verifier, each kept as a regression test. The logs
and calldata are edited, not replayed on a chain; signatures are real."""
import copy
import pytest, rfc8785
from eth_abi import encode
from chain.world import Key
from run_verifier import load, run
from verifier import core, predicates as P
from verifier.authority import completeness
from verifier.core import hx, k256
from verifier.evidence import Evidence, T, b32, pad

K1, K2 = Key(1), Key(2)
Z = "0x" + "0" * 64


def ex(d):
    return next((b, t, l) for b in d["evidence"]["blocks"] for t in b["transactions"] for l in t["logs"] if l["topics"][0] == T["executed"])


def day_block(d):
    return next(b for b in d["evidence"]["blocks"] if b["timestamp"] >= d["claim"]["window"][0])


def moved(d, to, n, idx=90, frm=None):
    a = d["claim"]["action"]
    return {"address": a["token"], "topics": [T["nft"], pad(frm or a["from"]), pad(to)], "data": b32(n), "logIndex": idx}


def direct(d, h="ef", frm=None, n=500, idx=60):
    f = frm or d["claim"]["action"]["from"]
    return {"transactionHash": "0x" + h * 32, "transactionIndex": idx, "from": f, "to": d["claim"]["action"]["token"], "status": 1, "input": "0x",
            "logs": [moved(d, d["claim"]["action"]["to"], n, 95, f)]}


def resign(d, v=2, key=K1, **ch):
    a = d["claim"]["attestation"]
    a.update(ch)
    a["message"] = core.build_message(v, a["agentRegistry"], int(a["agentId"]), a["day"], len(a["entries"]), hx(core.entries_root(a["entries"])),
                                      core.wallet_set_hash(a["wallets"]) if v == 2 else None)
    a["signature"], a["publicKey"] = "0x" + key.sign(a["message"].encode()).hex(), key.hex


def reintent(d, parts=None, proposer=None, data=None, cond=None):
    """Rewrite the coordination as if these participants had agreed to this payload, with hashes that match."""
    _, _, l = ex(d)
    ih = l["topics"][1]
    intent, p = P.intent_from_chain(Evidence(d["evidence"]), ih)
    cond = cond or d["claim"]["conditions"][0]
    p = (p[0], p[1], p[2] if data is None else data, k256(rfc8785.dumps(cond)), p[4], p[5])
    intent = dict(intent, payloadHash=P.payload_hash(p))
    parts = parts or list(intent["participants"])
    intent |= {"participants": parts, "agentId": proposer or intent["agentId"]}
    new, seen = hx(P.intent_hash(intent)), 0
    call = P.PROPOSE + encode([P.INTENT_ABI, "bytes", P.PAYLOAD_ABI], [tuple(intent.values()), bytes(65), p])
    for b in d["evidence"]["blocks"]:
        for t in b["transactions"]:
            keep = []
            for l in t["logs"]:
                if len(l["topics"]) > 1 and l["topics"][1] == ih:
                    l["topics"][1] = new
                    if l["topics"][0] == T["proposed"]:
                        t["input"] = hx(call)
                    if l["topics"][0] == T["accepted"]:
                        if seen >= len(parts):
                            continue
                        l["topics"][2] = pad(parts[seen])
                        seen += 1
                keep.append(l)
            t["logs"] = keep
    d["claim"]["conditions"] = [cond]


def first(d, log):
    """Put a log at index 0 of the executing transaction."""
    _, t, _ = ex(d)
    for l in t["logs"]:
        l["logIndex"] += 1
    t["logs"].insert(0, dict(log, logIndex=0))


# --- 1: consent is for the payload's own effect, by its proposer ---
def test_01_consent_covers_only_the_payload():
    d = load("A01")
    ex(d)[1]["logs"].append(moved(d, d["claim"]["action"]["to"], 900))
    d["claim"]["action"]["amount"] = 900
    assert (run(d)[0]["consent"], run(d)[0]["authorised"]) == ("false", "false")
    d = load("A01")                                               # the same amount twice: the logs do not say which was consented
    ex(d)[1]["logs"].append(moved(d, d["claim"]["action"]["to"], 500))
    assert run(d)[0]["authorised"] == "unknown"


def test_01_consent_by_others_is_not_the_payers():
    d = load("A01")
    partner = next(x for x in P.intent_from_chain(Evidence(d["evidence"]), ex(d)[2]["topics"][1])[0]["participants"] if x != d["claim"]["action"]["from"])
    reintent(d, [partner], partner)
    assert (run(d)[0]["consent"], run(d)[0]["authorised"]) == ("false", "false")


def test_01_helper_keeps_a_valid_case_valid_and_unknown_payloads_unknown():
    d = load("A01")
    reintent(d)
    assert run(d)[0]["authorised"] == "true"
    reintent(d, data=b"another format")
    assert run(d)[0]["consent"] == "unknown"


# --- 2: a claim cannot hide the amount ---
def test_02_mandate_applies_to_an_action_named_by_its_intent():
    for fid, want in (("A06", "false"), ("A01", "true")):
        d = load(fid)
        d["claim"]["action"] = dict(d["claim"]["action"], token=None, intentHash=ex(d)[2]["topics"][1])
        assert (run(d)[0]["executed"], run(d)[0]["mandate"]) == ("true", want)


# --- 3: order inside the executing transaction ---
def test_03_changes_earlier_in_the_same_transaction_count():
    d = load("A01")
    t = next(l for b in d["evidence"]["blocks"] for t in b["transactions"] for l in t["logs"] if l["topics"][0] == T["trust"])
    first(d, {"address": t["address"], "topics": [T["revoked"], *t["topics"][1:3], Z], "data": Z})
    assert run(d)[0]["trust"] == "false"
    d = load("A01")
    first(d, {"address": d["evidence"]["contracts"]["identity"], "topics": [T["nft"], pad(d["claim"]["action"]["from"]), pad("0x" + "cc" * 20), b32(0)], "data": "0x"})
    got = run(d)[0]
    assert (got["identity"], got["signing"], got["authorised"], got["actionTimeAuthority"]) == ("false", "false", "false", "unknown")


# --- 4: the whole committed policy ---
@pytest.mark.parametrize("change,want", [({"requiredAnchors": ["middle"]}, "false"), ({"gatekeeper": "agent"}, "false"), ({"maxPathLength": 11}, "unknown"),
                                         ({"maxPathLength": 0}, "unknown"), ({"minEdgeTrust": 1}, "unknown"), ({}, "true")])
def test_04_policy_fields(change, want):
    d = load("A01")
    c = copy.deepcopy(d["claim"]["conditions"][0])
    c["trustPolicy"].update(change)
    reintent(d, cond=c)
    assert run(d)[0]["trust"] == want


def test_04_anchor_must_be_an_intermediary():
    d = load("C08")
    for t in (t for b in d["evidence"]["blocks"] for t in b["transactions"]):
        for l in t["logs"]:
            if l["topics"][0] == T["revoked"]:
                l["topics"][0] = Z
    agent = d["claim"]["action"]["from"]
    c = copy.deepcopy(d["claim"]["conditions"][0])
    for anchor, want in (("middle", "true"), ("agent", "false"), ("validator", "false")):
        c["trustPolicy"]["requiredAnchors"] = [anchor]
        e = copy.deepcopy(d)
        reintent(e, [agent], agent, cond=copy.deepcopy(c))
        assert run(e)[0]["trust"] == want


def test_04_expiry_only_when_enforced_and_mandate_registry():
    for enforce, want in ((True, "false"), (False, "true")):
        d = load("A01")
        c = copy.deepcopy(d["claim"]["conditions"][0])
        c["trustPolicy"]["enforceExpiry"] = enforce
        reintent(d, cond=c)
        for l in (l for b in d["evidence"]["blocks"] for t in b["transactions"] for l in t["logs"] if l["topics"][0] == T["trust"]):
            l["data"] = l["data"][:66] + "%064x" % 1 + l["data"][130:]
        assert run(d)[0]["trust"] == want
    d = load("A01")
    c = copy.deepcopy(d["claim"]["conditions"][0])
    c["mandate"]["agentRegistry"] = "eip155:1:0x" + "99" * 20
    reintent(d, cond=c)
    assert run(d)[0]["mandate"] == "false"


# --- 5 to 8: what is missing is not decided ---
def test_05_withheld_rotation():
    d = load("B03k")
    assert run(d)[0]["signing"] == "false"
    d["claim"]["bindings"] = d["claim"]["bindings"][:1]
    got = run(d)[0]
    assert (got["signing"], got["actionTimeAuthority"], got["anchorTimeAuthority"]) == ("unknown",) * 3
    d = load("A01")
    d["evidence"]["coverage"]["digest"] = 10**9
    assert run(d)[0]["signing"] == "unknown"


def test_06_missing_blocks_and_code():
    d = load("A01")
    d["evidence"]["blocks"].remove(ex(d)[0])
    assert (run(d)[0]["executed"], run(d)[0]["authorised"]) == ("unknown", "unknown")
    d = load("E02")
    b = next(b for b in d["evidence"]["blocks"] if b["timestamp"] >= d["claim"]["window"][0]
             and any(l["address"] == d["claim"]["action"]["token"] for t in b["transactions"] for l in t["logs"]))
    d["evidence"]["blocks"].remove(b)
    assert run(d)[0]["completeness"] == "unknown"
    for fid in ("D01", "A01"):
        d = load(fid)
        d["evidence"]["code"] = {}
        assert run(d)[0]["completeness"] == "unknown"
    d = load("A01")
    d["evidence"]["coverage"] = {}
    got = run(d)[0]
    assert {got[k] for k in ("identity", "signing", "trust", "consent", "authorised")} == {"unknown"}


def test_06_a_gap_anywhere_in_the_history_counts():
    d = load("C03")                                               # drop only the block with the revocation
    b = [b for b in d["evidence"]["blocks"] if any(l["topics"][0] == T["revoked"] for t in b["transactions"] for l in t["logs"])]
    d["evidence"]["blocks"].remove(b[0])
    assert (run(d)[0]["trust"], run(d)[0]["authorised"]) == ("unknown", "unknown")


def test_06_execution_event_of_another_contract():
    d = load("X02")
    d["claim"]["action"] = dict(d["claim"]["action"], token=None, intentHash=ex(d)[2]["topics"][1])
    assert (run(d)[0]["executed"], run(d)[0]["authorised"]) == ("unknown", "unknown")


def test_07_unknown_resolver():
    d = load("A01")
    for l in (l for b in d["evidence"]["blocks"] for t in b["transactions"] for l in t["logs"] if l["topics"][0] == T["resolver"]):
        l["data"] = pad("0x" + "5e" * 20)
    assert run(d)[0]["trust"] == "unknown"


def test_08_several_matching_actions():
    d = load("A01")
    h = ex(d)[1]["transactionHash"]
    day_block(d)["transactions"].append(direct(d))
    got, trace = run(d)
    assert (got["authorised"], trace["matches"]) == ("unknown", 2)
    for tx, want in ((h, "true"), ("0x" + "ef" * 32, "false")):
        d["claim"]["action"]["tx"] = tx
        assert run(d)[0]["authorised"] == want


# --- 9 to 14: ERC-8547 and ERC-8373 ---
@pytest.mark.parametrize("field,want", [("order:123", 0), ("order-123", 0), ("solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp", 100), ("cip34:1-764824073", 100)])
def test_09_only_a_foreign_chain_leaves_step4(field, want):
    d = load("A01")
    resign(d, entries=[f"2026-12-10T12:00:00Z|swap|{field}|0x{'de' * 32}"])
    assert run(d)[0]["response"] == want


def test_10_version_1_wallets():
    d = load("E02")
    resign(d, 1)
    d["claim"]["attestation"].pop("anchor")
    d["claim"]["attestation"]["wallets"] = ["0x" + "77" * 20]     # not covered by a version 1 signature
    assert (run(d)[0]["integrity"], run(d)[0]["completeness"]) == ("true", "false")
    d = load("A01")
    resign(d, 1)
    d["claim"]["attestation"].pop("wallets")
    w = "0x" + "77" * 20                                          # known from the registration file only
    d["claim"]["registration"]["postQuantum"]["wallets"] = [w]
    d["evidence"]["code"][w] = []
    assert run(d)[0]["completeness"] == "true"
    day_block(d)["transactions"].append(direct(d, "ee", w, 5))
    got, trace = run(d)
    c = trace["completeness"]
    assert (got["completeness"], c["missing"], c["disputed"], c["unsignedWallets"]) == ("unknown", [], ["0x" + "ee" * 32], [w])


def test_11_attestation_for_another_registry():
    d = load("A01")
    resign(d, agentRegistry="eip155:1:0x" + "99" * 20)
    got = run(d)[0]
    assert (got["integrity"], got["response"], got["actionTimeAuthority"], got["attested"]) == ("unknown", 0, "unknown", "unknown")


def test_12_activation_before_the_anchor():
    d = load("A01")
    s = d["claim"]["bindings"][0]
    old = hx(core.content_address(s["statement"]))
    s["statement"]["activated_at"] = 1
    ca = core.content_address(s["statement"])
    s["possession"] = "0x" + K1.sign(ca).hex()
    for l in (l for b in d["evidence"]["blocks"] for t in b["transactions"] for l in t["logs"]):
        if l["topics"][0] == T["anchored"] and l["topics"][2] == old:
            l["topics"][2] = hx(ca)
    assert (run(d)[0]["signing"], run(d)[0]["anchorTimeAuthority"]) == ("unknown", "unknown")


def test_13_unauthenticated_entries_hide_nothing():
    d = load("E02")
    h = next(t["transactionHash"] for b in d["evidence"]["blocks"] if b["timestamp"] >= d["claim"]["window"][0] for t in b["transactions"]
             for l in t["logs"] if l["address"] == d["claim"]["action"]["token"])
    d["claim"]["attestation"]["entries"].append("2026-12-10T12:05:00Z|transfer|eip155:31337||" + h)
    assert (run(d)[0]["integrity"], run(d)[0]["completeness"]) == ("false", "unknown")


def test_14_malformed_input_gets_a_verdict():
    d = load("A01")
    resign(d, entries=d["claim"]["attestation"]["entries"] + ["2026-12-10T13:00:00Z|x|0x1234"])
    assert run(d)[0]["response"] == 0
    for fid, want in (("A01", "true"), ("E02", "false")):
        d = load(fid)
        for b in d["evidence"]["blocks"]:
            for t in b["transactions"]:
                if any(l["address"] == d["claim"]["action"]["token"] for l in t["logs"]):
                    t["logs"].append({"address": "0x" + "ab" * 20, "topics": [], "data": "0x", "logIndex": 91})
        assert run(d)[0]["authorised"] == want


def test_15_reports_are_three_valued():
    for fid in ("B08", "B10c"):
        got = run(load(fid))[0]
        assert set(got.values()) - {0, 100} <= {"true", "false", "unknown"}


def test_16_new_owners_unbound_key():
    d = load("B07")
    d["claim"]["attestation"].pop("anchor")
    resign(d, key=K2)
    d["claim"]["registration"]["postQuantum"]["publicKey"] = K2.hex
    assert (run(d)[0]["integrity"], run(d)[0]["actionTimeAuthority"]) == ("true", "unknown")


def test_17_fake_coordinator_beside_the_real_one():
    d = load("A01")
    _, t, l = ex(d)
    t["logs"].insert(0, dict(copy.deepcopy(l), address="0x" + "fa" * 20))
    assert run(d)[0]["authorised"] == "true"


# --- Second pass, on the corrected verifier ---
@pytest.mark.parametrize("field", ["possession", "continuity"])
def test_a_spoiled_signature_does_not_hide_a_rotation(field):
    d = load("B03k")
    s = d["claim"]["bindings"][1][field]
    d["claim"]["bindings"][1][field] = s[:-1] + ("0" if s[-1] != "0" else "1")
    got = run(d)[0]
    assert (got["signing"], got["actionTimeAuthority"], got["anchorTimeAuthority"]) == ("unknown",) * 3


def test_b_history_missing_at_the_front():
    d = load("E02")
    at = next(b["number"] for b in d["evidence"]["blocks"] if b["timestamp"] >= d["claim"]["window"][0]
              and any(l["address"] == d["claim"]["action"]["token"] for t in b["transactions"] for l in t["logs"]))
    d["evidence"]["blocks"] = [b for b in d["evidence"]["blocks"] if b["number"] > at]
    assert (run(d)[0]["completeness"], run(d)[0]["executed"]) == ("unknown", "unknown")
    d["evidence"]["deployed"] = {k: at + 1 for k in d["evidence"]["deployed"]}   # even if the contracts were that young
    d["evidence"]["coverage"] = dict(d["evidence"]["deployed"])
    d["evidence"]["blocks"][0]["timestamp"] = d["claim"]["window"][1] - 10       # evidence that starts inside the day
    assert (run(d)[0]["completeness"], run(d)[0]["executed"]) == ("unknown", "unknown")
    ev, w = Evidence(d["evidence"]), {d["claim"]["action"]["from"]}
    assert completeness(ev, True, w, w, w, set(d["claim"]["tokens"]), "2026-12-10", [])[0] == "unknown"
    d = load("A01")
    last = max(b["number"] for b in d["evidence"]["blocks"] for t in b["transactions"] for l in t["logs"] if l["topics"][0] == T["trust"])
    d["evidence"]["blocks"] = [b for b in d["evidence"]["blocks"] if b["number"] > last]
    assert (run(d)[0]["trust"], run(d)[0]["authorised"]) == ("unknown", "unknown")


def second_intent(d, change=None, readable=True, data=None):
    """Add another executed coordination to the executing transaction, copied from the first with a changed mandate."""
    d["claim"]["conditions"] = [copy.deepcopy(d["claim"]["conditions"][0])]
    e = copy.deepcopy(d)
    c = copy.deepcopy(d["claim"]["conditions"][0])
    c["mandate"].update(change or {})
    old = ex(d)[2]["topics"][1]
    reintent(e, cond=c, data=data)
    new = ex(e)[2]["topics"][1]
    assert new != old
    for b, b2 in zip(d["evidence"]["blocks"], e["evidence"]["blocks"]):
        extra = []
        for t, t2 in zip(b["transactions"], b2["transactions"]):
            ls = [l for l in t2["logs"] if len(l["topics"]) > 1 and l["topics"][1] == new]
            if ls and ls[0]["topics"][0] == T["executed"]:
                pay = [l for l in t2["logs"] if l["address"] == d["claim"]["action"]["token"]] if data is None else []
                t["logs"] += [dict(l, logIndex=l["logIndex"] + 50) for l in pay + ls]
            elif ls:
                extra.append(dict(t2, transactionHash="0x" + k256(t2["transactionHash"].encode()).hex(), transactionIndex=t2["transactionIndex"] + 20,
                                  logs=ls, input=t2["input"] if readable else "0x"))
        b["transactions"] += extra
    d["claim"]["conditions"].append(c)
    return new


def test_c_batched_identical_payments():
    d = load("A01")
    second_intent(d, {"maxAmount": "900"})                        # both mandates allow it
    assert run(d)[0]["authorised"] == "true"
    d = load("A01")
    second_intent(d, {"maxAmount": "100"})
    assert (run(d)[0]["consent"], run(d)[0]["mandate"], run(d)[0]["authorised"]) == ("true", "unknown", "unknown")


def test_d_an_unreadable_coordination_is_unknown():
    d = load("A01")
    second_intent(d, readable=False, data=encode(["address"] * 2 + ["uint256"], ["0x" + "11" * 20, "0x" + "12" * 20, 7]))
    assert run(d)[0]["authorised"] == "true"                      # the readable one still covers the payment
    d["claim"]["action"]["amount"] = 7
    ex(d)[1]["logs"].append(moved(d, d["claim"]["action"]["to"], 7))
    assert run(d)[0]["consent"] == "unknown"


def test_e_malformed_events_and_conditions():
    d = load("A01")
    for b in d["evidence"]["blocks"]:
        for t in b["transactions"]:
            for a in ("0x" + "ab" * 20, d["evidence"]["contracts"]["coordinator"].lower()):
                t["logs"] += [{"address": a, "topics": [T[k]], "data": "0x", "logIndex": 200} for k in ("executed", "proposed", "accepted", "ready", "cancelled")]
    assert run(d)[0]["authorised"] == "true"
    base = load("A01")["claim"]["conditions"][0]
    for part, key, value in (("trustPolicy", "enforceExpiry", None), ("trustPolicy", "names", ["agent", "partner"]), ("trustPolicy", "scope", "0x00"),
                             ("mandate", "maxAmount", "lots"), ("mandate", "payees", None), ("mandate", "token", 7), ("mandate", "notAfter", "x")):
        d, c = load("A01"), copy.deepcopy(base)
        c[part].pop(key) if value is None else c[part].update({key: value})
        reintent(d, cond=c)
        got = run(d)[0]
        assert (got["mandate"], got["trust"], got["consent"]) == ("unknown", "unknown", "true"), key


def test_f_unknown_owners_leave_completeness_open():
    d = load("A01")
    d["evidence"]["coverage"].pop("identity")
    assert run(d)[0]["completeness"] == "unknown"
