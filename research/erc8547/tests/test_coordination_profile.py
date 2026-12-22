"""The coordination profile (coordinations/) on the study's recorded executions of the ERC-8001 reference contract, through both checkers,
against the consent expected in vectors/expected.json. The profile's own vectors are synthetic; these logs come from a chain."""
import importlib.util, json, pathlib, subprocess, sys
import pytest
from run_verifier import load
from verifier.core import hx, k256
from verifier.evidence import Evidence
from verifier.predicates import INTENT_ABI, PAYLOAD_ABI, PROPOSE

ROOT = pathlib.Path(__file__).resolve().parents[1]
P = ROOT / "coordinations"
spec = importlib.util.spec_from_file_location("coordination_check", P / "check.py")
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)
VECTORS = json.loads((P / "coordination-vectors.json").read_text())
EXPECTED = {x["id"]: x["expected"] for x in json.loads((ROOT / "vectors/expected.json").read_text()) if x["expected"]}
FIXTURES = [f for f in EXPECTED if any(e.split("|")[1] == "erc8001" for e in load(f)["claim"]["attestation"]["entries"])]


def preimages(ev):
    """Every intent and payload found in a transaction's calldata, wrapped calls included."""
    from eth_abi import decode
    out = {}
    for t in ev.txs.values():
        data = bytes.fromhex(t["input"][2:])
        if (at := data.find(PROPOSE)) < 0:
            continue
        i, _, p = decode([INTENT_ABI, "bytes", PAYLOAD_ABI], data[at + 4:])
        text = lambda v: hx(v) if isinstance(v, bytes) else list(v) if isinstance(v, tuple) else v if isinstance(v, str) else str(v)
        intent = dict(zip(("payloadHash", "expiry", "nonce", "agentId", "coordinationType", "coordinationValue", "participants"), map(text, i)))
        payload = dict(zip(("version", "coordinationType", "coordinationData", "conditionsHash", "timestamp", "metadata"), map(text, p)))
        out[check.intent_hash(intent)] = {"intent": intent, "payload": payload}
    return out


def profile_input(fid):
    d = load(fid)
    ev, att = Evidence(d["evidence"]), d["claim"]["attestation"]
    pre = preimages(ev)
    formats = sorted({(p["payload"]["coordinationType"], p["payload"]["version"]) for p in pre.values()})
    gated = d["evidence"]["contracts"].get("gated")
    known = sorted({ev.c["coordinator"]} | ({gated.lower()} if gated else set()))
    source = {"chain": f"eip155:{ev.chain_id}", "finalizedBlock": ev.finalized, "coordinators": [
        {"address": a, "payloadHash": "abi", "formats": [{"coordinationType": t, "version": v, "reader": "payment.v1"} for t, v in formats]} for a in known]}
    txs = {h: {"block": t["block"], "transactionIndex": t["transactionIndex"], "blockTimestamp": t["blockTimestamp"], "status": t["status"],
               "logs": [{k: l[k] for k in ("logIndex", "topics", "data")} | {"address": l["address"].lower()} for l in t["logs"]]}
           for h, t in ev.txs.items()}
    entries = []
    for e in att["entries"]:
        f = e.split("|")
        if f[1] == "erc8001":                                    # the study's entry has no coordinator: take the contract that was called
            at, _, chain, token, ih, tx = f
            to = (ev.txs[tx]["to"] or "").lower()
            to = to if to in known + [ev.c["other"]] else ev.c["coordinator"]
            e = f"{at}|erc8001|{chain}|{token}|{to}|{ih}|{tx}" if fid[-1] != "c" else f"{at}|erc8001|{chain}|{tx}|{to}|{ih}|"
        entries.append(e)
    return {"day": att["day"], "entries": entries, "signedWallets": att["wallets"], "source": source, "evidence": {"transactions": txs, "preimages": pre}}


def in_node(inputs):
    code = ("import {evaluate} from %s; let t=''; for await (const c of process.stdin) t+=c;"
            "console.log(JSON.stringify(JSON.parse(t).map(c=>evaluate(c.day,c.entries,c.signedWallets,c.source,c.evidence))))") % json.dumps((P / "check.mjs").as_uri())
    return json.loads(subprocess.run(["node", "--input-type=module", "-e", code], input=json.dumps(inputs), capture_output=True, text=True, check=True).stdout)


in_python = lambda c: check.evaluate(c["day"], c["entries"], c["signedWallets"], c["source"], c["evidence"])


@pytest.mark.parametrize("cmd", [[sys.executable, "-B", "check.py"], ["node", "check.mjs"]], ids=["python", "node"])
def test_vectors(cmd):
    r = subprocess.run(cmd, cwd=P, capture_output=True, text=True)
    assert r.returncode == 0 and r.stdout.strip().endswith(f"{len(VECTORS['cases']) + 5}/{len(VECTORS['cases']) + 5} pass"), r.stdout[-600:]


def test_every_reason_has_a_vector():
    text = (P / "README.md").read_text()
    used = {r[k] for c in VECTORS["cases"] for r in c["expected"] for k in ("reason",) if k in r} | {
        r["payload"]["reason"] for c in VECTORS["cases"] for r in c["expected"] if "reason" in r.get("payload", {})}
    assert all(f"`{r}`" in text for r in used)
    import re
    source = (P / "check.py").read_text()
    named = set(re.findall(r'(?:unknown|refuted)\("(\w+)"\)|"reason": "(\w+)"', source))
    assert {a or b for a, b in named} == used


def test_recorded_executions():
    inputs = {f: profile_input(f) for f in FIXTURES}
    got = {f: in_python(c) for f, c in inputs.items()}
    assert in_node(list(inputs.values())) == list(got.values())  # the two implementations agree on real logs as well
    assert len(got) >= 40
    for f, rows in got.items():
        assert len(rows) == 1, f
        if f == "B10c":                                          # signed for the buyer's wallet only: the seller's coordination is not its own
            assert (rows[0]["outcome"], rows[0]["reason"]) == ("refuted", "not_a_party")
            continue
        # E03's expected consent is about the refused action. Its erc8001 entry records the authorised one, as in E03b.
        want = {"true": "confirmed", "unknown": "unknown"}[EXPECTED["E03b" if f == "E03" else f]["consent"]]
        assert rows[0]["outcome"] == want, (f, rows)
        if want == "confirmed":
            assert rows[0]["payload"]["effect"] == ("unread" if f == "D02c" else "observed"), (f, rows)


def test_intent_hash_is_the_contracts():
    """The hash in the reference contract's event, from the calldata: participants are padded to 32 bytes each."""
    ev = Evidence(load("A01")["evidence"])
    ih, pre = next(iter(preimages(ev).items()))
    assert any(ih in l["topics"] and l["address"] == ev.c["coordinator"] for l in ev.logs)
    unpadded = dict(pre["intent"])
    assert k256(b"".join(bytes.fromhex(p[2:]) for p in unpadded["participants"])) != k256(b"".join(check.address_word(p) for p in unpadded["participants"]))


# --- the public run: executions of VoxelVerseCoordination on Base Sepolia, read by read.mjs, repeated from the node's recorded answers

@pytest.fixture(scope="module")
def reader():
    return json.loads(subprocess.run(["node", ROOT / "tests/reader_scenarios.mjs"], capture_output=True, text=True, check=True).stdout)


def test_public_run(reader):
    run = json.loads((P / "runs/base-sepolia.json").read_text())
    att, got = run["attestation"], reader["recorded"]
    assert check.expected_message(att) == att["message"] and check.signature_ok(att)
    assert got["report"] == (P / "runs/base-sepolia.report.json").read_text().strip()
    # The other implementation, on the same evidence.
    assert check.evaluate(att["day"], att["entries"], att["wallets"], got["source"], got["evidence"]) == got["results"]
    assert [r["outcome"] for r in got["results"]] == ["confirmed"] * 5 + ["refuted", "confirmed"]
    assert got["results"][5]["reason"] == "not_executed"
    for r in got["results"][:5] + got["results"][6:]:
        assert r["role"] == "proposer" and r["conditionsHash"] == "0x" + "0" * 64
        assert r["payload"] == {"effect": "unread", "reason": "format_not_listed"}


def test_the_public_run_needs_both_rules(reader):
    """Without the proposal as acceptance nothing is confirmed, and in the reference form no payload is available."""
    att, got = json.loads((P / "runs/base-sepolia.json").read_text())["attestation"], reader["recorded"]
    judge = lambda source, evidence: check.evaluate(att["day"], att["entries"][:1], att["wallets"], source, evidence)[0]
    txs = {h: {**t, "logs": [l for l in t["logs"] if l["topics"][0] != check.PROPOSED]} for h, t in got["evidence"]["transactions"].items()}
    assert judge(got["source"], {**got["evidence"], "transactions": txs})["reason"] == "acceptance_not_found"
    source = {**got["source"], "coordinators": [{**c, "payloadHash": "abi"} for c in got["source"]["coordinators"]]}
    assert judge(source, got["evidence"])["payload"]["reason"] == "payload_not_available"


def test_reader_faults(reader):
    outcomes = lambda name: [r.get("reason", r["outcome"]) for r in reader[name]["results"]]
    usual = outcomes("recorded")
    assert outcomes("narrow") == outcomes("narrow2") == usual
    assert outcomes("missing") == ["transaction_not_found", *usual[1:]]
    assert outcomes("open") == ["not_final"] * 7
    assert outcomes("silent") == ["intent_not_available"] * 5 + ["not_executed", "intent_not_available"]
    assert reader["pruned"] == {"error": "pruned history unavailable"}          # no report rather than a wrong one
    assert len(reader["shared"]["intents"]) == 2
    c = reader["calldata"]
    assert c["found"] and c["wrapped"] and c["shifted"] is c["cut"] is c["none"] is None
