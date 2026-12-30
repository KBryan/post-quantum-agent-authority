#!/usr/bin/env python3
"""Write coordinations/coordination-vectors.json. Encodings come from eth_abi and pycryptodome, the expected outcomes are written by
hand below: neither checker is used here."""
import copy, json, pathlib
import rfc8785
from dilithium_py.ml_dsa import ML_DSA_65
from eth_abi import encode
from verifier import core
from verifier.core import hx, k256, topic, unhex

HERE = pathlib.Path(__file__).resolve().parent
T = json.loads((HERE / "upstream/test-vectors.json").read_text())
DAY, NOON = "2026-12-20", 1797768000                             # 2026-12-20T12:00:00Z
CHAIN = "eip155:8453"
A = lambda b: "0x" + b * 20
AGENT, PARTNER, OTHER, PAYEE, RELAYER = A("a1"), A("b2"), A("c3"), A("be"), A("d4")
COORD, COORD2, FAKE, TOKEN = A("80"), A("81"), A("99"), A("70")
TX = lambda n: "0x" + f"{n:064x}"
W = lambda a: "0x" + "0" * 24 + a[2:]
TYPE, VERSION = hx(k256(b"example.payment")), hx(k256(b"example.payload.v1"))
CONDITIONS = hx(k256(b"example conditions"))
EXECUTED = topic("CoordinationExecuted(bytes32,address,bool,uint256,bytes)")
PROPOSED = topic("CoordinationProposed(bytes32,address,bytes32,uint256,uint256)")
PAYLOAD = k256(b"CoordinationPayload(bytes32 version,bytes32 coordinationType,bytes coordinationData,bytes32 conditionsHash,"
               b"uint256 timestamp,bytes metadata)")
ACCEPTED = topic("CoordinationAccepted(bytes32,address,bytes32,uint256,uint256)")
INTENT = k256(b"AgentIntent(bytes32 payloadHash,uint64 expiry,uint64 nonce,address agentId,bytes32 coordinationType,"
              b"uint256 coordinationValue,address[] participants)")


def coordination(nonce=1, proposer=AGENT, others=(PARTNER,), data=None, expiry=NOON + 3600, ctype=TYPE, form="abi", meta=b""):
    data = encode(["address", "address", "uint256"], [TOKEN, PAYEE, 500]) if data is None else data
    p = {"version": VERSION, "coordinationType": ctype, "coordinationData": hx(data), "conditionsHash": CONDITIONS,
         "timestamp": str(NOON - 7200), "metadata": hx(meta)}
    dyn, d, m = ("bytes", data, meta) if form == "abi" else ("bytes32", k256(data), k256(meta))
    types, values = ["bytes32", "bytes32", dyn, "bytes32", "uint256", dyn], [unhex(VERSION), unhex(ctype), d, unhex(CONDITIONS), NOON - 7200, m]
    ph = k256(encode(["bytes32", *types], [PAYLOAD, *values]) if form == "eip712" else encode(types, values))
    parts = sorted([proposer, *others])
    i = {"payloadHash": hx(ph), "expiry": str(expiry), "nonce": str(nonce), "agentId": proposer, "coordinationType": ctype,
         "coordinationValue": "0", "participants": parts}
    h = k256(encode(["bytes32", "bytes32", "uint64", "uint64", "address", "bytes32", "uint256", "bytes32"],
                    [INTENT, ph, expiry, nonce, proposer, unhex(ctype), 0, k256(encode(["address"] * len(parts), parts))]))
    return hx(h), {"intent": i, "payload": p}


def log(n, address, topics, data="0x"):
    return {"logIndex": n, "address": address, "topics": topics, "data": data}


def executed(n, ih, coord=COORD, ok=True, executor=RELAYER):
    return log(n, coord, [EXECUTED, ih, W(executor)], hx(encode(["bool", "uint256", "bytes"], [ok, 50000, b""])))


def transfer(n, amount=500, frm=AGENT, to=PAYEE, token=TOKEN):
    return log(n, token, [core.T_TRANSFER, W(frm), W(to)], hx(amount.to_bytes(32, "big")))


def accepted(n, ih, who, k, coord=COORD, total=2):
    return log(n, coord, [ACCEPTED, ih, W(who)], hx(encode(["bytes32", "uint256", "uint256"], [k256(who.encode()), k, total])))


def proposed(n, ih, who=AGENT, coord=COORD, total=2):
    return log(n, coord, [PROPOSED, ih, W(who)], hx(encode(["bytes32", "uint256", "uint256"], [unhex(TYPE), total, 0])))


def tx(n, block, ts, logs, index=0, status=1):
    return TX(n), {"block": block, "transactionIndex": index, "blockTimestamp": ts, "status": status, "logs": logs}


ih, doc = coordination()
SOURCE = {"chain": CHAIN, "finalizedBlock": 200, "coordinators": [
    {"address": COORD, "payloadHash": "abi", "formats": [{"coordinationType": TYPE, "reader": "payment.v1", "version": VERSION}]}]}
time = "2026-12-20T12:00:00Z"
uncited = lambda h=ih, n=9, c=COORD, t=time, chain=CHAIN: f"{t}|erc8001|{chain}|{TX(n)}|{c}|{h}|"
cited = lambda h=ih, n=9, c=COORD, token="": f"{time}|erc8001|{CHAIN}|{token}|{c}|{h}|{TX(n)}"


def evidence(h=ih, d=doc, logs=None, ts=NOON, status=1, accepts=(AGENT, PARTNER), coord=COORD):
    return {"transactions": dict([tx(7 + k, 100 + k, NOON - 3600 + 60 * k, [accepted(0, h, who, k + 1, coord)]) for k, who in enumerate(accepts)]
                                 + [tx(9, 150, ts, [transfer(0), executed(1, h, coord)] if logs is None else logs, status=status)]),
            "preimages": {h: d}}


OK = {"entry": 0, "outcome": "confirmed", "role": "proposer", "participants": [AGENT, PARTNER], "conditionsHash": CONDITIONS,
      "payload": {"reader": "payment.v1", "effect": "observed"}}
cases = []


def case(id, title, expected, entries=None, ev=None, wallets=(AGENT,), source=None, **kw):
    exp = [expected] if isinstance(expected, dict) else expected
    cases.append({"id": id, "title": title, "day": DAY, "signedWallets": None if wallets is None else list(wallets),
                  "entries": entries or [uncited()], "source": source or SOURCE, "evidence": ev or evidence(), "expected": exp, **kw})


unknown = lambda r, n=0: {"entry": n, "outcome": "unknown", "reason": r}
refuted = lambda r, n=0: {"entry": n, "outcome": "refuted", "reason": r}
ok = lambda **kw: {k: v for k, v in {**OK, **kw}.items() if v is not None}
unread = lambda r: {"effect": "unread", "reason": r}
src = lambda **kw: {**copy.deepcopy(SOURCE), **kw}

case("A", "relayed execution of an intent the agent proposed, hash in the earlier field", OK, signed=True)
case("B", "the same execution cited in the last field, naming the token", OK, [cited(token=TOKEN)])
case("C", "the same execution cited in the last field, naming no token", OK, [cited()])
h2, d2 = coordination(proposer=PARTNER, others=(AGENT,))
case("D", "the agent only accepted: another participant proposed and paid", ok(role="participant"),
     [uncited(h2)], evidence(h2, d2, [transfer(0, frm=PARTNER), executed(1, h2)]))

case("E", "coordinator not on the validator's list", unknown("coordinator_not_recognised"), [uncited(c=FAKE)], evidence(coord=FAKE))
case("F", "a contract that is not the named coordinator emits the execution event", refuted("not_executed"),
     ev=evidence(logs=[transfer(0), executed(1, ih, FAKE)]))
case("G", "the transaction executes another intent", refuted("not_executed"), ev=evidence(logs=[transfer(0), executed(1, h2)]))
case("H", "two recognised coordinators: the event is the other one's", refuted("not_executed"), ev=evidence(logs=[executed(0, ih, COORD2)]),
     source=src(coordinators=SOURCE["coordinators"] + [{"address": COORD2, "payloadHash": "abi", "formats": []}]))
case("I", "execution reported success false", refuted("execution_failed"), ev=evidence(logs=[executed(0, ih, ok=False)]))
case("J", "transaction reverted", refuted("reverted"), ev=evidence(logs=[], status=0))
case("K", "transaction of the next day", refuted("block_outside_day"), ev=evidence(ts=NOON + 43200))
case("L", "none of the signed wallets is a participant", refuted("not_a_party"), wallets=(OTHER,))
hx1, dx1 = coordination(expiry=NOON)
case("M", "executed at the intent's expiry, which ERC-8001 forbids", refuted("expired"), [uncited(hx1)], evidence(hx1, dx1))

case("N", "message version 1: no signed wallet set", unknown("no_signed_wallet_set"), wallets=None)
case("O", "entry on a chain the verifier did not read", unknown("chain_not_read"), [uncited(chain="eip155:1")])
case("P", "transaction not found", unknown("transaction_not_found"), [uncited(n=77)])
case("Q", "transaction not final yet", unknown("not_final"), source=src(finalizedBlock=149))
ev = evidence(); ev["preimages"] = {}
case("R", "intent not available", unknown("intent_not_available"), ev=ev)
ev = evidence(); ev["preimages"][ih] = copy.deepcopy(doc); ev["preimages"][ih]["intent"]["participants"] = [AGENT]
case("S", "an intent that does not hash to the entry's intentHash is no evidence", unknown("intent_not_available"), ev=ev)
case("T", "one participant's acceptance was not found", unknown("acceptance_not_found"), ev=evidence(accepts=(AGENT,)))
ev = evidence(accepts=(AGENT,)); ev["transactions"].update([tx(12, 150, NOON, [accepted(5, ih, PARTNER, 2)], index=1)])
case("U", "an acceptance later in the block than the execution does not count", unknown("acceptance_not_found"), ev=ev)
ev = evidence(accepts=(AGENT,)); ev["transactions"][TX(12)] = tx(12, 101, NOON - 3000, [accepted(0, ih, PARTNER, 2, FAKE)])[1]
case("V", "an acceptance emitted by another contract does not count", unknown("acceptance_not_found"), ev=ev)

ev = evidence(); ev["preimages"][ih] = {"intent": doc["intent"]}
case("W", "payload not available", ok(conditionsHash=None, payload=unread("payload_not_available")), ev=ev)
ev = evidence(); ev["preimages"][ih] = copy.deepcopy(doc); ev["preimages"][ih]["payload"]["conditionsHash"] = TX(1)
case("X", "a payload that does not hash to payloadHash is not read", ok(conditionsHash=None, payload=unread("payload_not_available")), ev=ev)
case("Y", "no reader listed for this coordinator, type and version", ok(payload=unread("format_not_listed")),
     source=src(coordinators=[{"address": COORD, "payloadHash": "abi", "formats": []}]))
h3, d3 = coordination(data=b"\x01" * 95)
case("Z", "payload data that is not a payment", ok(payload={"reader": "payment.v1", **unread("undecodable")}), [uncited(h3)], evidence(h3, d3))
eff = lambda e: ok(payload={"reader": "payment.v1", "effect": e})
case("AA", "executed, but the payment is not in the transaction", eff("not_observed"), ev=evidence(logs=[transfer(0, 499), executed(1, ih)]))
case("AB", "the payment's Transfer comes from another token", eff("not_observed"), ev=evidence(logs=[transfer(0, token=FAKE), executed(1, ih)]))
case("AC", "two identical transfers, one consented", eff("ambiguous"), ev=evidence(logs=[transfer(0), transfer(1), executed(2, ih)]))
h4, d4 = coordination(nonce=2)
ev = evidence(logs=[transfer(0), executed(1, ih), transfer(2), executed(3, h4)]); ev["preimages"][h4] = d4
for n, who in ((13, AGENT), (14, PARTNER)):
    ev["transactions"].update([tx(n, 103 + n, NOON - 1800, [accepted(0, h4, who, n - 12)])])
case("AD", "two consented payments of the same terms in one transaction", [OK, {**OK, "entry": 1}], [uncited(), uncited(h4)], ev)
ev = copy.deepcopy(ev); del ev["preimages"][h4]
case("AE", "another execution in the transaction cannot be read", eff("ambiguous"), ev=ev)
case("AF", "two entries for one execution", [OK, {**OK, "entry": 1, "sameAs": 0}], [uncited(), cited(token=TOKEN)])

bad = lambda n: {"entry": n, "outcome": "malformed"}
case("AG", "malformed entries; other kinds are skipped", [bad(0), bad(1), bad(2), bad(3), bad(4), bad(6)], [
    f"{time}|erc8001|{CHAIN}|{TX(9)}|{COORD}|", cited(token=TX(9)), f"{time}|erc8001|{CHAIN}||{COORD}|{ih}|",
    f"{time}|erc8001|{CHAIN}|{TX(9)}|{'0x' + 'AB' * 20}|{ih}|", uncited(t="2026-12-21T00:00:00Z"),
    f"{time}|transfer|{CHAIN}|{TOKEN}|{PAYEE}|500|{TX(9)}", f"{time}|erc8001|{CHAIN}|{TOKEN}|{COORD}|{ih}|"])
case("AH", "reason order: wallet set before chain", unknown("no_signed_wallet_set"), [uncited(chain="eip155:1")], wallets=None)
case("AI", "reason order: chain before coordinator", unknown("chain_not_read"), [uncited(chain="eip155:1", c=FAKE)])
case("AJ", "reason order: coordinator before transaction", unknown("coordinator_not_recognised"), [uncited(n=77, c=FAKE)])
case("AK", "reason order: finality before a revert", unknown("not_final"), ev=evidence(logs=[], status=0), source=src(finalizedBlock=149))
ev = evidence(hx1, dx1, accepts=())
case("AL", "reason order: party before expiry, expiry before acceptances", refuted("not_a_party"), [uncited(hx1)], ev, wallets=(OTHER,))
case("AM", "reason order: expiry before acceptances", refuted("expired"), [uncited(hx1)], ev)

abi = lambda n: encode(["address", "address", "uint256"], [TOKEN, PAYEE, n])
undecodable = ok(payload={"reader": "payment.v1", **unread("undecodable")})
for id, title, data, amount in (("AN", "a payment of zero is not read", abi(0), 0), ("AO", "a payment with a further word is not read", abi(500) + bytes(32), 500),
                                ("AP", "an address word with other high bytes is not read", b"\x01" + abi(500)[1:], 500)):
    h5, d5 = coordination(data=data)
    case(id, title, undecodable, [uncited(h5)], evidence(h5, d5, [transfer(0, amount), executed(1, h5)]))
for id, title, t, v in (("AQ", "a format listed for another version is not used", TYPE, TX(2)), ("AR", "a format listed for another type is not used", TX(2), VERSION)):
    case(id, title, ok(payload=unread("format_not_listed")), source=src(coordinators=[
        {"address": COORD, "payloadHash": "abi", "formats": [{"coordinationType": t, "reader": "payment.v1", "version": v}]}]))
case("AS", "one matching transfer, but another execution cannot be read", eff("ambiguous"), ev=evidence(logs=[transfer(0), executed(1, ih), executed(2, h4)]))
case("AT", "an unlisted contract's execution event does not make the payment ambiguous", OK, ev=evidence(logs=[transfer(0), executed(1, ih), executed(2, h4, FAKE)]))
case("AU", "a failed execution of another intent does not make the payment ambiguous", OK, ev=evidence(logs=[transfer(0), executed(1, ih), executed(2, h4, ok=False)]))


# The proposer's acceptance, when the coordinator records it at the proposal and emits no CoordinationAccepted for it.
def with_proposal(accepts=(PARTNER,), at=(6, 99, NOON - 3700), **kw):
    e = evidence(accepts=accepts)
    n, block, ts = at
    e["transactions"].update([tx(n, block, ts, [proposed(0, ih, **kw)], index=1)])
    return e


missing = unknown("acceptance_not_found")
case("AV", "the proposer's acceptance is its proposal", OK, ev=with_proposal())
case("AW", "a proposal is not the acceptance of the other participant", missing, ev=with_proposal((AGENT,)))
case("AX", "a proposal that names someone else as proposer is nobody's acceptance", missing, ev=with_proposal((AGENT,), who=PARTNER))
case("AY", "a proposal event of another contract does not count", missing, ev=with_proposal(coord=FAKE))
case("AZ", "a proposal event after the execution does not count", missing, ev=with_proposal(at=(12, 150, NOON)))
e2 = with_proposal(); e2["transactions"][TX(6)]["logs"] = [proposed(0, h2)]
case("BA", "a proposal of another intent does not count", missing, ev=e2)

# The three encodings of payloadHash, each with metadata, and a payload that is right only in a form the coordinator does not use.
listed_as = lambda form, address=COORD: {**SOURCE["coordinators"][0], "address": address, **({"payloadHash": form} if form else {})}
absent = ok(conditionsHash=None, payload=unread("payload_not_available"))
made = {f: coordination(form=f, meta=b"note") for f in ("abi", "abi-hashed", "eip712")}
for id, f in (("BB", "abi"), ("BC", "abi-hashed"), ("BD", "eip712")):
    h, d = made[f]
    case(id, f"payloadHash form {f}", OK, [uncited(h)], evidence(h, d), source=src(coordinators=[listed_as(f)]))
for id, f, other in (("BE", "abi", "eip712"), ("BF", "abi-hashed", "abi"), ("BG", "eip712", "abi-hashed")):
    h, d = made[f]
    case(id, f"payloadHash form {f}, but the coordinator is listed with {other}", absent, [uncited(h)], evidence(h, d), source=src(coordinators=[listed_as(other)]))
no_form = {k: v for k, v in listed_as("abi").items() if k != "payloadHash"}
case("BH", "a coordinator listed without a payloadHash form", absent, source=src(coordinators=[no_form]))
h, d = made["abi-hashed"]
case("BI", "a payloadHash form this profile does not define", absent, [uncited(h)], evidence(h, d), source=src(coordinators=[listed_as("other")]))
h6, d6 = coordination(nonce=2, form="eip712")
ev = evidence(logs=[transfer(0), executed(1, ih), transfer(2), executed(3, h6, COORD2)]); ev["preimages"][h6] = d6
case("BJ", "each execution in the transaction is read in its own coordinator's form", OK, ev=ev,
     source=src(coordinators=[listed_as("abi"), listed_as("eip712", COORD2)]))
case("BK", "a reader this program does not have", ok(payload=unread("format_not_listed")), source=src(coordinators=[
    {**listed_as("abi"), "formats": [{"coordinationType": TYPE, "reader": "x-other", "version": VERSION}]}]))


# Preimages have one form: lowercase hex and decimal strings. Anything else is absent, also if it means the same.
def checksummed(address):
    digest = k256(address[2:].encode()).hex()
    return "0x" + "".join(c.upper() if int(d, 16) > 7 else c for c, d in zip(address[2:], digest))


ev = evidence(); ev["preimages"][ih] = copy.deepcopy(doc); i = ev["preimages"][ih]["intent"]
i["agentId"], i["participants"] = checksummed(i["agentId"]), [checksummed(a) for a in i["participants"]]
case("BL", "an intent with checksummed addresses is not in the required form", unknown("intent_not_available"), ev=ev)
ev = evidence(); ev["preimages"][ih] = copy.deepcopy(doc); ev["preimages"][ih]["intent"]["expiry"] = hex(NOON + 3600)
case("BM", "an intent with a number in hex is not in the required form", unknown("intent_not_available"), ev=ev)

pk, sk = ML_DSA_65.key_derive(unhex(T["seed"]))
att = {"agentRegistry": T["message"].split('"agentRegistry":"')[1].split('"')[0], "agentId": 21409, "day": DAY, "alg": "ML-DSA-65",
       "publicKey": hx(pk), "entries": [uncited()], "wallets": [AGENT]}
att["message"] = core.build_message(2, att["agentRegistry"], att["agentId"], DAY, 1, hx(core.entries_root(att["entries"])), core.wallet_set_hash(att["wallets"]))
att["signature"] = hx(ML_DSA_65.sign(sk, att["message"].encode(), deterministic=True))
report = rfc8785.dumps({"v": 1, "standard": "pq-agent-log-coordination-report", "messageHash": hx(k256(att["message"].encode())), "source": SOURCE,
                        "coordinations": [OK]})
out = {"profile": "erc8001", "note": "Synthetic data. Addresses, transaction hashes and coordinators are made up. The signing key is the public test key of the core vectors.",
       "attestation": att, "report": {"case": "A", "bytes": report.decode(), "keccak256": hx(k256(report))}, "cases": cases}
(HERE.parent / "coordinations/coordination-vectors.json").write_text(json.dumps(out, indent=1) + "\n")
print(len(cases), "cases")
