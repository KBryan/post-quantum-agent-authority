#!/usr/bin/env python3
"""Mutants of the two coordination-profile checkers: each must make the published vectors fail. Writes evidence/coordination-mutation.json."""
import json, pathlib, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
PY = [
    ('address_word(p) for p in i["participants"]', 'raw(p) for p in i["participants"]'),
    ('return value if value and function(value) == want else None', 'return value'),
    ('if signed is None:', 'if signed is None and False or signed is None and not (signed := []):\n        pass\n    if False:'), ('if chain != source["chain"]:', 'if False:'),
    ('tx["block"] > source["finalizedBlock"]', 'tx["block"] >= source["finalizedBlock"] + 99'),
    ('if tx["status"] != 1:', 'if False:'), ('- seconds(day + "T00:00:00Z") < 86400:\n        return refuted', '- seconds(day + "T00:00:00Z") <= 86400:\n        return refuted'),
    ('(l["address"], l["topics"][1]) == (coordinator, ih) for l', 'l["topics"][1] == ih for l'),
    ('(l["address"], l["topics"][1]) == (coordinator, ih) for l', 'l["address"] == coordinator for l'),
    ('and int(l["data"][2:66], 16) == 1]', ']'), ('if not set(signed) & set(intent["participants"]):', 'if False:'),
    ('tx["blockTimestamp"] >= int(intent["expiry"])', 'tx["blockTimestamp"] > int(intent["expiry"])'),
    ('l["topics"][1] == ih and l["address"] == coordinator\n', 'l["topics"][1] == ih\n'), ('l["topics"][1] == ih and l["address"] == coordinator\n', 'l["address"] == coordinator\n'),
    (' and topic_address(l["topics"][2]) == intent["agentId"])', ')'), ('l["topics"][0] == ACCEPTED or l["topics"][0] == PROPOSED and', 'l["topics"][0] == ACCEPTED or False and'),
    ('(l["topics"][0] == ACCEPTED or l["topics"][0] == PROPOSED and topic_address(l["topics"][2]) == intent["agentId"])', 'topic_address(l["topics"][2])'),
    ('if form == "eip712" else []', 'if False else []'), ('[PAYLOAD_TYPE] if form == "eip712" else []', '[PAYLOAD_TYPE]'), ('word(192 + len(tail(data)))', 'word(224)'),
    ('form in ("abi-hashed", "eip712")', 'True'), ('keccak256(data), *head[1], keccak256(meta)', 'keccak256(meta), *head[1], keccak256(data)'),
    ('payment(evidence, listed, c, h)[0] for _, c, h', 'payment(evidence, listed, coordinator, h)[0] for _, c, h'), ('l["logIndex"]) < here}', 'l["logIndex"]) != here}'),
    ('if not set(intent["participants"]) <= accepted:', 'if not set(intent["participants"]) & accepted:'),
    ('"proposer" if intent["agentId"] in signed else "participant"', '"proposer"'),
    ('or not any(d[64:])', ''), ('len(d) != 96 or', ''), ('any(d[:12]) or ', ''), ('None not in runs and runs.count(terms) == seen', 'None not in runs'),
    ('None not in runs and runs.count(terms) == seen', 'runs.count(terms) == seen'), ('if entry in first else {}', 'if False else {}'),
    (') == terms for l in tx["logs"]', ')[1:] == terms[1:] for l in tx["logs"]'),
    ('(f["coordinationType"], f["version"]) == (payload["coordinationType"], payload["version"])', 'True'),
    ('0x(?:[0-9a-f]{2})*', '0x(?:[0-9a-fA-F]{2})*'), ('decimal(i["expiry"])', 'word(int(i["expiry"], 0))'),
]
JS = [
    ('i.participants.map(addr)', 'i.participants.map((a) => bytes(a))'), ('value && hash(value) === want ? value : null', 'value'),
    ("if (signed === null) return unknown('no_signed_wallet_set');", 'signed ??= [];'), ('e.chain !== source.chain', 'false'),
    ('tx.block > source.finalizedBlock', 'false'), ('tx.status !== 1', 'false'), (".slice(0, 10) !== day", ".slice(0, 7) !== day.slice(0, 7)"),
    ('x.coordinator === e.coordinator && x.intent === e.intent', 'x.intent === e.intent'),
    ('x.coordinator === e.coordinator && x.intent === e.intent', 'x.coordinator === e.coordinator'),
    ('runs.filter((x) => x.ok)', 'runs'), ('!intent.participants.some((p) => signed.includes(p))', 'false'),
    ('BigInt(tx.blockTimestamp) >= BigInt(intent.expiry)', 'BigInt(tx.blockTimestamp) > BigInt(intent.expiry)'),
    ('l.address === e.coordinator && l.topics.length', 'l.topics.length'), ("(event === PROPOSED && who === intent.agentId)", '(event === PROPOSED)'), ("|| (event === PROPOSED && who === intent.agentId)", ''),
    ("event === ACCEPTED || (event === PROPOSED && who === intent.agentId)", 'true'), ('&& l.topics[1] === e.intent && before(t, l)', '&& before(t, l)'),
    ('hashOf(PAYLOAD_TYPE, ...short(p))', 'hashOf(...short(p))'), ("(p) => hashOf(...short(p))]", '(p) => hashOf(PAYLOAD_TYPE, ...short(p))]'),
    ('uint(192 + data.length), data,', 'uint(224), data,'), ('payloadHash.get(this.coordinators.get(coordinator).payloadHash)', "payloadHash.get(this.coordinators.get(coordinator).payloadHash) ?? payloadHash.get('abi')"),
    ('payloadHash.get(this.coordinators.get(coordinator).payloadHash)', 'payloadHash.get([...this.coordinators.values()][0].payloadHash)'),
    ('l.logIndex - done.logIndex) < 0', 'l.logIndex - done.logIndex) !== 0'),
    ('!intent.participants.every(', '!intent.participants.some('), ("signed.includes(intent.agentId) ? 'proposer' : 'participant'", "'proposer'"),
    ("|| BigInt('0x' + m[3]) === 0n", ''), ('clear ? ', 'true ? '), ('all.every(Boolean) && ', ''),
    ('(m[3].length === 66) === (m[6] !== \'\')', 'false'), ('|| at < start || at >= start + DAY', ''),
    ('x.coordinationType === p.coordinationType && x.version === p.version', 'true'), ('...(first !== undefined && { sameAs: first })', ''),
    ('/^0x(?:[0-9a-f]{2})*$/', '/^0x(?:[0-9a-f]{2})*$/i'), ('decimal(i.expiry)', 'uint(i.expiry)'),
]


def run(job):
    name, cmd, old, new = job
    text = (HERE / "coordinations" / name).read_text()
    assert text.count(old) == 1, (name, old, text.count(old))
    with tempfile.TemporaryDirectory() as d:
        shutil.copy(HERE / "coordinations/coordination-vectors.json", d)
        (pathlib.Path(d) / name).write_text(text.replace(old, new))
        r = subprocess.run([*cmd, name], cwd=d, capture_output=True, text=True, timeout=60)
    return {"file": name, "from": old, "to": new, "killed": r.returncode != 0, "by": "vectors" if "FAIL" in r.stdout else "error" if r.returncode else ""}


jobs = [("check.py", [sys.executable, "-B"], *m) for m in PY] + [("check.mjs", ["node"], *m) for m in JS]
with ThreadPoolExecutor(6) as ex:
    rows = list(ex.map(run, jobs))
for r in rows:
    if r["by"] != "vectors":
        print(r)
(HERE / "evidence/coordination-mutation.json").write_text(json.dumps(rows, indent=1) + "\n")
print(f"{sum(r['killed'] for r in rows)} of {len(rows)} mutants killed")
sys.exit(not all(r["killed"] for r in rows))
