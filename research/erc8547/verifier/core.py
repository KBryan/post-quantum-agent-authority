"""ERC-8547 primitives, written from ERCs#2319 at eeee9afd. No SDK or reviewer code is used or consulted here.
Libraries: pycryptodome (Keccak-256), rfc8785 (JCS), dilithium-py and OpenSSL via cryptography (ML-DSA)."""
import datetime as dt
import hashlib
import json
import re

import rfc8785
from Crypto.Hash import keccak
from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

ALGS = {"ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-256s"}
ENTRY_POINTS = {"0x5ff137d4b0fdcd49dca30c7cf57e578a026d2789", "0x0000000071727de22e5e9d8baf0edac6f37da032",
                "0x4337084d9e255ff0702461cf8895ce9e3b5ff108"}
HASH = re.compile(r"0x[0-9a-fA-F]{64}\Z")
ADDR = re.compile(r"0x[0-9a-fA-F]{40}\Z")
# Namespaces read as naming a chain outside eip155. The draft gives no list, and any "abc:def" has the shape of a CAIP-2
# id: read by shape alone, a field such as "order:123" would take its entry out of step 4 (findings.md, F6).
FOREIGN = "algorand|antelope|aptos|arweave|bip122|cip34|cosmos|eosio|fil|hedera|mina|near|polkadot|solana|stacks|starknet|stellar|sui|tezos|ton|tron|tvm|waves|xrpl"
CAIP2 = re.compile(rf"(?:{FOREIGN}|eip155):[-_a-zA-Z0-9]{{1,32}}\Z")
TIME = re.compile(r"(\d{4}-\d\d-\d\d)T(\d\d:\d\d:\d\d)(\.\d+)?Z\Z")


def k256(*parts):
    h = keccak.new(digest_bits=256)
    for p in parts:
        h.update(p)
    return h.digest()


def unhex(s):
    if not isinstance(s, str) or not s.startswith("0x"):
        raise ValueError("not 0x hex")
    return bytes.fromhex(s[2:])


hx = lambda b: "0x" + b.hex()
topic = lambda sig: hx(k256(sig.encode()))
T_TRANSFER = topic("Transfer(address,address,uint256)")
T_USEROP = topic("UserOperationEvent(bytes32,address,address,uint256,bool,uint256,uint256)")
compact = lambda o: json.dumps(o, separators=(",", ":"), ensure_ascii=False)

# --- Hashing (section "Hashing") ---
leaf = lambda data: k256(b"\x00", data)
node = lambda l, r: k256(b"\x01", l, r)
EMPTY_ROOT = k256(b"\x02")
leaf_v2 = lambda message, signature: k256(b"\x03", k256(message.encode()), k256(signature))


def merkle_root(leaves):
    if not leaves:
        return EMPTY_ROOT
    while len(leaves) > 1:
        leaves = [node(*leaves[i:i + 2]) if i + 1 < len(leaves) else leaves[i] for i in range(0, len(leaves), 2)]
    return leaves[0]


def merkle_proof(leaves, i):
    out = []
    while len(leaves) > 1:
        j = i ^ 1
        if j < len(leaves):
            out.append({"hash": hx(leaves[j]), "left": j < i})
        leaves = [node(*leaves[n:n + 2]) if n + 1 < len(leaves) else leaves[n] for n in range(0, len(leaves), 2)]
        i //= 2
    return out


def fold(cur, proof):
    for s in proof:
        if type(s["left"]) is not bool:
            raise ValueError("left")
        cur = node(unhex(s["hash"]), cur) if s["left"] else node(cur, unhex(s["hash"]))
    return cur


entries_root = lambda entries: merkle_root([leaf(e.encode()) for e in entries])

# --- Signatures ---


def sig_dilithium(alg, pk, msg, sig):
    m = {"ML-DSA-44": ML_DSA_44, "ML-DSA-65": ML_DSA_65, "ML-DSA-87": ML_DSA_87}[alg]
    try:
        return bool(m.verify(pk, msg, sig, ctx=b""))
    except (ValueError, IndexError):
        return False


def sig_openssl(alg, pk, msg, sig):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import mldsa
    cls = {"ML-DSA-44": mldsa.MLDSA44PublicKey, "ML-DSA-65": mldsa.MLDSA65PublicKey, "ML-DSA-87": mldsa.MLDSA87PublicKey}[alg]
    try:
        cls.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_sig(alg, pk, msg, sig):
    """Both libraries must agree; a disagreement is an error, never a verdict."""
    a, b = sig_dilithium(alg, pk, msg, sig), sig_openssl(alg, pk, msg, sig)
    if a != b:
        raise RuntimeError("ML-DSA implementations disagree")
    return a


# --- Signed message ---
def wallet_set_hash(wallets):
    if wallets != sorted(set(wallets)) or any(w != w.lower() or not ADDR.match(w) for w in wallets):
        raise ValueError("wallet set is not lowercase, unique and sorted")
    return hx(k256(compact(wallets).encode()))


def resolutions_hash(res, day):
    keys = [(r["day"], r["wallet"]) for r in res]
    if not 1 <= len(res) <= 64 or keys != sorted(set(keys)) or any(
            list(r) != ["day", "wallet", "as"] or r["as"] not in ("adopt", "disown") or r["day"] >= day
            or r["wallet"] != r["wallet"].lower() for r in res):
        raise ValueError("resolutions malformed")
    return hx(k256(compact(res).encode()))


def build_message(v, registry, agent_id, day, count, root, wallets_hash=None, resolves=None):
    if type(agent_id) is not int or type(count) is not int:
        raise ValueError("integers only")
    m = {"v": v, "standard": "pq-agent-log", "agentRegistry": registry, "agentId": agent_id, "day": day}
    if v >= 2:
        m["wallets"] = wallets_hash
    if v == 3:
        m["resolves"] = resolves
    m.update(entries=count, root=root)
    return compact(m)


def integrity(att):
    """Validation steps 1 to 3. Returns 'true'/'false'/'unknown' and a reason."""
    if att["alg"] not in ALGS:
        return "false", "unlisted alg"
    if not att["alg"].startswith("ML-DSA"):
        return "unknown", "unknown_alg"
    try:
        msg = json.loads(att["message"])
        v, day = msg["v"], att["day"]
        if type(v) is not int or v not in (1, 2, 3):
            return "false", "version"
        wh = wallet_set_hash(att["wallets"]) if v >= 2 else None
        rh = resolutions_hash(att["resolutions"], day) if v == 3 else None
        if v != 3 and "resolutions" in att:
            return "false", "resolutions without v3"
        want = build_message(v, att["agentRegistry"], int(att["agentId"]), day, len(att["entries"]),
                             hx(entries_root(att["entries"])), wh, rh)
        if want != att["message"]:
            return "false", "message is not the canonical serialisation"
        ok = verify_sig(att["alg"], unhex(att["publicKey"]), att["message"].encode(), unhex(att["signature"]))
        return ("true", "") if ok else ("false", "signature")
    except (KeyError, ValueError, TypeError) as e:
        return "false", f"malformed: {e}"


# --- Registration file ---
def key_for_day(pq, day):
    prev = pq.get("previousKeys", [])
    if len({p["until"] for p in prev}) != len(prev):
        raise ValueError("equal until dates")
    after = sorted((p for p in prev if p["until"] > day), key=lambda p: p["until"])
    return after[0]["publicKey"] if after else pq["publicKey"]


# --- Entries and validation step 4 ---
def parse_time(s):
    m = TIME.match(s)
    if not m:
        raise ValueError("time")
    t = dt.datetime.strptime(m[1] + m[2], "%Y-%m-%d%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    return m[1], int(t.timestamp())


def parse_entry(e, home_chain):
    if "\r" in e or "\n" in e:
        raise ValueError("CR or LF")
    f = e.split("|")
    if len(f) < 3:
        raise ValueError("fields")
    day, ts = parse_time(f[0])
    body, tx = f[2:-1], f[-1]
    if tx and not HASH.match(tx) and not any(CAIP2.match(x) and not x.startswith("eip155:") for x in body):
        raise ValueError("last field is neither a hash nor empty")
    chain, token = home_chain, None
    i = next((i for i, x in enumerate(body) if re.fullmatch(r"eip155:\d+", x)), None)
    foreign = None
    if i is not None:
        chain = int(body[i][7:])
        if i + 1 < len(body) and ADDR.match(body[i + 1]):
            token = body[i + 1].lower()
    else:
        foreign = next((x for x in body if CAIP2.match(x)), None)
    return {"day": day, "ts": ts, "kind": f[1], "body": body, "tx": tx.lower() or None, "chain": chain, "token": token,
            "cited": bool(tx) and foreign is None}


word_addr = lambda w: "0x" + w[-40:].lower()
low = lambda s: (s or "").lower()


def transfers(rcpt):
    """ERC-20 Transfer logs with a non-zero amount: (token, from, to, amount, logIndex)."""
    for n, l in enumerate(rcpt["logs"]):
        if len(l["topics"]) == 3 and l["topics"][0] == T_TRANSFER and len(l["data"]) == 66 and int(l["data"], 16):
            yield low(l["address"]), word_addr(l["topics"][1]), word_addr(l["topics"][2]), int(l["data"], 16), l.get("logIndex", n)


def user_ops(rcpt, wallets):
    """success flags of the wallets' user operations at listed EntryPoints."""
    return [int(l["data"][2 + 64:2 + 128], 16) != 0 for l in rcpt["logs"]
            if low(l["address"]) in ENTRY_POINTS and len(l["topics"]) == 4 and l["topics"][0] == T_USEROP
            and word_addr(l["topics"][2]) in wallets]


def step4(entry, day, rcpt, wallets, tokens, home_chain):
    """('pass'|'fail'|'uncited', reason). `tokens` is the validator's published list."""
    try:
        e = parse_entry(entry, home_chain)
    except ValueError as x:
        return "fail", f"malformed: {x}"
    if e["day"] != day:
        return "fail", "entry-time-outside-day"
    if not e["tx"]:
        return "uncited", "no-transaction-hash"
    if not e["cited"]:
        return "uncited", "non-eip155-chain"
    if rcpt is None or low(rcpt["transactionHash"]) != e["tx"]:
        return "fail", "no-receipt"
    if rcpt["chainId"] != e["chain"]:
        return "fail", "receipt-from-wrong-chain"
    if rcpt["status"] != 1:
        return "fail", "reverted"
    start = parse_time(day + "T00:00:00Z")[1]
    if not start <= rcpt["blockTimestamp"] < start + 86400:
        return "fail", "block-outside-day"
    ops = user_ops(rcpt, wallets)
    if ops and not any(ops):
        return "fail", "user-operation-failed"
    if low(rcpt["from"]) in wallets or low(rcpt["to"]) in wallets:
        return "pass", "sender-or-recipient"
    if any(low(l["address"]) in wallets for l in rcpt["logs"]):
        return "pass", "log-emitted-by-wallet"
    if ops:
        return "pass", "user-operation-of-wallet"
    if e["token"] and e["token"] in tokens and any(
            t == e["token"] and (a in wallets or b in wallets) for t, a, b, _, _ in transfers(rcpt)):
        return "pass", "named-token-transfer"
    return "fail", "not-involved"


# --- Report and request ---
RESULTS = ["integrity", "completeness", "historicalAttribution", "actionTimeAuthority", "anchorTimeAuthority", "currentAuthority"]


def report_bytes(r):
    """RFC 8785 bytes of a conforming report; ValueError otherwise."""
    if r["v"] != 1 or r["standard"] != "pq-agent-log-report" or not re.fullmatch(r"0|[1-9]\d*", r["agentId"] if isinstance(r["agentId"], str) else ""):
        raise ValueError("header")
    if set(r["results"]) != set(RESULTS) or any(v not in ("true", "false", "unknown") for v in r["results"].values()):
        raise ValueError("results")
    if "unevaluated" in r:
        u = r["unevaluated"]
        pairs = {("alg", "unknown_alg"), ("binding", "unknown_profile")}
        if not u or [x["what"] for x in u] != sorted(x["what"] for x in u) or any((x["what"], x["reason"]) not in pairs for x in u):
            raise ValueError("unevaluated")
        if any(x["what"] == "alg" for x in u) and set(r["results"].values()) != {"unknown"}:
            raise ValueError("results under an unimplemented alg")
    if "uncitedEntries" in r and (type(r["uncitedEntries"]) is not int or r["uncitedEntries"] < 1):
        raise ValueError("uncitedEntries")
    if r["completeness"] is None and r["results"]["completeness"] != "unknown":
        raise ValueError("completeness")
    return rfc8785.dumps(r)


def request_hash(payload):
    if not isinstance(payload["agentId"], str) or not isinstance(payload["attestation"]["agentId"], str):
        raise ValueError("agentId is a decimal string")
    return hx(k256(rfc8785.dumps(payload)))


# --- Epoch records ---
def epoch_record(registry, agent_id, n, owner, wallets, start, prev):
    return compact({"agentRegistry": registry, "agentId": agent_id, "epoch": n, "owner": owner, "wallets": wallets,
                    "from": None if start is None else dict(zip(("block", "tx", "log"), start)), "prev": hx(prev)})


# --- ERC-8373 content address ---
def content_address(statement):
    raw = rfc8785.dumps(statement)
    if len(raw) > 6208:
        raise ValueError("size")
    return hashlib.sha256(raw).digest()
