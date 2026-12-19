"""Check and measure post-quantum verification in Algorand logic signatures, on the pinned localnet.

    ./localnet.sh start
    python3 measure.py --check                     every vector, refusal and mutant; nonzero on any disagreement
    python3 measure.py --measure --out results/v5.1.2-stable   --check first, then the CSVs

Every figure comes from algod's /v2/transactions/simulate, which submits nothing. No override is passed
to it, so the budgets, size limits and fees are the consensus ones. Standard library only.
"""

import argparse
import base64
import csv
import functools
import hashlib
import io
import json
import math
import os
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from concurrent.futures import ProcessPoolExecutor

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "frame"))
import lms  # noqa: E402

URL, TOKEN, CONTAINER = "http://127.0.0.1:4101", "a" * 64, "pqaa-algod"
PIN = {"major": 5, "minor": 1, "build_number": 2, "commit_hash": "395260b9", "channel": "stable"}
CONSENSUS = "https://github.com/algorandfoundation/specs/tree/73c43b4a9699390884c51e2a9598d49e28373d10"  # v43

# config/consensus.go and data/transactions/verify/txn.go at v5.1.2-stable.
LSIG_COST = 20_000  # LogicSigMaxCost, pooled over the group
LSIG_SIZE = 1_000  # LogicSigMaxSize: argument pool per transaction
MAX_GROUP = 16
MAX_VALUE = 4_096  # MaxAVMBytesSize: the longest AVM value, so the longest argument and sha256 input
SHA256_COST = 35


class Refused(Exception):
    """A result that must not be reported."""


# --- encoding -------------------------------------------------------------------------------------

def _root_bits(k: int, count: int) -> list:
    """First 64 fractional bits of the k-th roots of the first `count` primes (FIPS 180-4 §4.2.3, §5.3.5)."""
    primes, out = [], []
    x = 2
    while len(primes) < count:
        if all(x % q for q in primes):
            primes.append(x)
        x += 1
    for q in primes:
        target, lo, hi = q << (64 * k), 0, 1 << 70
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if mid**k <= target else (lo, mid)
        out.append(lo & ((1 << 64) - 1))
    return out


_K = _root_bits(3, 80)


def _sha512(data: bytes, iv: list) -> list:
    m = (1 << 64) - 1

    def rot(x, n):
        return ((x >> n) | (x << (64 - n))) & m

    h = list(iv)
    data += b"\x80" + bytes((-len(data) - 17) % 128) + (8 * len(data)).to_bytes(16, "big")
    for o in range(0, len(data), 128):
        w = list(struct.unpack(">16Q", data[o : o + 128]))
        for i in range(16, 80):
            a, b = w[i - 15], w[i - 2]
            s0, s1 = rot(a, 1) ^ rot(a, 8) ^ (a >> 7), rot(b, 19) ^ rot(b, 61) ^ (b >> 6)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & m)
        a, b, c, d, e, f, g, k = h
        for i in range(80):
            t1 = k + (rot(e, 14) ^ rot(e, 18) ^ rot(e, 41)) + ((e & f) ^ (~e & g)) + _K[i] + w[i]
            t2 = (rot(a, 28) ^ rot(a, 34) ^ rot(a, 39)) + ((a & b) ^ (a & c) ^ (b & c))
            a, b, c, d, e, f, g, k = (t1 + t2) & m, a, b, c, (d + t1) & m, e, f, g
        h = [(x + y) & m for x, y in zip(h, (a, b, c, d, e, f, g, k))]
    return h


# The SHA-512/256 initial value is itself a SHA-512 run (FIPS 180-4 §5.3.6).
_IV = _sha512(b"SHA-512/256", [x ^ 0xA5A5A5A5A5A5A5A5 for x in _root_bits(2, 8)])


def sha512_256(data: bytes) -> bytes:
    """SHA-512/256 (FIPS 180-4), which macOS's system Python does not provide."""
    return b"".join(x.to_bytes(8, "big") for x in _sha512(data, _IV))[:32]


def pack(x) -> bytes:
    """Canonical msgpack as go-algorand encodes it: sorted keys, shortest forms, empty fields omitted."""
    if isinstance(x, dict):
        items = sorted((k, v) for k, v in x.items() if v not in (0, b"", "", None, [], {}))
        assert len(items) < 16
        return bytes([0x80 | len(items)]) + b"".join(pack(k) + pack(v) for k, v in items)
    if isinstance(x, list):
        head = bytes([0x90 | len(x)]) if len(x) < 16 else b"\xdc" + struct.pack(">H", len(x))
        return head + b"".join(map(pack, x))
    if isinstance(x, str):
        b = x.encode()
        return (bytes([0xA0 | len(b)]) if len(b) < 32 else b"\xd9" + bytes([len(b)])) + b
    if isinstance(x, bytes):
        return (b"\xc4" + bytes([len(x)]) if len(x) < 256 else b"\xc5" + struct.pack(">H", len(x))) + x
    assert isinstance(x, int) and x >= 0
    for limit, head, fmt in ((1 << 7, b"", ">B"), (1 << 8, b"\xcc", ">B"), (1 << 16, b"\xcd", ">H"),
                             (1 << 32, b"\xce", ">I"), (1 << 64, b"\xcf", ">Q")):
        if x < limit:
            return head + struct.pack(fmt, x)
    raise ValueError(x)


# --- node -----------------------------------------------------------------------------------------


def api(path: str, body=None, kind="application/json"):
    req = urllib.request.Request(URL + path, data=body, headers={"X-Algo-API-Token": TOKEN, "Content-Type": kind})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def check_version(versions: dict, status: dict) -> None:
    build = {k: versions["build"].get(k) for k in PIN}
    if build != PIN:
        raise Refused(f"algod build {build} is not the pinned {PIN}")
    if status["last-version"] != CONSENSUS:
        raise Refused(f"consensus {status['last-version']} is not v43")


@functools.lru_cache(maxsize=None)
def compile_teal(src: str) -> bytes:
    code, out = api("/v2/teal/compile", src.encode(), "text/plain")
    if code != 200:
        raise Refused(f"compile: {out}")
    return base64.b64decode(out["result"])


def program(name: str, pub: bytes, msg: str = "", edit=None) -> bytes:
    src = (HERE / "teal" / name).read_text()
    if edit:
        old, new = edit
        assert old in src, f"mutant text not found: {old}"
        src = src.replace(old, new)
    return compile_teal(src.replace("pushbytes TMPL_PUB", f"pushbytes 0x{pub.hex()}").replace("\nTMPL_MSG\n", f"\n{msg}\n"))


class Net:
    """The localnet's parameters and a funded escrow that pays every group's fee."""

    def __init__(self):
        v, s = api("/versions")[1], api("/v2/status")[1]
        check_version(v, s)
        self.gh, self.gen = base64.b64decode(v["genesis_hash_b64"]), v["genesis_id"]
        self.payer = compile_teal("#pragma version 13\npushint 1\n")
        self.payer_addr = sha512_256(b"Program" + self.payer)
        text = base64.b32encode(self.payer_addr + sha512_256(self.payer_addr)[-4:]).decode().rstrip("=")
        if api(f"/v2/accounts/{text}")[1].get("amount", 0) < 10**9:
            accounts = self.goal("account", "list").split()
            self.goal("clerk", "send", "-a", str(10**10), "-f", accounts[1], "-t", text)
        self.round = api("/v2/status")[1]["last-round"]

    @staticmethod
    def goal(*args) -> str:
        return subprocess.run(["docker", "exec", CONTAINER, "goal", *args], check=True, capture_output=True, text=True).stdout

    def group(self, prog: bytes, size: int, sign) -> list:
        """`size` transactions: a zero payment authorised by `prog`, then fillers from the payer.
        `sign(txid)` returns the program's arguments."""
        me = sha512_256(b"Program" + prog)
        base = {"type": "pay", "fv": max(self.round, 1), "lv": self.round + 900, "gen": self.gen, "gh": self.gh}
        txns = [{**base, "snd": me, "rcv": me}]
        for i in range(1, size):
            txns.append({**base, "snd": self.payer_addr, "rcv": self.payer_addr, "note": bytes([i]),
                         "fee": 100_000 if i == 1 else 0})
        if size > 1:
            gid = sha512_256(b"TG" + pack({"txlist": [sha512_256(b"TX" + pack(t)) for t in txns]}))
            for t in txns:
                t["grp"] = gid
        lsig = {"l": prog, "arg": sign(sha512_256(b"TX" + pack(txns[0])))}
        return [{"lsig": lsig, "txn": txns[0]}] + [{"lsig": {"l": self.payer}, "txn": t} for t in txns[1:]]


def simulate(group: list) -> dict:
    # pack() omits empty values, which is right for transactions but not for an empty argument in a
    # list: lists keep every element.
    code, out = api("/v2/transactions/simulate?format=json", pack({"txn-groups": [{"txns": group}]}), "application/msgpack")
    return verdict(code, out)


def verdict(code: int, out: dict) -> dict:
    if code != 200:
        return {"ok": False, "why": classify(out.get("message", "")), "message": out.get("message", str(out))}
    g = out["txn-groups"][0]
    if "failure-message" in g or "failed-at" in g or out.get("eval-overrides"):
        m = g.get("failure-message", "failed")
        return {"ok": False, "why": classify(m), "message": m}
    return {"ok": True, "units": g["txn-results"][0]["logic-sig-budget-consumed"], "usage": g["group-usage"]}


def classify(message: str) -> str:
    if "budget exceeded" in message or "cost budget" in message:
        return "budget"
    if "LogicSig args" in message or "overflow" in message:
        return "size"
    if "logic" in message.lower():
        return "logic"
    return "other"


def accepted(r: dict) -> dict:
    """The only way a simulate result becomes a reported row (I1)."""
    if not r["ok"]:
        raise Refused(f"not reporting a cost from a failed run: {r['message']}")
    return r


# --- vectors --------------------------------------------------------------------------------------


def unhex(s: str) -> bytes:
    return bytes.fromhex(s.removeprefix("0x") if hasattr(s, "removeprefix") else s[2:] if s[:2] == "0x" else s)


def lms_vectors() -> list:
    """(name, pub, sig, msg) for every LMS vector in contracts/test/vectors, positive and negative."""
    d, out = ROOT / "contracts/test/vectors", []
    rust = json.loads((d / "rust-lms.json").read_text())
    for k in rust["lms"]:
        for s in k["signatures"]:
            out.append((f"rust {k['name']} q={s['q']}", k["publicKey"], s["signature"], s["message"]))
    for n in rust["negative"]:
        out.append((f"rust negative {n['name']}", n["publicKey"], n["signature"], n["message"]))
    for f in ("lms-n24-python", "lms-n24-hbs"):
        doc = json.loads((d / f"{f}.json").read_text())
        for i, v in enumerate(doc["vectors"]):
            out.append((f"{f} {i}", v["pub"], v["sig"], v["msg"]))
        for v in doc.get("rfc9858", []):
            out.append((f"RFC 9858 {v['name']}", v["pub"], v["sig"], v["msg"]))
    out = [(n, unhex(p), unhex(s), unhex(m)) for n, p, s, m in out]
    rfc = json.loads((d / "rfc8554.json").read_text())
    for tc in ("tc1", "tc2"):
        pub, sig, msg = (unhex(rfc[f"{tc}_{x}"]) for x in ("pub", "sig", "msg"))
        out.append((f"RFC 8554 {tc} whole (L = 2)", pub, sig, msg))
        # Its first LMS signature, over the second level's public key, is an L = 1 signature.
        lt, ot = struct.unpack(">II", pub[4:12])
        n, _, p, _ = lms.ots_params(ot)
        end = 4 + 4 + 4 + n * (p + 1) + 4 + n * lms.lms_params(lt)[1]
        root = lms.lms_params(struct.unpack(">I", sig[end : end + 4])[0])[0]
        inner = sig[end : end + 24 + root]
        out.append((f"RFC 8554 {tc} level 1", lms.u32(1) + pub[4:], lms.u32(0) + sig[4:end], inner))
    return out


def put(b: bytes, at: int, new: bytes) -> bytes:
    return b[:at] + new + b[at + len(new) :]


def flip(b: bytes, at: int) -> bytes:
    return put(b, at, bytes([b[at] ^ 1]))


def contract_negatives(name: str, pub: bytes, sig: bytes, msg: bytes) -> list:
    """Every refusal the plan's Contract lists, built from one valid signature."""
    lt, ot = struct.unpack(">II", pub[4:12])
    n, w, p, _ = lms.ots_params(ot)
    h, y, t = lms.lms_params(lt)[1], 12 + n, 12 + n * (p + 1)
    other_lt, other_ot = (lt + 5, ot + 4) if n == 32 else (lt - 5, ot - 4)
    q = struct.unpack(">I", sig[4:8])[0]
    cases = {
        "message": (pub, sig, flip(msg, 0)),
        "C": (pub, flip(sig, 12), msg),
        "first y": (pub, flip(sig, y), msg),
        "last y": (pub, flip(sig, t - 1), msg),
        "first path node": (pub, flip(sig, t + 4), msg),
        "last path node": (pub, flip(sig, len(sig) - 1), msg),
        "another q": (pub, put(sig, 4, lms.u32(q ^ 1)), msg),
        "q = 2^h": (pub, put(sig, 4, lms.u32(1 << h)), msg),
        "q + 2^h": (pub, put(sig, 4, lms.u32(q + (1 << h))), msg),
        "q = 2^32 - 1": (pub, put(sig, 4, b"\xff" * 4), msg),
        "one byte short": (pub, sig[:-1], msg),
        "one byte long": (pub, sig + b"\0", msg),
        "Nspk = 1": (pub, put(sig, 0, lms.u32(1)), msg),
        "L = 0": (put(pub, 0, lms.u32(0)), sig, msg),
        "L = 2": (put(pub, 0, lms.u32(2)), sig, msg),
        "signature OTS type differs": (pub, put(sig, 8, lms.u32(ot % 8 + 1)), msg),
        "signature LMS type differs": (pub, put(sig, t, lms.u32(lt + 1)), msg),
        "key of the other width, signature unchanged": (put(put(pub, 4, lms.u32(other_lt)), 8, lms.u32(other_ot)), sig, msg),
        "other width's types in the signature": (pub, put(put(sig, 8, lms.u32(other_ot)), t, lms.u32(other_lt)), msg),
        "LMS type of the other width in both": (put(pub, 4, lms.u32(other_lt)), put(sig, t, lms.u32(other_lt)), msg),
        "OTS type of the other width in both": (put(pub, 8, lms.u32(other_ot)), put(sig, 8, lms.u32(other_ot)), msg),
        "key one byte short": (pub[:-1], sig, msg),
        "key one byte long": (pub + b"\0", sig, msg),
        "root": (flip(pub, len(pub) - 1), sig, msg),
        "I": (flip(pub, 12), sig, msg),
    }
    for bad in (0, 4, 15, 2**32 - 1):
        cases[f"unknown LMS type {bad} in both"] = (put(pub, 4, lms.u32(bad)), put(sig, t, lms.u32(bad)), msg)
    for bad in (0, 9, 2**32 - 1):
        cases[f"unknown OTS type {bad} in both"] = (put(pub, 8, lms.u32(bad)), put(sig, 8, lms.u32(bad)), msg)
    return [(f"{name}: {k}", *v) for k, v in cases.items()]


def too_big(pub: bytes, sig: bytes) -> str:
    """Why a well-formed signature cannot be checked, or ''."""
    ot = struct.unpack(">I", pub[8:12])[0] if len(pub) >= 12 else 0
    if len(sig) > MAX_VALUE:
        return f"signature {len(sig)} bytes > {MAX_VALUE}"
    n, _, p, _ = lms.ots_params(ot) or (0, 0, 0, 0)
    return f"input of K {22 + n * p} bytes > {MAX_VALUE}" if 22 + n * p > MAX_VALUE else ""


def test_key(lms_type: int, ots_type: int) -> lms.LmsKey:
    s = hashlib.sha256(b"pqaa algorand matrix %d %d" % (lms_type, ots_type)).digest()
    return lms.LmsKey(s, s[:16], lms_type, ots_type)


# --- checks ---------------------------------------------------------------------------------------

MUTANTS = {
    "checksum not shifted": ("load 17; load 3; shl", "load 17"),
    "wrong 24 bytes kept": ("extract 0 24", "extract 8 24"),
    "leaf index left out of the node": ("shl; load 7; +; store 13", "shl; store 13"),
    "final comparison dropped": ("load 16; load 20; pushint 28; load 0; extract3; ==", "pushint 1"),
    "Nspk not checked": ("load 6; pushint 0; extract_uint32; !; assert", ""),
    "length not checked": ("*; +; ==; assert\nload 6; pushint 0", "*; +; ==; pop\nload 6; pushint 0"),
}

# Not a mutant the vectors can catch: without the check, q >= 2^h gives a node of at least 2^(h+1),
# whose path is longer than the exact-length signature, so the program fails on that read. The check
# stays, as in the Solidity verifiers; check() asserts that this second refusal is real.
Q_RANGE = ("load 7; pushint 1; load 4; shl; <; assert", "")


def run_lms(net: Net, case, edit=None) -> dict:
    _, pub, sig, msg = case
    return simulate(net.group(program("lms_verify.teal", pub, "arg 1", edit), MAX_GROUP, lambda _: [sig, msg]))


def check(net: Net) -> list:
    """Returns the refusal rows. Raises Refused on any disagreement."""
    bad, rows, fits = [], [], []

    # LMS: the same verdict as verify_hss on every vector that the AVM can carry.
    cases = lms_vectors()
    for lt, ot in ((5, 3), (10, 7), (10, 6), (10, 8)):
        key = test_key(lt, ot)
        for q, msg in ((0, b""), (31, b"m" * 900), (7, b"\x07" * 32)):
            case = (f"edge type {lt}/{ot} q={q} message {len(msg)} B", key.public_key(), key.sign(q, msg, key.randomiser(q)), msg)
            cases.append(case)
        cases += contract_negatives(f"type {lt}/{ot}", *case[1:])
    count = {"accepted": 0, "refused": 0, "does not fit": 0}
    for case in cases:
        want, r, limit = lms.verify_hss(*case[1:]), run_lms(net, case), too_big(*case[1:3])
        if want and limit:
            got = "does not fit" if not r["ok"] and r["why"] in ("size", "logic") else "WRONG"
        elif want:
            got = "accepted" if r["ok"] else "WRONG"
        else:
            # A refusal counts only if the program made it, not a size limit or the budget.
            got = "refused" if not r["ok"] and r["why"] == "logic" else "WRONG"
        if got == "WRONG":
            bad.append(f"LMS {case[0]}: reference {want}, node {r}")
            continue
        count[got] += 1
        if got != "does not fit":
            fits.append((case, want))
        if got != "accepted":
            rows.append(["lms", case[0], got, limit or r["message"]])
    print("LMS:", ", ".join(f"{v} {k}" for k, v in count.items()))

    # Each mutant must disagree with the reference on at least one vector.
    for name, edit in MUTANTS.items():
        for case, want in fits:
            if run_lms(net, case, edit)["ok"] != want:
                print(f"mutant caught: {name} (by {case[0]})")
                rows.append(["lms mutant", name, "caught", case[0]])
                break
        else:
            bad.append(f"mutant survives: {name}")

    for case, _ in fits:
        if any(x in case[0] for x in ("q_out_of_range", "q_max_u32", "2^h", "2^32 - 1")) and "type 4294967295" not in case[0]:
            r = run_lms(net, case, Q_RANGE)
            if r["ok"] or "extract3" not in r["message"]:
                bad.append(f"q range mutant, {case[0]}: {r}")
            rows.append(["lms equivalent mutant", "q range not checked: " + case[0], "refused", r.get("message", "")])

    # The W2/N32 limit, shown on the node: a 4,096-byte value is fine and 4,278 bytes is not.
    for size, want in ((MAX_VALUE, True), (22 + 133 * 32, False)):
        r = simulate(net.group(compile_teal(f"#pragma version 13\npushint {size}; bzero; sha256; pop; pushint 1\n"), 2, lambda _: []))
        if r["ok"] != want:
            bad.append(f"sha256 of {size} bytes: {r}")
        rows.append(["probe", f"sha256 of a {size}-byte value", "accepted" if r["ok"] else "refused", r.get("message", "")])

    # Falcon, over the transaction ID.
    seeds = [unhex(v["seed"]) for v in json.loads((HERE / "vectors/falcon-det1024.json").read_text())["vectors"]]
    pub, other = falcon_sign(seeds[0], b"")[0], falcon_sign(seeds[1], b"")[0]
    good = lambda txid: [falcon_sign(seeds[0], txid)[1]]  # noqa: E731
    if not (r := simulate(net.group(program("falcon_lsig.teal", pub), 2, good)))["ok"]:
        bad.append(f"Falcon control: {r}")
    for name, key, args in (
        ("signature over another transaction ID", pub, lambda t: [falcon_sign(seeds[0], flip(t, 0))[1]]),
        ("header byte changed", pub, lambda t: [flip(good(t)[0], 0)]),
        ("one byte changed in the middle", pub, lambda t: [flip(good(t)[0], 600)]),
        ("last byte removed", pub, lambda t: [good(t)[0][:-1]]),
        ("one byte appended", pub, lambda t: [good(t)[0] + b"\0"]),
        ("empty signature", pub, lambda t: [b""]),
        ("another key", other, good),
        ("key of 1,792 bytes", pub[:-1], good),
        ("key of 1,794 bytes", pub + b"\0", good),
    ):
        r = simulate(net.group(program("falcon_lsig.teal", key), 2, args))
        if r["ok"] or r["why"] != "logic":
            bad.append(f"Falcon {name}: {r}")
        rows.append(["falcon", name, "accepted" if r["ok"] else "refused", r.get("message", "")])
    print(f"Falcon: control accepted, {sum(x[0] == 'falcon' for x in rows)} refusals")
    if bad:
        raise Refused("\n".join(bad))
    return rows


def falcon_sign(seed: bytes, msg: bytes) -> tuple:
    out = subprocess.run(["docker", "exec", CONTAINER, "falcon-vectors", "sign", seed.hex(), msg.hex()],
                         check=True, capture_output=True, text=True).stdout.split()
    return unhex(out[0]), unhex(out[1])


# --- measurement ----------------------------------------------------------------------------------


def smallest_group(net: Net, prog: bytes, sign, arg_bytes: int):
    """(size, group, result) for the smallest group the node accepts. Each size is signed afresh,
    because the group ID is part of the transaction ID. (Test keys: this re-uses LMS leaves.)"""
    for size in range(1, MAX_GROUP + 1):
        group = net.group(prog, size, sign)
        r = simulate(group)
        if r["ok"]:
            assert size >= math.ceil(arg_bytes / LSIG_SIZE)
            return size, group, r
        if size == 1 and "fee" in r["message"]:
            continue  # a lone transaction has no payer; every signature here needs two anyway
        if r["why"] not in ("budget", "size"):
            raise Refused(f"group of {size}: {r['message']}")
    raise Refused(f"does not fit {MAX_GROUP} transactions: {r['message']}")


def measure_falcon(net: Net) -> list:
    rows = []
    for i, v in enumerate(json.loads((HERE / "vectors/falcon-det1024.json").read_text())["vectors"]):
        seed = unhex(v["seed"])
        prog = program("falcon_lsig.teal", unhex(v["publicKey"]))
        size, group, r = smallest_group(net, prog, lambda t: [falcon_sign(seed, t)[1]], len(unhex(v["signature"])))
        r = accepted(r)
        rows.append([i, r["units"], size, size * LSIG_COST, len(group[0]["lsig"]["arg"][0]), len(prog),
                     len(pack(group[0])), sum(len(pack(t)) for t in group), r["usage"]])
    return rows


def max_hashes(w: int, p: int, ls: int, n: int) -> int:
    """Most chain hashes any digest can need: the digits' total is also the checksum."""
    u, top = 8 * n // w, (1 << w) - 1
    best = 0
    for total in range(u * top + 1):
        c = struct.pack(">H", (total << ls) & 0xFFFF)
        best = max(best, total + sum(top - lms.coef(c, i, w) for i in range(p - u)))
    return best


SETS = [(h, w, n) for n in (32, 24) for h in (5, 10) for w in (2, 4, 8)]


def codes(h: int, w: int, n: int) -> tuple:
    return h // 5 + (4 if n == 32 else 9), {2: 2, 4: 3, 8: 4}[w] + (0 if n == 32 else 4)


def make_key(s: tuple) -> lms.LmsKey:
    return test_key(*codes(*s))


def measure_lms(net: Net, samples: int = 20) -> list:
    rows = []
    with ProcessPoolExecutor(max_workers=max(1, min(4, (os.cpu_count() or 2) // 2))) as pool:
        keys = dict(zip(SETS, pool.map(make_key, SETS)))
    for s in SETS:
        h, w, n = s
        key = keys[s]
        name = [f"LMS_SHA256_M{n}_H{h}", f"LMOTS_SHA256_N{n}_W{w}", key.signature_length()]
        limit = too_big(key.public_key(), bytes(key.signature_length()))
        if limit:
            r = run_lms(net, ("", key.public_key(), key.sign(0, b"x", key.randomiser(0)), b"x"))
            if r["ok"]:
                raise Refused(f"{name}: expected not to fit ({limit})")
            rows.append(name + ["does not fit: " + limit] + [""] * 13)
            continue
        prog = program("lms_verify.teal", key.public_key(), "txn TxID")
        got = []
        for k in range(samples):
            q = k * ((1 << h) - 1) // (samples - 1)
            seen = {}

            def sign(txid):
                c = key.randomiser(q)
                seen["hashes"] = key.chain_hashes(q, txid, c)
                return [key.sign(q, txid, c)]

            size, group, r = smallest_group(net, prog, sign, key.signature_length())
            got.append((seen["hashes"], accepted(r)["units"], size, len(pack(group[0])), sum(len(pack(t)) for t in group), h - bin(q).count("1")))
        # Units are exactly base + slope * (chain hashes) + (zero bits of q): a left child on the path
        # costs one `swap`. Fit on two samples, check on all.
        lo, hi = min(got), max(got)
        slope = ((hi[1] - hi[5]) - (lo[1] - lo[5])) // (hi[0] - lo[0])
        base = lo[1] - lo[5] - slope * lo[0]
        if any(base + slope * g[0] + g[5] != g[1] for g in got):
            raise Refused(f"{name}: units are not base + slope * hashes + zero bits of q")
        _, _, p, ls = lms.ots_params(key.ots_type)
        worst = base + slope * max_hashes(w, p, ls, n) + h  # q = 0
        need = max(math.ceil(worst / LSIG_COST), math.ceil(key.signature_length() / LSIG_SIZE))
        units = [g[1] for g in got]
        mean = sum(g[0] for g in got) / samples
        rows.append(name + ["measured", samples, round(mean), round(sum(units) / samples), min(units), max(units), base, slope,
                            f"{SHA256_COST * (mean + h + 3) / (sum(units) / samples):.2f}",
                            "/".join(map(str, sorted({g[2] for g in got}))), worst,
                            need if need <= MAX_GROUP else f"does not fit ({need} > {MAX_GROUP})", len(prog),
                            f"{min(g[4] for g in got)}-{max(g[4] for g in got)}"])
    return rows


HEADERS = {
    "refusals.csv": ["scheme", "case", "outcome", "detail"],
    "falcon.csv": ["vector", "opcode_units", "group_txns", "group_unit_budget", "signature_bytes", "program_bytes",
                   "txn_bytes", "group_bytes", "group_usage_micro_minfees"],
    "lms-matrix.csv": ["lms_set", "ots_set", "signature_bytes", "result", "samples", "chain_hashes_avg", "opcode_units_avg",
                       "opcode_units_min", "opcode_units_max", "fit_base_units", "fit_units_per_hash", "sha256_share",
                       "group_txns", "worst_case_units", "worst_case_group_txns", "program_bytes", "group_bytes"],
}


def tidy(x):
    return re.sub(r"^transaction [A-Z2-7]{52}: |, opcodes=.*$", "", x, flags=re.S) if isinstance(x, str) else x


def write_all(out: pathlib.Path, tables: dict) -> None:
    """Every file is complete before any is replaced. Transaction IDs depend on the localnet's genesis, and
    opcode listings repeat whole keys, so both are dropped from the node's messages."""
    out.mkdir(parents=True, exist_ok=True)
    done = []
    for name, rows in tables.items():
        buf = io.StringIO()
        csv.writer(buf, lineterminator="\n").writerows([HEADERS[name]] + [[tidy(x) for x in row] for row in rows])
        fd, tmp = tempfile.mkstemp(dir=out)
        with os.fdopen(fd, "w") as f:
            f.write(buf.getvalue())
        os.chmod(tmp, 0o644)
        done.append((tmp, out / name))
    for tmp, final in done:
        os.replace(tmp, final)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--measure", action="store_true")
    ap.add_argument("--out", type=pathlib.Path)
    a = ap.parse_args()
    if a.measure and not a.out:
        ap.error("--measure needs --out")
    try:
        net = Net()
        refusals = check(net)
        if a.measure:
            write_all(a.out, {"refusals.csv": refusals, "falcon.csv": measure_falcon(net), "lms-matrix.csv": measure_lms(net)})
            print(f"wrote {a.out}")
    except Refused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
