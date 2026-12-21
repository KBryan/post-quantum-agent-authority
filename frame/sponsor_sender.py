#!/usr/bin/env python3
"""Recovery of a drained account with the sponsor as the transaction's sender, on Nethermind and go-ethereum.

EIPs #12991 and go-ethereum #36447 admit to the public mempool only a sender that pays for itself. Here the
sponsor is that sender, and the recovery key's proof is an extra proof frame that the account tests while it runs:
    0 PROOF   recovery signature (leanSPHINCS or secp256k1)
    1 PROOF   the sponsor EOA's secp256k1 signature over the signature hash
    2 VERIFY  the sponsor (no code: protocol default code) approves execution and payment
    3 SENDER  rotateByTx or rotateByDigest on the account, which has no ETH
rotateByTx needs a recovery signature over this transaction; rotateByDigest one over the arguments, the
account, the chain and a recovery counter. Control, `account is sender`: the shape of nethermind_recovery_floor.py.
Accounts: yul/RecoveryFixtureS.yul (Nethermind) and RecoveryFixtureSGeth.yul (geth), test fixtures only.

Under PQAA_RULES=1d62dd5e (leanSPHINCS at lean-sphincs 27c690a) the Nethermind plan uses yul/RecoveryFixtureSWide.yul:
a leanSPHINCS claim has a 40-byte key and msg, rotateByDigest's digest fills the msg's first 32 bytes, and the key
signs the msg as the 27c690a signer pads it. No client implements that revision, so the plan is only checked against
#12845's reference (check-reference); prepare-geth and run-nethermind refuse it. The fixture itself runs on EELS
in sponsor_sender_wide_eels.py.

The two clients differ in format: geth #36447 has 64-byte claims, a Keccak signature hash, and a leanSPHINCS key
that is the hash of a public key carried in the proof. Both plans hold the same cases.

    prepare-nethermind --spaceneth SPACENETH --run-dir DIR;  docker run ... (printed);  run-nethermind --run-dir DIR
    prepare-geth --run-dir DIR;  then geth/pqaa_sponsor_sender_test.go, see its header
    PQAA_RULES=1d62dd5e: prepare-nethermind ...;  check-reference --run-dir DIR   (DIR/reference.json)
Needs an EELS virtualenv with py_lean_pq (under 1d62dd5e, leansphincs_27c690a).
"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import nethermind_claim_z as nz  # noqa: E402
import nethermind_proof_floor as pf  # noqa: E402
import nethermind_recovery_floor as rf  # noqa: E402
import rules  # noqa: E402
import txid  # noqa: E402

BY_TX, BY_DIGEST = (txid.keccak(f"{n}(bytes32,bytes32,uint256)".encode())[:4] for n in ("rotateByTx", "rotateByDigest"))
TAG = txid.keccak(b"PQAA test: RecoveryFixtureS rotateByDigest")
ACCOUNT_NONCE = N0 = 7  # the sponsor's transaction does not use the account's nonce: see docs/rotation-start-nonce.md
LEAN_LIMIT, SECP_LIMIT, ACCOUNT_VERIFY, SPONSOR_VERIFY = 21_300, 3_100, 1_500, 3_000
LEAN_LIMIT_27C690A = 23_600  # 23,500 for the verifier at #12845 @ 1d62dd5e, plus 100 for the entry access
ROTATE_EXEC, ROTATE_STATE = 110_000, 3 * 97_920  # three new slots: n0, the counter, the retired tree
BAL = 10**18
# Calls the address in calldata[0:20] with the rest of its calldata, and reverts if that call fails.
RELAY, RELAY_CODE = (0x9FD0 << 144 | 1).to_bytes(20, "big"), bytes.fromhex(
    "601436036014" "5f37" "5f5f" "60143603" "5f5f" "5f3560601c" "5af1" "15601c57" "00" "5b5f5ffd")


class GethTx(txid.RlpTx):
    """The same RLP, with geth #36447's fixed 64-byte claim and Keccak signature hash."""

    def elided_frames(self):
        return [f[:5] + [[f[5][:64], len(f[5]) - 64]] if f[0] == txid.PROOF else f for f in self.frames]


class Profile:
    def __init__(self, name, chain_id, fixture=None):
        self.geth, self.chain_id = name == "geth", chain_id
        assert not (self.geth and rules.D1), "geth #36447 has no 1d62dd5e rules"
        self.fixture = fixture or "RecoveryFixtureS" + ("Geth" if self.geth else "Wide" if rules.D1 else "")
        self.code = bytes.fromhex((ROOT / "out" / f"{self.fixture}.hex").read_text().strip())
        self.fees = [10**15, 2] if self.geth else [nz.MAX_FEE, nz.PRIO]

    def tx(self, nonce, sender, frames):
        return (GethTx if self.geth else txid.RlpTx)(self.chain_id, [], nonce, sender, rules.frames(frames, sender), self.fees, [])

    def sig_hash(self, t):
        return txid.keccak(t.signing_preimage()) if self.geth else rules.sig_hash_40(t)[:32]

    def claim(self, key, msg=bytes(32)):
        return (b"" if self.geth else bytes([len(key), len(msg)])) + key + msg


class Signer:
    """A recovery or sponsor key: its verifier, its claim key and proofs under either client's format."""

    def __init__(self, scheme, tag, profile):
        self.scheme, self.msg_len = scheme, 32
        if scheme == "leanSPHINCS" and rules.D1:  # lean-sphincs 27c690a: 40-byte key and message, as #12845 @ 1d62dd5e
            assert not profile.geth
            import leansphincs_27c690a as lean
            sk = lean.SecretKey.from_tag(tag)
            self.verifier, self.limit, self.pk, self.key = pf.LEAN, LEAN_LIMIT_27C690A, b"", sk.public_key
            self.size, self.msg_len, self._sign = lean.SIG_LEN, lean.MSG_LEN, sk.sign
        elif scheme == "leanSPHINCS":
            import py_lean_pq
            sk = py_lean_pq.SphincsSecretKey.from_seed(tag.encode().ljust(32, b"\0"))
            self.verifier, self.limit, self.pk = pf.LEAN, LEAN_LIMIT, sk.public_key if profile.geth else b""
            self.key = txid.keccak(sk.public_key) if profile.geth else sk.public_key
            self.size, self._sign = len(self.pk) + pf.SIG_E03316DF, lambda h: self.pk + sk.sign(h + bytes(4))
        else:
            k = rf.Secp(tag)
            self.address, self.verifier, self.limit, self.size = k.address, pf.SECP, SECP_LIMIT, 65
            self.key, self._sign = bytes(12) + k.address, k.sign

    def sign(self, h):
        out = self._sign(h)
        assert len(out) == self.size
        return out

    def claim_msg(self, m):
        """The claim's msg for a 32-byte message: a 40-byte scheme pads it with zero bytes (zero stays zero)."""
        assert len(m) == 32
        return m.ljust(self.msg_len, b"\0")

    def message(self, m, h, wide):
        """What this key signs for claim msg m: the signature hash (h, or `wide` for a 40-byte msg) if m is zero."""
        if m != bytes(len(m)):
            return m
        return wide[:len(m)] if len(m) == 40 else h


def digest(chain_id, account, count, args):
    def word(x):
        return x.to_bytes(32, "big")
    return txid.keccak(TAG + word(chain_id) + bytes(12) + account + word(count) + args)


ROTATION = nz.k0_of(rf.NEW_KEY) + rf.NEW_KEY.root + N0.to_bytes(32, "big")
OTHER_ROTATION = nz.k0_of(rf.OLD_KEY) + rf.OLD_KEY.root + N0.to_bytes(32, "big")

# label, then one dict per transaction sent to the same account, in order. `expect`: rotated, or unchanged (the
# transaction is included, its SENDER frame reverts and storage stays), or refused (the transaction is invalid).
CASES = [
    ("by tx", [dict(mode="tx", expect="rotated"), dict(repeat=True, expect="refused")]),
    ("by digest, then replayed by another sponsor", [dict(mode="digest", expect="rotated"),
                                                     dict(mode="digest", sponsor=1, expect="unchanged")]),
    ("by digest, through a relay contract", [dict(mode="digest", relay=True, expect="rotated")]),
    ("by tx, through a relay contract", [dict(mode="tx", relay=True, expect="unchanged")]),
    ("by tx, new key changed after signing", [dict(mode="tx", swap=True, expect="refused")]),
    ("by digest, new key changed after signing", [dict(mode="digest", swap=True, expect="unchanged")]),
    ("by digest, signed for another account", [dict(mode="digest", wrong_account=True, expect="unchanged")]),
    ("digest signature used by tx", [dict(mode="tx", sign="digest", expect="unchanged")]),
    ("by tx, valid proof by another key", [dict(mode="tx", wrong_key=True, expect="unchanged")]),
    ("by tx, no recovery proof", [dict(mode="tx", no_proof=True, expect="unchanged")]),
    ("by tx, corrupt recovery proof", [dict(mode="tx", corrupt=True, expect="refused")]),
    ("account is sender", [dict(mode="tx", account_sender=True, expect="rotated")]),
    ("account is sender, its nonce moved on", [dict(mode="tx", account_sender=True, nonce=ACCOUNT_NONCE - 1,
                                                    expect="refused")]),
]


def build(p, account, recovery, other, sponsor, c):
    def call(args):
        data = (BY_TX if c["mode"] == "tx" else BY_DIGEST) + args
        return account + data if c.get("relay") else data
    msg = bytes(32)
    if c.get("sign", c["mode"]) == "digest":
        msg = digest(p.chain_id, RELAY if c.get("wrong_account") else account, 0, ROTATION)
    signer = other if c.get("wrong_key") else recovery

    def tx(args, rec_proof, sponsor_proof):
        fr = [] if c.get("no_proof") else [[txid.PROOF, 0, signer.verifier, [signer.limit, 0], 0,
                                            p.claim(signer.key, msg) + rec_proof]]
        fr.append([txid.PROOF, 0, sponsor.verifier, [SECP_LIMIT, 0], 0, p.claim(sponsor.key) + sponsor_proof])
        if c.get("account_sender"):
            fr += [[txid.VERIFY, 2, b"", [ACCOUNT_VERIFY, 0], 0, b""],
                   [txid.VERIFY, 1, sponsor.address, [SPONSOR_VERIFY, 0], 0, b""]]
            sender, nonce = account, c.get("nonce", ACCOUNT_NONCE)
        else:
            fr.append([txid.VERIFY, 3, b"", [SPONSOR_VERIFY, 0], 0, b""])
            sender, nonce = sponsor.address, 0
        fr.append([txid.SENDER, 0, RELAY if c.get("relay") else account, [ROTATE_EXEC, ROTATE_STATE], 0, call(args)])
        return p.tx(nonce, sender, fr)

    msg = signer.claim_msg(msg)
    blank = bytes(signer.size), bytes(65)
    t = tx(ROTATION, *blank)
    proof = signer.sign(signer.message(msg, p.sig_hash(t), rules.sig_hash_40(t) if len(msg) == 40 else None))
    if c.get("corrupt"):
        proof = proof[:100 % len(proof)] + bytes([proof[100 % len(proof)] ^ 1]) + proof[100 % len(proof) + 1:]
    args = OTHER_ROTATION if c.get("swap") else ROTATION  # a sponsor can change the call and sign again itself
    return tx(args, proof, sponsor.sign(p.sig_hash(tx(args, *blank))))


def plan(p, make=Signer, schemes=("leanSPHINCS", "secp256k1"), cases=CASES, first=0):
    """make(scheme, tag, p) builds the recovery keys; cases may hold (label, steps, code) to give a case other code."""
    old = [int.from_bytes(nz.k0_of(rf.OLD_KEY), "big"), int.from_bytes(rf.OLD_KEY.root, "big"), 0, 0, 0]
    new = [int.from_bytes(nz.k0_of(rf.NEW_KEY), "big"), int.from_bytes(rf.NEW_KEY.root, "big"), N0, 1, 1]
    retired = txid.keccak(bytes(16) + rf.OLD_KEY.I + (6).to_bytes(32, "big"))
    out = []
    for scheme in schemes:
        recovery, other = make(scheme, "pqaa-recovery", p), make(scheme, "pqaa-other-recovery", p)
        for label, steps, *code in cases:
            i = first + len(out)
            account = (0x9FC0 << 144 | i + 1).to_bytes(20, "big")
            tail = recovery.verifier + bytes([len(recovery.key), recovery.msg_len]) + recovery.key + bytes(recovery.msg_len)
            sponsors = [Signer("secp256k1", f"pqaa-sponsor-sender-{i}-{j}", p) for j in range(2)]
            txs, state = [], old
            for c in steps:
                if c.get("repeat"):
                    txs.append(dict(txs[-1], expect=c["expect"], repeat=True, storage=state))
                    continue
                sponsor = sponsors[c.get("sponsor", 0)]
                t = build(p, account, recovery, other, sponsor, c)
                state = new if c["expect"] == "rotated" else state
                txs.append(dict(expect=c["expect"], repeat=False, storage=state, sponsor="0x" + sponsor.address.hex(),
                                sponsor_is_sender=not c.get("account_sender"),
                                declared_prefix=sum(f[3][0] for f in t.frames if f[0] in (txid.PROOF, txid.VERIFY)),
                                raw="0x" + t.encode().hex(), **({} if p.geth else dict(pf.pricing(t), tx_hash=nz.tx_hash(t)))))
            out.append(dict(label=f"{scheme}: {label}", account="0x" + account.hex(), nonce=ACCOUNT_NONCE,
                            code="0x" + ((code[0] if code else p.code) + tail + bytes([len(tail) - 20])).hex(), initial=old,
                            sponsors=["0x" + s.address.hex() for s in sponsors], txs=txs))
    return dict(relay="0x" + RELAY.hex(), relay_code="0x" + RELAY_CODE.hex(), balance=BAL,
                slots=["0x" + s.to_bytes(32, "big").hex() for s in (0, 1, 2, 5)] + ["0x" + retired.hex()], cases=out)


def prepare(a, geth):
    d = a.run_dir.resolve()
    d.mkdir(parents=True, exist_ok=True)
    p = Profile("geth", 1337) if geth else Profile("nethermind", pf.CHAIN_ID)
    pl = plan(p)
    for c in pl["cases"]:  # decimal strings: Go and JavaScript cannot hold these as numbers
        c["initial"] = [hex(x) for x in c["initial"]]
        for t in c["txs"]:
            t["storage"] = [hex(x) for x in t["storage"]]
    (d / "plan.json").write_text(json.dumps(pl, indent=1) + "\n")
    print(len(pl["cases"]), "cases,", sum(len(c["txs"]) for c in pl["cases"]), "transactions prepared")
    if geth:
        return
    chain = json.loads(a.spaceneth.read_text())
    chain["name"] = "PqaaSponsorSender"
    for eip in nz.EXTRA_TIMESTAMP_EIPS:
        chain["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    acc = chain["accounts"]
    acc.update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    acc[pl["relay"]] = {"balance": "0x0", "code": pl["relay_code"]}
    for c in pl["cases"]:
        acc[c["account"]] = {"balance": "0x0", "nonce": hex(c["nonce"]), "code": c["code"],
                             "storage": {"0x0": "0x" + c["initial"][0][2:].zfill(64), "0x1": "0x" + c["initial"][1][2:].zfill(64)}}
        for s in c["sponsors"]:
            acc[s] = {"balance": hex(BAL)}
    (d / "chainspec.json").write_text(json.dumps(chain, indent=2) + "\n")
    if pf.IMAGE is None:
        print("no Nethermind build implements leanSPHINCS at lean-sphincs 27c690a: plan only")
        return
    print(f"docker run --rm -d --name pqaa-nm-sponsor -p 127.0.0.1:8547:8545 -v {d}:/pqaa {pf.IMAGE} --config spaceneth "
          "--Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool")


def run(a):
    assert not rules.D1, "no Nethermind build implements 1d62dd5e"
    def get(method, *params):
        return int(nz.rpc(a.rpc, method, [*params, "latest"])["result"], 16)
    client = nz.rpc(a.rpc, "web3_clientVersion", [])["result"]
    pl = json.loads((a.run_dir / "plan.json").read_text())
    assert int(nz.rpc(a.rpc, "eth_chainId", [])["result"], 16) == pf.CHAIN_ID
    rows = []
    for c in pl["cases"]:
        for i, t in enumerate(c["txs"]):
            before = get("eth_getBalance", t["sponsor"])
            resp = nz.rpc(a.rpc, "eth_sendRawTransaction", [t["raw"]])
            r = dict(label=c["label"], step=i, expect=t["expect"], declared_prefix=t["declared_prefix"],
                     sponsor_is_sender=t["sponsor_is_sender"], intrinsic=t["intrinsic"], floor=t["floor"])
            rec = None if "error" in resp else nz.wait_receipt(a.rpc, resp["result"])
            storage = [hex(get("eth_getStorageAt", c["account"], s)) for s in pl["slots"]]
            paid, ok = 0, True
            if rec is None:
                r.update(got="refused" if "error" in resp else "not included", error=resp.get("error", {}).get("message"))
            else:
                fr = rec["frameReceipts"]
                status = [int(f["status"], 16) for f in fr]
                r.update(got="rotated" if all(status) else "unchanged", tx_gas=int(rec["gasUsed"], 16), frame_status=status,
                         frame_gas=[int(f["executionGasUsed"], 16) for f in fr],
                         frame_state_gas=[int(f["stateGasUsed"], 16) for f in fr])
                paid = r["tx_gas"] * int(rec["effectiveGasPrice"], 16)
                r["execution_side"] = r["intrinsic"] + sum(r["frame_gas"])
                ok = (resp["result"] == t["tx_hash"] and all(status[:-1])
                      and r["tx_gas"] == max(r["execution_side"], r["floor"]) + sum(r["frame_state_gas"]))
            r["ok"] = (ok and r["got"] == r["expect"] and storage == t["storage"] and get("eth_getBalance", c["account"]) == 0
                       and before - get("eth_getBalance", t["sponsor"]) == paid)
            rows.append(r)
            print("ok " if r["ok"] else "BAD", c["label"], i, "|", r["got"], r.get("tx_gas", ""), r.get("frame_gas", ""),
                  "floor", r["floor"], "prefix", r["declared_prefix"], r.get("error") or "", "" if r["ok"] else storage)
    (a.run_dir / "nethermind-sponsor-sender.json").write_text(
        json.dumps(dict(client=client, image=pf.IMAGE, transactions=rows), indent=1) + "\n")
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} as expected")
    sys.exit(not all(r["ok"] for r in rows))


def check_reference(a):
    """Each transaction of a 1d62dd5e plan against #12845's decoder, hashes and proof checks (treehash_builder.verify_tx).
    The proof fails only where the protocol is to refuse the transaction for it: a corrupt proof, or rotateByTx's
    new key changed after signing. The account, not the protocol, refuses the other cases. The account-is-sender
    cases pay through a sponsor's VERIFY frame, which EIP-8141 allows (APPROVE_PAYMENT by the frame's target) and
    the devnet builder's own check does not; that one message is expected there."""
    assert rules.D1, "the reference is #12845 @ 1d62dd5e"
    import treehash_builder as tb
    hashes, tests = ref = tb.reference()
    proof_fails = ("by tx, corrupt recovery proof", "by tx, new key changed after signing")
    rows = []
    for c in json.loads((a.run_dir / "plan.json").read_text())["cases"]:
        label = c["label"].split(": ", 1)[1]
        for i, t in enumerate(c["txs"]):
            if t["repeat"]:
                continue
            raw = bytes.fromhex(t["raw"][2:])
            tx = tests.frame_transaction(raw)
            want = {"sigHash": "0x" + hashes.compute_sig_hash(tx).hex(), "wideSigHash": "0x" + hashes.compute_sig_hash_40(tx).hex(),
                    "txHash": "0x" + hashes.compute_tx_hash(tx).hex()}
            bad = tb.verify_tx(raw, want, ref)
            sponsor_verify = "frame 3: VERIFY target is not the sender"
            expected = ["frame 0: the proof does not verify against the reference signature hash"] if label in proof_fails else []
            expected += [sponsor_verify] if not t["sponsor_is_sender"] else []
            r = dict(label=c["label"], step=i, tx_hash=want["txHash"], reference=bad, expected=expected,
                     ok=want["txHash"] == t["tx_hash"] and bad == expected)
            rows.append(r)
            print("ok " if r["ok"] else "BAD", c["label"], i, "|", "; ".join(bad) or "passes")
    (a.run_dir / "reference.json").write_text(json.dumps(dict(reference="EIPs #12845 @ 1d62dd5e, treehash_builder.verify_tx",
                                                              transactions=rows), indent=1) + "\n")
    print(f"{sum(r['ok'] for r in rows)}/{len(rows)} as expected")
    sys.exit(not all(r["ok"] for r in rows))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    n, g, r, k = (sub.add_parser(x) for x in ("prepare-nethermind", "prepare-geth", "run-nethermind", "check-reference"))
    n.add_argument("--spaceneth", required=True, type=pathlib.Path)
    r.add_argument("--rpc", default="http://127.0.0.1:8547")
    for x in (n, g, r, k):
        x.add_argument("--run-dir", required=True, type=pathlib.Path)
    a = ap.parse_args()
    if a.cmd == "check-reference":
        check_reference(a)
    run(a) if a.cmd == "run-nethermind" else prepare(a, a.cmd == "prepare-geth")
