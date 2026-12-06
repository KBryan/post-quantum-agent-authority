"""Run PQAA frame transactions on a local Nethermind dev chain (NethDev seal engine).

Run with the EELS virtualenv, which provides the transaction builder (see frame/README.md):
    <eels>/.venv/bin/python frame/nethermind_run.py chainspec --spaceneth <nethermind>/src/Nethermind/Chains/spaceneth.json
    docker run ... (printed by the command above)
    <eels>/.venv/bin/python frame/nethermind_run.py send [--rpc http://127.0.0.1:8545]

`chainspec` writes frame/results/nethermind/chainspec.json: Nethermind's spaceneth dev chain
(Prague at genesis) plus every EIP that Nethermind's Eip8141Prototype fork enables on top of it,
which is Osaka, BPO1, BPO2, Amsterdam and EIP-8141 (list derived from Nethermind 71667a0
src/Nethermind/Nethermind.Specs/Forks), and one PQAA frame account per LMS parameter set.

`send` submits frame transactions with eth_sendRawTransaction and records what the mempool
accepted and what the chain included, with the receipts as Nethermind returns them.

`negatives` submits every EELS negative case (eels_run.negative_cases, strategy A, and
eels_strategy_b.negative_cases, strategy B), each from its own account in the chainspec, set up
as EELS sets it up (nonce 2, or 3 for the advanced-nonce replay; the wrong root where the case
needs it). It runs each transaction through EELS from the same pre-state and writes
results/nethermind/negatives.json: the outcome on each client, and for every transaction both
include, the transaction hash and gas per frame.

`rotation` sends every case of eels_rotation.cases (PqaaFrameAccountR.yul, frame/ROTATION.md),
each from its own account, its transactions in order. It compares, with EELS running the same
transactions from the same pre-state: each transaction's outcome, the status, execution gas and
state gas of every frame, the account's Rotated events, and the account's storage and nonce
afterwards. Writes results/nethermind/rotation.json. With `--strategy b` it does the same for
eels_rotation_b.cases (PqaaFrameAccountRB.yul) and writes results/nethermind/rotation-b.json.

`sponsor-cap` needs a node started with `--Mining.Enabled false` (from the same chainspec), so
that admitted transactions stay pending. It checks the mempool's limit of one pending
transaction per paymaster with code (Eip8141Constants.MaxPendingTxsUsingNonCanonicalPaymaster):
one account's sponsored transaction through the contract sponsor, then a second account's
sponsored transaction and sponsored rotation through it; the same with the EOA sponsor. Every
transaction is also run through EELS alone, from genesis, to show it is valid. Writes
results/nethermind/sponsor-cap.json.

`sponsor-state` sends, from drained PqaaFrameAccountR accounts, sponsored transactions paid by
contract sponsors that read state before approving payment (their own storage, SELFBALANCE,
NUMBER, TIMESTAMP), and a stateless control. Each is run through EELS alone, from genesis, to
show it is valid. Nethermind's mempool simulates the validation prefix with
FrameTxValidationTracer, which bans these reads. Writes results/nethermind/sponsor-state.json.

`sponsor-sig` sends sponsored transactions paid by SigSponsor (yul/SigSponsor.yul), which pays
only if signature entry 1 is its authoriser's secp256k1 signature over the canonical hash: no
state read. Authorised transactions and rotations, and three unauthorised variants. Writes
results/nethermind/sponsor-sig.json.
"""

import argparse
import json
import pathlib
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as erot  # noqa: E402
import eels_rotation_b as erotb  # noqa: E402
import eels_strategy_b as eb  # noqa: E402
import strategy_b as sb  # noqa: E402

B_CONFIGS = [(5, 2), (6, 3)]  # strategy B accounts: H5/W2 and H10/W4


def b_sender(key) -> "er.Address":
    return er.Address(int.from_bytes(bytes(er.sender_of(key)), "big") + 0x1000)

# The negative cases: one account per case, at NEG_BASE + 0x100 + i (strategy A) and
# NEG_BASE + 0x200 + i (strategy B); a cross-account case runs at its account + 0x10000.
# The rotation cases: NEG_BASE + 0x300 + i.
NEG_BASE = 0x9A9B000000000000000000000000000000000000

OUT = ROOT / "results" / "nethermind"
CHAIN_ID = 0x63  # spaceneth
# Timestamp-activated EIPs of Osaka..Amsterdam and EIP-8141 not already in spaceneth.json.
EXTRA_TIMESTAMP_EIPS = [
    7594, 7823, 7825, 7883, 7918, 7934, 7939, 7951,  # Osaka
    2780, 7708, 7778, 7843, 7928, 7954, 7976, 7981, 8024, 8037, 8038, 8246, 8282,  # Amsterdam
    8141,
]


def _addr(n: int) -> "er.Address":
    return er.Address(n)


def _int(a) -> int:
    return int.from_bytes(bytes(a), "big")


def negative_plan() -> list:
    """Every EELS negative case, rebuilt for Nethermind's chain id with its own sender. Each
    entry: label, expect, tx, the account it runs at (address, code, storage, nonce), and any
    extra accounts it needs."""
    key = er.make_key(5, 2)
    plan = []
    n_a = len(er.negative_cases())
    for i in range(n_a):
        sender = _addr(NEG_BASE + 0x100 + i)
        name, rejected, tx, kw = er.negative_cases(sender=sender, chain_id=CHAIN_ID,
                                                   other=_addr(_int(sender) + 0x10000))[i]
        plan.append(dict(label="a/" + name, strategy="a", expect="rejected" if rejected else "included", tx=tx,
                         account=kw["sender"], code=er.ACCOUNT_CODE,
                         storage=kw.get("storage") or er.account_storage(key), account_nonce=kw["account_nonce"],
                         extra=kw.get("extra") or {}))
    n_b = len(eb.negative_cases())
    for i in range(n_b):
        sender = _addr(NEG_BASE + 0x200 + i)
        c = eb.negative_cases(sender=sender, chain_id=CHAIN_ID, other=_addr(_int(sender) + 0x10000))[i]
        plan.append(dict(label="b/" + c["name"], strategy="b", expect=c["expect"], tx=eb.to_tx(c["j"], c["sig"], key),
                         account=c["sender"], code=c["code"], storage=er.account_storage(key),
                         account_nonce=c["account_nonce"], extra={}))
    assert len({str(p["account"]) for p in plan}) == len(plan), "one account per case"
    return plan


def rotation_plan(strategy: str = "a") -> list:
    """Every eels_rotation case (strategy a: PqaaFrameAccountR) or eels_rotation_b case (b:
    PqaaFrameAccountRB), for Nethermind's chain id, each from its own account."""
    mod, base = (erot, 0x300) if strategy == "a" else (erotb, 0x700)
    plan = []
    for i in range(len(mod.cases())):
        account = _addr(NEG_BASE + base + i)
        c = mod.cases(sender=account, chain_id=CHAIN_ID)[i]
        plan.append(dict(c, account=account, code=c.get("code", erot.CODE_R)))
    return plan


# Contract sponsors for sponsor-state: each reads one kind of state, then approves payment
# (PUSH1 1, PUSH0, PUSH0, APPROVE). Address, code, storage.
APPROVE_PAYMENT = bytes.fromhex("60015f5faa")
STATE_SPONSORS = [
    # Pays only while its own storage slot 0 is non-zero: PUSH0 SLOAD ISZERO PUSH1 0x0b JUMPI,
    # approve, JUMPDEST PUSH0 PUSH0 REVERT. The natural "sponsor can be switched off".
    ("sload-own-flag", _addr(0x9A9C000000000000000000000000000000000001),
     bytes.fromhex("5f5415600b57") + APPROVE_PAYMENT + bytes.fromhex("5b5f5ffd"), {0: 1}),
    ("selfbalance", _addr(0x9A9C000000000000000000000000000000000002), bytes.fromhex("4750") + APPROVE_PAYMENT, {}),
    ("number", _addr(0x9A9C000000000000000000000000000000000003), bytes.fromhex("4350") + APPROVE_PAYMENT, {}),
    ("timestamp", _addr(0x9A9C000000000000000000000000000000000004), bytes.fromhex("4250") + APPROVE_PAYMENT, {}),
]


def sponsor_state_plan() -> list:
    """(label, sponsor address, account, rotation?) for sponsor-state; one drained account each."""
    rows = [(f"{name}: sponsored transaction", a, False) for name, a, _, _ in STATE_SPONSORS]
    rows.insert(1, ("sload-own-flag: sponsored rotation", STATE_SPONSORS[0][1], True))
    rows.append(("stateless control (test sponsor): sponsored transaction", erot.SPONSOR, False))
    rows.append(("stateless control (test sponsor): sponsored rotation", erot.SPONSOR, True))
    return [dict(label=l, sponsor=sp, rotation=rot, account=_addr(NEG_BASE + 0x500 + i))
            for i, (l, sp, rot) in enumerate(rows)]


SIG_CASES = [
    # (label, sponsor kind, rotation?, expected outcome on both clients)
    ("authorised sponsored transaction", "sig", False, "included"),
    ("authorised sponsored rotation", "sig", True, "included"),
    ("entry 1 signed by another key", "sig-other-key", False, "rejected"),
    ("no entry 1", "sig-no-entry", False, "rejected"),
    ("entry 1 by the authoriser over an explicit digest", "sig-explicit-msg", False, "rejected"),
]


def sponsor_sig_accounts() -> list:
    return [_addr(NEG_BASE + 0x600 + i) for i in range(len(SIG_CASES))]


def sponsor_cap_accounts() -> list:
    """Drained PqaaFrameAccountR accounts (T0, R, nonce 1, balance 0) for sponsor-cap."""
    return [_addr(NEG_BASE + 0x400 + i) for i in range(7)]


def chainspec(spaceneth: pathlib.Path) -> None:
    spec = json.loads(spaceneth.read_text())
    spec["name"] = "PqaaFrames"
    for eip in EXTRA_TIMESTAMP_EIPS:
        spec["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    accounts = spec["accounts"]
    # EIP-8282 builder deposit and exit request predeploys (Amsterdam; in EELS Bogota too). Code
    # from Nethermind's bal_code_changes_blocktest.json fixture; its keccak matches
    # Eip8282Constants.BuilderDepositCodeHash and BuilderExitCodeHash.
    accounts.update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    for lms_type, ots_type in er.CONFIGS:
        key = er.make_key(lms_type, ots_type)
        accounts[str(er.sender_of(key))] = {
            "balance": hex(10**21),
            "nonce": "0x1",
            "code": "0x" + er.ACCOUNT_CODE.hex(),
            "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in er.account_storage(key).items()},
        }
    accounts[str(er.RECIPIENT)] = {"balance": "0x1"}
    for lms_type, ots_type in B_CONFIGS:
        key = er.make_key(lms_type, ots_type)
        accounts[str(b_sender(key))] = {
            "balance": hex(10**21),
            "nonce": "0x1",
            "code": "0x" + eb.CODE_B.hex(),
            "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in er.account_storage(key).items()},
        }
    # M1: a second PQAA account holding the H5/W2 key, named as payer for that key's sender.
    k52 = er.make_key(5, 2)
    accounts[str(er.PAYER)] = {
        "balance": hex(10**21),
        "nonce": "0x1",
        "code": "0x" + er.ACCOUNT_CODE.hex(),
        "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in er.account_storage(k52).items()},
    }
    # The negative cases (negatives): one account each.
    for p in negative_plan():
        accounts[str(p["account"])] = {
            "balance": hex(10**21),
            "nonce": hex(p["account_nonce"]),
            "code": "0x" + p["code"].hex(),
            "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in p["storage"].items()},
        }
        for addr, acct in p["extra"].items():
            # Only PAYER (M1), already above with the same code and storage.
            assert str(addr) == str(er.PAYER) and bytes(acct.code) == er.ACCOUNT_CODE, addr
    accounts[str(erot.SPONSOR)] = {"balance": hex(erot.SPONSOR_BALANCE), "code": "0x" + erot.SPONSOR_CODE.hex()}
    accounts[str(erot.EOA_SPONSOR)] = {"balance": hex(erot.SPONSOR_BALANCE)}
    for name, a, code, storage in STATE_SPONSORS:
        accounts[str(a)] = {"balance": hex(erot.SPONSOR_BALANCE), "code": "0x" + code.hex(),
                            "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in storage.items()}}
    accounts[str(erot.SIG_SPONSOR)] = {"balance": hex(erot.SPONSOR_BALANCE),
                                       "code": "0x" + erot.SIG_SPONSOR_CODE.hex()}
    accounts[str(erot.P256_SPONSOR)] = {"balance": hex(erot.SPONSOR_BALANCE),
                                        "code": "0x" + erot.P256_SPONSOR_CODE.hex()}
    for a in sponsor_cap_accounts() + [p["account"] for p in sponsor_state_plan()] + sponsor_sig_accounts():
        accounts[str(a)] = {
            "balance": "0x0",
            "nonce": "0x1",
            "code": "0x" + erot.CODE_R.hex(),
            "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in erot.storage(erot.T0, erot.R).items()},
        }
    for p in rotation_plan("a") + rotation_plan("b"):
        accounts[str(p["account"])] = {
            "balance": hex(p["balance"]),
            "nonce": hex(p["account_nonce"]),
            "code": "0x" + p["code"].hex(),
            "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in p["storage"].items()},
        }
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / "chainspec.json"
    path.write_text(json.dumps(spec, indent=2) + "\n")
    print("wrote", path)
    print(
        "docker run --rm -d --name pqaa-nethermind -p 127.0.0.1:8545:8545 "
        f"-v {OUT}:/pqaa nethermindeth/nethermind:master-71667a0 --config spaceneth "
        "--Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 "
        "--JsonRpc.EnabledModules Eth,Net,Web3,TxPool,Debug,Trace"
    )


def rpc(url: str, method: str, params: list):
    req = urllib.request.Request(
        url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def wait_receipt(url: str, tx_hash: str, timeout: float = 30.0):
    end = time.time() + timeout
    while time.time() < end:
        r = rpc(url, "eth_getTransactionReceipt", [tx_hash]).get("result")
        if r:
            return r
        time.sleep(0.5)
    return None


def send(url: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    nonces = {}
    results = []

    def submit(label, key, q, grind=1, verify_gas=er.VERIFY_GAS_LIMIT, expect="included"):
        nonce = nonces.get((key.lms_type, key.ots_type), 1)
        signer = er.LmsSigner(key, q, grind)
        tx = er.build_tx(signer, nonce, verify_gas=verify_gas, chain_id=CHAIN_ID)
        raw = "0x" + bytes(tx.rlp()).hex()
        resp = rpc(url, "eth_sendRawTransaction", [raw])
        row = dict(label=label, h=key.h, w=key.w, grind=grind, nonce=nonce, q=q, verify_gas_limit=verify_gas,
                   chain_hashes=signer.last_hashes, expect=expect, raw_bytes=len(raw) // 2 - 1)
        if "error" in resp:
            row.update(pool="rejected", pool_error=resp["error"].get("message"))
        else:
            row.update(pool="accepted", tx_hash=resp["result"])
            rcpt = wait_receipt(url, resp["result"])
            row["receipt"] = rcpt
            if rcpt:
                nonces[(key.lms_type, key.ots_type)] = nonce + 1
        results.append(row)
        print(json.dumps({k: v for k, v in row.items() if k != "receipt"}))
        return row

    k52 = er.make_key(5, 2)
    k53 = er.make_key(5, 3)
    k54 = er.make_key(5, 4)
    k51 = er.make_key(5, 1)
    k62 = er.make_key(6, 2)
    k63 = er.make_key(6, 3)

    # Accepted and included: W1, W2, W4 under a 290k VERIFY limit, spec §3.3 C and ground C.
    for key in (k51, k52, k53, k62, k63):
        for grind in (1, 256):
            nonce = nonces.get((key.lms_type, key.ots_type), 1)
            submit(f"h{key.h}w{key.w}-g{grind}", key, er.K * nonce, grind)
    # W8 needs ~1M+ gas: a VERIFY limit that would execute is over MAX_VERIFY_GAS, so the pool refuses it.
    submit("h5w8-limit-1.6M", k54, er.K * 1, 1, verify_gas=1_600_000, expect="pool-rejected")
    # A wrong leaf index (outside [K*nonce, K*nonce+K)) fails VERIFY: refused at admission.
    nonce = nonces.get((5, 2), 1)
    submit("h5w2-q-out-of-range", k52, er.K * nonce + er.K, 1, expect="rejected")
    # M1: the account named as payer for another sender must refuse to approve.
    nonce = nonces.get((5, 2), 1)
    signer = er.LmsSigner(k52, er.K * nonce)
    tx = er.build_sponsored_tx(signer, nonce, chain_id=CHAIN_ID)
    resp = rpc(url, "eth_sendRawTransaction", ["0x" + bytes(tx.rlp()).hex()])
    row = dict(label="h5w2-payer-for-another-sender", h=k52.h, w=k52.w, nonce=nonce, q=er.K * nonce,
               expect="rejected", pool="rejected" if "error" in resp else "accepted",
               pool_error=resp.get("error", {}).get("message"), tx_hash=resp.get("result"))
    if row["tx_hash"]:
        row["receipt"] = wait_receipt(url, row["tx_hash"], timeout=10)
    results.append(row)
    print(json.dumps({k: v for k, v in row.items() if k != "receipt"}))
    # Strategy B (PqaaFrameAccountB): nonce 1 at max_fee = cap, nonce 2 at half the cap (both
    # included), nonce 3 above the cap (refused). The dev chain seals each transaction at once,
    # so same-nonce fee replacement is shown on EELS (eels_strategy_b.py), not here.
    for lms_type, ots_type in B_CONFIGS:
        key = er.make_key(lms_type, ots_type)
        sender = b_sender(key)
        for nonce, max_fee, label in ((1, eb.CAP, "b-n1"), (2, eb.CAP // 2, "b-n2-half-cap"),
                                      (3, eb.CAP + 1, "b-n3-above-cap")):
            j = eb.tx_json(key, nonce, max_fee=max_fee, sender=sender, chain_id=CHAIN_ID)
            q = er.K * nonce
            d = sb.fee_agnostic_digest(j)
            sig = key.sign(q, d, key.randomiser(q))
            tx = eb.to_tx(j, sig, key)
            resp = rpc(url, "eth_sendRawTransaction", ["0x" + bytes(tx.rlp()).hex()])
            row = dict(label=f"h{key.h}w{key.w}-{label}", strategy="b", h=key.h, w=key.w, nonce=nonce, q=q,
                       expect="rejected" if max_fee > eb.CAP else "included",
                       chain_hashes=key.chain_hashes(q, d, key.randomiser(q)), tx_json=j, signature="0x" + sig.hex())
            if "error" in resp:
                row.update(pool="rejected", pool_error=resp["error"].get("message"))
            else:
                row.update(pool="accepted", tx_hash=resp["result"])
                row["receipt"] = wait_receipt(url, resp["result"])
            results.append(row)
            print(json.dumps({k: v for k, v in row.items() if k not in ("receipt", "tx_json", "signature")}))
    (OUT / "send.json").write_text(json.dumps(results, indent=2) + "\n")
    print("wrote", OUT / "send.json")


def negatives(url: str) -> None:
    """Submit every negative case; run the same transaction on EELS from the same pre-state."""
    key = er.make_key(5, 2)
    out = []
    for p in negative_plan():
        raw = "0x" + bytes(p["tx"].rlp()).hex()
        resp = rpc(url, "eth_sendRawTransaction", [raw])
        row = dict(label=p["label"], strategy=p["strategy"], expect=p["expect"], account=str(p["account"]))
        if "error" in resp:
            row.update(nethermind="rejected", pool_error=resp["error"].get("message"))
        else:
            rcpt = wait_receipt(url, resp["result"], timeout=15)
            row.update(nethermind="included" if rcpt else "pending", tx_hash=resp["result"])
            if rcpt:
                row.update(nethermind_frames=[int(f["executionGasUsed"], 16) for f in rcpt["frameReceipts"]],
                           nethermind_tx_gas=int(rcpt["gasUsed"], 16), block=int(rcpt["blockNumber"], 16))
        res = er.run(p["tx"], key, p["account_nonce"], chain_id=CHAIN_ID, storage=p["storage"], sender=p["account"],
                     code=p["code"], extra=p["extra"] or None)
        if res.rejected_transactions:
            row.update(eels="rejected", eels_error=str(res.rejected_transactions[0].error)[:200])
        else:
            e = res.receipts[0]
            row.update(eels="included", eels_tx_hash=str(e.transaction_hash),
                       eels_frames=[int(f.gas_used) for f in e.frame_receipts], eels_tx_gas=int(e.cumulative_gas_used))
        row["agree"] = row["nethermind"] == row["eels"] == row["expect"]
        if row["nethermind"] == row["eels"] == "included":
            row["gas_equal"] = (row["tx_hash"] == row["eels_tx_hash"] and row["nethermind_frames"] == row["eels_frames"]
                                and row["nethermind_tx_gas"] == row["eels_tx_gas"])
            row["agree"] = row["agree"] and row["gas_equal"]
        out.append(row)
        print(json.dumps({k: row.get(k) for k in ("label", "expect", "nethermind", "eels", "agree")}),
              (row.get("pool_error") or "")[:80])
    (OUT / "negatives.json").write_text(json.dumps(out, indent=2) + "\n")
    bad = [r["label"] for r in out if not r["agree"]]
    inc = sum(r["nethermind"] == "included" for r in out)
    print(f"{len(out)} cases, {inc} included, {len(out) - inc} rejected; disagreements: {bad or 'none'}")


def rotation(url: str, strategy: str = "a") -> None:
    """Send every rotation case; compare each step and the account afterwards with EELS."""
    out = []
    for p in rotation_plan(strategy):
        acct = p["account"]
        steps_e, post_e, nonce_e = erot.run_block(p["txs"], p["storage"], p["account_nonce"], account=acct,
                                                  chain_id=CHAIN_ID, balance=p["balance"], code=p["code"])
        steps = []
        for t, e in zip(p["txs"], steps_e):
            resp = rpc(url, "eth_sendRawTransaction", ["0x" + bytes(t.rlp()).hex()])
            if "error" in resp:
                n = dict(outcome="rejected", pool_error=resp["error"].get("message"))
            else:
                rcpt = wait_receipt(url, resp["result"], timeout=15)
                if not rcpt:
                    n = dict(outcome="pending", tx_hash=resp["result"])
                else:
                    fr = rcpt["frameReceipts"]
                    n = dict(outcome="included", tx_hash=resp["result"], frames=[int(f["status"], 16) for f in fr],
                             frame_gas=[int(f["executionGasUsed"], 16) for f in fr],
                             frame_state_gas=[int(f["stateGasUsed"], 16) for f in fr],
                             rotated=[[int(x, 16) for x in lg["topics"][1:]] for f in fr for lg in f["logs"]
                                      if lg["address"].lower() == str(acct).lower()])
            e_rot = [[int.from_bytes(bytes(x), "big") for x in lg.topics[1:]] for lg in e.get("logs", [])
                     if str(lg.address).lower() == str(acct).lower()]
            same = n["outcome"] == e["outcome"]
            if same and n["outcome"] == "included":
                same = (n["tx_hash"] == e["tx_hash"] and n["frames"] == e["frames"] and n["frame_gas"] == e["frame_gas"]
                        and n["frame_state_gas"] == e["frame_state_gas"] and n["rotated"] == e_rot)
            steps.append(dict(nethermind=n, eels={k: v for k, v in e.items() if k != "logs"}, same=same))
        slots = {k: int(rpc(url, "eth_getStorageAt", [str(acct), hex(k), "latest"])["result"], 16) for k in range(6)}
        nonce_n = int(rpc(url, "eth_getTransactionCount", [str(acct), "latest"])["result"], 16)
        # Retired-tree records: the slots EELS reports set, read back from Nethermind.
        retired_n = {k for k in post_e["retired"]
                     if int(rpc(url, "eth_getStorageAt", [str(acct), hex(k), "latest"])["result"], 16)}
        state_same = (slots == {k: post_e[k] for k in range(6)} and nonce_n == nonce_e
                      and retired_n == post_e["retired"])
        got = [s["nethermind"]["outcome"] if s["nethermind"]["outcome"] != "included" else s["nethermind"]["frames"]
               for s in steps]
        row = dict(case=p["name"], account=str(acct), expect=p["expect"], nethermind=got,
                   steps_same=all(s["same"] for s in steps), state_same=state_same,
                   matches_expect=got == p["expect"], steps=steps)
        row["agree"] = row["steps_same"] and row["state_same"] and row["matches_expect"]
        out.append(row)
        print(json.dumps({k: row[k] for k in ("case", "nethermind", "steps_same", "state_same", "agree")}))
    name = "rotation.json" if strategy == "a" else "rotation-b.json"
    (OUT / name).write_text(json.dumps(out, indent=2, default=str) + "\n")
    bad = [r["case"] for r in out if not r["agree"]]
    n_tx = sum(len(r["steps"]) for r in out)
    inc = sum(s["nethermind"]["outcome"] == "included" for r in out for s in r["steps"])
    print(f"{len(out)} cases, {n_tx} transactions ({inc} included); disagreements: {bad or 'none'}")


def compare() -> None:
    """Replay every transaction Nethermind included through EELS, byte-identical (deterministic
    signing, same chain id and nonce), and compare transaction hash and gas per frame."""
    rows = json.loads((OUT / "send.json").read_text())
    out = []
    for r in rows:
        if not r.get("receipt"):
            continue
        key = er.make_key(4 + r["h"] // 5, {1: 1, 2: 2, 4: 3, 8: 4}[r["w"]])
        if r.get("strategy") == "b":
            tx = eb.to_tx(r["tx_json"], bytes.fromhex(r["signature"][2:]), key)
            res = er.run(tx, key, r["nonce"], chain_id=CHAIN_ID, sender=b_sender(key), code=eb.CODE_B)
        else:
            signer = er.LmsSigner(key, r["q"], r["grind"])
            tx = er.build_tx(signer, r["nonce"], verify_gas=r["verify_gas_limit"], chain_id=CHAIN_ID)
            res = er.run(tx, key, r["nonce"], chain_id=CHAIN_ID)
        e = res.receipts[0]
        n = r["receipt"]
        nf = [int(f["executionGasUsed"], 16) for f in n["frameReceipts"]]
        ef = [f.gas_used for f in e.frame_receipts]
        row = dict(label=r["label"], tx_hash_equal=str(e.transaction_hash) == r["tx_hash"],
                   nethermind_frames=nf, eels_frames=ef, nethermind_tx_gas=int(n["gasUsed"], 16),
                   eels_tx_gas=int(e.cumulative_gas_used), block=int(n["blockNumber"], 16),
                   chain_hashes=r["chain_hashes"])
        row["equal"] = row["tx_hash_equal"] and nf == ef and row["nethermind_tx_gas"] == row["eels_tx_gas"]
        out.append(row)
        print(json.dumps(row))
    (OUT / "compare.json").write_text(json.dumps(out, indent=2) + "\n")
    print("all equal:", all(r["equal"] for r in out), f"({len(out)} transactions)")


ATTACKER = er.EOA(key=0xBAD)


def sponsored_tx(acct, kind: str, rotation: bool):
    """A drained account's sponsored transaction (T0 at nonce 1) or rotation (R, leaf 0). `kind`:
    contract (the open test sponsor), eoa, sig (SigSponsor, entry 1 by the authoriser),
    sig-other-key (entry 1 by another key), sig-no-entry, sig-explicit-msg (the authoriser over
    an explicit digest instead of the canonical hash)."""
    target = {"contract": erot.SPONSOR, "eoa": erot.EOA_SPONSOR}.get(kind, erot.SIG_SPONSOR)
    sp = erot.Frame(mode=1, flags=1, target=target, gas_limit=10_000, state_gas_limit=0)
    first = erot.verify_frame(erot.RECOVERY_TAG if rotation else b"", flags=2, gas=erot.SPONSORED_VERIFY_GAS)
    frames = [first, sp] + ([erot.self_frame(erot.rotate_data(erot.T1))] if rotation else [])
    extra = {"contract": [], "eoa": [erot.EOA_SPONSOR], "sig": [erot.AUTHORISER], "sig-other-key": [ATTACKER],
             "sig-no-entry": [],
             "sig-explicit-msg": [er.FrameSignature(signer=erot.AUTHORISER, msg=b"\x42" * 32)]}[kind]
    key, q = (erot.R, 0) if rotation else (erot.T0, 4)
    return erot.tx(er.LmsSigner(key, q), 1, frames, chain_id=CHAIN_ID, sender=acct, extra_sigs=extra)


def eels_alone(t, acct) -> str:
    """The transaction alone through EELS, from the drained account's genesis state."""
    e, _, _ = erot.run_block([t], erot.storage(erot.T0, erot.R), account_nonce=1, account=acct,
                             chain_id=CHAIN_ID, balance=0)
    return e[0]["outcome"]


def sponsor_cap(url: str) -> None:
    """Mempool admission of sponsored transactions on a node that does not produce blocks."""
    if int(rpc(url, "eth_blockNumber", [])["result"], 16) != 0:
        sys.exit("sponsor-cap needs a fresh node started with --Mining.Enabled false")
    a1, a2, b1, b2, c1, c2, c3 = sponsor_cap_accounts()
    # (label, account, sponsor kind, rotation?, EELS alone, pool)
    steps = [
        ("contract-sponsor: account 1, sponsored transaction", a1, "contract", False, "included", "accepted"),
        ("contract-sponsor: account 2, sponsored transaction", a2, "contract", False, "included", "refused"),
        ("contract-sponsor: account 2, sponsored rotation", a2, "contract", True, "included", "refused"),
        ("eoa-sponsor: account 3, sponsored transaction", b1, "eoa", False, "included", "accepted"),
        ("eoa-sponsor: account 4, sponsored rotation", b2, "eoa", True, "included", "accepted"),
        # SigSponsor: a third party cannot occupy its one pending slot without the authoriser.
        ("sig-sponsor: account 5, entry 1 by another key", c1, "sig-other-key", False, "rejected", "refused"),
        ("sig-sponsor: account 6, authorised sponsored rotation", c2, "sig", True, "included", "accepted"),
        ("sig-sponsor: account 7, authorised sponsored transaction", c3, "sig", False, "included", "refused"),
    ]
    out = []
    for label, acct, kind, rotation, want_eels, expect in steps:
        t = sponsored_tx(acct, kind, rotation)
        e = eels_alone(t, acct)
        resp = rpc(url, "eth_sendRawTransaction", ["0x" + bytes(t.rlp()).hex()])
        got = "refused" if "error" in resp else "accepted"
        row = dict(label=label, account=str(acct), eels_alone=e, pool=got,
                   pool_error=resp.get("error", {}).get("message"), expect=expect,
                   ok=got == expect and e == want_eels)
        out.append(row)
        print(json.dumps(row))
    status = rpc(url, "txpool_status", [])["result"]
    print("txpool_status", status)
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "sponsor-cap.json").write_text(json.dumps(dict(steps=out, txpool_status=status), indent=2) + "\n")
    print("all as expected:", all(r["ok"] for r in out))


def sponsor_sig(url: str) -> None:
    """SigSponsor (yul/SigSponsor.yul): pays only for transactions its authoriser signed."""
    out = []
    for (label, kind, rotation, want), acct in zip(SIG_CASES, sponsor_sig_accounts()):
        t = sponsored_tx(acct, kind, rotation)
        e = eels_alone(t, acct)
        resp = rpc(url, "eth_sendRawTransaction", ["0x" + bytes(t.rlp()).hex()])
        if "error" in resp:
            n = dict(outcome="rejected", pool_error=resp["error"].get("message"))
        else:
            rcpt = wait_receipt(url, resp["result"], timeout=15)
            n = dict(outcome="included" if rcpt else "pending", tx_hash=resp["result"],
                     frames=[int(f["status"], 16) for f in rcpt.get("frameReceipts", [])] if rcpt else None)
        row = dict(label=label, account=str(acct), eels_alone=e, nethermind=n, expect=want,
                   ok=e == want and n["outcome"] == want)
        out.append(row)
        print(json.dumps(row))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "sponsor-sig.json").write_text(json.dumps(out, indent=2) + "\n")
    print("all as expected:", all(r["ok"] for r in out))


def sponsor_state(url: str) -> None:
    """Contract sponsors that read state in the validation prefix, against a stateless control."""
    extra = {a: er.Account(code=code, storage=storage, balance=erot.SPONSOR_BALANCE)
             for _, a, code, storage in STATE_SPONSORS}
    out = []
    for p in sponsor_state_plan():
        sp = erot.sponsor_frame(target=p["sponsor"])
        if p["rotation"]:
            key, q = erot.R, 0
            frames = [erot.verify_frame(erot.RECOVERY_TAG, flags=2, gas=erot.SPONSORED_VERIFY_GAS), sp,
                      erot.self_frame(erot.rotate_data(erot.T1))]
        else:
            key, q = erot.T0, 4
            frames = [erot.verify_frame(flags=2, gas=erot.SPONSORED_VERIFY_GAS), sp]
        t = erot.tx(er.LmsSigner(key, q), 1, frames, chain_id=CHAIN_ID, sender=p["account"])
        e, post_e, _ = erot.run_block([t], erot.storage(erot.T0, erot.R), account_nonce=1, account=p["account"],
                                      chain_id=CHAIN_ID, balance=0, extra=extra)
        resp = rpc(url, "eth_sendRawTransaction", ["0x" + bytes(t.rlp()).hex()])
        if "error" in resp:
            n = dict(outcome="refused", pool_error=resp["error"].get("message"))
        else:
            rcpt = wait_receipt(url, resp["result"], timeout=15)
            n = dict(outcome="included" if rcpt else "pending", tx_hash=resp["result"])
        control = p["sponsor"] == erot.SPONSOR
        row = dict(label=p["label"], account=str(p["account"]), sponsor=str(p["sponsor"]),
                   eels_alone=e[0]["outcome"], eels_frames=e[0].get("frames"), nethermind=n,
                   ok=e[0]["outcome"] == "included" and n["outcome"] == ("included" if control else "refused"))
        out.append(row)
        print(json.dumps(row))
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "sponsor-state.json").write_text(json.dumps(out, indent=2) + "\n")
    print("all as expected:", all(r["ok"] for r in out))


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("chainspec")
    c.add_argument("--spaceneth", required=True)
    s = sub.add_parser("send")
    s.add_argument("--rpc", default="http://127.0.0.1:8545")
    sub.add_parser("compare")
    n = sub.add_parser("negatives")
    n.add_argument("--rpc", default="http://127.0.0.1:8545")
    r = sub.add_parser("rotation")
    r.add_argument("--rpc", default="http://127.0.0.1:8545")
    r.add_argument("--strategy", choices=["a", "b"], default="a")
    sg = sub.add_parser("sponsor-sig")
    sg.add_argument("--rpc", default="http://127.0.0.1:8545")
    ss = sub.add_parser("sponsor-state")
    ss.add_argument("--rpc", default="http://127.0.0.1:8545")
    sc = sub.add_parser("sponsor-cap")
    sc.add_argument("--rpc", default="http://127.0.0.1:8545")
    args = ap.parse_args()
    if args.cmd == "chainspec":
        chainspec(pathlib.Path(args.spaceneth))
    elif args.cmd == "send":
        send(args.rpc)
    elif args.cmd == "negatives":
        negatives(args.rpc)
    elif args.cmd == "rotation":
        rotation(args.rpc, args.strategy)
    elif args.cmd == "sponsor-sig":
        sponsor_sig(args.rpc)
    elif args.cmd == "sponsor-state":
        sponsor_state(args.rpc)
    elif args.cmd == "sponsor-cap":
        sponsor_cap(args.rpc)
    else:
        compare()


if __name__ == "__main__":
    main()
