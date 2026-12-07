"""Phase 5 scenarios for frame/nethermind_engine.py (direct block validation, EELS against Nethermind).

Each scenario builds blocks with EELS, imports them into Nethermind with the Engine API, and writes
frame/results/nethermind-engine/<scenario>.json. A scenario returns True when every comparison agrees.
"""

import json
import pathlib
import subprocess
import tempfile

import eels_run as er
import eels_rotation as erot
import eels_strategy_b as eb  # noqa: F401  (negative_plan uses it)
import nethermind_engine as ne
import nethermind_run as nr

ROOT = pathlib.Path(__file__).resolve().parent


# Accounts whose VERIFY code has a side effect before approving (APPROVE scope 3: payment and
# execution; PUSH1 3 PUSH0 PUSH0 APPROVE). VERIFY frames run as STATICCALL except for APPROVE, so
# each must make the frame fail and the transaction invalid; the control approves and nothing else.
APPROVE_ALL = bytes.fromhex("60035f5faa")
VERIFY_EFFECTS = [
    ("control: approve only", bytes()),
    ("SSTORE", bytes.fromhex("60015f55")),            # PUSH1 1 PUSH0 SSTORE
    ("TSTORE", bytes.fromhex("60015f5d")),            # PUSH1 1 PUSH0 TSTORE
    ("LOG0", bytes.fromhex("5f5fa0")),                # PUSH0 PUSH0 LOG0
    # CALL with value 1 to the recipient: PUSH0 x4, PUSH1 1, PUSH20 recipient, GAS, CALL, POP
    ("CALL with value", bytes.fromhex("5f5f5f5f6001") + b"\x73" + bytes(er.RECIPIENT) + bytes.fromhex("5af150")),
    # The same CALL with value 0: allowed in a static context, so the transaction is valid.
    ("CALL without value (control)", bytes.fromhex("5f5f5f5f5f") + b"\x73" + bytes(er.RECIPIENT) + bytes.fromhex("5af150")),
    ("CREATE", bytes.fromhex("5f5f5ff050")),                     # PUSH0 x3 CREATE POP
    ("CREATE2", bytes.fromhex("5f5f5f5ff550")),                  # PUSH0 x4 CREATE2 POP
    ("SELFDESTRUCT", b"\x73" + bytes(er.RECIPIENT) + b"\xff"),    # PUSH20 recipient SELFDESTRUCT
    # Into WRITER (SSTORE slot 0 := 1): the inner call fails under the static context, the outer
    # VERIFY code goes on and approves. Valid, and WRITER's storage (and the account's) must not change.
    ("CALL without value into a storage writer (control: inner call fails, nothing written)",
     bytes.fromhex("5f5f5f5f5f") + b"\x73" + bytes.fromhex("9a9d00000000000000000000000000000000ffff") + bytes.fromhex("5af150")),
    ("DELEGATECALL into a storage writer (control: inner call fails, nothing written)",
     bytes.fromhex("5f5f5f5f") + b"\x73" + bytes.fromhex("9a9d00000000000000000000000000000000ffff") + bytes.fromhex("5af450")),
]
WRITER = er.Address(0x9A9D00000000000000000000000000000000FFFF)
WRITER_CODE = bytes.fromhex("60015f5500")  # PUSH1 1 PUSH0 SSTORE STOP
VERIFY_BASE = 0x9A9D000000000000000000000000000000000000


def verify_effect_accounts() -> list:
    return [(label, er.Address(VERIFY_BASE + 1 + i), code + APPROVE_ALL) for i, (label, code) in enumerate(VERIFY_EFFECTS)]


def genesis_accounts() -> dict:
    """Accounts added to nethermind_run.py's chainspec for these scenarios (address -> chainspec entry)."""
    accounts = {}
    for _, addr, code in verify_effect_accounts():
        accounts[str(addr)] = {"balance": hex(10**21), "nonce": "0x1", "code": "0x" + code.hex()}
    accounts[str(WRITER)] = {"balance": "0x0", "code": "0x" + WRITER_CODE.hex()}
    accounts[str(REORG_ACCOUNT)] = {
        "balance": hex(10**21), "nonce": "0x1", "code": "0x" + erot.CODE_R.hex(),
        "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in erot.storage(erot.T0, erot.R).items()}}
    accounts.update(scenario_accounts())
    return accounts


REORG_ACCOUNT = er.Address(0x9A9E000000000000000000000000000000000001)
SAME_ACCOUNT = er.Address(0x9A9E000000000000000000000000000000000006)    # R account (T0, R) for same-block cases
REPLACE_ACCOUNT = er.Address(0x9A9E000000000000000000000000000000000003)  # PqaaFrameAccount, H5/W2 key
EXH_OP_ACCOUNT = er.Address(0x9A9E000000000000000000000000000000000004)   # R account at nonce 7: T0's last window
EXH_REC_ACCOUNT = er.Address(0x9A9E000000000000000000000000000000000005)  # R account, recovery floor 31 (last leaf)


def _storage(st: dict) -> dict:
    return {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in st.items()}


def scenario_accounts() -> dict:
    """Fixed accounts of the replacement and exhaustion scenarios."""
    return {
        str(REPLACE_ACCOUNT): {"balance": hex(10**21), "nonce": "0x1", "code": "0x" + er.ACCOUNT_CODE.hex(),
                               "storage": _storage(er.account_storage(er.make_key(5, 2)))},
        str(EXH_OP_ACCOUNT): {"balance": hex(10**21), "nonce": "0x7", "code": "0x" + erot.CODE_R.hex(),
                              "storage": _storage(erot.storage(erot.T0, erot.R))},
        str(SAME_ACCOUNT): {"balance": hex(10**21), "nonce": "0x1", "code": "0x" + erot.CODE_R.hex(),
                            "storage": _storage(erot.storage(erot.T0, erot.R))},
        str(EXH_REC_ACCOUNT): {"balance": hex(10**21), "nonce": "0x1", "code": "0x" + erot.CODE_R.hex(),
                               "storage": _storage(erot.storage(erot.T0, erot.R, floor=31))},
    }


def _pool_outcomes() -> dict:
    """What Nethermind's mempool did with each negative case in Phase 1 (results/nethermind/negatives.json)."""
    rows = json.loads((ROOT / "results" / "nethermind" / "negatives.json").read_text())
    return {r["label"]: dict(pool=r["nethermind"], pool_error=r.get("pool_error")) for r in rows}


def negatives(node: ne.Node, spec: dict) -> bool:
    """Every EELS negative case (strategy A and B), each as the only transaction of a block on genesis.
    The block is valid exactly when the transaction is; Nethermind's answer is a consensus verdict.
    Next to it: what the mempool did with the same transaction in Phase 1."""
    chain = ne.Chain(node, spec)
    rows = [dict(case="genesis: empty block 1", **ne.check_genesis(chain))]
    pool = _pool_outcomes()
    for p in nr.negative_plan():
        b = chain.build(chain.genesis["hash"], [p["tx"]], labels=[p["label"]])
        row = dict(case=p["label"], expect=p["expect"], **chain.check(b), **pool.get(p["label"], {}))
        row["matches_expect"] = (row["verdict"] == "valid") == (p["expect"] == "included")
        row["agree"] = row["agree"] and row["matches_expect"]
        if row["verdict"] == "valid":
            rc = b.receipt(0)
            row.update(block=b.hash, eels_tx_gas=int(rc.cumulative_gas_used),
                       eels_frames=[int(f.gas_used) for f in rc.frame_receipts])
        rows.append(row)
        print(json.dumps({k: row.get(k) for k in ("case", "expect", "verdict", "eels", "pool", "agree")}),
              row["nethermind_error"][:90])
    ne.write("negatives", rows)
    bad = [r["case"] for r in rows if not r["agree"]]
    print(f"{len(rows)} blocks; disagreements: {bad or 'none'}")
    return not bad


def rotation(node: ne.Node, spec: dict) -> bool:
    """Every eels_rotation case: one block per transaction, in order, from the case's own account.
    A transaction EELS rejects is offered in its own block (Nethermind must refuse it, naming the
    transaction) and the case continues from the previous block without it. At the end, the account's
    storage (slots 0-5 and the retired-tree records) and nonce on Nethermind's chain must equal EELS's."""
    chain = ne.Chain(node, spec)
    rows = [dict(case="genesis: empty block 1", **ne.check_genesis(chain))]
    for p in nr.rotation_plan():
        acct = p["account"]
        tip = chain.genesis["hash"]
        steps = []
        for i, tx in enumerate(p["txs"]):
            b = chain.build(tip, [tx])
            v = chain.check(b)
            step = dict(tx=i, **v)
            if v["verdict"] == "valid":
                rc = b.receipt(0)
                step["eels_frames"] = [int(f.status) for f in rc.frame_receipts]
                fc = node.forkchoice(b.hash, finalized=chain.genesis["hash"])
                step["forkchoice"] = fc["payloadStatus"]["status"]
                tip = b.hash
            steps.append(step)
        # Nethermind's view of the account at the case's tip, against EELS's post-state there.
        post = chain.blocks[tip]["alloc"][er.Address(str(acct))] if tip != chain.genesis["hash"] else None
        at = {"blockHash": tip}
        n_slots = {k: node.storage(acct, k, at) for k in range(6)}
        e_store = {int(k): int(v) for k, v in post.storage.root.items()} if post else {}
        e_slots = {k: e_store.get(k, 0) if post else None for k in range(6)}
        # Retired-tree records (slots >= 6) EELS has set, read back from Nethermind.
        e_retired = {k for k, v in e_store.items() if k >= 6 and v}
        n_retired = {k for k in e_retired if node.storage(acct, k, {"blockHash": tip})}
        got = [s["eels_frames"] if s["verdict"] == "valid" else "rejected" for s in steps]
        row = dict(case=p["name"], account=str(acct), expect=p["expect"], got=got, steps=steps,
                   nethermind_slots=n_slots, eels_slots=e_slots)
        row["steps_agree"] = all(s["agree"] for s in steps)
        row["state_agree"] = post is None or (n_slots == e_slots and n_retired == e_retired
                                              and node.nonce(acct, at) == int(post.nonce))
        row["retired_records"] = len(e_retired)
        row["matches_expect"] = got == p["expect"]
        row["agree"] = row["steps_agree"] and row["state_agree"] and row["matches_expect"]
        rows.append(row)
        print(json.dumps({k: row[k] for k in ("case", "got", "steps_agree", "state_agree", "agree")}))
    ne.write("rotation", rows)
    bad = [r["case"] for r in rows if not r["agree"]]
    print(f"{len(rows) - 1} cases; disagreements: {bad or 'none'}")
    return not bad


def _phase1_pool() -> dict:
    """Nethermind's mempool verdicts from Phase 1's controlled runs (a fresh pool per scenario, each
    sponsor's slot free): results/nethermind/sponsor-state.json and sponsor-cap.json."""
    st = json.loads((ROOT / "results" / "nethermind" / "sponsor-state.json").read_text())
    cap = json.loads((ROOT / "results" / "nethermind" / "sponsor-cap.json").read_text())
    out = {r["label"]: dict(pool=r["nethermind"]["outcome"], pool_error=r["nethermind"].get("pool_error")) for r in st}
    out.update({"cap:" + r["label"]: dict(pool=r["pool"], pool_error=r.get("pool_error")) for r in cap["steps"]})
    return out


def _pool(node: ne.Node, tx) -> dict:
    """Offer the transaction to Nethermind's mempool (the node produces no blocks by itself)."""
    r = node.rpc("eth_sendRawTransaction", ["0x" + bytes(tx.rlp()).hex()])
    return dict(pool="refused", pool_error=r["error"].get("message")) if "error" in r else dict(pool="accepted")


def mempool_refused(node: ne.Node, spec: dict) -> bool:
    """Transactions Nethermind's mempool refuses (Phase 1: sponsor-state, sponsor-cap), offered as blocks.
    Each is valid on EELS; a VALID block shows the refusal is mempool policy, not consensus. The
    mempool verdicts are those of Phase 1's controlled runs, not of this node's pool."""
    chain = ne.Chain(node, spec)
    phase1 = _phase1_pool()
    rows = [dict(case="genesis: empty block 1", **ne.check_genesis(chain))]
    for p in nr.sponsor_state_plan():
        sp = erot.sponsor_frame(target=p["sponsor"])
        if p["rotation"]:
            key, q = erot.R, 0
            frames = [erot.verify_frame(erot.REC, flags=2, gas=erot.SPONSORED_VERIFY_GAS), sp,
                      erot.self_frame(erot.rotate_data(erot.T1))]
        else:
            key, q = erot.T0, 4
            frames = [erot.verify_frame(flags=2, gas=erot.SPONSORED_VERIFY_GAS), sp]
        t = erot.tx(er.LmsSigner(key, q), 1, frames, chain_id=nr.CHAIN_ID, sender=p["account"])
        b = chain.build(chain.genesis["hash"], [t])
        row = dict(case="sponsor-state: " + p["label"], **chain.check(b), **phase1.get(p["label"], {}))
        rows.append(row)
        print(json.dumps({k: row.get(k) for k in ("case", "verdict", "eels", "pool", "agree")}))
    # Several sponsored transactions through one paymaster in one block: the mempool admits one pending
    # transaction per paymaster with code; consensus has no such limit.
    a1, a2, _, _, _, c2, c3 = nr.sponsor_cap_accounts()
    txs = [nr.sponsored_tx(a1, "contract", False), nr.sponsored_tx(a2, "contract", False),
           nr.sponsored_tx(c2, "sig", True), nr.sponsored_tx(c3, "sig", False)]
    b = chain.build(chain.genesis["hash"], txs)
    row = dict(case="sponsor-cap: 2 transactions through the contract sponsor and 2 through SigSponsor, one block",
               **chain.check(b),
               pool_phase1={k[4:]: v for k, v in phase1.items() if k.startswith("cap:")})
    rows.append(row)
    print(json.dumps({k: row.get(k) for k in ("case", "verdict", "eels", "pool", "agree")}))
    ne.write("mempool-refused", rows)
    bad = [r["case"] for r in rows if not r["agree"]]
    print(f"{len(rows)} blocks; disagreements: {bad or 'none'}")
    return not bad


def verify_effects(node: ne.Node, spec: dict) -> bool:
    """VERIFY code with a side effect before APPROVE (mandate AP8): the frame must fail and the
    transaction be invalid on both clients; the controls are valid."""
    chain = ne.Chain(node, spec)
    rows = [dict(case="genesis: empty block 1", **ne.check_genesis(chain))]
    for label, addr, code in verify_effect_accounts():
        t = erot.tx(er.LmsSigner(erot.T0, 4), 1, [erot.verify_frame(), erot.pay_frame()], chain_id=nr.CHAIN_ID,
                    sender=addr)
        b = chain.build(chain.genesis["hash"], [t])
        expect_valid = label.startswith("control") or "(control" in label
        row = dict(case=label, account=str(addr), code="0x" + code.hex(), expect="valid" if expect_valid else "invalid",
                   **chain.check(b), **_pool(node, t))
        row["agree"] = row["agree"] and (row["verdict"] == "valid") == expect_valid
        if row["verdict"] == "valid":
            # Nothing written anywhere: the writer's slot 0 and the account's storage, on both clients.
            at = {"blockHash": b.hash}
            post = chain.blocks[b.hash]["alloc"]
            w = post[WRITER].storage.root if post[WRITER].storage else {}
            a = post[addr].storage.root if post[addr].storage else {}
            row["nothing_written"] = (node.storage(WRITER, 0, at) == 0 and not any(int(v) for v in w.values())
                                      and node.storage(addr, 0, at) == 0 and not any(int(v) for v in a.values()))
            row["agree"] = row["agree"] and row["nothing_written"]
        rows.append(row)
        print(json.dumps({k: row.get(k) for k in ("case", "expect", "verdict", "eels", "pool", "agree")}),
              row["nethermind_error"][:100])
    ne.write("verify-effects", rows)
    bad = [r["case"] for r in rows if not r["agree"]]
    print(f"{len(rows)} blocks; disagreements: {bad or 'none'}")
    return not bad


def _authority(node: ne.Node, chain: ne.Chain, head: str, acct) -> dict:
    """The account's authority state at `head` on Nethermind and in EELS's post-state there."""
    at = {"blockHash": head}
    n = dict(op_key=node.storage(acct, 0, at), n0=node.storage(acct, 2, at), floor=node.storage(acct, 5, at),
             nonce=node.nonce(acct, at))
    a = chain.blocks[head]["alloc"][er.Address(str(acct))]
    st = {int(k): int(v) for k, v in a.storage.root.items()}
    e = dict(op_key=st.get(0, 0), n0=st.get(2, 0), floor=st.get(5, 0), nonce=int(a.nonce))
    names = {erot.word0(k): name for name, k in (("T0", erot.T0), ("T1", erot.T1), ("T2", erot.T2))}
    return dict(nethermind={**n, "op_key": names.get(n["op_key"], hex(n["op_key"]))},
                eels={**e, "op_key": names.get(e["op_key"], hex(e["op_key"]))}, same=n == e)


def reorg(node: ne.Node, spec: dict) -> bool:
    """Multi-block reorganisations of a rotation-capable account (PqaaFrameAccountR, T0 and recovery
    tree R; K = 4): a rotation dropped by a reorg, nonce restoration, signatures from orphaned blocks
    on other branches, and finality. Every block is built by EELS and imported with newPayload; the
    head moves with forkchoiceUpdated. At every head, the account's authority state on Nethermind
    must equal EELS's for that branch."""
    chain = ne.Chain(node, spec)
    acct = REORG_ACCOUNT
    g = chain.genesis["hash"]
    rows, steps = [dict(case="genesis: empty block 1", **ne.check_genesis(chain))], []

    def op(key, q, nonce):
        return erot.op_tx(key, q, nonce, chain_id=nr.CHAIN_ID, sender=acct)

    def rot(q, nonce, new):
        return erot.rot_tx(erot.R, q, nonce, erot.rotate_data(new), chain_id=nr.CHAIN_ID, sender=acct)

    def block(name, parent, txs, expect="valid"):
        b = chain.build(parent, txs)
        v = chain.check(b)
        ok = v["agree"] and (v["verdict"] == "valid") == (expect == "valid")
        steps.append(dict(step=f"block {name}", number=b.number, hash=b.hash, expect=expect, ok=ok, **v))
        print(json.dumps({k: steps[-1][k] for k in ("step", "expect", "verdict", "ok")}), v["nethermind_error"][:80])
        return b

    def head(name, h, finalized=g, expect="VALID"):
        r = node.forkchoice(h, finalized=finalized)
        got = r.get("payloadStatus", {}).get("status")
        row = dict(step=f"head -> {name}", head=h, finalized=finalized, forkchoice=got,
                   forkchoice_error=r.get("error"), ok=got == ("ERROR" if expect == "error" else expect))
        if got == "VALID":
            row["authority"] = _authority(node, chain, h, acct)
            row["latest_is_head"] = node.block("latest")["hash"] == h
            row["ok"] = row["ok"] and row["authority"]["same"] and row["latest_is_head"]
        steps.append(row)
        print(json.dumps({k: row.get(k) for k in ("step", "forkchoice", "ok")}), row.get("authority", {}).get("nethermind"))
        return row

    # Branch A: T0 at nonce 1, the rotation to T1 at nonce 2 (n0 = 3, floor 1), T1 at nonce 3.
    a1 = block("A1: T0 nonce 1", g, [op(erot.T0, 4, 1)])
    a2_tx = rot(0, 2, erot.T1)
    a2 = block("A2: rotation T0 -> T1 (nonce 2)", a1.hash, [a2_tx])
    a3_tx = op(erot.T1, 0, 3)
    a3 = block("A3: T1 nonce 3", a2.hash, [a3_tx])
    head("A3", a3.hash)
    # Branch B from A1, longer: T0 at nonce 2, then two empty blocks. Reorg of depth 2 drops the rotation.
    b2 = block("B2: T0 nonce 2", a1.hash, [op(erot.T0, 8, 2)])
    b3 = block("B3: empty", b2.hash, [])
    b4 = block("B4: empty", b3.hash, [])
    head("B4 (reorg: A2, A3 orphaned; the rotation is undone, T0 active again)", b4.hash)
    # Orphaned signatures on branch B.
    block("B5: A2's rotation bytes (nonce 2, used on B)", b4.hash, [a2_tx], expect="invalid")
    block("B5: A3's T1 signature (T1 not installed on B)", b4.hash, [a3_tx], expect="invalid")
    b5 = block("B5: T0 nonce 3 (nonce restored to 3 on B)", b4.hash, [op(erot.T0, 12, 3)])
    head("B5", b5.hash)
    # Branch C from A1: nonce 2 still open, so the orphaned rotation's bytes are valid there.
    c2 = block("C2: empty", a1.hash, [])
    # From A3 straight to C2 (A2, A3 orphaned; both still valid on C2): does the node put the orphaned
    # transactions back in its mempool, where any block builder would find them?
    head("A3 again", a3.hash)
    head("C2 (A2 and A3 orphaned, both still valid here)", c2.hash)
    # Poll until the pool has been the same for 2 s (at most 15 s): the node re-adds asynchronously.
    import time
    seen, stable, t0 = None, 0, time.time()
    while time.time() - t0 < 15 and stable < 2:
        time.sleep(1)
        content = node.rpc("txpool_content", []).get("result") or {}
        now = sorted(t["hash"] for txs in (content.get("pending") or {}).values() for t in txs.values())
        stable, seen = (stable + 1, now) if now == seen else (0, now)
    a2h, a3h = str(a2_tx.hash), str(a3_tx.hash)
    steps.append(dict(step="txpool after A3 -> C2: the node re-adds orphaned transactions still valid on C2",
                      pending=seen, a2_rotation_readded=a2h in seen, a3_t1_readded=a3h in seen,
                      ok=a2h in seen and a3h not in seen))
    print(json.dumps(steps[-1]))
    c3 = block("C3: A2's rotation bytes, re-included", c2.hash, [a2_tx])
    c4 = block("C4: A3's T1 bytes (nonce 3, T1 installed by C3)", c3.hash, [a3_tx])
    head("C4 (orphaned rotation and T1 signature re-included)", c4.hash)
    # Finality: back to A3 with A2 finalized; a head on B or C now conflicts with finality.
    head("A3, A2 finalized", a3.hash, finalized=a2.hash)
    head("B5 with A2 still finalized (conflicts with finality)", b5.hash, finalized=a2.hash, expect="error")
    # Finality moved backwards: the execution client follows whatever the consensus client says.
    head("B5 with genesis as finalized (finality moved backwards)", b5.hash, finalized=g, expect="VALID")
    pending = node.rpc("txpool_status", []).get("result")
    steps.append(dict(step="txpool after the reorgs (blocks came by newPayload, not the pool)", txpool=pending, ok=True))
    rows.extend(steps)
    ne.write("reorg", rows)
    bad = [r.get("step") or r.get("case") for r in rows if not (r.get("ok", r.get("agree")))]
    print(f"{len(steps)} steps; failures: {bad or 'none'}")
    return not bad


def _steps_runner(node, chain, steps):
    def block(name, parent, txs, expect="valid", note=""):
        b = chain.build(parent, txs)
        v = chain.check(b)
        ok = v["agree"] and (v["verdict"] == "valid") == (expect == "valid")
        steps.append(dict(step=name, number=b.number, hash=b.hash, expect=expect, ok=ok, note=note, **v))
        print(json.dumps({k: steps[-1][k] for k in ("step", "expect", "verdict", "ok")}), v["nethermind_error"][:80])
        return b
    return block


def exhaustion(node: ne.Node, spec: dict) -> bool:
    """Operational and recovery exhaustion (AP6 boundary), K = 4, H5 trees (32 leaves).
    Operational: at nonce 7 T0 has its last window [28, 32); at nonce 8 its window [32, 36) is outside
    the tree, so no T0 signature is admissible, and only a recovery rotation moves the account on.
    Recovery: with the floor at 31, the recovery tree's last leaf rotates once; afterwards no recovery
    leaf is admissible, and the account depends on its operational key alone."""
    chain = ne.Chain(node, spec)
    g = chain.genesis["hash"]
    steps = [dict(step="genesis: empty block 1", **ne.check_genesis(chain), ok=True)]
    block = _steps_runner(node, chain, steps)

    def op(acct, key, q, nonce):
        return erot.op_tx(key, q, nonce, chain_id=nr.CHAIN_ID, sender=acct)

    def rot(acct, q, nonce, new, retiring=erot.T0):
        return erot.rot_tx(erot.R, q, nonce, erot.rotate_data(new), chain_id=nr.CHAIN_ID, sender=acct,
                           retiring=erot.word0(retiring))

    a = EXH_OP_ACCOUNT
    b7 = block("operational: T0 nonce 7, leaf 31 (last leaf of the last window)", g, [op(a, erot.T0, 31, 7)])
    for q in (28, 31):
        block(f"operational: T0 nonce 8, leaf {q} (window [32, 36) is past the tree)", b7.hash,
              [op(a, erot.T0, q, 8)], expect="invalid")
    b8 = block("operational: recovery rotation T0 -> T1 at nonce 8", b7.hash, [rot(a, 0, 8, erot.T1)])
    block("operational: T1 nonce 9, leaf 0", b8.hash, [op(a, erot.T1, 0, 9)])
    r = EXH_REC_ACCOUNT
    block("recovery: leaf 30, below the floor 31", g, [rot(r, 30, 1, erot.T1)], expect="invalid")
    r1 = block("recovery: leaf 31, the tree's last, rotates T0 -> T1 (floor becomes 32)", g, [rot(r, 31, 1, erot.T1)])
    block("recovery: leaf 31 again, for T1 -> T2 (below the floor 32; no leaf left)", r1.hash,
          [rot(r, 31, 2, erot.T2, retiring=erot.T1)], expect="invalid")
    block("recovery: the account still works with T1 (n0 = 2)", r1.hash, [op(r, erot.T1, 0, 2)])
    ne.write("exhaustion", steps)
    bad = [x["step"] for x in steps if not x["ok"]]
    print(f"{len(steps)} steps; failures: {bad or 'none'}")
    return not bad


def _variant(key, q, nonce, sender, max_fee, prio):
    """A strategy A operational transaction with a chosen fee (fee variants of one nonce)."""
    signer = er.LmsSigner(key, q)
    t = er.Transaction(
        chain_id=nr.CHAIN_ID, sender=er.EOA(sender, key=None), nonce=nonce,
        frames=[er.Frame(mode=1, flags=3, target=None, gas_limit=er.VERIFY_GAS_LIMIT, state_gas_limit=0),
                er.Frame(mode=2, flags=0, target=er.RECIPIENT, gas_limit=er.SENDER_GAS_LIMIT, state_gas_limit=0,
                         value=1)],
        signatures=[er.FrameSignature(scheme=er.FrameSignatureScheme.ARBITRARY, signer=signer)],
        max_fee=max_fee, max_priority_fee_per_gas=prio)
    t.sign()
    return t


def replacement(node: ne.Node, spec: dict) -> bool:
    """Same-nonce fee replacement (strategy A: each variant signs its own leaf of the nonce's window).
    Consensus: at most one variant per nonce is ever included; a block with two is invalid. Mempool: a
    higher-fee variant replaces a pending one, and Nethermind's own block builder includes only it."""
    chain = ne.Chain(node, spec)
    g = chain.genesis["hash"]
    steps = []
    k = er.make_key(5, 2)
    acct = REPLACE_ACCOUNT
    v1 = _variant(k, 4, 1, acct, 10**17, 1)
    v2 = _variant(k, 5, 1, acct, 2 * 10**17, 2)
    v3 = _variant(k, 6, 1, acct, 2 * 10**17 + 1, 2)  # a bump below Nethermind's replacement threshold
    # Mempool first (fresh node, head at genesis): v1, then v2 replaces it, then v3 is refused.
    pool = []
    for name, t in (("v1 leaf 4, priority 1", v1), ("v2 leaf 5, priority 2, maxFee x2", v2),
                    ("v3 leaf 6, maxFee + 1 wei", v3)):
        r = node.rpc("eth_sendRawTransaction", ["0x" + bytes(t.rlp()).hex()])
        pool.append(dict(variant=name, pool="refused" if "error" in r else "accepted",
                         pool_error=(r.get("error") or {}).get("message")))
    content = node.rpc("txpool_content", []).get("result") or {}
    pending = [t.get("hash") for txs in (content.get("pending") or {}).values() for t in txs.values()]
    # Nethermind builds a block from its pool: which variant does it take?
    head = node.block("latest")
    attrs = {"timestamp": hex(int(head["timestamp"], 16) + ne.SLOT), "prevRandao": ne.Z32,
             "suggestedFeeRecipient": "0x" + "00" * 20, "withdrawals": [], "parentBeaconBlockRoot": ne.Z32,
             "slotNumber": hex(1), "targetGasLimit": head["gasLimit"]}
    r = node.engine("engine_forkchoiceUpdatedV4", [{"headBlockHash": head["hash"], "safeBlockHash": head["hash"],
                                                    "finalizedBlockHash": head["hash"]}, attrs])
    import time
    time.sleep(1)
    built = node.engine("engine_getPayloadV6", [r["result"]["payloadId"]])["result"]["executionPayload"]
    built_hashes = ["0x" + ne.keccak256(ne._b(t)).hex() for t in built["transactions"]]
    want = str(v2.hash)
    steps.append(dict(step="mempool: v1, then v2 (higher fee), then v3 (+1 wei)", pool=pool, pending=pending,
                      builder_included=built_hashes, v2=want,
                      ok=[p["pool"] for p in pool] == ["accepted", "accepted", "refused"] and built_hashes == [want]))
    print(json.dumps({k: steps[-1][k] for k in ("step", "ok")}), [p["pool"] for p in pool], built_hashes == [want])
    block = _steps_runner(node, chain, steps)
    # Consensus, from genesis (EELS-built blocks; Nethermind's built block is not imported).
    block("one block with v1 and v2 (same nonce)", g, [v1, v2], expect="invalid")
    b1 = block("v1 alone", g, [v1])
    block("v2 after v1 is included (nonce used)", b1.hash, [v2], expect="invalid")
    block("v2 alone (any one variant is valid)", g, [v2])
    ne.write("replacement", steps)
    bad = [x["step"] for x in steps if not x["ok"]]
    print(f"{len(steps)} steps; failures: {bad or 'none'}")
    return not bad


# --- The Rust signer (pqaa) on Nethermind ---------------------------------------------------------

PQAA = ROOT.parent / "rust" / "target" / "release" / "pqaa"
RUST_ACCOUNT = er.Address(0x9A9E000000000000000000000000000000000002)


def pqaa(*args):
    r = subprocess.run([str(PQAA), *map(str, args)], capture_output=True, text=True)
    return r.returncode, json.loads(r.stdout or r.stderr)


def rust_accounts(run_dir: pathlib.Path) -> dict:
    """pqaa keys for the rust-signer scenario, made once per run directory (run_dir/rust): T0 and T1
    (frame keys, K = 4; T1 starts at nonce 3), T1b (K = 4, starts at nonce 4) and R (recovery key).
    Returns the genesis entry of RUST_ACCOUNT (PqaaFrameAccountR holding T0 and R). The keys are new
    for every run directory, so this account is in the run directory's chainspec only."""
    assert PQAA.exists(), f"build the signer first: cargo build --release in rust/ ({PQAA})"
    d = run_dir / "rust"
    if not (d / "keys.json").exists():
        d.mkdir(parents=True, exist_ok=True)
        keys = {}
        for name, opts in (("T0", ["--frame-k", 4]), ("T1", ["--frame-k", 4, "--frame-n0", 3]),
                           ("T1b", ["--frame-k", 4, "--frame-n0", 4]), ("R", ["--recovery"])):
            rc, info = pqaa("keygen", "--dir", d / f"{name}-primary", "--witness", d / f"{name}-witness",
                            "--lms", "H5", "--ots", "W2", *opts)
            assert rc == 0, info
            keys[name] = info
        (d / "keys.json").write_text(json.dumps(keys, indent=2) + "\n")
    keys = json.loads((d / "keys.json").read_text())
    t0, r = _rust_key(keys["T0"]), _rust_key(keys["R"])
    st = {0: _word0(t0), 1: int.from_bytes(t0.root, "big"), 2: 0, 3: _word0(r), 4: int.from_bytes(r.root, "big"), 5: 0}
    return {str(RUST_ACCOUNT): {"balance": hex(10**21), "nonce": "0x1", "code": "0x" + erot.CODE_R.hex(),
                                "storage": _storage(st)}}


def _rust_key(info):
    import rust_signer_e2e as rse
    return rse.RustKey(info)


def _word0(k) -> int:
    return int.from_bytes(k.lms_type.to_bytes(4, "big") + k.ots_type.to_bytes(4, "big") + k.I + bytes(8), "big")


def rust_signer(node: ne.Node, spec: dict) -> bool:
    """The Rust signer's keys and stores (pqaa, rust/) sign every transaction; blocks are imported into
    Nethermind. A rotation, a reorg that orphans it, retransmission of retained signatures, a reorg that
    moves the rotation to another nonce, and fee variants of one nonce."""
    import eels_strategy_b as eb2
    run_dir = pathlib.Path(spec["_run_dir"])
    keys = json.loads((run_dir / "rust" / "keys.json").read_text())
    k = {n: _rust_key(v) for n, v in keys.items()}
    dirs = {n: (run_dir / "rust" / f"{n}-primary", run_dir / "rust" / f"{n}-witness") for n in keys}
    acct = RUST_ACCOUNT
    for n in keys:  # fresh stores only: a second run would only retransmit (delete run_dir/rust to rerun)
        rc, st = pqaa("status", "--dir", dirs[n][0], "--witness", dirs[n][1])
        assert rc == 0 and st["next"] == 0, f"pqaa store {n} was used before: delete {run_dir / 'rust'} and rerun chainspec"
    chain = ne.Chain(node, spec)
    g = chain.genesis["hash"]
    steps = [dict(step="genesis: empty block 1", **ne.check_genesis(chain), ok=True)]
    block = _steps_runner(node, chain, steps)
    signed = []

    def op_frames():
        return [{"mode": 1, "flags": 3, "target": None, "executionGas": er.VERIFY_GAS_LIMIT, "stateGas": 0,
                 "value": "0x0", "data": "0x"},
                {"mode": 2, "flags": 0, "target": str(er.RECIPIENT), "executionGas": er.SENDER_GAS_LIMIT,
                 "stateGas": 0, "value": "0x1", "data": "0x"}]

    def rot_frames(new):
        rc, rd = pqaa("frame-rotate-data", "--dir", dirs[new][0], "--witness", dirs[new][1])
        assert rc == 0, rd
        return [{"mode": 1, "flags": 3, "target": None, "executionGas": er.VERIFY_GAS_LIMIT, "stateGas": 0,
                 "value": "0x0", "data": "0x" + erot.REC.hex()},
                {"mode": 2, "flags": 0, "target": None, "executionGas": erot.ROTATE_GAS,
                 "stateGas": erot.ROTATE_STATE_GAS, "value": "0x0", "data": rd["data"]}]

    def sign(name, nonce, frames, prio=1, extra=()):
        j = {"chainId": nr.CHAIN_ID, "nonce": nonce, "sender": str(acct), "frames": frames,
             "signatures": [{"scheme": 0, "signer": "0x", "msg": "0x", "signatureLength": k[name].signature_length()}],
             "maxFee": hex(10**17), "maxPriorityFeePerGas": hex(prio), "blobVersionedHashes": []}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(j, f)
        rc, out = pqaa("frame-sign", "--dir", dirs[name][0], "--witness", dirs[name][1], "--tx", f.name, *extra)
        assert rc == 0, (name, nonce, out)
        t = eb2.to_tx(j, bytes.fromhex(out["signature"][2:]), k[name])
        signed.append(dict(key=name, nonce=nonce, priority=prio, leaf=out["leaf"], reused=out["reused"],
                           signature_sha256=ne.hashlib.sha256(bytes.fromhex(out["signature"][2:])).hexdigest()))
        print("  pqaa", json.dumps(signed[-1]))
        return t, out

    # Every rotation below retires T0 (slot 0 on each branch): Drec names it (G5 option 3).
    rec = ("--recovery-floor", 0, "--retiring-key", "0x" + _word0(k["T0"]).to_bytes(32, "big").hex())
    # Branch A: T0 nonce 1, rotation T0 -> T1 at nonce 2 (R leaf 0), T1 nonce 3.
    t_a1, _ = sign("T0", 1, op_frames())
    a1 = block("A1: T0 nonce 1 (pqaa leaf 4)", g, [t_a1])
    t_rot, o_rot = sign("R", 2, rot_frames("T1"), extra=rec)
    a2 = block("A2: rotation to T1 at nonce 2 (pqaa recovery leaf 0)", a1.hash, [t_rot])
    t_a3, _ = sign("T1", 3, op_frames())
    a3 = block("A3: T1 nonce 3 (pqaa leaf 0)", a2.hash, [t_a3])
    fc = node.forkchoice(a3.hash, finalized=g)
    steps.append(dict(step="head A3", ok=fc["payloadStatus"]["status"] == "VALID" and _authority(node, chain, a3.hash, acct)["same"],
                      authority=_authority(node, chain, a3.hash, acct)))
    # Reorg: B from A1 with two empty blocks orphans A2 and A3.
    b2 = block("B2: empty", a1.hash, [])
    b3 = block("B3: empty", b2.hash, [])
    fc = node.forkchoice(b3.hash, finalized=g)
    au = _authority(node, chain, b3.hash, acct)
    steps.append(dict(step="head B3 (reorg: the rotation is orphaned)", authority=au,
                      ok=fc["payloadStatus"]["status"] == "VALID" and au["same"] and au["nethermind"]["op_key"] != "T1"))
    # Retransmission: the recovery store, asked again for the same rotation, returns the same leaf and bytes.
    t_rot2, o_rot2 = sign("R", 2, rot_frames("T1"), extra=rec)
    same = o_rot2["signature"] == o_rot["signature"] and o_rot2["reused"] and o_rot2["leaf"] == o_rot["leaf"]
    steps.append(dict(step="pqaa: the rotation asked again after the reorg is the same leaf and bytes", ok=same))
    b4 = block("B4: the rotation's bytes re-included", b3.hash, [t_rot2])
    b5 = block("B5: T1's nonce 3 bytes from A3 re-included", b4.hash, [t_a3])
    # Branch C from A1: nonce 2 is used by T0, so the rotation must move to nonce 3.
    t_c2, _ = sign("T0", 2, op_frames())
    c2 = block("C2: T0 nonce 2 (pqaa leaf 8)", a1.hash, [t_c2])
    block("C3: the nonce 2 rotation on C (nonce used)", c2.hash, [t_rot], expect="invalid")
    # G5 option 3: the same rotation at nonce 3 is the same Drec, so the store re-signs leaf 0 and
    # returns A2's bytes (before, nonce 3 was a new canonical hash and took recovery leaf 1).
    t_rot3, o_rot3 = sign("R", 3, rot_frames("T1"), extra=rec)
    same3 = o_rot3["signature"] == o_rot["signature"] and o_rot3["reused"] and o_rot3["leaf"] == o_rot["leaf"] == 0
    steps.append(dict(step="pqaa: the rotation moved to nonce 3 is recovery leaf 0 again, A2's bytes", ok=same3))
    c3 = block("C3: the same rotation to T1 at nonce 3 (pqaa recovery leaf 0, A2's bytes)", c2.hash, [t_rot3])
    t_c4, o_c4 = sign("T1", 4, op_frames())
    block("C4: T1 nonce 4; pqaa uses n0 = 3 from key.json, the account has n0 = 4 after C3",
          c3.hash, [t_c4], expect="invalid",
          note="liveness, not safety: a reorg that moves a rotation to another nonce leaves the new key's n0 wrong")
    # Branch D from C2: rotate to T1b, whose key.json says n0 = 4.
    t_rot4, _ = sign("R", 3, rot_frames("T1b"), extra=rec)
    d3 = block("D3: rotation to T1b at nonce 3 (another Drec: pqaa recovery leaf 1)", c2.hash, [t_rot4])
    t_d4, _ = sign("T1b", 4, op_frames())
    d4 = block("D4: T1b nonce 4 (pqaa leaf 0)", d3.hash, [t_d4])
    # Fee variants of nonce 5 from the T1b store: two leaves of the window, at most one included.
    v1, _ = sign("T1b", 5, op_frames(), prio=1)
    v2, _ = sign("T1b", 5, op_frames(), prio=2)
    block("D5: both fee variants of nonce 5", d4.hash, [v1, v2], expect="invalid")
    d5 = block("D5: one variant", d4.hash, [v2])
    fc = node.forkchoice(d5.hash, finalized=g)
    au = _authority(node, chain, d5.hash, acct)
    steps.append(dict(step="head D5", authority=au, ok=fc["payloadStatus"]["status"] == "VALID" and au["same"]))
    # Every leaf the stores used, per key: no leaf twice.
    used = {}
    for x in signed:
        if not x["reused"]:
            used.setdefault(x["key"], []).append(x["leaf"])
    steps.append(dict(step="pqaa: no leaf used twice by any store", leaves=used,
                      ok=all(len(v) == len(set(v)) for v in used.values())))
    rows = dict(account=str(acct), keys={n: dict(publicKey=v["publicKey"], keyId=v.get("keyId")) for n, v in keys.items()},
                signatures=signed, steps=steps)
    ne.write("rust-signer", rows)
    bad = [x["step"] for x in steps if not x["ok"]]
    print(f"{len(steps)} steps; failures: {bad or 'none'}")
    return not bad


def same_block(node: ne.Node, spec: dict) -> bool:
    """AP5 within one block: a rotation and operations in the same block, each block on genesis. After a
    rotation the retired tree is refused by the next transaction of the same block; two rotations may
    share a block only with increasing recovery leaves."""
    chain = ne.Chain(node, spec)
    g = chain.genesis["hash"]
    steps = [dict(step="genesis: empty block 1", **ne.check_genesis(chain), ok=True)]
    block = _steps_runner(node, chain, steps)
    a = SAME_ACCOUNT

    def op(key, q, nonce):
        return erot.op_tx(key, q, nonce, chain_id=nr.CHAIN_ID, sender=a)

    def rot(q, nonce, new, retiring=erot.T0):
        return erot.rot_tx(erot.R, q, nonce, erot.rotate_data(new), chain_id=nr.CHAIN_ID, sender=a,
                           retiring=erot.word0(retiring))

    # After a rotation at nonce n, n0 = n + 1: the new tree's window at nonce n + 1 is [0, 4).
    block("rotation (nonce 1), then T0 at nonce 2: the retired tree, same block", g,
          [rot(0, 1, erot.T1), op(erot.T0, 8, 2)], expect="invalid")
    block("rotation (nonce 1), then T1 at nonce 2 (control)", g, [rot(0, 1, erot.T1), op(erot.T1, 0, 2)])
    block("T0 nonce 1, rotation (nonce 2), T0 nonce 3", g,
          [op(erot.T0, 4, 1), rot(0, 2, erot.T1), op(erot.T0, 12, 3)], expect="invalid")
    block("T0 nonce 1, rotation (nonce 2), T1 nonce 3 (control)", g,
          [op(erot.T0, 4, 1), rot(0, 2, erot.T1), op(erot.T1, 0, 3)])
    block("two rotations with recovery leaf 0 (the second is below the new floor)", g,
          [rot(0, 1, erot.T1), rot(0, 2, erot.T2, retiring=erot.T1)], expect="invalid")
    block("two rotations, recovery leaves 0 then 1, then T2 (control)", g,
          [rot(0, 1, erot.T1), rot(1, 2, erot.T2, retiring=erot.T1), op(erot.T2, 0, 3)])
    # A rotation back to a retired tree is a valid transaction whose rotate (SENDER) frame fails:
    # the account keeps T1, on both clients.
    b = block("rotation to T1, then rotation back to T0 (a retired tree): included, its rotate frame fails",
              g, [rot(0, 1, erot.T1), rot(1, 2, erot.T0, retiring=erot.T1)])
    frames = [int(f.status) for f in b.receipt(1).frame_receipts]
    au = _authority(node, chain, b.hash, a)
    steps.append(dict(step="... the second rotate frame failed (EELS) and the account keeps T1 (both clients)",
                      eels_frames=frames, authority=au,
                      ok=frames == [1, 0] and au["same"] and au["nethermind"]["op_key"] == "T1"))
    ne.write("same-block", steps)
    bad = [x["step"] for x in steps if not x["ok"]]
    print(f"{len(steps)} steps; failures: {bad or 'none'}")
    return not bad


def selftest(node: ne.Node, spec: dict) -> bool:
    """The harness's classifier must not count a block that is invalid for another reason as agreement
    (review F1). Blocks with a transaction EELS rejects and one header field changed (hash recomputed),
    and synthetic answers naming the wrong transaction, must all be disagreements."""
    chain = ne.Chain(node, spec)
    g = chain.genesis["hash"]
    rows = []
    (_, ok_addr, _), (_, bad_addr, _) = verify_effect_accounts()[0], verify_effect_accounts()[1]
    good = erot.tx(er.LmsSigner(erot.T0, 4), 1, [erot.verify_frame(), erot.pay_frame()], chain_id=nr.CHAIN_ID, sender=ok_addr)
    bad = erot.tx(er.LmsSigner(erot.T0, 4), 1, [erot.verify_frame(), erot.pay_frame()], chain_id=nr.CHAIN_ID, sender=bad_addr)
    base = chain.build(g, [bad])
    rows.append(dict(case="unchanged: the SSTORE-in-VERIFY transaction", must_agree=True, **chain.check(base)))
    # Each change makes the header invalid on its own (gas limit outside parent ± 1/1024, extra data
    # over 32 bytes); a legal change (gas limit - 1, one byte of extra data) would leave it valid.
    for field, f in (("baseFeePerGas + 1", lambda p: hex(int(p["baseFeePerGas"], 16) + 1)),
                     ("timestamp + 1", lambda p: hex(int(p["timestamp"], 16) + 1)),
                     ("gasLimit x 2", lambda p: hex(int(p["gasLimit"], 16) * 2)),
                     ("extraData 33 bytes", lambda p: "0x" + "01" * 33)):
        p = dict(base.payload)
        key = field.split()[0]
        p[key] = f(base.payload)
        p["blockHash"] = ne.block_hash(p, base.requests)
        m = ne.Block(p, base.requests, base.alloc, base.eels, base.txs, [])
        rows.append(dict(case=f"{field}, hash recomputed", must_agree=False, **ne.classify(chain.submit(m), m, chain)))
    two = chain.build(g, [good, bad])
    rows.append(dict(case="two transactions, EELS rejects index 1", must_agree=True, **chain.check(two)))
    h0, h1 = str(two.txs[0].hash), str(two.txs[1].hash)
    for label, err in (("synthetic: names index 0", f"Transaction {h0} at index 0 failed with error x"),
                       ("synthetic: index 1 with the other hash", f"Transaction {h0} at index 1 failed with error x"),
                       ("synthetic: a header error", "InvalidGasUsed: x")):
        rows.append(dict(case=label, must_agree=False, **ne._verdict({"status": "INVALID", "validationError": err}, two)))
    for r in rows:
        r["ok"] = r["agree"] == r["must_agree"]
        print(json.dumps({k: r.get(k) for k in ("case", "verdict", "control", "agree", "ok")}), r["nethermind_error"][:70])
    ne.write("selftest", rows)
    bad_rows = [r["case"] for r in rows if not r["ok"]]
    print(f"{len(rows)} checks; failures: {bad_rows or 'none'}")
    return not bad_rows


SCENARIOS = {"selftest": selftest, "same-block": same_block, "rust-signer": rust_signer, "exhaustion": exhaustion, "replacement": replacement, "reorg": reorg, "negatives": negatives, "rotation": rotation, "mempool-refused": mempool_refused,
             "verify-effects": verify_effects}
