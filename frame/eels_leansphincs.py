"""One leanSPHINCS transaction under EIP-8141 proof frames on EELS, for comparison with LMS.

Run with the EELS virtualenv of a checkout that implements EIPs `2a8d5a46` (EIPs PR #12912:
proof = pk (36 B) || signature (5,646 B), claim key = keccak256(pk), 21,200 gas). As of
2026-12-13 that is ethereum/execution-specs PR #4175 (open, not merged), whose base includes the
`4ac9c0fd` floor (PR #4167, merged into forks/bogota as 8e378e1ca):
    <eels>/.venv/bin/python frame/eels_leansphincs.py --results DIR

Frames, the shape of the LMS transactions of eels_proof.py:
    0  PROOF   target = LEANSPHINCS_VERIFIER, data = key || 0 (canonical hash) || pk || sig
    1  VERIFY  target = sender: HASCLAIM(LEANSPHINCS_VERIFIER, stored key, TXPARAM(0x08)), APPROVE
    2  SENDER  either an ETH transfer of 1 wei, or a call with 68 bytes of data

The VERIFY and SENDER limits are those of eels_proof.py (6,000 and 30,000). The proof frame is run
at three declared limits, 21,200 (the verifier's cost), 21,299 and 21,300 (what ethereum-magicians #204
declared), to see what it is charged. Each transaction also records the RLP length of every frame,
so the floor `12,000 + 64 x sum(len(rlp(frame)))` can be checked against the receipt.

Writes DIR/eels-leansphincs.csv. Nothing else.

There is no PQAA_RULES=1d62dd5e mode: this drives EELS's own leanSPHINCS test key and frame builder, which make the
2a8d5a46 transaction, and no EELS implements lean-sphincs 27c690a. The same cases at 1d62dd5e, with 27c690a
signatures and 23,500 gas, are in nethermind_proof_floor.py under PQAA_RULES=1d62dd5e.
"""

import argparse
import csv
import os
import pathlib
import sys

if os.environ.get("PQAA_RULES", "") not in ("", "c1f411a6", "d2bd6d42"):
    sys.exit("eels_leansphincs.py makes 2a8d5a46 transactions: for PQAA_RULES=1d62dd5e use nethermind_proof_floor.py")

from ethereum_rlp import rlp
from execution_testing import (
    Account,
    Address,
    Alloc,
    Bytes,
    Conditional,
    Environment,
    Frame,
    Hash,
    LeanSphincsKey,
    Op,
    Transaction,
)
from execution_testing.client_clis.clis.execution_specs import ExecutionSpecsTransitionTool
from execution_testing.client_clis.transition_tool import TransitionTool
from execution_testing.evm_tools.t8n import T8N
from execution_testing.forks import Bogota

LEANSPHINCS_VERIFIER = Address(0x81A3)
TXPARAM_SIG_HASH = 0x08
APPROVE_EXECUTION_AND_PAYMENT = 0x3
RECIPIENT = Address(0x9A9A0000000000000000000000000000000000BB)
CALLEE = Address(0x9A9A0000000000000000000000000000000000CC)  # code: STOP
CHAIN_ID = 1
VERIFY_LIMIT = 6_000
SENDER_LIMIT = 30_000
FLOOR_BASE = 12_000  # FRAME_TX_INTRINSIC_COST at 4ac9c0fd
FLOOR_PER_BYTE = 64


def account_code(key: LeanSphincsKey):
    return Conditional(
        condition=Op.HASCLAIM(LEANSPHINCS_VERIFIER, Op.SLOAD(0), Op.TXPARAM(TXPARAM_SIG_HASH)),
        if_true=Op.APPROVE(0, 0, APPROVE_EXECUTION_AND_PAYMENT),
        if_false=Op.REVERT(0, 0),
    )


def sender_frame(kind: str) -> Frame:
    if kind == "transfer":
        return Frame.sender(target=RECIPIENT, value=1, gas_limit=SENDER_LIMIT)
    # 68 bytes: a 4-byte selector and two words, as an ERC-20 transfer would carry
    data = Bytes(bytes.fromhex("a9059cbb") + bytes(12) + bytes(RECIPIENT) + (1).to_bytes(32, "big"))
    return Frame.sender(target=CALLEE, data=data, gas_limit=SENDER_LIMIT)


def frame_rlp_lengths(tx: Transaction):
    """len(rlp(frame)) for each frame, as the 4ac9c0fd floor counts it (proof data included)."""
    out = []
    for fr in tx.frames:
        out.append(len(rlp.encode(fr.to_list())))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, type=pathlib.Path)
    args = ap.parse_args()
    args.results.mkdir(parents=True, exist_ok=True)

    key = LeanSphincsKey(b"pqaa-leansphincs-0".ljust(32, b"\x00"))
    cases = [(lim, kind) for lim in (21_200, 21_299, 21_300) for kind in ("transfer", "call68")]
    pre = {
        LEANSPHINCS_VERIFIER: Account(),  # not needed for a protocol verifier; kept empty
        RECIPIENT: Account(balance=1),
        CALLEE: Account(code=Op.STOP),
    }
    entries = []
    for i, (lim, kind) in enumerate(cases):
        sender = Address(0x9E9E000000000000000000000000000000000000 + i)
        pre[sender] = Account(code=account_code(key), storage={0: int.from_bytes(bytes(key), "big")},
                              balance=10**18, nonce=1)
        tx = Transaction(
            chain_id=CHAIN_ID,
            sender=sender,
            nonce=1,
            frames=[
                Frame.proof(key, target=LEANSPHINCS_VERIFIER, gas_limit=lim),
                Frame.verify(gas_limit=VERIFY_LIMIT),
                sender_frame(kind),
            ],
            max_fee=10**17,
            max_priority_fee_per_gas=1,
        )
        tx.sign()
        entries.append(tx)

    tool = ExecutionSpecsTransitionTool()
    data = TransitionTool.TransitionToolData(
        alloc=Alloc(pre),
        txs=entries,
        env=Environment(number=1, block_hashes={0: Hash(b"\x11" * 32)}).set_fork_requirements(Bogota),
        fork=Bogota,
        chain_id=CHAIN_ID,
        reward=0,
        blob_schedule=Bogota.blob_schedule(),
        state_test=False,
    )
    res = T8N(data, cache=tool.fork_cache, exception_mapper=tool.exception_mapper).run().result
    rejected = {int(r.index): str(r.error) for r in res.rejected_transactions}
    rows, prev, ri = [], 0, 0
    for i, ((lim, kind), tx) in enumerate(zip(cases, entries)):
        lens = frame_rlp_lengths(tx)
        floor = FLOOR_BASE + FLOOR_PER_BYTE * sum(lens)
        row = dict(proof_limit=lim, sender_frame=kind, proof_bytes=len(tx.frames[0].data) - 64,
                   frame_rlp_lengths="/".join(map(str, lens)), frame_rlp_total=sum(lens),
                   floor_arith=floor, prefix_declared=lim + VERIFY_LIMIT)
        if i in rejected:
            row.update(status="rejected", error=rejected[i])
        else:
            r = res.receipts[ri]
            ri += 1
            gas = int(r.cumulative_gas_used) - prev
            prev = int(r.cumulative_gas_used)
            fr = r.frame_receipts
            row.update(status="included", proof_frame_gas=int(fr[0].gas_used), verify_status=int(fr[1].status),
                       verify_gas=int(fr[1].gas_used), sender_status=int(fr[2].status),
                       sender_gas=int(fr[2].gas_used), tx_gas=gas, floor_binds=gas == floor)
        rows.append(row)
        print(row)
    with open(args.results / "eels-leansphincs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(dict.fromkeys(k for r in rows for k in r)))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
