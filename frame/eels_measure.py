"""Gas and storage of a long-lived PqaaFrameAccountR on EELS: the recovery key rotates the
operational key several times in a row, with one operational transaction after each rotation.

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_measure.py --results DIR [--rotations N]

Writes DIR/eels-rotation-sequence.csv: one row per transaction with its frame gas, state gas,
the receipt's gas, the recovery floor and n0 afterwards, and the account's non-zero storage
slots after the block. All transactions run in one block, in order (as in eels_rotation.py).
It writes nothing under frame/results unless DIR points there.
"""

import argparse
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as rt  # noqa: E402
from execution_testing import Account, Alloc, Environment, Hash  # noqa: E402
from execution_testing.client_clis.clis.execution_specs import ExecutionSpecsTransitionTool  # noqa: E402
from execution_testing.client_clis.transition_tool import TransitionTool  # noqa: E402
from execution_testing.forks import Bogota  # noqa: E402


def run(txs, storage):
    """rt.run_block, keeping each receipt's cumulative gas and the full post-state storage."""
    pre = Alloc({rt.ACCOUNT: Account(code=rt.CODE_R, storage=storage, balance=rt.BALANCE, nonce=1),
                 er.RECIPIENT: Account(balance=1)})
    env = Environment(number=1, block_hashes={0: Hash(b"\x11" * 32)}).set_fork_requirements(Bogota)
    out = ExecutionSpecsTransitionTool().evaluate(
        transition_tool_data=TransitionTool.TransitionToolData(
            alloc=pre, txs=txs, env=env, fork=Bogota, chain_id=er.CHAIN_ID, reward=0,
            blob_schedule=Bogota.blob_schedule(), state_test=False,
        )
    )
    res = out.result
    assert not res.rejected_transactions, [str(r.error) for r in res.rejected_transactions]
    acct = out.alloc.materialize()[rt.ACCOUNT]
    slots = {int(k): int(v) for k, v in acct.storage.root.items() if int(v)}
    return res.receipts, slots, int(res.gas_used)


def sequence(lms_type: int, ots_type: int, rotations: int) -> list:
    trees = [rt.tree(f"seq-op{i}", lms_type, ots_type) for i in range(rotations + 1)]
    rec = rt.tree("seq-recovery", lms_type, ots_type)
    txs, kinds = [], []
    nonce = 1
    txs.append(rt.op_tx(trees[0], rt.K * nonce, nonce))  # n0 = 0: window of nonce 1 starts at K
    kinds.append(("operational", 0, rt.K * nonce))
    for i in range(1, rotations + 1):
        nonce += 1
        txs.append(rt.rot_tx(rec, i - 1, nonce, rt.rotate_data(trees[i]), retiring=rt.word0(trees[i - 1])))
        kinds.append(("rotation", i, i - 1))
        nonce += 1
        txs.append(rt.op_tx(trees[i], 0, nonce))  # installed from the next nonce: leaf 0
        kinds.append(("operational", i, 0))
    receipts, slots, block_gas = run(txs, rt.storage(trees[0], rec))
    rows, prev = [], 0
    for (kind, gen, leaf), r in zip(kinds, receipts):
        cum = int(r.cumulative_gas_used)
        fg = [int(f.gas_used) for f in r.frame_receipts]
        sg = [int(f.state_gas_used) for f in r.frame_receipts]
        assert all(int(f.status) == 1 for f in r.frame_receipts), (kind, gen)
        rows.append(dict(h=trees[0].h, w=trees[0].w, sig_bytes=rec.signature_length(), kind=kind, generation=gen,
                         leaf=leaf, verify_gas=fg[0], second_frame_gas=fg[1], second_frame_state_gas=sg[1],
                         receipt_gas=cum - prev))
        prev = cum
    # The block: its gas, and the account's non-zero storage slots afterwards (0–5 fixed, 6+ retired records).
    rows.append(dict(h=trees[0].h, w=trees[0].w, kind="block", generation=rotations, receipt_gas=block_gas,
                     nonzero_slots=len(slots), slots_above_5=len([k for k in slots if k >= 6])))
    assert slots.get(0) == rt.word0(trees[-1]), "the last rotation installed the last tree"
    return rows


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True)
    ap.add_argument("--rotations", type=int, default=8)
    args = ap.parse_args()
    out = pathlib.Path(args.results)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    for lms_type, ots_type in ((5, 2), (6, 3)):
        rows += sequence(lms_type, ots_type, args.rotations)
        for r in rows[-(2 * args.rotations + 2):]:
            print(r)
    er.write_csv(out / "eels-rotation-sequence.csv", rows)


if __name__ == "__main__":
    main()
