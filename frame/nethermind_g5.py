"""Phase 8, finding G5 on Nethermind (master-71667a0): the cases of eels_phase8_g5.py, and the race
itself in Nethermind's mempool. Since G5 option 3 (Drec) the cases assert the fix and the race
shows the owner re-bidding with one recovery leaf.

Run with the EELS virtualenv (see frame/README.md). Every output goes to --out, never to
frame/results (a reference directory):

    <eels>/.venv/bin/python frame/nethermind_g5.py chainspec --spaceneth <spaceneth.json> --out DIR
    # start a node from DIR/chainspec.json with the printed command, then:
    <eels>/.venv/bin/python frame/nethermind_g5.py cases --out DIR [--rpc URL]
    # a FRESH node started with --Mining.Enabled false (printed by chainspec), then:
    <eels>/.venv/bin/python frame/nethermind_g5.py race --out DIR [--rpc URL]

`cases` sends each case of eels_phase8_g5.cases from its own account, its transactions in order,
and compares with EELS exactly as nethermind_run.py `rotation` does: every transaction's outcome,
frame statuses, execution and state gas, the Rotated events, and the account's storage and nonce
afterwards. Writes DIR/g5-cases.json.

`race` needs a node that does not produce blocks, so that admitted transactions stay pending. One
account (H10/W2 operational tree, H5/W2 recovery tree) at nonce 1:
  1. the owner's rotation at nonce 1, recovery leaf 0, is admitted and pending;
  2. the attacker's operational transaction at nonce 1, with higher fees, replaces it;
  3. the owner bids again: the same rotation with higher fees. Drec has no fees, so this is the
     same message and the same signature bytes, recovery leaf 0 (before G5 option 3 the
     canonical hash covered the fees, and the re-bid needed recovery leaf 1);
  4. the attacker bids again with the same operational leaf as in step 2. The attacker holds the
     key and need not respect one-time use; it spends no new leaf;
  5. the owner bids again, still recovery leaf 0 and the same bytes.
After each step, which of the transactions is pending. Each transaction is also run through EELS
alone from the same pre-state, to show it is valid. Writes DIR/g5-race.json.
"""

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_phase8_g5 as g5  # noqa: E402
import eels_rotation as rt  # noqa: E402
import eels_run as er  # noqa: E402
import nethermind_run as nr  # noqa: E402
from execution_testing import Transaction  # noqa: E402

G5_BASE = nr.NEG_BASE + 0x900
RACE_ACCOUNT = er.Address(nr.NEG_BASE + 0x9F0)
RACE_BALANCE = 10**24  # covers gas limit x the highest max fee below


def plan() -> list:
    out = []
    for i in range(len(g5.cases())):
        account = er.Address(G5_BASE + i)
        c = g5.cases(sender=account, chain_id=nr.CHAIN_ID)[i]
        out.append(dict(c, account=account))  # c["code"]: R, or RB for the RB_ cases
    return out


def chainspec(spaceneth: pathlib.Path, out: pathlib.Path) -> None:
    """spaceneth plus the forks nethermind_run.py enables, the EIP-8282 predeploys, the recipient,
    the sponsors, one PqaaFrameAccountR (or RB) per case, and the race account."""
    spec = json.loads(spaceneth.read_text())
    spec["name"] = "PqaaFramesG5"
    for eip in nr.EXTRA_TIMESTAMP_EIPS:
        spec["params"][f"eip{eip}TransitionTimestamp"] = "0x0"
    accounts = spec["accounts"]
    accounts.update(json.loads((ROOT / "nethermind" / "eip8282-predeploys.json").read_text()))
    accounts[str(er.RECIPIENT)] = {"balance": "0x1"}

    def account(storage, nonce, balance, code=rt.CODE_R):
        return {"balance": hex(balance), "nonce": hex(nonce), "code": "0x" + code.hex(),
                "storage": {hex(k): "0x" + v.to_bytes(32, "big").hex() for k, v in storage.items()}}

    for p in plan():
        accounts[str(p["account"])] = account(p["storage"], p["account_nonce"], p["balance"], p["code"])
    # The sponsors eels_rotation.run_block puts in every EELS pre-state (the G5 cases since option 3
    # include a sponsored rotation), as nethermind_run.py chainspec deploys them.
    accounts[str(rt.SPONSOR)] = {"balance": hex(rt.SPONSOR_BALANCE), "code": "0x" + rt.SPONSOR_CODE.hex()}
    accounts[str(rt.EOA_SPONSOR)] = {"balance": hex(rt.SPONSOR_BALANCE)}
    accounts[str(rt.SIG_SPONSOR)] = {"balance": hex(rt.SPONSOR_BALANCE), "code": "0x" + rt.SIG_SPONSOR_CODE.hex()}
    accounts[str(rt.P256_SPONSOR)] = {"balance": hex(rt.SPONSOR_BALANCE), "code": "0x" + rt.P256_SPONSOR_CODE.hex()}
    accounts[str(RACE_ACCOUNT)] = account(rt.storage(g5.OP_H10, g5.R), 1, RACE_BALANCE)
    out.mkdir(parents=True, exist_ok=True)
    (out / "chainspec.json").write_text(json.dumps(spec, indent=2) + "\n")
    base = ("docker run --rm -d --name pqaa-g5 -p 127.0.0.1:8546:8545 "
            f"-v {out.resolve()}:/pqaa nethermindeth/nethermind:master-71667a0 --config spaceneth "
            "--Init.ChainSpecPath /pqaa/chainspec.json --JsonRpc.Host 0.0.0.0 "
            "--JsonRpc.EnabledModules Eth,Net,Web3,TxPool,Debug,Trace")
    print("wrote", out / "chainspec.json")
    print("cases:", base)
    print("race: ", base + " --Mining.Enabled false")


def cases(url: str, out: pathlib.Path) -> None:
    # nethermind_run.rotation does the comparison; point it at these cases and at --out.
    nr.rotation_plan = lambda strategy="a": plan()
    nr.OUT = out
    nr.rotation(url)
    (out / "rotation.json").rename(out / "g5-cases.json")


def fee_tx(signer, nonce, frames, max_fee, tip) -> Transaction:
    """A transaction of the race account; a rotation's LMS signer signs Drec for slot 0 = OP_H10."""
    return rt.tx(signer, nonce, frames, chain_id=nr.CHAIN_ID, sender=RACE_ACCOUNT, retiring=rt.word0(g5.OP_H10),
                 max_fee=max_fee, prio=tip)


def race(url: str, out: pathlib.Path) -> None:
    if int(nr.rpc(url, "eth_blockNumber", [])["result"], 16) != 0:
        sys.exit("race needs a fresh node started with --Mining.Enabled false")
    rot_frames = [rt.verify_frame(rt.REC), rt.self_frame(rt.rotate_data(g5.NEW))]
    op_frames = [rt.verify_frame(), rt.pay_frame()]
    gwei = 10**9
    # (label, transaction). Fees in wei per gas; each bid doubles both, past any replacement bump.
    steps = [
        ("1 owner: rotation, recovery leaf 0", fee_tx(er.LmsSigner(g5.R, 0), 1, rot_frames, 10 * gwei, 1 * gwei)),
        ("2 attacker: operational leaf 4, higher fees", fee_tx(er.LmsSigner(g5.OP_H10, 4), 1, op_frames, 20 * gwei, 2 * gwei)),
        ("3 owner: rotation re-bid, recovery leaf 0 again", fee_tx(er.LmsSigner(g5.R, 0), 1, rot_frames, 40 * gwei, 4 * gwei)),
        ("4 attacker: re-bid, operational leaf 4 again", fee_tx(er.LmsSigner(g5.OP_H10, 4), 1, op_frames, 80 * gwei, 8 * gwei)),
        ("5 owner: rotation re-bid, recovery leaf 0 again", fee_tx(er.LmsSigner(g5.R, 0), 1, rot_frames, 160 * gwei, 16 * gwei)),
    ]
    owner = [bytes(t.signatures[0].signature) for label, t in steps if label.split()[1] == "owner:"]
    assert len(set(owner)) == 1, "every owner bid carries the same recovery signature bytes"
    hashes, rows = [], []
    for label, t in steps:
        e_steps, _, _ = rt.run_block([t], rt.storage(g5.OP_H10, g5.R), account_nonce=1, account=RACE_ACCOUNT,
                                     chain_id=nr.CHAIN_ID, balance=RACE_BALANCE)
        resp = nr.rpc(url, "eth_sendRawTransaction", ["0x" + bytes(t.rlp()).hex()])
        hashes.append(str(t.hash))
        pending = [h for h in hashes if (nr.rpc(url, "eth_getTransactionByHash", [h]).get("result") or {}).get("hash")]
        row = dict(step=label, tx_hash=str(t.hash), eels_alone=e_steps[0]["outcome"],
                   pool="refused" if "error" in resp else "accepted", pool_error=resp.get("error", {}).get("message"),
                   pending_after=[steps[hashes.index(h)][0] for h in pending])
        rows.append(row)
        print(json.dumps(row))
    status = nr.rpc(url, "txpool_status", [])["result"]
    print("txpool_status", status)
    out.mkdir(parents=True, exist_ok=True)
    (out / "g5-race.json").write_text(json.dumps(dict(steps=rows, txpool_status=status,
                                                      owner_bids_same_signature_bytes=True), indent=2) + "\n")


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("chainspec")
    c.add_argument("--spaceneth", required=True)
    for name in ("chainspec", "cases", "race"):
        p = c if name == "chainspec" else sub.add_parser(name)
        p.add_argument("--out", required=True)
        if name != "chainspec":
            p.add_argument("--rpc", default="http://127.0.0.1:8546")
    args = ap.parse_args()
    out = pathlib.Path(args.out)
    if args.cmd == "chainspec":
        chainspec(pathlib.Path(args.spaceneth), out)
    elif args.cmd == "cases":
        cases(args.rpc, out)
    else:
        race(args.rpc, out)


if __name__ == "__main__":
    main()
