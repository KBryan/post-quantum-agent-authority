"""Rotation on EELS: PqaaFrameAccountR.yul, whose recovery LMS tree can replace its operational
tree (frame/ROTATION.md).

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_rotation.py

Writes frame/results/eels-rotation.csv (every case: outcome, frame statuses, the account's storage
afterwards) and frame/results/eels-rotation-gas.csv (VERIFY and rotate gas, and the operational
path against PqaaFrameAccount for the same signature).

Several transactions run in one block, in order, so a sequence (operate, rotate, operate with the
new tree, try the old one) executes against the state each step leaves. A rejected transaction
is skipped and the block goes on.
"""

import argparse
import hashlib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import recovery_digest as rd  # noqa: E402
from execution_testing import (  # noqa: E402
    EOA, Account, Address, Alloc, Environment, Frame, FrameSignature, Hash, P256Signer, Transaction)
from execution_testing.base_types.signer_types import FrameSignatureScheme  # noqa: E402
from execution_testing.client_clis.clis.execution_specs import ExecutionSpecsTransitionTool  # noqa: E402
from execution_testing.client_clis.transition_tool import TransitionTool  # noqa: E402
from execution_testing.forks import Bogota  # noqa: E402
from ethereum.crypto.hash import keccak256  # noqa: E402
from lms import LmsKey  # noqa: E402

CODE_R = bytes.fromhex((ROOT / "out" / "PqaaFrameAccountR.hex").read_text().strip())
ACCOUNT = Address(0x9A9A0000000000000000000000000000000000A1)
RECOVERY_TAG = keccak256(b"PQAA frame account: recovery approval, v1")
assert RECOVERY_TAG.hex() == "fd6397c73cdc4ab602922da23a7cca58c8a754a8943f31271c8da756a354ab98"
# G5 option 3 (docs/phase8-g5-option3-design.md): the recovery VERIFY frame's data is
# RECOVERY_TAG || cap, and the recovery tree signs Drec, which leaves out the nonce and the fees.
REC_CAP = 10**17  # = tx()'s max_fee
REC = rd.recovery_data(REC_CAP)
ROTATE_SELECTOR = keccak256(b"rotate(bytes32,bytes32)")[:4]
ROTATED_TOPIC = keccak256(b"Rotated(uint256,uint256,bytes32,bytes32)")
K = 4
ROTATE_GAS = 100_000
ROTATE_STATE_GAS = 400_000  # a first rotation creates 3 slots at 97,920 state gas each (EIP-8037)


def tree(label: str, lms_type: int = 5, ots_type: int = 2) -> LmsKey:
    tag = f"pqaa-frame-rotation-{label}-{lms_type}-{ots_type}".encode()
    return LmsKey(hashlib.sha256(tag).digest(), hashlib.sha256(tag + b"-id").digest()[:16], lms_type, ots_type)


def word0(key: LmsKey) -> int:
    return er.account_storage(key)[0]


def root(key: LmsKey) -> int:
    return er.account_storage(key)[1]


def storage(op: LmsKey, rec: LmsKey, n0: int = 0, floor: int = 0) -> dict:
    return {0: word0(op), 1: root(op), 2: n0, 3: word0(rec), 4: root(rec), 5: floor}


def rotate_data(new: LmsKey = None, key_word=None, root_word=None) -> bytes:
    kw = word0(new) if key_word is None else key_word
    rw = root(new) if root_word is None else root_word
    return ROTATE_SELECTOR + kw.to_bytes(32, "big") + rw.to_bytes(32, "big")


def tx_json(t: Transaction) -> dict:
    """`t` (not yet signed) in the `pqaa frame-hash` JSON form that strategy_b.py and
    recovery_digest.py read."""
    sigs = []
    for e in t.signatures:
        s = {"scheme": int(e.scheme), "signer": "0x" + bytes(e.signer).hex(), "msg": "0x" + bytes(e.msg).hex()}
        if bytes(e.msg):
            s["signature"] = "0x" + bytes(e.signature).hex()
        else:
            s["signatureLength"] = e.signature_length
        sigs.append(s)
    return {
        "chainId": int(t.chain_id), "nonce": int(t.nonce), "sender": str(t.sender),
        "frames": [{"mode": int(f.mode), "flags": int(f.flags), "target": str(f.target) if f.target else None,
                    "executionGas": int(f.gas_limit), "stateGas": int(f.state_gas_limit),
                    "value": hex(int(f.value)), "data": "0x" + bytes(f.data).hex()} for f in t.frames],
        "signatures": sigs,
        "maxFee": hex(int(t.max_fee)), "maxPriorityFeePerGas": hex(int(t.max_priority_fee_per_gas)),
        "blobVersionedHashes": [str(h) for h in (t.blob_versioned_hashes or [])],
    }


def is_recovery_frame(data) -> bool:
    d = bytes(data)
    return len(d) == 64 and d[:32] == RECOVERY_TAG


def tx(signer, nonce, frames, chain_id=er.CHAIN_ID, sender=ACCOUNT, extra_sigs=(), retiring=None,
       max_fee=10**17, prio=1, blobs=None) -> Transaction:
    """`extra_sigs`: further signature entries, e.g. an EOA sponsor's secp256k1 entry at index 1.

    When frame 0 is the recovery frame (RECOVERY_TAG || cap), entry 0's LMS signer signs Drec
    instead of the canonical hash, for an account whose slot 0 is `retiring` (default: T0's key
    word, every case's initial operational tree). Otherwise it signs the canonical hash."""
    t = Transaction(
        chain_id=chain_id,
        sender=EOA(sender, key=None),
        nonce=nonce,
        frames=frames,
        signatures=[FrameSignature(scheme=FrameSignatureScheme.ARBITRARY, signer=signer), *extra_sigs],
        max_fee=max_fee,
        max_priority_fee_per_gas=prio,
        blob_versioned_hashes=blobs,
    )
    if frames and is_recovery_frame(frames[0].data) and isinstance(signer, er.LmsSigner) and signer.fixed is None:
        r = word0(T0) if retiring is None else retiring
        signer.digest = rd.recovery_digest(tx_json(t), r.to_bytes(32, "big"))
    t.sign()
    return t


def verify_frame(data=b"", flags=3, gas=er.VERIFY_GAS_LIMIT):
    return Frame(mode=1, flags=flags, target=None, gas_limit=gas, state_gas_limit=0, data=data)


def pay_frame():
    return Frame(mode=2, flags=0, target=er.RECIPIENT, gas_limit=er.SENDER_GAS_LIMIT, state_gas_limit=0, value=1)


def self_frame(data, mode=2):
    return Frame(mode=mode, flags=0, target=None, gas_limit=ROTATE_GAS, state_gas_limit=ROTATE_STATE_GAS, data=data)


def op_tx(key, q, nonce, **kw):
    """An ordinary transaction: VERIFY on the operational path, then 1 wei to the recipient."""
    return tx(er.LmsSigner(key, q), nonce, [verify_frame(), pay_frame()], **kw)


# A sponsor for rotations of a drained account: a VERIFY frame on it approves payment
# (PUSH1 1 scope, PUSH1 0 length, PUSH1 0 offset, APPROVE). It approves for anyone: a test payer.
SPONSOR = Address(0x9A9A0000000000000000000000000000000000E1)
SPONSOR_CODE = bytes.fromhex("600160006000aa")
SPONSOR_BALANCE = 10**21
BALANCE = 10**18  # the account's balance unless a case says otherwise


# Nethermind's mempool refuses a frame transaction whose VERIFY frames together budget more than
# FrameTxMaxVerifyGas (300,000 by default; a propagation rule, not validity). A sponsored
# transaction therefore splits it: 280,000 for the account's VERIFY, 10,000 for the sponsor's.
SPONSORED_VERIFY_GAS = 280_000


# A sponsor with no code: the protocol's default VERIFY code approves payment if signature entry
# 1 is a secp256k1 signature over the canonical hash by this address (EELS
# execute_default_verify_code). Nethermind caps pending transactions only for paymasters with
# code, so this one is not capped, and nobody else can spend its balance. Test key only.
EOA_SPONSOR = EOA(key=0x5EED)

# A contract sponsor that decides without state (yul/SigSponsor.yul): it pays only if signature
# entry 1 is a secp256k1 entry over the canonical hash by AUTHORISER. Test keys only.
SIG_SPONSOR = Address(0x9A9A0000000000000000000000000000000000E2)
SIG_SPONSOR_CODE = bytes.fromhex((er.ROOT / "out" / "SigSponsor.hex").read_text().strip())
# The same for a P256 authoriser (yul/P256Sponsor.yul): the default code accepts only secp256k1.
P256_SPONSOR = Address(0x9A9A0000000000000000000000000000000000E3)
P256_SPONSOR_CODE = bytes.fromhex((er.ROOT / "out" / "P256Sponsor.hex").read_text().strip())
P256_AUTHORISER = P256Signer(0xA11CE)
AUTHORISER = EOA(key=0xA11CE)


def sponsor_frame(target=SPONSOR, gas=10_000):
    return Frame(mode=1, flags=1, target=target, gas_limit=gas, state_gas_limit=0)


def rot_tx(rec, q, nonce, data, verify_data=REC, extra=(), **kw):
    """A rotation: VERIFY on the recovery path, then a SENDER frame calling rotate()."""
    return tx(er.LmsSigner(rec, q), nonce, [verify_frame(verify_data), self_frame(data), *extra], **kw)


def run_block(txs, st, account_nonce=1, code=CODE_R, account=ACCOUNT, chain_id=er.CHAIN_ID, balance=BALANCE,
              extra=None):
    """`extra`: further pre-state accounts, {address: Account}."""
    pre = Alloc({account: Account(code=code, storage=st, balance=balance, nonce=account_nonce),
                 er.RECIPIENT: Account(balance=1),
                 SPONSOR: Account(code=SPONSOR_CODE, balance=SPONSOR_BALANCE),
                 EOA_SPONSOR: Account(balance=SPONSOR_BALANCE),
                 SIG_SPONSOR: Account(code=SIG_SPONSOR_CODE, balance=SPONSOR_BALANCE),
                 P256_SPONSOR: Account(code=P256_SPONSOR_CODE, balance=SPONSOR_BALANCE),
                 **(extra or {})})
    # Block mode (state_test=False): state-test mode executes only the first transaction.
    env = Environment(number=1, block_hashes={0: Hash(b"\x11" * 32)}).set_fork_requirements(Bogota)
    out = ExecutionSpecsTransitionTool().evaluate(
        transition_tool_data=TransitionTool.TransitionToolData(
            alloc=pre, txs=txs, env=env, fork=Bogota,
            chain_id=chain_id, reward=0, blob_schedule=Bogota.blob_schedule(), state_test=False,
        )
    )
    res = out.result
    rejected = {int(r.index): str(r.error) for r in res.rejected_transactions}
    receipts = iter(res.receipts)  # one per included transaction, in block order
    steps = []
    for i, t in enumerate(txs):
        if i in rejected:
            steps.append(dict(outcome="rejected", error=rejected[i]))
            continue
        r = next(receipts)
        steps.append(dict(outcome="included", tx_hash=str(t.hash), frames=[int(f.status) for f in r.frame_receipts],
                          frame_gas=[int(f.gas_used) for f in r.frame_receipts],
                          frame_state_gas=[int(f.state_gas_used) for f in r.frame_receipts],
                          logs=[lg for f in r.frame_receipts for lg in (f.logs or [])]))
    acct = out.alloc.materialize()[account]
    slots = {int(k): int(v) for k, v in acct.storage.root.items()}
    post = {k: slots.get(k, 0) for k in range(6)}
    post["retired"] = {k for k, v in slots.items() if k >= 6 and v}
    return steps, post, int(acct.nonce)


# FrameStatus in EELS: 1 = success. A failed SENDER frame leaves the transaction included.
OK, FAIL = 1, 0

T0, T1, T2, R = tree("op0"), tree("op1"), tree("op2"), tree("recovery")
OTHER = tree("other")
NAMES = {word0(k): n for n, k in (("T0", T0), ("T1", T1), ("T2", T2), ("R", R))}


def cases(sender=ACCOUNT, chain_id=er.CHAIN_ID) -> list:
    """Every rotation case, for an account at `sender` on `chain_id`. Each is a dict: name, txs (in
    order), storage and account_nonce (the account before them), expect (per transaction:
    "rejected" or the frame statuses) and post (storage slots the account must hold afterwards;
    "retired" is the number of retired trees). frame/nethermind_run.py sends the same cases."""
    kw = dict(sender=sender, chain_id=chain_id)

    def op(key, q, nonce):
        return op_tx(key, q, nonce, **kw)

    def rot(rec, q, nonce, data, **x):
        return rot_tx(rec, q, nonce, data, **{**kw, **x})

    def raw(key, q, nonce, frames, extra_sigs=(), **x):
        return tx(er.LmsSigner(key, q), nonce, frames, extra_sigs=extra_sigs, **{**kw, **x})

    out = []

    def case(name, txs, expect, st=None, account_nonce=1, post=None, balance=BALANCE):
        out.append(dict(name=name, txs=txs, expect=expect, storage=st or storage(T0, R),
                        account_nonce=account_nonce, post=post or {}, balance=balance))

    rot1 = rot(R, 0, 2, rotate_data(T1))
    # 1. The whole life of the account: operate, rotate, operate with the new tree, try the old
    #    tree, rotate again with the next recovery leaf, operate with the third tree.
    case("lifecycle", [
        op(T0, 4, 1),                   # nonce 1, T0, window [4, 8)
        rot1,                           # nonce 2, recovery leaf 0 (floor 0): T0 -> T1, n0 = 3, floor 1
        op(T1, 0, 3),                   # nonce 3, T1, window [0, 4)
        op(T0, 16, 4),                  # the retired tree at its own window for nonce 4
        op(T0, 4, 4),                   # the retired tree in the new tree's window for nonce 4
        rot1,                           # the rotation replayed
        op(T1, 7, 4),                   # nonce 4, T1, window [4, 8), upper boundary
        rot(R, 1, 5, rotate_data(T2), retiring=word0(T1)),  # nonce 5, recovery leaf 1: T1 -> T2, n0 = 6, floor 2
        op(T1, 12, 6),                  # T1 retired too, at its own window for nonce 6
        op(T2, 0, 6),                   # nonce 6, T2
    ], [[OK, OK], [OK, OK], [OK, OK], "rejected", "rejected", "rejected", [OK, OK], [OK, OK], "rejected", [OK, OK]],
        post={0: word0(T2), 1: root(T2), 2: 6, 5: 2, "retired": 2})

    # 2. Who can rotate.
    case("rotate_authorised_by_operational_key",  # the SENDER frame refuses; nothing changes
         [raw(T0, 4, 1, [verify_frame(), self_frame(rotate_data(T1))])], [[OK, FAIL]], post={0: word0(T0), 2: 0, 5: 0})
    case("recovery_tag_signed_by_operational_tree", [rot(T0, 0, 1, rotate_data(T1))], ["rejected"])
    case("recovery_tag_signed_by_unrelated_tree", [rot(OTHER, 0, 1, rotate_data(T1))], ["rejected"])
    case("operational_path_signed_by_recovery_tree", [op(R, 4, 1)], ["rejected"])
    case("default_mode_frame_calling_rotate",  # caller is the entry point, mode DEFAULT: refused
         [raw(T0, 4, 1, [verify_frame(), self_frame(rotate_data(T1), mode=0)])], [[OK, FAIL]],
         post={0: word0(T0), 5: 0})
    case("rotate_back_to_retired_tree",  # T0 -> T1, then T1 -> T0: refused at VERIFY (G5-R)
         [rot(R, 0, 1, rotate_data(T1)), rot(R, 1, 2, rotate_data(T0), retiring=word0(T1))], [[OK, OK], "rejected"],
         post={0: word0(T1), 2: 2, 5: 1, "retired": 1})
    case("rotate_twice_to_fresh_trees", [rot(R, 0, 1, rotate_data(T1)), rot(R, 1, 2, rotate_data(T2), retiring=word0(T1))],
         [[OK, OK], [OK, OK]], post={0: word0(T2), 2: 3, 5: 2, "retired": 2})

    # 3. The recovery path authorises a rotation and nothing else: the rotate frame must be the
    #    next and last frame, a SENDER frame calling rotate on this account.
    case("recovery_then_rotate_then_payment", [rot(R, 0, 1, rotate_data(T1), extra=[pay_frame()])], ["rejected"])
    case("recovery_then_rotate_twice", [rot(R, 0, 1, rotate_data(T1), extra=[self_frame(rotate_data(T2))])],
         ["rejected"])
    case("recovery_then_payment", [raw(R, 0, 1, [verify_frame(REC), pay_frame()])], ["rejected"])
    case("recovery_verify_as_last_frame", [raw(R, 0, 1, [pay_frame(), verify_frame(REC)])], ["rejected"])
    case("recovery_rotate_data_one_byte_short", [rot(R, 0, 1, rotate_data(T1)[:-1])], ["rejected"])
    case("recovery_rotate_data_one_byte_long", [rot(R, 0, 1, rotate_data(T1) + b"\x00")], ["rejected"])
    case("recovery_rotate_with_value",
         [raw(R, 0, 1, [verify_frame(REC), Frame(mode=2, flags=0, target=None, gas_limit=ROTATE_GAS,
                                                          state_gas_limit=ROTATE_STATE_GAS, data=rotate_data(T1),
                                                          value=1)])], ["rejected"])
    case("recovery_wrong_selector", [rot(R, 0, 1, b"\x00\x00\x00\x00" + rotate_data(T1)[4:])], ["rejected"])
    case("verify_data_32_bytes_not_the_tag", [rot(R, 0, 1, rotate_data(T1), verify_data=bytes(32))], ["rejected"])
    case("verify_data_64_bytes_not_the_tag", [rot(R, 0, 1, rotate_data(T1), verify_data=bytes(32) + REC[32:])],
         ["rejected"])
    # G5 option 3: the 32-byte recovery frame of before is refused (its signature covers the
    # canonical hash, and the account no longer has such a path).
    case("recovery_frame_32_bytes_refused", [rot(R, 0, 1, rotate_data(T1), verify_data=RECOVERY_TAG)], ["rejected"])
    case("verify_data_one_byte", [raw(T0, 4, 1, [verify_frame(b"\x00"), pay_frame()])], ["rejected"])
    rec_exec = verify_frame(REC, flags=2, gas=SPONSORED_VERIFY_GAS)  # execution only; a sponsor pays
    case("recovery_not_frame_0", [raw(R, 0, 1, [Frame(mode=0, flags=0, target=er.RECIPIENT, gas_limit=30_000,
                                                      state_gas_limit=0), verify_frame(REC),
                                                self_frame(rotate_data(T1))])], ["rejected"])
    case("recovery_middle_frame_is_a_payment", [raw(R, 0, 1, [verify_frame(REC), pay_frame(),
                                                                self_frame(rotate_data(T1))])], ["rejected"])
    case("recovery_middle_frame_verify_on_this_account",
         [raw(R, 0, 1, [rec_exec, verify_frame(flags=1), self_frame(rotate_data(T1))])], ["rejected"])
    case("recovery_two_sponsor_frames", [raw(R, 0, 1, [rec_exec, sponsor_frame(), sponsor_frame(),
                                                         self_frame(rotate_data(T1))])], ["rejected"])

    # 3b. Sponsorship: a compromised operational key can empty the account in one transaction,
    #     and the account cannot receive plain transfers. Recovery then needs a sponsor.
    case("drained_rotation_unsponsored", [rot(R, 0, 1, rotate_data(T1))], ["rejected"], balance=0)
    # The sponsored rotation installs T1. T1 cannot pay for itself either (no balance), but can
    # be sponsored like any account.
    case("drained_rotation_sponsored", [raw(R, 0, 1, [rec_exec, sponsor_frame(), self_frame(rotate_data(T1))]),
                                        op(T1, 0, 2),
                                        raw(T1, 1, 2, [verify_frame(flags=2, gas=SPONSORED_VERIFY_GAS),
                                                       sponsor_frame()])],
         [[OK, OK, OK], "rejected", [OK, OK]], balance=0, post={0: word0(T1), 2: 2, 5: 1, "retired": 1})
    # The same with an EOA sponsor (no code; secp256k1 signature entry 1). This is the sponsor
    # ROTATION.md recommends for the public mempool.
    eoa_frame = Frame(mode=1, flags=1, target=EOA_SPONSOR, gas_limit=10_000, state_gas_limit=0)
    case("drained_rotation_eoa_sponsored",
         [raw(R, 0, 1, [rec_exec, eoa_frame, self_frame(rotate_data(T1))], extra_sigs=[EOA_SPONSOR]),
          raw(T1, 0, 2, [verify_frame(flags=2, gas=SPONSORED_VERIFY_GAS), eoa_frame], extra_sigs=[EOA_SPONSOR])],
         [[OK, OK, OK], [OK, OK]], balance=0, post={0: word0(T1), 2: 2, 5: 1, "retired": 1})
    case("eoa_sponsor_entry_signed_by_another_key",
         [raw(R, 0, 1, [rec_exec, eoa_frame, self_frame(rotate_data(T1))], extra_sigs=[EOA(key=0xBAD)])],
         ["rejected"], balance=0)
    case("eoa_sponsor_without_its_entry",
         [raw(R, 0, 1, [rec_exec, eoa_frame, self_frame(rotate_data(T1))])], ["rejected"], balance=0)

    # 4. Recovery leaves: any leaf at or above the floor; a rotation raises the floor past the
    #    leaf it used.
    case("recovery_leaf_far_above_floor", [rot(R, 20, 1, rotate_data(T1))], [[OK, OK]],
         post={0: word0(T1), 2: 2, 5: 21})
    case("recovery_leaf_at_floor", [rot(R, 5, 3, rotate_data(T2), retiring=word0(T1))], [[OK, OK]],
         st=storage(T1, R, n0=3, floor=5), account_nonce=3, post={0: word0(T2), 5: 6})
    case("recovery_leaf_below_floor", [rot(R, 4, 3, rotate_data(T2), retiring=word0(T1))], ["rejected"],
         st=storage(T1, R, n0=3, floor=5), account_nonce=3)
    case("recovery_leaf_reused_after_rotation",  # leaf 0 rotated once; signed again for a later rotation
         [rot(R, 0, 1, rotate_data(T1)), rot(R, 0, 2, rotate_data(T2), retiring=word0(T1))], [[OK, OK], "rejected"],
         post={0: word0(T1), 5: 1})
    # The race a compromised operational key can run: it takes the nonce of each pending
    # rotation. With Drec (G5 option 3) a lost race costs no recovery leaf: the owner sends the
    # same signature (leaf 0) at the next nonce. frame/eels_phase8_g5.py runs it at scale.
    races = []
    for i in range(4):
        races += [op(T0, 4 * (1 + i), 1 + i), rot(R, 0, 1 + i, rotate_data(T1))]
    case("rotation_after_four_lost_races", races + [rot(R, 0, 5, rotate_data(T1))],
         [[OK, OK], "rejected"] * 4 + [[OK, OK]], post={0: word0(T1), 2: 6, 5: 1})

    # 5. What rotate accepts. Each is signed by the recovery tree. The recovery VERIFY makes rotate's
    #    key checks too (G5-R, docs/phase8-g5r-design.md), so the transaction is not included: it
    #    takes no nonce, and its signature cannot be replayed. frame/eels_phase8_g5r.py has the rest.
    low = (1 << 224) - 1
    bad = [
        ("rotate_to_recovery_tree", rotate_data(R)),
        ("rotate_to_current_tree", rotate_data(T0)),
        ("rotate_lms_type_4", rotate_data(key_word=(4 << 224) | (word0(T1) & low), root_word=root(T1))),
        ("rotate_lms_type_10", rotate_data(key_word=(10 << 224) | (word0(T1) & low), root_word=root(T1))),
        ("rotate_ots_type_5", rotate_data(key_word=(word0(T1) & ~(0xFFFFFFFF << 192)) | (5 << 192), root_word=root(T1))),
        ("rotate_low_bytes_set", rotate_data(key_word=word0(T1) | 1, root_word=root(T1))),
        ("rotate_zero_root", rotate_data(T1, root_word=0)),
    ]
    for name, data in bad:
        case(name, [rot(R, 0, 1, data)], ["rejected"], post={0: word0(T0), 1: root(T0), 2: 0, 5: 0, "retired": 0})

    # 5b. The rotate frame's limits (G5-R): exactly the minimums rotates, one below is refused. Sent
    #     to Nethermind too (nethermind_run.py rotation): rotate fits 58,000 only because the
    #     recovery VERIFY warmed the slots it reads, so both clients must carry that across frames.
    def lim(gas, state):
        return Frame(mode=2, flags=0, target=None, gas_limit=gas, state_gas_limit=state, data=rotate_data(T1))

    def lim2(gas, state):
        return Frame(mode=2, flags=0, target=None, gas_limit=gas, state_gas_limit=state, data=rotate_data(T2))
    case("rotate_frame_at_exact_limits", [raw(R, 0, 1, [verify_frame(REC), lim(58_000, 3 * 97_920)])], [[OK, OK]],
         post={0: word0(T1), 2: 2, 5: 1, "retired": 1})
    case("rotate_frame_execution_gas_one_below", [raw(R, 0, 1, [verify_frame(REC), lim(57_999, 3 * 97_920)])],
         ["rejected"], post={0: word0(T0), 2: 0, 5: 0, "retired": 0})
    case("rotate_frame_state_gas_one_below", [raw(R, 0, 1, [verify_frame(REC), lim(58_000, 3 * 97_920 - 1)])],
         ["rejected"], post={0: word0(T0), 2: 0, 5: 0, "retired": 0})
    case("later_rotation_at_exact_limits",
         [raw(R, 0, 1, [verify_frame(REC), lim(58_000, 3 * 97_920)]),
          raw(R, 1, 2, [verify_frame(REC), lim2(58_000, 97_920)], retiring=word0(T1))], [[OK, OK], [OK, OK]],
         post={0: word0(T2), 2: 3, 5: 2, "retired": 2})

    # 6. The operational window after a rotation, and n >= n0.
    S1 = storage(T1, R, n0=3, floor=1)
    case("new_tree_before_rotation", [op(T1, 4, 1)], ["rejected"])
    case("new_tree_q_above_window_at_n0", [op(T1, 4, 3)], ["rejected"], st=S1, account_nonce=3)
    case("nonce_below_n0_tampered_storage", [op(T1, 0, 3)], ["rejected"], st=storage(T1, R, n0=4, floor=1),
         account_nonce=3)
    case("cross_chain_rotation", [rot(R, 0, 1, rotate_data(T1), chain_id=chain_id + 1)], ["rejected"])
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=str(ROOT / "results"))
    args = ap.parse_args()
    results = pathlib.Path(args.results)
    results.mkdir(parents=True, exist_ok=True)

    rows = []
    for c in cases():
        steps, post, nonce = run_block(c["txs"], c["storage"], c["account_nonce"], balance=c["balance"])
        got = [s["outcome"] if s["outcome"] == "rejected" else s["frames"] for s in steps]
        view = dict(post, retired=len(post["retired"]))
        ok = got == c["expect"] and all(view[k] == v for k, v in c["post"].items())
        rows.append(dict(case=c["name"], ok=ok, expected=c["expect"], got=got, account_nonce_after=nonce,
                         n0_after=post[2], recovery_floor_after=post[5], retired_trees_after=len(post["retired"]),
                         op_key_after=NAMES.get(post[0], hex(post[0])),
                         errors="; ".join(s.get("error", "")[:90] for s in steps if s["outcome"] == "rejected")))
        print(("ok  " if ok else "BAD ") + c["name"], got, {k: post[k] for k in (2, 5)})
        if c["name"] == "lifecycle":
            log = steps[1]["logs"][0]
            assert bytes(log.topics[0]) == ROTATED_TOPIC
            assert int.from_bytes(bytes(log.topics[1]), "big") == 3, "n0 in the event"
            assert int.from_bytes(bytes(log.topics[2]), "big") == 1, "the recovery floor in the event"

    er.write_csv(results / "eels-rotation.csv", rows)

    # Gas. The operational path against PqaaFrameAccount (same key, nonce and leaf, so the same
    # signature and chain hashes), and a rotation, for two parameter sets.
    gas = []
    for lms_type, ots_type in ((5, 2), (6, 3)):
        op, rec, new = tree("op0", lms_type, ots_type), tree("recovery", lms_type, ots_type), tree("op1", lms_type, ots_type)
        st = storage(op, rec)
        a_steps, _, _ = run_block([op_tx(op, 4, 1)], er.account_storage(op), code=er.ACCOUNT_CODE)
        new2 = tree("op2", lms_type, ots_type)
        r_steps, _, _ = run_block([op_tx(op, 4, 1), rot_tx(rec, 0, 2, rotate_data(new), retiring=word0(op)),
                                   op_tx(new, 0, 3), rot_tx(rec, 4, 4, rotate_data(new2), retiring=word0(new))], st)
        assert all(s["outcome"] == "included" and all(s["frames"]) for s in a_steps + r_steps), (a_steps, r_steps)
        gas.append(dict(h=op.h, w=op.w, account_a_verify=a_steps[0]["frame_gas"][0],
                        account_r_operational_verify=r_steps[0]["frame_gas"][0],
                        operational_overhead=r_steps[0]["frame_gas"][0] - a_steps[0]["frame_gas"][0],
                        recovery_verify=r_steps[1]["frame_gas"][0], rotate_frame=r_steps[1]["frame_gas"][1],
                        rotate_frame_state_gas=r_steps[1]["frame_state_gas"][1],
                        second_rotate_frame=r_steps[3]["frame_gas"][1],
                        second_rotate_frame_state_gas=r_steps[3]["frame_state_gas"][1],
                        after_rotation_verify=r_steps[2]["frame_gas"][0]))
        print(gas[-1])
    er.write_csv(results / "eels-rotation-gas.csv", gas)

    bad_rows = [r["case"] for r in rows if not r["ok"]]
    print(f"{len(rows)} cases, {len(rows) - len(bad_rows)} ok")
    if bad_rows:
        sys.exit(f"unexpected outcome: {bad_rows}")


if __name__ == "__main__":
    main()
