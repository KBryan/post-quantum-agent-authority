"""Run PQAA frame transactions through EELS (ethereum/execution-specs, eips/bogota/eip-8141).

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/eels_run.py

For each LMS parameter set and randomiser strategy, it builds a frame transaction from the PQAA
frame account (frame/out/PqaaFrameAccount.hex), signs it with frame/lms.py, executes it in the
EELS Bogota state transition (in-process t8n, state-test mode), and records the gas used by each
frame from the frame receipts.

Frames:   0  VERIFY  target = sender, APPROVE_PAYMENT | APPROVE_EXECUTION, data empty
          1  SENDER  target = recipient, value 1 wei
Signature entry 0: ARBITRARY, empty signer and msg (canonical signature hash), LMS signature.

Negative cases must all be rejected: a reverting VERIFY frame makes the transaction invalid.
`payer_for_another_sender` (M1) names the account as payer for another sender; the account
must refuse (TXPARAM(0x02) != ADDRESS). Before that check, EELS included it.
"""

import argparse
import csv
import hashlib
import pathlib
import sys

from execution_testing import (
    EOA,
    Account,
    Address,
    Alloc,
    Bytes,
    Environment,
    Frame,
    FrameSignature,
    Transaction,
)
from execution_testing.base_types.signer_types import FrameSignatureScheme
from execution_testing.client_clis.clis.execution_specs import ExecutionSpecsTransitionTool
from execution_testing.client_clis.transition_tool import TransitionTool
from execution_testing.forks import Bogota

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from lms import LmsKey  # noqa: E402

ACCOUNT_CODE = bytes.fromhex((ROOT / "out" / "PqaaFrameAccount.hex").read_text().strip())
RECIPIENT = Address(0x9A9A0000000000000000000000000000000000BB)
PAYER = Address(0x9A9A0000000000000000000000000000000000DD)  # a second PQAA account, for the M1 case
K = 4  # keys per nonce, as in PqaaFrameAccount.yul
CHAIN_ID = 1
VERIFY_GAS_LIMIT = 290_000  # below MAX_VERIFY_GAS = 300_000 (EIPs PR #12644, Nethermind master)
SENDER_GAS_LIMIT = 30_000
CONFIGS = [(5, 1), (5, 2), (5, 3), (5, 4), (6, 1), (6, 2), (6, 3)]  # (lmsType, otsType)


class LmsSigner:
    """An ARBITRARY-scheme signer for the EELS test framework (execution_testing Signer protocol).

    With grind > 1 it tries randomisers 0..grind-1 for each message and keeps the one with the
    fewest verifier chain hashes; grind = 1 is PQAA spec §3.3."""

    signature_scheme = None

    def __init__(self, key: LmsKey, q: int, grind: int = 1, corrupt=None, extra: int = 0, fixed=None):
        # extra: bytes appended (> 0) or removed (< 0); the committed length follows it.
        # fixed: release these signature bytes whatever the message (replay cases).
        self.key, self.q, self.grind, self.corrupt = key, q, grind, corrupt
        self.extra, self.fixed = extra, fixed
        # digest: sign this instead of the message the framework passes (the canonical hash): the
        # recovery digest Drec (frame/recovery_digest.py), set by eels_rotation.tx.
        self.digest = None
        self.last_hashes = None
        self.last_attempt = None

    @property
    def signature_length(self) -> int:
        return self.key.signature_length() + self.extra

    def __bytes__(self) -> bytes:
        return b""

    def sign_message(self, message) -> Bytes:
        msg = bytes(message) if self.digest is None else self.digest
        self.last_message = msg
        if self.fixed is not None:
            return Bytes(self.fixed)
        best = min(
            range(self.grind),
            key=lambda a: (self.key.chain_hashes(self.q, msg, self.key.randomiser(self.q, a)), a),
        )
        c = self.key.randomiser(self.q, best)
        self.last_attempt = best
        self.last_hashes = self.key.chain_hashes(self.q, msg, c)
        sig = self.key.sign(self.q, msg, c)
        assert self.key.verify(sig, msg)
        if self.corrupt:
            sig = self.corrupt(sig)
        if self.extra > 0:
            sig += bytes(self.extra)
        elif self.extra < 0:
            sig = sig[: self.extra]
        return Bytes(sig)


_keys = {}


def make_key(lms_type: int, ots_type: int) -> LmsKey:
    if (lms_type, ots_type) not in _keys:
        tag = f"pqaa-frame-{lms_type}-{ots_type}".encode()
        _keys[(lms_type, ots_type)] = LmsKey(
            hashlib.sha256(tag).digest(), hashlib.sha256(tag + b"-id").digest()[:16], lms_type, ots_type
        )
    return _keys[(lms_type, ots_type)]


def sender_of(key: LmsKey) -> Address:
    return Address(0x9A9A000000000000000000000000000000000000 + (key.lms_type << 4) + key.ots_type)


def account_storage(key: LmsKey) -> dict:
    w0 = int.from_bytes(key.lms_type.to_bytes(4, "big") + key.ots_type.to_bytes(4, "big") + key.I + bytes(8), "big")
    return {0: w0, 1: int.from_bytes(key.root, "big")}


def build_tx(signer: LmsSigner, nonce: int, verify_gas: int = VERIFY_GAS_LIMIT, chain_id: int = CHAIN_ID,
             max_fee: int = 10**17, sender=None):
    tx = Transaction(
        chain_id=chain_id,
        sender=EOA(sender or sender_of(signer.key), key=None),
        nonce=nonce,
        frames=[
            Frame(mode=1, flags=3, target=None, gas_limit=verify_gas, state_gas_limit=0),
            Frame(mode=2, flags=0, target=RECIPIENT, gas_limit=SENDER_GAS_LIMIT, state_gas_limit=0, value=1),
        ],
        signatures=[FrameSignature(scheme=FrameSignatureScheme.ARBITRARY, signer=signer)],
        max_fee=max_fee,
        max_priority_fee_per_gas=1,
    )
    tx.sign()
    return tx


def build_sponsored_tx(signer: LmsSigner, nonce: int, payer=PAYER, chain_id: int = CHAIN_ID, verify_gas=140_000,
                       sender=None):
    """M1: the sender approves execution only (frame 0); `payer`, a PQAA account holding the same
    key, is asked to approve payment (frame 1, target != sender). Both read signature entry 0.
    Each VERIFY frame gets 140k (H5/W2 needs at most ~97k), so together they stay under the
    300k MAX_VERIFY_GAS budget and a node pool reaches the account's own check."""
    tx = Transaction(
        chain_id=chain_id,
        sender=EOA(sender or sender_of(signer.key), key=None),
        nonce=nonce,
        frames=[
            Frame(mode=1, flags=2, target=None, gas_limit=verify_gas, state_gas_limit=0),
            Frame(mode=1, flags=1, target=payer, gas_limit=verify_gas, state_gas_limit=0),
            Frame(mode=2, flags=0, target=RECIPIENT, gas_limit=SENDER_GAS_LIMIT, state_gas_limit=0, value=1),
        ],
        signatures=[FrameSignature(scheme=FrameSignatureScheme.ARBITRARY, signer=signer)],
        max_fee=10**17,
        max_priority_fee_per_gas=1,
    )
    tx.sign()
    return tx


def run(tx: Transaction, key: LmsKey, account_nonce: int, chain_id: int = CHAIN_ID, storage=None, sender=None,
        extra=None, code=None):
    pre = Alloc(
        {
            (sender or sender_of(key)): Account(code=code or ACCOUNT_CODE, storage=storage or account_storage(key),
                                                balance=10**18, nonce=account_nonce),
            RECIPIENT: Account(balance=1),
            **(extra or {}),
        }
    )
    out = ExecutionSpecsTransitionTool().evaluate(
        transition_tool_data=TransitionTool.TransitionToolData(
            alloc=pre,
            txs=[tx],
            env=Environment().set_fork_requirements(Bogota),
            fork=Bogota,
            chain_id=chain_id,
            reward=0,
            blob_schedule=Bogota.blob_schedule(),
            state_test=True,
        )
    )
    return out.result


def gas_terms(key: LmsKey) -> dict:
    """Intrinsic execution gas and the EIP-7976 calldata floor for these frames (EELS
    calculate_frame_transaction_intrinsic_cost): the canonical-hash signature bytes are priced
    as all non-zero (4 tokens per byte)."""
    sig_len = key.signature_length()
    base = 12_000 + 2 * 475 + 100 + 6_000  # TX_FRAME_INTRINSIC, 2 frames, ARBITRARY, value to non-sender
    return dict(intrinsic=base + 4 * sig_len * 4, floor=base + 4 * sig_len * 16)


def positive(samples: int, rlp_dir: pathlib.Path) -> list:
    rows = []
    for lms_type, ots_type in CONFIGS:
        key = make_key(lms_type, ots_type)
        terms = gas_terms(key)
        for grind in (1, 256):
            for s in range(samples):
                nonce = 1 + s
                q = K * nonce + (s % K)
                if q >= (1 << key.h):
                    break
                signer = LmsSigner(key, q, grind)
                tx = build_tx(signer, nonce)
                res = run(tx, key, nonce)
                row = dict(h=key.h, w=key.w, grind=grind, nonce=nonce, q=q, sig_bytes=key.signature_length(),
                           chain_hashes=signer.last_hashes, attempt=signer.last_attempt, **terms)
                if res.rejected_transactions:
                    row.update(status="rejected", error=str(res.rejected_transactions[0].error))
                else:
                    rcpt = res.receipts[0]
                    fr = rcpt.frame_receipts
                    row.update(status="included", verify_status=fr[0].status, verify_gas=fr[0].gas_used,
                               sender_status=fr[1].status, sender_gas=fr[1].gas_used,
                               tx_gas=int(rcpt.cumulative_gas_used))
                rows.append(row)
                print({k: row.get(k) for k in ("h", "w", "grind", "q", "chain_hashes", "status", "verify_gas", "tx_gas")})
                if s == 0:
                    (rlp_dir / f"h{key.h}w{key.w}-g{grind}.rlp").write_text("0x" + bytes(tx.rlp()).hex() + "\n")
    return rows


def flip(i: int):
    def f(sig: bytes) -> bytes:
        b = bytearray(sig)
        b[i] ^= 1
        return bytes(b)

    return f


OTHER_SENDER = Address(0x9A9A0000000000000000000000000000000000CC)


def negative_cases(sender=None, chain_id: int = CHAIN_ID, other=OTHER_SENDER) -> list:
    """Admissibility cases. H5/W2, account nonce 2, so the admissible leaves are [8, 12).
    Returns (name, expect_rejected, tx, run kwargs) for transactions from `sender` (default
    sender_of(key)) on `chain_id`. The kwargs hold the pre-state each case needs: `sender` (the
    account the transaction runs at), `account_nonce`, `storage`, `extra` accounts.
    frame/nethermind_run.py submits the same cases to Nethermind, each from its own account."""
    key = make_key(5, 2)
    other_key = LmsKey(hashlib.sha256(b"pqaa-frame-other").digest(),
                       hashlib.sha256(b"pqaa-frame-other-id").digest()[:16], 5, 2)
    nonce = 2
    s = sender or sender_of(key)

    def plain(signer, **kw):
        return build_tx(signer, nonce, chain_id=chain_id, sender=s, **kw), {}

    def replay_advanced_nonce():
        # Signed and valid for nonce 2; the account has moved on to nonce 3.
        return build_tx(LmsSigner(key, 8), nonce, chain_id=chain_id, sender=s), dict(account_nonce=3)

    def wrong_root():
        st = account_storage(key)
        st[1] ^= 1
        return build_tx(LmsSigner(key, 8), nonce, chain_id=chain_id, sender=s), dict(storage=st)

    def other_tree_same_params():
        # A valid signature from another key (different I and root), q in range.
        return build_tx(LmsSigner(other_key, 8), nonce, chain_id=chain_id, sender=s), {}

    def cross_chain():
        # Signed for another chain.
        return build_tx(LmsSigner(key, 8), nonce, chain_id=chain_id + 1, sender=s), {}

    def sponsored_by_other_pqaa_account():
        # M1. The sender approves execution (frame 0); a second PQAA account holding the same
        # key is named as payer (frame 1, APPROVE_PAYMENT, target != sender). Its leaf range is
        # then keyed to the SENDER's nonce, not its own. The account must refuse to approve
        # for any sender but itself.
        tx = build_sponsored_tx(LmsSigner(key, 8), nonce, chain_id=chain_id, sender=s)
        extra = {PAYER: Account(code=ACCOUNT_CODE, storage=account_storage(key), balance=10**18, nonce=0)}
        return tx, dict(extra=extra)

    def cross_account_replay():
        # Account A's signature bytes, reused verbatim for account B holding the same key.
        a = LmsSigner(key, 8)
        build_tx(a, nonce, chain_id=chain_id, sender=s)
        sig = key.sign(8, a.last_message, key.randomiser(8))
        b_tx = build_tx(LmsSigner(key, 8, fixed=sig), nonce, chain_id=chain_id, sender=other)
        return b_tx, dict(sender=other)

    cases = [
        ("control_lower_boundary_q8", False, plain(LmsSigner(key, 8))),
        ("upper_boundary_q11", False, plain(LmsSigner(key, 11))),
        ("q_below_nonce_range_q7", True, plain(LmsSigner(key, 7))),
        ("q_above_nonce_range_q12", True, plain(LmsSigner(key, 12))),
        ("replay_against_advanced_nonce", True, replay_advanced_nonce()),
        ("flipped_chain_value", True, plain(LmsSigner(key, 9, corrupt=flip(4 + 40 + 5)))),
        ("flipped_randomiser", True, plain(LmsSigner(key, 9, corrupt=flip(4 + 8)))),
        ("flipped_auth_path", True, plain(LmsSigner(key, 9, corrupt=flip(key.signature_length() - 1)))),
        ("trailing_byte_committed_length", True, plain(LmsSigner(key, 9, extra=1))),
        ("truncated_byte_committed_length", True, plain(LmsSigner(key, 9, extra=-1))),
        ("wrong_tree_root", True, wrong_root()),
        ("other_tree_same_parameters", True, other_tree_same_params()),
        ("cross_chain_replay", True, cross_chain()),
        ("cross_account_replay_same_key", True, cross_account_replay()),
        ("verify_gas_limit_too_low", True, plain(LmsSigner(key, 10), verify_gas=50_000)),
        ("payer_for_another_sender", True, sponsored_by_other_pqaa_account()),
    ]
    out = []
    for name, expect, (tx, kw) in cases:
        kw.setdefault("sender", s)
        kw.setdefault("account_nonce", nonce)
        out.append((name, expect, tx, kw))
    return out


def negative() -> list:
    key = make_key(5, 2)
    rows = []
    for name, expect, tx, kw in negative_cases():
        kw = dict(kw)
        acct_nonce = kw.pop("account_nonce")
        res = run(tx, key, acct_nonce, **kw)
        rejected = bool(res.rejected_transactions)
        err = str(res.rejected_transactions[0].error) if rejected else ""
        rows.append(dict(case=name, rejected=rejected, expected_rejected=expect, ok=rejected == expect, error=err))
        print(rows[-1])
    return rows


def write_csv(path: pathlib.Path, rows: list) -> None:
    fields = []
    for r in rows:
        fields += [k for k in r if k not in fields]
    with open(path, "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=fields)
        wr.writeheader()
        wr.writerows(rows)
    print("wrote", path)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", type=int, default=8)
    ap.add_argument("--results", default=str(ROOT / "results"))
    ap.add_argument("--negative-only", action="store_true")
    args = ap.parse_args()
    results = pathlib.Path(args.results)
    rlp_dir = results / "eels-txs"
    rlp_dir.mkdir(parents=True, exist_ok=True)
    neg = negative()
    write_csv(results / "eels-negative.csv", neg)
    if not args.negative_only:
        write_csv(results / "eels-frames.csv", positive(args.samples, rlp_dir))
    if not all(r["ok"] for r in neg):
        sys.exit("a negative case was not rejected as expected")


if __name__ == "__main__":
    main()
