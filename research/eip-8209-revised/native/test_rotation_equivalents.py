"""What of a hidden rotation runs on clients today: EIP-8141 transactions, no EIP-8209.

Filled by UNPATCHED EELS devnets/hegota/1 @ 8f251b18, the revision that matches the clients' images, into Engine API fixtures, which replay.py sends to clients. A DEFAULT frame
stands in for the REVEAL frame: EIP-8209 gives both the same caller. The last two cases send EIP-8209's own modes.
Run through native/fill.sh. Test keys only.
"""
import os
import pathlib
import sys

import pytest
from execution_testing import Account, Address, Alloc, Block, BlockchainTestFiller, TransactionException

os.environ["PQAA_RULES"] = "c1f411a6"
sys.path.insert(0, str(pathlib.Path(os.environ["PQAA_REPO"]) / "frame"))
import rules  # noqa: E402

rules.D1 = True
import lean_account as la  # noqa: E402
import lean_account_run as lr  # noqa: E402
import nethermind_claim_z as nz  # noqa: E402
import nethermind_proof_floor as pf  # noqa: E402
import txid  # noqa: E402

pf.CHAIN_ID = 1  # the fixtures' chain
WARM, COLD = 39_631, 42_531  # least limits measured by model/run.py, EN-02
PAST = 5  # a deadline before block 1
_world = []


def world():
    if not _world:
        _world.append(lr.World())
    return _world[0]


class Case:
    def __init__(self, balance=lr.START):
        self.w = world()
        self.c = lr.Case(self.w, "", None, self.w.k1, balance, True)
        self.w.out.clear()
        self.balance = balance

    def rotate(self, mode, limit=lr.ROTATE_EXEC, deadline=lr.FAR):
        a = la.args(self.w.k2.verifier, self.w.k2.key, deadline)
        return [mode, 0, self.c.account, [limit, lr.ROTATE_STATE], 0, la.SELECTOR + a], self.c.sign(a)

    def sponsored(self, proofs, frame, nonce=0, first=False):
        """Sent and paid by sponsor 0. first: the frame runs before the sponsor's VERIFY frame."""
        p = self.c.sponsors[0]
        v = [txid.VERIFY, 3, b"", [lr.SPONSOR_VERIFY + 4_000, 0], 0, b""]
        return self.c._finish(p.address, nonce, proofs + [(p, bytes(32))], [frame, v] if first else [v, frame])

    def transfer(self, key, nonce=lr.ACCOUNT_NONCE):
        return self.c._finish(self.c.account, nonce, [(key, bytes(32))], [
            [txid.VERIFY, 3, b"", [lr.VERIFY_LIMIT, 0], 0, b""], [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, nz.STATE_LIMIT], 1, b""]])

    def account(self, key, epoch, **kw):
        return Account(storage=dict(enumerate(la.slots(key.verifier, key.key, epoch))), **kw)


def tx(t, error=None):
    x = lr.eels_tx(t.encode())
    if error is not None:
        x.error = error
    return x


BAD_EXECUTION = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
BAD_FORMAT = TransactionException.TYPE_6_INVALID_FRAME_FORMAT


def rotation_then_keys(c):
    f, p = c.rotate(txid.DEFAULT)
    return [Block(txs=[tx(c.sponsored([p], f))]), Block(txs=[tx(c.transfer(c.w.k1), BAD_EXECUTION)], exception=BAD_EXECUTION),
            Block(txs=[tx(c.transfer(c.w.k2))])], (c.w.k2, 2)


def zero_eth(c):
    f, p = c.rotate(txid.DEFAULT)
    s = c.c.sponsors[1]
    call = c.c._finish(c.c.account, lr.ACCOUNT_NONCE, [(c.w.k2, bytes(32)), (s, bytes(32))], [
        [txid.VERIFY, 2, b"", [lr.VERIFY_LIMIT, 0], 0, b""], [txid.VERIFY, 1, s.address, [lr.SPONSOR_VERIFY + 4_000, 0], 0, b""],
        [txid.SENDER, 0, nz.RECIPIENT, [nz.SENDER_LIMIT, 0], 0, b""]])
    return [Block(txs=[tx(c.sponsored([p], f)), tx(call)])], (c.w.k2, 2)


def no_recovery_proof(c):
    f, _ = c.rotate(txid.DEFAULT)
    return [Block(txs=[tx(c.sponsored([], f))])], (c.w.k1, 1)


def wrong_claim(c):
    f, (_, digest) = c.rotate(txid.DEFAULT)
    return [Block(txs=[tx(c.sponsored([(c.w.k1, digest)], f))])], (c.w.k1, 1)


def corrupt_proof(c):
    f, p = c.rotate(txid.DEFAULT)
    t = c.sponsored([p], f)
    d = t.frames[0][5]
    t.frames[0][5] = d[:-9] + bytes([d[-9] ^ 1]) + d[-8:]
    return [Block(txs=[tx(t, BAD_EXECUTION)], exception=BAD_EXECUTION)], (c.w.k1, 1)


def expired(c):
    f, p = c.rotate(txid.DEFAULT, deadline=PAST)
    return [Block(txs=[tx(c.sponsored([p], f))])], (c.w.k1, 1)


def fitted_limit_other_sender(c):
    """The sponsor is the sender, so the account is cold: the limit fitted for a warm account is too low."""
    f, p = c.rotate(txid.DEFAULT, limit=WARM)
    return [Block(txs=[tx(c.sponsored([p], f, first=True))])], (c.w.k1, 1)


def fitted_limit_account_sender(c):
    """The same frame, with the account as sender. It pays, with the key that the frame has just installed."""
    f, p = c.rotate(txid.DEFAULT, limit=WARM)
    t = c.c._finish(c.c.account, lr.ACCOUNT_NONCE, [p, (c.w.k2, bytes(32))], [f, [txid.VERIFY, 3, b"", [lr.VERIFY_LIMIT, 0], 0, b""]])
    return [Block(txs=[tx(t)])], (c.w.k2, 2)


def cold_limit_other_sender(c):
    f, p = c.rotate(txid.DEFAULT, limit=COLD)
    return [Block(txs=[tx(c.sponsored([p], f, first=True))])], (c.w.k2, 2)


def commit_frame(c):
    t = c.sponsored([], [5, 0, bytes(20), [0, 0], 0, b"\x11" * 32])
    return [Block(txs=[tx(t, BAD_FORMAT)], exception=BAD_FORMAT)], (c.w.k1, 1)


def reveal_frame(c):
    f, p = c.rotate(6)
    t = c.c._finish(c.c.account, lr.ACCOUNT_NONCE, [p], [f])
    return [Block(txs=[tx(t, BAD_FORMAT)], exception=BAD_FORMAT)], (c.w.k1, 1)


CASES = [rotation_then_keys, zero_eth, no_recovery_proof, wrong_claim, corrupt_proof, expired, fitted_limit_other_sender,
         fitted_limit_account_sender, cold_limit_other_sender, commit_frame, reveal_frame]

REFUSED = [rotation_then_keys, corrupt_proof, commit_frame, reveal_frame]  # cases with a block that is invalid


@pytest.mark.pre_alloc_mutable
@pytest.mark.valid_from("Bogota")
@pytest.mark.parametrize("make", [pytest.param(f, id=f.__name__, marks=[pytest.mark.exception_test] if f in REFUSED else []) for f in CASES])
def test_equivalent(blockchain_test: BlockchainTestFiller, pre: Alloc, make):
    c = Case(balance=0 if make is zero_eth else lr.START)
    blocks, (key, epoch) = make(c)
    account = Address(c.c.account)
    pre[account] = c.account(c.w.k1, 1, nonce=lr.ACCOUNT_NONCE, balance=c.balance, code=bytes.fromhex(c.c.rec["code"][2:]))
    for s in c.c.sponsors:
        pre[Address(s.address)] = Account(balance=lr.START)
    pre[Address(nz.RECIPIENT)] = Account(balance=1)
    post = {account: c.account(key, epoch, **({"balance": 0} if make is zero_eth else {}))}
    blockchain_test(pre=pre, post=post, blocks=blocks)
