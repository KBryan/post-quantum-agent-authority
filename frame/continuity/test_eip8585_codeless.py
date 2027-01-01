"""
EIP-8585 (codeless post-quantum EOAs): what ECRECOVER returns for a retired ECDSA key.

Document: docs/research/pq-authority-continuity/eip-8585-codeless-migration.md. Test keys, local execution only.
Runs on EELS devnets/hegota/0 @ f3ca78c839 with frame/eels-patches/eels-f3ca78c8-eip8585.patch, through
`frame/continuity/run_8585.sh`. The proofs (secp256k1, leanSPHINCS), the applications and every transaction are real;
EIP-8585 itself is our reading of ethereum/EIPs 13161a65, since no client implements it.

PROBE (test_authority_continuity.py) records every application outcome on chain and `fill` checks each one.
"""

from typing import Any, List

import pytest
from execution_testing import (
    EOA,
    Account,
    Address,
    Alloc,
    AuthorizationTuple,
    BlockchainTestFiller,
    Conditional,
    DelegationDesignation,
    Frame,
    FrameFlag,
    Op,
    Transaction,
    TransactionException,
    While,
)

from ..eip8141_frame_transactions.spec import Spec as FrameSpec
from .test_authority_continuity import (
    CHAIN_ID,
    FULL,
    INIT_SEL,
    LEAN,
    SELECTOR,
    SIG_HASH,
    Intent,
    World,
    _keccak,
    app_calldata,
    domain,
    ecdsa,
    encode,
    permit_calldata,
    require,
    sel,
    set_trust_calldata,
    trust_struct,
    typed,
    wallet_account,
    word,
)

REFERENCE_SPEC_GIT_PATH = "EIPS/eip-8585.md"
REFERENCE_SPEC_VERSION = "13161a65002e280aa3de6bf331b3dd32a3c25258"

pytestmark = [pytest.mark.valid_from("EIP7851"), pytest.mark.pre_alloc_mutable]

KEYSTORE = Address(0x8585)
SET_KEY_SEL = sel("setKey(address,bytes)")
FLAG = FrameFlag.DEFAULT_CODE
VERIFY_FLAGS = FrameFlag.APPROVE_EXECUTION | FrameFlag.APPROVE_PAYMENT | FLAG
APPS = ["8001 vendored", "8001 errata", "8107", "permit", "SignatureChecker"]
ALL, NONE = [True] * 5, [False] * 5
ECDSA_FIRST = [False, False, True, True, False]  # applications that do not ask the account's code first

# setKey(verifier, key) for 32-byte keys: the record is verifier || 0x20 || key, in two words.
CURRENT = Op.TXPARAM(FrameSpec.TXPARAM_CURRENT_FRAME_INDEX)
KEYSTORE_CODE = (
    require(Op.EQ(SELECTOR, int.from_bytes(SET_KEY_SEL, "big")))
    + require(Op.ISZERO(Op.CALLVALUE))
    + require(Op.EQ(Op.CALLDATASIZE, 132))
    + require(Op.EQ(Op.CALLDATALOAD(36), 64))
    + require(Op.EQ(Op.CALLDATALOAD(68), 32))
    + require(Op.EQ(Op.FRAMEPARAM(CURRENT, FrameSpec.FRAMEPARAM_MODE), 2))
    + require(Op.EQ(Op.FRAMEPARAM(CURRENT, FrameSpec.FRAMEPARAM_RESOLVED_TARGET), Op.ADDRESS))
    # an earlier VERIFY frame of the caller ran the default code: memory 0 is the index, memory 32 the result
    + While(
        body=Op.MSTORE(
            32,
            Op.OR(
                Op.MLOAD(32),
                Op.AND(
                    Op.AND(
                        Op.EQ(Op.FRAMEPARAM(Op.MLOAD(0), FrameSpec.FRAMEPARAM_MODE), 1),
                        Op.EQ(Op.FRAMEPARAM(Op.MLOAD(0), FrameSpec.FRAMEPARAM_RESOLVED_TARGET), Op.CALLER),
                    ),
                    Op.OR(
                        Op.EQ(Op.AND(Op.FRAMEPARAM(Op.MLOAD(0), FrameSpec.FRAMEPARAM_FLAGS), int(FLAG)), int(FLAG)),
                        Op.ISZERO(Op.EXTCODESIZE(Op.CALLER)),
                    ),
                ),
            ),
        )
        + Op.MSTORE(0, Op.ADD(Op.MLOAD(0), 1)),
        condition=Op.LT(Op.MLOAD(0), CURRENT),
    )
    + require(Op.MLOAD(32))
    + require(Op.HASCLAIM(Op.CALLDATALOAD(4), Op.CALLDATALOAD(100), SIG_HASH))
    + Op.MSTORE(0, Op.CALLER)
    + Op.MSTORE(32, Op.SHA3(0, 32))
    + Op.SSTORE(
        Op.MLOAD(32),
        Op.OR(Op.OR(Op.SHL(96, Op.CALLDATALOAD(4)), Op.SHL(88, 32)), Op.SHR(168, Op.CALLDATALOAD(100))),
    )
    + Op.SSTORE(Op.ADD(Op.MLOAD(32), 1), Op.SHL(88, Op.CALLDATALOAD(100)))
    + Op.STOP
)


def record_storage(account: Address, key: bytes) -> dict:
    base = int.from_bytes(_keccak(word(account)), "big")
    data = bytes(Address(LEAN)) + b"\x20" + bytes(key) + bytes(11)
    return {base: int.from_bytes(data[:32], "big"), (base + 1) % 2**256: int.from_bytes(data[32:], "big")}


class Codeless:
    """World plus the keystore, and the five applications each asked to accept a signature of A."""

    def __init__(self, pre: Alloc, request: Any):
        self.w = w = World(pre, request)
        pre[KEYSTORE] = Account(nonce=1, code=KEYSTORE_CODE)
        self.to_wallet = pre.deploy_contract(
            code=Conditional(condition=Op.CALLDATASIZE, if_true=Op.SETSELFDELEGATE(w.wallet), if_false=Op.STOP),
            label="delegate that moves its account to the wallet",
        )
        w.setup(migrate_b=False)
        self.A, self.k1, self.k2 = w.A, w.keys["A_OP"], w.keys["A_OP2"]
        self.n8001, self.npermit, self.napp = 0, 0, 0

    # -- transactions of A -----------------------------------------------------------------------------------
    def a_tx(self, auth: Any, proofs: List[Frame], frames: List[Frame], error: Any = None,
             flags: FrameFlag = VERIFY_FLAGS) -> Transaction:
        w = self.w
        nonce = w.nonces[Address(self.A)] if error else w.nonce(self.A)
        return Transaction(sender=self.A, nonce=nonce, error=error, frames=[
            Frame.proof(auth), *proofs, Frame.verify(flags=flags, gas_limit=60_000), *frames])

    def set_key_frame(self, key: Any) -> Frame:
        return Frame.sender(target=KEYSTORE, data=SET_KEY_SEL + word(LEAN) + word(64) + word(32) + bytes(key),
                            gas_limit=200_000, state_gas_limit=400_000)

    def set_key(self, auth: Any, new: Any, error: Any = None) -> Transaction:
        return self.a_tx(auth, [Frame.proof(new)], [self.set_key_frame(new)], error=error)

    def set_plain_delegate(self, auth: Any, delegate: Address) -> Transaction:
        return self.a_tx(auth, [], [Frame.sender(flags=FLAG, data=FrameSpec.SET_DELEGATE_SELECTOR + bytes(delegate),
                                                 gas_limit=200_000, state_gas_limit=200_000)])

    def wallet_init(self) -> List[Frame]:
        op, rec = self.w.keys["A_OP3"], self.w.keys["A_REC"]
        msg = _keccak(word(self.A) + bytes(op) + bytes(rec))
        return [Frame.proof(op, msg=msg), Frame.proof(rec, msg=msg)]

    def init_frame(self) -> Frame:
        op, rec = self.w.keys["A_OP3"], self.w.keys["A_REC"]
        return Frame.sender(data=INIT_SEL + bytes(op) + bytes(rec), gas_limit=400_000, state_gas_limit=400_000)

    def move_by_set_delegate(self, auth: Any) -> Transaction:
        """EIP-8141's set-delegate operation from a codeless account, and wallet set-up, in one atomic batch."""
        return self.a_tx(auth, self.wallet_init(), [
            Frame.sender(data=FrameSpec.SET_DELEGATE_SELECTOR + bytes(self.w.wallet), flags=FrameFlag.ATOMIC_BATCH,
                         gas_limit=200_000, state_gas_limit=200_000),
            self.init_frame()])

    def move_by_setselfdelegate(self, auth: Any) -> Transaction:
        """A's EIP-7702 delegate runs SETSELFDELEGATE, then the wallet is set up."""
        return self.a_tx(auth, self.wallet_init(), [
            Frame.sender(data=b"\x01", gas_limit=200_000, state_gas_limit=200_000), self.init_frame()])

    # -- one signature per application -----------------------------------------------------------------------
    def request(self, app: str) -> Any:
        """(contract, digest, signature -> calldata) for a fresh request to `app` in A's name."""
        w, A = self.w, self.A
        if app.startswith("8001"):
            self.n8001 += 1
            errata = app.endswith("errata")
            contract = w.coord_errata if errata else w.coord
            it = Intent(A, [A], nonce=self.n8001)
            return contract, w.coord_digest(contract, it.struct_hash(), errata), it.propose_calldata
        if app == "8107":
            w.trust_nonce["a"] += 1
            n, a, b = w.trust_nonce["a"], w.nodes["a"], w.nodes["b"]
            digest = typed(domain("TrustRegistry", w.registry), trust_struct(a, b, FULL, n))
            return w.registry, digest, lambda sig: set_trust_calldata(a, b, FULL, n, sig)
        if app == "SignatureChecker":
            self.napp += 1
            digest = _keccak(b"action %d" % self.napp)
            return w.sigcheck_app, digest, lambda sig: app_calldata(A, digest, sig)
        raise ValueError(app)

    def permit(self, sig: Any = None) -> Any:
        """permit(A -> probe, 7) at the current permit nonce; `sig` replaces the ECDSA signature."""
        w = self.w
        ecdsa_call = permit_calldata(w, self.A, w.probe, 7, self.npermit)
        if sig is None:
            return ecdsa_call
        return ecdsa_call[:-96] + word(sig[64]) + sig[:64]

    def permit_digest(self) -> bytes:
        w = self.w
        typehash = _keccak(b"Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")
        return typed(domain("Continuity", w.token), _keccak(
            typehash + word(self.A) + word(w.probe) + word(7) + word(self.npermit) + word(2**40)))

    def ecdsa_round(self, label: str, want: List[bool]) -> None:
        """The ECDSA key signs for each application."""
        w, txs = self.w, []
        for app, ok in zip(APPS, want, strict=True):
            name = f"{label}: ECDSA, {app}"
            if app == "permit":
                txs.append(w.check(name, w.token, self.permit(), ok=ok))
                self.npermit += ok
            else:
                contract, digest, call = self.request(app)
                txs.append(w.check(name, contract, call(ecdsa(self.A, digest)), ok=ok))
        w.add(label + ": ECDSA signatures of A", *txs)

    def named_round(self, label: str, key: Any, want: List[bool], bind: Any = None, bare: bool = False,
                    prove: bool = True) -> None:
        """The r = 0 form, with a leanSPHINCS proof of `key` in the relayer's transaction."""
        w, sig, txs = self.w, bytes(32) + word(self.A) + b"\x1b", []
        for app, ok in zip(APPS, want, strict=True):
            if app == "permit":
                contract, digest, data = w.token, self.permit_digest(), self.permit(sig)
                self.npermit += ok
            else:
                contract, digest, call = self.request(app)
                data = call(sig)
            msg = digest if bare else _keccak(b"\x19\x00" + bytes(Address(bind or self.A)) + digest)
            txs.append(w.check_with_claims(f"{label}: r = 0, {app}", contract, data,
                                           [Frame.proof(key, msg=msg)] if prove else [], ok=ok))
        # one block per transaction: a leanSPHINCS proof frame is large
        for app, tx in zip(APPS, txs, strict=True):
            w.add(f"{label}: r = 0, {app}", tx)

    def finish(self, blockchain_test: BlockchainTestFiller, pre: Alloc, account: Account, key: Any) -> None:
        w = self.w
        w.write_manifest()
        post = w.post()
        post[self.A] = account
        post[KEYSTORE] = Account(storage=record_storage(self.A, key) if key else {})
        blockchain_test(pre=pre, blocks=w.blocks, post=post)


@pytest.fixture
def rule(request: Any, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("PQAA_8585_RULE", request.param)
    return request.param


RULES = ["off", "only8151", "as8585", "record", "both"]


@pytest.mark.parametrize("rule", RULES, indirect=True)
@pytest.mark.parametrize("move", ["set_delegate", "setselfdelegate"])
def test_retired_key_across_states(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any, rule: str,
                                   move: str) -> None:
    """
    A sets a post-quantum key, then moves to a smart wallet (0xef0101). In each state its retired ECDSA key signs
    for five applications, and a permit signed before the migration is submitted again and again.
    """
    c = Codeless(pre, request)
    w, A = c.w, c.A
    keystore_read = rule in ("as8585", "record", "both")

    c.ecdsa_round("before migration", ALL)
    late = c.permit()  # signed before the migration, at the nonce that stays current until a permit succeeds
    w.add("A sets a leanSPHINCS key (setKey, authorised by ECDSA)", c.set_key(A, c.k1))

    if keystore_read:
        w.add("codeless: late permit", w.check("codeless: late permit", w.token, late, ok=False))
    c.ecdsa_round("codeless with record", NONE if keystore_read else ALL)
    c.named_round("codeless with record", c.k1, ALL if keystore_read else NONE)

    if move == "setselfdelegate":
        w.add("A delegates to a contract (EIP-7702 indicator)", c.set_plain_delegate(c.k1, c.to_wallet))
        # the delegate has no ERC-1271, so applications that ask the code refuse; the errata tries ECDSA first
        reached = [False, True, True, True, False]
        c.ecdsa_round("delegated with record", NONE if keystore_read else reached)
        if keystore_read:
            c.named_round("delegated with record", c.k1, reached)

    spend = sel("transferFrom(address,address,uint256)") + word(A) + word(w.T) + word(7)
    w.add("the allowance of the earlier permits is spent", w.check("earlier allowance spent", w.token, spend))
    late = c.permit()
    w.add("A moves to the wallet (0xef0101)", c.move_by_set_delegate(c.k1) if move == "set_delegate"
          else c.move_by_setselfdelegate(c.k1))

    returned = rule in ("off", "as8585")  # the finding: no EIP-8151, and the keystore test skips non-EOAs
    w.add("moved: late permit and its use",
          w.check("moved: late permit", w.token, late, ok=returned),
          w.check("moved: transferFrom with that allowance", w.token,
                  spend, ok=returned))
    c.npermit += returned
    c.ecdsa_round("moved with record", ECDSA_FIRST if returned else NONE)
    c.finish(blockchain_test, pre, wallet_account(w, w.keys["A_OP3"], w.keys["A_REC"], 1), c.k1)


@pytest.mark.parametrize("rule", ["as8585", "record", "both"], indirect=True)
def test_named_form_needs_the_current_key(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any,
                                          rule: str) -> None:
    """The r = 0 form fails without a proof, for another account, over the bare hash and for a rotated-out key."""
    c = Codeless(pre, request)
    c.w.add("A sets k1", c.set_key(c.A, c.k1))
    c.named_round("no proof", c.k1, NONE, prove=False)
    c.named_round("bound to another account", c.k1, NONE, bind=c.w.T)
    c.named_round("bare hash", c.k1, NONE, bare=True)
    c.w.add("A rotates to k2", c.set_key(c.k1, c.k2))
    c.named_round("rotated-out key", c.k1, NONE)
    c.named_round("current key", c.k2, ALL)
    c.finish(blockchain_test, pre, Account(code=b""), c.k2)


REFUSED = [
    pytest.param("legacy_codeless", marks=pytest.mark.exception_test),
    pytest.param("legacy_moved", marks=pytest.mark.exception_test),
    "authorization_codeless",
    "authorization_moved",
    pytest.param("frame_by_ecdsa", marks=pytest.mark.exception_test),
    pytest.param("verify_without_flag", marks=pytest.mark.exception_test),
    pytest.param("owner_after_theft", marks=pytest.mark.exception_test),
    "set_key_without_proof_of_new_key",
]


@pytest.mark.parametrize("rule", ["as8585"], indirect=True)
@pytest.mark.parametrize("case", REFUSED)
def test_refused(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any, rule: str, case: str) -> None:
    """What the retired key cannot do in either state, and what a stolen recorded key can."""
    c = Codeless(pre, request)
    w, A, R = c.w, c.A, c.w.R
    w.add("A sets k1", c.set_key(A, c.k1))
    after, key = Account(code=b""), c.k1
    if case.endswith("moved"):
        w.add("A moves to the wallet", c.move_by_set_delegate(c.k1))
        after = wallet_account(w, w.keys["A_OP3"], w.keys["A_REC"], 1)
    nonce = w.nonces[Address(A)]
    invalid = TransactionException.TYPE_6_INVALID_FRAME_EXECUTION
    if case.startswith("legacy"):
        tx = Transaction(sender=A, nonce=nonce, to=w.T, value=1, gas_limit=100_000,
                         error=TransactionException.SENDER_NOT_EOA)
        w.add("refused: type-0 transaction of the retired key", tx, exception=tx.error)
    elif case.startswith("authorization"):
        auth = AuthorizationTuple(address=w.plain, nonce=nonce, signer=A, chain_id=CHAIN_ID)
        w.add("skipped: EIP-7702 authorisation of the retired key", Transaction(
            sender=R, nonce=w.nonce(R), to=w.plain, gas_limit=300_000, authorization_list=[auth]))
    elif case == "frame_by_ecdsa":
        w.add("refused: frame transaction proved by the retired key", c.a_tx(A, [], [], error=invalid),
              exception=invalid)
    elif case == "verify_without_flag":
        w.add("refused: VERIFY frame without the default code flag", c.a_tx(
            c.k1, [], [], error=invalid, flags=FrameFlag.APPROVE_EXECUTION | FrameFlag.APPROVE_PAYMENT),
            exception=invalid)
    elif case == "owner_after_theft":
        w.add("a thief holding k1 sets their own key", c.set_key(c.k1, w.keys["E_OP"]))
        key = w.keys["E_OP"]
        w.add("refused: the owner tries to replace it with k1", c.set_key(c.k1, c.k2, error=invalid),
              exception=invalid)
    elif case == "set_key_without_proof_of_new_key":
        w.add("reverted: setKey without a proof of the new key", c.a_tx(c.k1, [], [c.set_key_frame(c.k2)]))
    c.finish(blockchain_test, pre, after, key)
