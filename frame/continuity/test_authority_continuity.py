"""
Authority continuity of an existing Ethereum account through a move to post-quantum authority.

Study: docs/research/pq-authority-continuity/ (research only, test keys only, local execution only).

Runs as an EELS filler on the UNMODIFIED upstream branch `devnets/hegota/0` of ethereum/execution-specs
(@ f3ca78c839), which implements EIP-8141 with the set-delegate operation, EIP-7851 and EIP-8151 with vouching.
`frame/continuity/run.sh` copies this file into that checkout and fills it. Nothing here patches EELS.

Every application outcome is recorded on chain by PROBE, a contract that calls a target and stores
`1 + success` and the first returned word at a slot named in its calldata. `fill` checks the post-state
against the expectation of every probe slot, so a passing fill is the evidence that each expectation held.
The manifest each test writes (PQAA_CONTINUITY_MANIFEST) names every slot and every block, for
frame/continuity/extract.py.

Accounts:
    A   an existing EOA (nonce 5, ETH, ERC-20, ERC-721, ERC-1155, allowances, ENS name, ERC-8001 and ERC-8107
        relationships) that migrates to a post-quantum wallet, rotates and recovers
    B   an account that migrated in the setup, so it is post-quantum from the start of each experiment
    C   an ERC-1271 smart account (OwnerWallet) with one secp256k1 owner key
    V   the ERC-8107 validator (gatekeeper), an EOA
    E   an EOA with no ETH at all, for sponsored migration and recovery
    D   the deployer, which also owns the ENS root of the stand-in registry
    R   a relayer with ETH and no authority; S a sponsor; T a thief
"""

import json
import os
import pathlib
from typing import Any, Dict, List, Optional, Tuple

import pytest
from eth_abi import encode
from execution_testing import (
    EOA,
    LEANSPHINCS_VERIFIER,
    SECP256K1_VERIFIER,
    Account,
    Address,
    Alloc,
    AuthorizationTuple,
    Block,
    BlockchainTestFiller,
    Bytecode,
    Conditional,
    DelegationDesignation,
    Frame,
    FrameFlag,
    Hash,
    LeanSphincsKey,
    Op,
    Transaction,
    TransactionException,
    compute_create_address,
)
from execution_testing.test_types.chain_config_types import ChainConfigDefaults

from ..eip8141_frame_transactions.spec import Spec as FrameSpec

REFERENCE_SPEC_GIT_PATH = "EIPS/eip-8141.md"
REFERENCE_SPEC_VERSION = "c1f411a6865502735085d31db56703b33103ff21"

pytestmark = [pytest.mark.valid_from("EIP7851"), pytest.mark.pre_alloc_mutable]

ROOT = pathlib.Path(os.environ.get("PQAA_CONTINUITY_DIR", pathlib.Path(__file__).resolve().parent))
CODE = json.loads((ROOT / "contracts.json").read_text())
CHAIN_ID = ChainConfigDefaults.chain_id
FAR = 2**40  # a uint64 expiry far in the future


def _keccak(data: bytes) -> bytes:
    from ethereum.crypto.hash import keccak256

    return bytes(keccak256(data))


def sel(signature: str) -> bytes:
    return _keccak(signature.encode())[:4]


def word(x: Any) -> bytes:
    if isinstance(x, int):
        return x.to_bytes(32, "big")
    return bytes(Hash(bytes(x), left_padding=True))


def creation(name: str, types: List[str] = (), args: List[Any] = ()) -> bytes:
    return bytes.fromhex(CODE[name][2:]) + (encode(list(types), list(args)) if types else b"")


# ---------------------------------------------------------------------------------------------------------------
# The post-quantum wallet that migrated accounts delegate to (test-only; the study's own wallet, not PqaaLeanAccount,
# which keeps its recovery key in code and so cannot be a shared delegate). Storage lives in the delegating account.
# ---------------------------------------------------------------------------------------------------------------

LEAN, SECP = LEANSPHINCS_VERIFIER, SECP256K1_VERIFIER
OP_SLOT, REC_SLOT, EPOCH_SLOT = 1, 2, 3
SIG_HASH = Op.TXPARAM(FrameSpec.TXPARAM_SIG_HASH)
EXEC, PAY = int(FrameFlag.APPROVE_EXECUTION), int(FrameFlag.APPROVE_PAYMENT)
MAGIC = 0x1626BA7E
ROTATE_TAG = _keccak(b"PQAA continuity rotate v1")
ROTATED_TOPIC = _keccak(b"Rotated(uint256,bytes32)")
INIT_SEL, ROTATE_SEL = sel("init(bytes32,bytes32)"), sel("rotate(bytes32,uint256)")
ISVALID_SEL = sel("isValidSignature(bytes32,bytes)")
ERC721_RECEIVED, ERC1155_RECEIVED = sel("onERC721Received(address,address,uint256,bytes)"), sel(
    "onERC1155Received(address,address,uint256,uint256,bytes)"
)
assert int.from_bytes(ISVALID_SEL, "big") == MAGIC


def require(condition: Bytecode) -> Bytecode:
    return Conditional(condition=condition, if_true=Op.JUMPDEST, if_false=Op.REVERT(0, 0))


def returns_word(value: int) -> Bytecode:
    return Op.MSTORE(0, value) + Op.RETURN(0, 32)


SELECTOR = Op.SHR(224, Op.CALLDATALOAD(0))

VERIFY_FULL = require(Op.HASCLAIM(LEAN, Op.SLOAD(OP_SLOT), SIG_HASH)) + Op.APPROVE(0, 0, EXEC | PAY)
VERIFY_EXEC = require(Op.HASCLAIM(LEAN, Op.SLOAD(OP_SLOT), SIG_HASH)) + Op.APPROVE(0, 0, EXEC)

# init(op, rec): once, by the account itself, with a proof of possession of both keys over (account, op, rec)
INIT = (
    require(Op.EQ(Op.CALLER, Op.ADDRESS))
    + require(Op.ISZERO(Op.SLOAD(OP_SLOT)))
    + require(Op.EQ(Op.CALLDATASIZE, 68))
    + require(Op.ISZERO(Op.EQ(Op.CALLDATALOAD(4), Op.CALLDATALOAD(36))))
    + Op.MSTORE(0, Op.ADDRESS)
    + Op.MSTORE(32, Op.CALLDATALOAD(4))
    + Op.MSTORE(64, Op.CALLDATALOAD(36))
    + require(Op.HASCLAIM(LEAN, Op.CALLDATALOAD(4), Op.SHA3(0, 96)))
    + require(Op.HASCLAIM(LEAN, Op.CALLDATALOAD(36), Op.SHA3(0, 96)))
    + Op.SSTORE(OP_SLOT, Op.CALLDATALOAD(4))
    + Op.SSTORE(REC_SLOT, Op.CALLDATALOAD(36))
    + Op.SSTORE(EPOCH_SLOT, 1)
    + Op.STOP
)

# rotate(newKey, deadline): any caller; the recovery key signs Drot over (tag, chain, account, epoch, newKey, deadline)
ROTATE = (
    require(Op.ISZERO(Op.CALLVALUE))
    + require(Op.EQ(Op.CALLDATASIZE, 68))
    + require(Op.ISZERO(Op.GT(Op.TIMESTAMP, Op.CALLDATALOAD(36))))
    + require(Op.SLOAD(REC_SLOT))
    + Op.MSTORE(0, int.from_bytes(ROTATE_TAG, "big"))
    + Op.MSTORE(32, Op.CHAINID)
    + Op.MSTORE(64, Op.ADDRESS)
    + Op.MSTORE(96, Op.SLOAD(EPOCH_SLOT))
    + Op.MSTORE(128, Op.CALLDATALOAD(4))
    + Op.MSTORE(160, Op.CALLDATALOAD(36))
    + require(Op.HASCLAIM(LEAN, Op.SLOAD(REC_SLOT), Op.SHA3(0, 192)))
    + require(Op.CALLDATALOAD(4))
    + require(Op.ISZERO(Op.EQ(Op.CALLDATALOAD(4), Op.SLOAD(REC_SLOT))))
    + Op.SSTORE(OP_SLOT, Op.CALLDATALOAD(4))
    + Op.SSTORE(EPOCH_SLOT, Op.ADD(Op.SLOAD(EPOCH_SLOT), 1))
    + Op.MSTORE(0, Op.SLOAD(EPOCH_SLOT))
    + Op.LOG2(0, 32, int.from_bytes(ROTATED_TOPIC, "big"), Op.CALLDATALOAD(4))
    + Op.STOP
)

# ERC-1271: valid only while the executing frame transaction proves the CURRENT operational key over `hash`
IS_VALID = (
    Conditional(
        condition=Op.HASCLAIM(LEAN, Op.SLOAD(OP_SLOT), Op.CALLDATALOAD(4)),
        if_true=Op.MSTORE(0, MAGIC << 224),
        if_false=Op.MSTORE(0, 0xFFFFFFFF << 224),
    )
    + Op.RETURN(0, 32)
)


def dispatch(cases: List[Tuple[bytes, Bytecode]], default: Bytecode) -> Bytecode:
    code = default
    for selector, body in reversed(cases):
        code = Conditional(condition=Op.EQ(SELECTOR, int.from_bytes(selector, "big")), if_true=body, if_false=code)
    return code


def wallet_code(hooks: bool = True) -> Bytecode:
    cases = [(INIT_SEL, INIT), (ROTATE_SEL, ROTATE), (ISVALID_SEL, IS_VALID)]
    if hooks:
        cases += [
            (ERC721_RECEIVED, returns_word(int.from_bytes(ERC721_RECEIVED, "big") << 224)),
            (ERC1155_RECEIVED, returns_word(int.from_bytes(ERC1155_RECEIVED, "big") << 224)),
        ]
    return Conditional(
        condition=Op.ISZERO(Op.CALLDATASIZE),
        if_true=Conditional(condition=Op.CALLVALUE, if_true=Op.STOP, if_false=VERIFY_FULL),
        if_false=Conditional(
            condition=Op.EQ(Op.CALLDATASIZE, 1), if_true=VERIFY_EXEC, if_false=dispatch(cases, Op.REVERT(0, 0))
        ),
    )


# PROBE: calldata = slot || target || inner calldata. Calls target with the call value and all but 250,000 gas (kept
# for its own two SSTOREs even when the inner call halts), stores 1 + success at `slot` (plus 10 when the target has
# no code, so that a call to an address where a deployment failed never passes as a success) and the first returned
# word at `slot + 1` when the top bit of the slot word is set.
SLOT_OF = Op.AND(Op.CALLDATALOAD(0), (1 << 255) - 1)
PROBE = (
    Op.CALLDATACOPY(0x100, 64, Op.SUB(Op.CALLDATASIZE, 64))
    + Op.MSTORE(0, 0)
    + Op.SSTORE(
        SLOT_OF,
        Op.ADD(
            Op.ADD(Op.CALL(Op.SUB(Op.GAS, 250_000), Op.CALLDATALOAD(32), Op.CALLVALUE, 0x100,
                           Op.SUB(Op.CALLDATASIZE, 64), 0, 32), 1),
            Op.MUL(10, Op.ISZERO(Op.EXTCODESIZE(Op.CALLDATALOAD(32)))),
        ),
    )
    + Conditional(condition=Op.SHR(255, Op.CALLDATALOAD(0)), if_true=Op.SSTORE(Op.ADD(SLOT_OF, 1), Op.MLOAD(0)))
    + Op.STOP
)

# GATE: a contract that accepts an address's secp256k1 claim through HASCLAIM, as a canonical paymaster does.
GATE = require(Op.HASCLAIM(SECP, Op.CALLDATALOAD(0), Op.CALLDATALOAD(32))) + Op.SSTORE(
    Op.CALLDATALOAD(32), Op.CALLDATALOAD(0)
) + Op.STOP

# A contract with no ERC-1271 function, the delegate of an EIP-7702 account that keeps its ECDSA key.
PLAIN_DELEGATE = Op.STOP


# ---------------------------------------------------------------------------------------------------------------
# EIP-712 digests, computed exactly as the deployed contracts compute them
# ---------------------------------------------------------------------------------------------------------------

DOMAIN_TYPEHASH = _keccak(b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)")
INTENT_TYPEHASH = _keccak(
    b"AgentIntent(bytes32 payloadHash,uint64 expiry,uint64 nonce,address agentId,bytes32 coordinationType,"
    b"uint256 coordinationValue,address[] participants)"
)
ACCEPT_TYPEHASH = _keccak(
    b"AcceptanceAttestation(bytes32 intentHash,address participant,uint64 nonce,uint64 expiry,bytes32 conditionsHash)"
)
TRUST_TYPEHASH = _keccak(
    b"TrustAttestation(bytes32 trustorNode,bytes32 trusteeNode,uint8 level,bytes32 scope,uint64 expiry,uint64 nonce)"
)
PERMIT_TYPEHASH = _keccak(b"Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)")
COORD_TYPE = _keccak(b"PQAA.continuity")
FULL, MARGINAL = 3, 2
STATUS = {"None": 0, "Proposed": 1, "Ready": 2, "Executed": 3, "Cancelled": 4, "Expired": 5}


def domain(name: str, contract: Address) -> bytes:
    return _keccak(
        DOMAIN_TYPEHASH + _keccak(name.encode()) + _keccak(b"1") + word(CHAIN_ID) + word(contract)
    )


def typed(domain_separator: bytes, struct_hash: bytes) -> bytes:
    return _keccak(b"\x19\x01" + domain_separator + struct_hash)


def ecdsa(signer: EOA, digest: bytes) -> bytes:
    v, r, s = signer.sign_digest(digest)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([v])


class Payload:
    def __init__(self, data: bytes = b"continuity"):
        self.fields = (word(1), COORD_TYPE, data, bytes(32), 0, b"")

    def hash(self) -> bytes:
        return _keccak(encode(["bytes32", "bytes32", "bytes", "bytes32", "uint256", "bytes"], list(self.fields)))


class Intent:
    def __init__(self, agent: Address, participants: List[Address], nonce: int, expiry: int = FAR,
                 payload: Optional[Payload] = None):
        self.agent, self.nonce, self.expiry = Address(agent), nonce, expiry
        self.participants = sorted((Address(p) for p in participants), key=lambda a: int.from_bytes(a, "big"))
        self.payload = payload or Payload()

    def struct_hash(self) -> bytes:
        packed = _keccak(b"".join(word(p) for p in self.participants))
        return _keccak(
            INTENT_TYPEHASH + self.payload.hash() + word(self.expiry) + word(self.nonce) + word(self.agent)
            + COORD_TYPE + word(0) + packed
        )

    def tuple(self) -> tuple:
        return (self.payload.hash(), self.expiry, self.nonce, str(self.agent), COORD_TYPE, 0,
                [str(p) for p in self.participants])

    def propose_calldata(self, signature: bytes) -> bytes:
        return sel("proposeCoordination((bytes32,uint64,uint64,address,bytes32,uint256,address[]),bytes,"
                   "(bytes32,bytes32,bytes,bytes32,uint256,bytes))") + encode(
            ["(bytes32,uint64,uint64,address,bytes32,uint256,address[])", "bytes",
             "(bytes32,bytes32,bytes,bytes32,uint256,bytes)"],
            [self.tuple(), signature, self.payload.fields])

    def accept_hash(self, participant: Address, expiry: int = FAR) -> bytes:
        return _keccak(ACCEPT_TYPEHASH + self.struct_hash() + word(participant) + word(0) + word(expiry) + bytes(32))

    def accept_calldata(self, participant: Address, signature: bytes, expiry: int = FAR) -> bytes:
        return sel("acceptCoordination(bytes32,(bytes32,address,uint64,uint64,bytes32,bytes))") + encode(
            ["bytes32", "(bytes32,address,uint64,uint64,bytes32,bytes)"],
            [self.struct_hash(), (self.struct_hash(), str(Address(participant)), 0, expiry, bytes(32), signature)])

    def execute_calldata(self, execution_data: bytes = b"") -> bytes:
        return sel("executeCoordination(bytes32,(bytes32,bytes32,bytes,bytes32,uint256,bytes),bytes)") + encode(
            ["bytes32", "(bytes32,bytes32,bytes,bytes32,uint256,bytes)", "bytes"],
            [self.struct_hash(), self.payload.fields, execution_data])

    def status_calldata(self) -> bytes:
        return sel("getCoordinationStatus(bytes32)") + self.struct_hash()

    def has_accepted_calldata(self, participant: Address) -> bytes:
        return sel("hasAccepted(bytes32,address)") + self.struct_hash() + word(participant)

    def cancel_calldata(self) -> bytes:
        return sel("cancelCoordination(bytes32,string)") + encode(["bytes32", "string"], [self.struct_hash(), "x"])


def node_of(label: str) -> bytes:
    return _keccak(bytes(32) + _keccak(label.encode()))


def trust_struct(trustor: bytes, trustee: bytes, level: int, nonce: int, expiry: int = 0, scope: bytes = bytes(32)):
    return _keccak(TRUST_TYPEHASH + trustor + trustee + word(level) + scope + word(expiry) + word(nonce))


def set_trust_calldata(trustor: bytes, trustee: bytes, level: int, nonce: int, signature: bytes, expiry: int = 0):
    return sel("setTrust((bytes32,bytes32,uint8,bytes32,uint64,uint64),bytes)") + encode(
        ["(bytes32,bytes32,uint8,bytes32,uint64,uint64)", "bytes"],
        [(trustor, trustee, level, bytes(32), expiry, nonce), signature])


# ---------------------------------------------------------------------------------------------------------------
# The world: deployments, ENS names, the initial relationships, and builders for every kind of transaction
# ---------------------------------------------------------------------------------------------------------------


class World:
    """One experiment's chain, built block by block. `blocks` and `labels` grow together."""

    def __init__(self, pre: Alloc, request: Any, e_tokens: bool = False):
        self.pre, self.name = pre, request.node.name
        self.blocks: List[Block] = []
        self.labels: List[str] = []
        self.slots: Dict[int, Dict[str, Any]] = {}
        self.next_slot = 0x1000
        self.nonces: Dict[Address, int] = {}
        self.wallet = pre.deploy_contract(code=wallet_code(), label="pq_wallet")
        self.bare_wallet = pre.deploy_contract(code=wallet_code(hooks=False), label="pq_wallet_no_hooks")
        self.probe = pre.deploy_contract(code=PROBE, label="probe")
        self.gate = pre.deploy_contract(code=GATE, label="secp_claim_gate")
        self.plain = pre.deploy_contract(code=PLAIN_DELEGATE, label="plain_delegate")

        self.D = self.eoa(10**24, nonce=0)
        self.R = self.eoa(10**22)
        self.S = self.eoa(10**22)
        self.T = self.eoa(10**22)
        self.V = self.eoa(10**21)
        self.A = self.eoa(10**21, nonce=5)
        self.B = self.eoa(10**21)
        self.c_owner = self.eoa(10**21)
        self.E = self.eoa(0, nonce=3)
        self.keys = {name: LeanSphincsKey(bytes([i]) * 32) for i, name in enumerate(
            ["A_OP", "A_REC", "A_OP2", "A_OP3", "B_OP", "B_REC", "B_OP2", "E_OP", "E_REC", "E_OP2"], start=0xA1)}

        d = self.D
        self.ens = self.addr_of(d, 0)
        self.resolver = self.addr_of(d, 1)
        self.registry = self.addr_of(d, 2)
        self.coord = self.addr_of(d, 3)
        self.coord_errata = self.addr_of(d, 4)
        self.token = self.addr_of(d, 5)
        self.nft = self.addr_of(d, 6)
        self.multi = self.addr_of(d, 7)
        self.ecrecover_app = self.addr_of(d, 8)
        self.sigcheck_app = self.addr_of(d, 9)
        self.C = self.addr_of(d, 10)
        self.gated = self.addr_of(d, 11)
        self.e_token = self.addr_of(d, 12) if e_tokens else None
        self.nodes = {label: node_of(label) for label in ["v", "a", "b", "c", "e", "m"]}
        self.trust_nonce = {label: 0 for label in self.nodes}

    # -- primitives ------------------------------------------------------------------------------------------
    def eoa(self, amount: int, nonce: int = 0) -> EOA:
        account = self.pre.fund_eoa(amount=amount, nonce=nonce) if nonce else self.pre.fund_eoa(amount=amount)
        self.nonces[Address(account)] = nonce
        return account

    def addr_of(self, deployer: EOA, nonce: int) -> Address:
        return compute_create_address(address=deployer, nonce=nonce)

    def nonce(self, account: EOA) -> int:
        n = self.nonces[Address(account)]
        self.nonces[Address(account)] = n + 1
        return n

    def add(self, label: str, *txs: Transaction, **block: Any) -> None:
        self.blocks.append(Block(txs=list(txs), **block))
        self.labels.append(label)

    def legacy(self, sender: EOA, to: Optional[Address], data: bytes = b"", value: int = 0,
               gas: int = 3_000_000) -> Transaction:
        return Transaction(sender=sender, nonce=self.nonce(sender), to=to, data=data, value=value, gas_limit=gas)

    def deploy(self, name: str, types: List[str] = (), args: List[Any] = ()) -> Transaction:
        return self.legacy(self.D, None, creation(name, types, args), gas=60_000_000)

    # -- probe ------------------------------------------------------------------------------------------------
    def probe_data(self, name: str, target: Address, calldata: bytes, ok: bool,
                   returns: Optional[Any] = None) -> bytes:
        if os.environ.get("PQAA_FLIP") == name:  # harness self-test: one expectation inverted must fail the fill
            ok = not ok
        slot = self.next_slot
        self.next_slot += 2
        self.slots[slot] = {"name": name, "block": len(self.blocks), "target": str(target), "ok": ok,
                            "returns": None if returns is None else (returns.hex() if isinstance(returns, bytes)
                                                                       else returns)}
        return word(slot | ((returns is not None) << 255)) + word(target) + calldata

    def check(self, name: str, target: Address, calldata: bytes, ok: bool = True, returns: Optional[Any] = None,
              value: int = 0, sender: Optional[EOA] = None) -> Transaction:
        return self.legacy(sender or self.R, self.probe, self.probe_data(name, target, calldata, ok, returns),
                           value=value)

    def relay_with_claims(self, claims: List[Frame], probe_data: bytes) -> Transaction:
        """The relayer R's frame transaction: R's own secp256k1 proof, the claims, then a call of PROBE."""
        r = self.R
        return Transaction(sender=r, nonce=self.nonce(r), frames=[
            Frame.proof(r), *claims, Frame.verify(gas_limit=60_000),
            Frame.sender(target=self.probe, data=probe_data, gas_limit=4_000_000, state_gas_limit=3_000_000)])

    def check_with_claims(self, name: str, target: Address, calldata: bytes, claims: List[Frame], ok: bool = True,
                          returns: Optional[Any] = None) -> Transaction:
        return self.relay_with_claims(claims, self.probe_data(name, target, calldata, ok, returns))

    def post(self) -> Dict[Address, Account]:
        storage: Dict[int, Any] = {}
        for slot, e in self.slots.items():
            storage[slot] = 2 if e["ok"] else 1
            if e["returns"] is not None:
                r = e["returns"]
                storage[slot + 1] = int(r, 16) if isinstance(r, str) else r
        return {self.probe: Account(storage=storage)}

    def write_manifest(self, extra: Optional[Dict[str, Any]] = None) -> None:
        out = os.environ.get("PQAA_CONTINUITY_MANIFEST")
        if not out:
            return
        path = pathlib.Path(out)
        path.mkdir(parents=True, exist_ok=True)
        (path / f"{self.name}.json").write_text(json.dumps({
            "test": self.name, "blocks": self.labels,
            "slots": {str(s): e for s, e in sorted(self.slots.items())},
            "addresses": {k: str(v) for k, v in {
                "A": self.A, "B": self.B, "C": self.C, "E": self.E, "V": self.V, "probe": self.probe,
                "wallet": self.wallet, "coord": self.coord, "coord_errata": self.coord_errata,
                "registry": self.registry, "token": self.token}.items()},
            **(extra or {})}, indent=1))

    # -- setup ------------------------------------------------------------------------------------------------
    def setup(self, migrate_b: bool = True) -> None:
        d = self.D
        params = (1, MARGINAL, bytes(32), True, [])
        self.add("deploy ENS registry stand-in", self.deploy("EnsRegistryStandIn"))
        self.add("deploy ENS resolver stand-in", self.deploy("EnsResolverStandIn", ["address"], [str(self.ens)]))
        self.add("deploy ERC-8107 TrustRegistry", self.deploy("TrustRegistry", ["address", "address"],
                                                              [str(self.ens), "0x" + "00" * 20]))
        self.add("deploy ERC-8001 AgentCoordination (vendored)", self.deploy("AgentCoordination"))
        self.add("deploy ERC-8001 AgentCoordination (errata, ERCs#2258)", self.deploy("AgentCoordinationErrata"))
        self.add("deploy ERC-20 with permit", self.deploy("ContinuityToken", ["address", "uint256"],
                                                          [str(self.A), 1000 * 10**18]))
        self.add("deploy ERC-721", self.deploy("ContinuityNft", ["address"], [str(self.A)]))
        self.add("deploy ERC-1155", self.deploy("ContinuityMulti", ["address"], [str(self.A)]))
        self.add("deploy ecrecover app", self.deploy("EcrecoverApp"))
        self.add("deploy SignatureChecker app", self.deploy("SignatureCheckerApp"))
        self.add("deploy ERC-1271 owner wallet (C)", self.deploy("OwnerWallet", ["address"], [str(self.c_owner)]))
        self.add("deploy trust-gated coordinator", self.deploy(
            "TrustGatedCoordination", ["address", "bytes32", "(uint8,uint8,bytes32,bool,bytes32[])"],
            [str(self.registry), self.nodes["v"], params]))
        if self.e_token is not None:
            self.add("deploy ERC-20 held by E", self.deploy("ContinuityToken", ["address", "uint256"],
                                                            [str(self.E), 1000 * 10**18]))
        owners = {"v": self.V, "a": self.A, "b": self.B, "c": self.C, "e": self.E}
        txs = []
        for label, owner in owners.items():
            lh = _keccak(label.encode())
            txs.append(self.legacy(d, self.ens, sel("setSubnodeRecord(bytes32,bytes32,address,address,uint64)")
                                   + bytes(32) + lh + word(d) + word(self.resolver) + word(0)))
            txs.append(self.legacy(d, self.resolver, sel("setAddr(bytes32,address)") + self.nodes[label]
                                   + word(owner)))
            txs.append(self.legacy(d, self.ens, sel("setSubnodeOwner(bytes32,bytes32,address)") + bytes(32) + lh
                                   + word(owner)))
        self.add("ENS names v, a, b, c, e (stand-in registry)", *txs)
        if migrate_b:
            self.add("B migrates (setup)", self.migration(self.B, self.keys["B_OP"], self.keys["B_REC"]))

    # -- account transactions ---------------------------------------------------------------------------------
    def migration(self, account: EOA, op: LeanSphincsKey, rec: LeanSphincsKey, sponsor: Optional[EOA] = None,
                  wallet: Optional[Address] = None) -> Transaction:
        """EIP-8141 Example 1c with a recovery key: set-delegate to the wallet and init it, as one atomic batch."""
        wallet = wallet or self.wallet
        init_msg = _keccak(word(account) + bytes(op) + bytes(rec))
        proofs = [Frame.proof(account)]
        if sponsor is not None:
            proofs.append(Frame.proof(sponsor))
        proofs += [Frame.proof(op, msg=init_msg), Frame.proof(rec, msg=init_msg)]
        if sponsor is None:
            verifies = [Frame.verify(gas_limit=60_000)]
        else:
            verifies = [Frame.verify(flags=FrameFlag.APPROVE_EXECUTION, gas_limit=60_000),
                        Frame.verify(target=sponsor, flags=FrameFlag.APPROVE_PAYMENT, gas_limit=60_000)]
        return Transaction(sender=account, nonce=self.nonce(account), frames=[
            *proofs, *verifies,
            Frame.sender(data=FrameSpec.SET_DELEGATE_SELECTOR + bytes(wallet), flags=FrameFlag.ATOMIC_BATCH,
                         gas_limit=200_000, state_gas_limit=200_000),
            Frame.sender(data=INIT_SEL + bytes(op) + bytes(rec), gas_limit=400_000, state_gas_limit=400_000)])

    def pq_tx(self, account: EOA, key: LeanSphincsKey, calls: List[Tuple[Address, bytes]],
              sponsor: Optional[EOA] = None, error: Any = None) -> Transaction:
        """A transaction of a migrated account, authorised by `key` through the wallet's VERIFY."""
        proofs = [Frame.proof(key)]
        if sponsor is None:
            verifies = [Frame.verify(gas_limit=100_000)]
        else:
            proofs.append(Frame.proof(sponsor))
            verifies = [Frame.verify(data=b"\x01", flags=FrameFlag.APPROVE_EXECUTION, gas_limit=100_000),
                        Frame.verify(target=sponsor, flags=FrameFlag.APPROVE_PAYMENT, gas_limit=60_000)]
        tx = Transaction(sender=account, nonce=self.nonces[Address(account)], frames=[
            *proofs, *verifies,
            *[Frame.sender(target=t, data=d, gas_limit=1_000_000, state_gas_limit=3_000_000) for t, d in calls]],
            error=error)
        if error is None:
            self.nonces[Address(account)] += 1
        return tx

    def rotation(self, account: EOA, rec: LeanSphincsKey, new: LeanSphincsKey, epoch: int,
                 sponsor: Optional[EOA] = None, deadline: int = FAR) -> Transaction:
        """A rotation sent by a sponsor (no nonce of the account is used): the recovery key signs Drot."""
        sponsor = sponsor or self.S
        drot = _keccak(ROTATE_TAG + word(CHAIN_ID) + word(account) + word(epoch) + bytes(new) + word(deadline))
        return Transaction(sender=sponsor, nonce=self.nonce(sponsor), frames=[
            Frame.proof(sponsor), Frame.proof(rec, msg=drot), Frame.verify(gas_limit=60_000),
            Frame.sender(target=account, data=ROTATE_SEL + bytes(new) + word(deadline), gas_limit=200_000,
                         state_gas_limit=200_000)])

    # -- application helpers ----------------------------------------------------------------------------------
    def trust_sig_ecdsa(self, signer: EOA, trustor: str, trustee: str, level: int = FULL,
                        expiry: int = 0) -> Tuple[bytes, int]:
        self.trust_nonce[trustor] += 1
        n = self.trust_nonce[trustor]
        digest = typed(domain("TrustRegistry", self.registry),
                       trust_struct(self.nodes[trustor], self.nodes[trustee], level, n, expiry))
        return set_trust_calldata(self.nodes[trustor], self.nodes[trustee], level, n, ecdsa(signer, digest),
                                  expiry), n

    def trust_claim(self, key: LeanSphincsKey, trustor: str, trustee: str, level: int = FULL,
                    expiry: int = 0) -> Tuple[bytes, Frame]:
        self.trust_nonce[trustor] += 1
        n = self.trust_nonce[trustor]
        digest = typed(domain("TrustRegistry", self.registry),
                       trust_struct(self.nodes[trustor], self.nodes[trustee], level, n, expiry))
        return set_trust_calldata(self.nodes[trustor], self.nodes[trustee], level, n, b"", expiry), \
            Frame.proof(key, msg=digest)

    def get_trust(self, trustor: str, trustee: str) -> bytes:
        return sel("getTrust(bytes32,bytes32,bytes32)") + self.nodes[trustor] + self.nodes[trustee] + bytes(32)

    def validate_address(self, participant: Address, path: List[str]) -> bytes:
        return sel("validateParticipantAddress(address,bytes32,address,(bytes32[]))") + encode(
            ["address", "bytes32", "address", "(bytes32[])"],
            [str(self.gated), _keccak(b"PQAA.continuity.trust-gated"), str(Address(participant)),
             ([self.nodes[n] for n in path],)])

    def coord_digest(self, contract: Address, struct_hash: bytes, errata: bool = False) -> bytes:
        return typed(domain("ERC-8001" if errata else "ERC-8001-Core", contract), struct_hash)


def accept_ecdsa(w: World, intent: Intent, who: EOA, contract: Address, errata: bool = False) -> bytes:
    return intent.accept_calldata(who, ecdsa(who, w.coord_digest(contract, intent.accept_hash(who), errata)))


def accept_claim(w: World, intent: Intent, who: Address, key: LeanSphincsKey, contract: Address,
                 errata: bool = False) -> Tuple[bytes, Frame]:
    digest = w.coord_digest(contract, intent.accept_hash(who), errata)
    return intent.accept_calldata(who, b""), Frame.proof(key, msg=digest)


def accept_owner_wallet(w: World, intent: Intent, contract: Address, errata: bool = False) -> bytes:
    return intent.accept_calldata(w.C, ecdsa(w.c_owner, w.coord_digest(contract, intent.accept_hash(w.C), errata)))


def propose_ecdsa(w: World, intent: Intent, who: EOA, contract: Address, errata: bool = False) -> bytes:
    return intent.propose_calldata(ecdsa(who, w.coord_digest(contract, intent.struct_hash(), errata)))


def propose_claim(w: World, intent: Intent, key: LeanSphincsKey, contract: Address) -> Tuple[bytes, Frame]:
    return intent.propose_calldata(b""), Frame.proof(key, msg=w.coord_digest(contract, intent.struct_hash()))


def permit_calldata(w: World, owner: EOA, spender: Address, value: int, nonce: int) -> bytes:
    struct = _keccak(PERMIT_TYPEHASH + word(owner) + word(spender) + word(value) + word(nonce) + word(FAR))
    v, r, s = owner.sign_digest(typed(domain("Continuity", w.token), struct))
    return sel("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)") + word(owner) + word(spender) + \
        word(value) + word(FAR) + word(v) + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def app_calldata(user: Address, digest: bytes, signature: bytes) -> bytes:
    return sel("act(address,bytes32,bytes)") + encode(["address", "bytes32", "bytes"],
                                                       [str(Address(user)), digest, signature])


def balance_of(owner: Address) -> bytes:
    return sel("balanceOf(address)") + word(owner)


def wallet_account(w: World, op: LeanSphincsKey, rec: LeanSphincsKey, epoch: int, nonce: Optional[int] = None,
                   **fields: Any) -> Account:
    extra = {} if nonce is None else {"nonce": nonce}
    return Account(code=DelegationDesignation.ECDSA_DISABLED.designate(w.wallet),
                   storage={OP_SLOT: bytes(op), REC_SLOT: bytes(rec), EPOCH_SLOT: epoch}, **extra, **fields)


# ---------------------------------------------------------------------------------------------------------------
# Phase 3 and Phase 4: the account lifecycle and legacy compatibility (stages A to D)
# ---------------------------------------------------------------------------------------------------------------


def test_account_lifecycle(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any) -> None:
    """
    An existing EOA with assets and application relationships migrates to post-quantum authority, operates,
    rotates its operational key and recovers, and every relationship is observed at each stage (A: before
    migration, B: after migration, C: after rotation, D: after recovery).
    """
    w = World(pre, request)
    w.setup()
    A, B, C, V, R, D = w.A, w.B, w.C, w.V, w.R, w.D
    kA, kA2, kA3, kAr, kB = w.keys["A_OP"], w.keys["A_OP2"], w.keys["A_OP3"], w.keys["A_REC"], w.keys["B_OP"]
    supply = 1000 * 10**18

    # Relationships A builds as an EOA
    w.add("A: approve(probe, 100) on ERC-20", w.legacy(A, w.token, sel("approve(address,uint256)") + word(w.probe)
                                                       + word(100)))
    w.add("A: setApprovalForAll(probe) on ERC-721", w.legacy(A, w.nft, sel("setApprovalForAll(address,bool)")
                                                            + word(w.probe) + word(1)))
    w.add("A: setApprovalForAll(probe) on ERC-1155", w.legacy(A, w.multi, sel("setApprovalForAll(address,bool)")
                                                             + word(w.probe) + word(1)))
    va, _ = w.trust_sig_ecdsa(V, "v", "a")
    vb, _ = w.trust_sig_ecdsa(V, "v", "b")
    ab, _ = w.trust_sig_ecdsa(A, "a", "b")
    w.add("ERC-8107: V trusts a, V trusts b, a trusts b (ECDSA, relayed)",
          w.check("A.8107 setTrust v->a (V ECDSA)", w.registry, va),
          w.check("A.8107 setTrust v->b (V ECDSA)", w.registry, vb),
          w.check("A.8107 setTrust a->b (A ECDSA)", w.registry, ab))

    # Stage A: before migration
    x1 = Intent(A, [A, B, C], nonce=1)
    x2 = Intent(B, [A, B], nonce=1)
    pr2_claim = propose_claim(w, x2, kB, w.coord)
    w.add("stage A: ERC-8001 X1 proposed by A (ECDSA), X2 proposed by B (claim)",
          w.check("A.8001 propose X1 by A (ECDSA)", w.coord, propose_ecdsa(w, x1, A, w.coord)),
          w.check_with_claims("A.8001 propose X2 by B (claim)", w.coord, pr2_claim[0], [pr2_claim[1]]))
    w.add("stage A: ERC-8001 acceptances of X1 by A (ECDSA) and C (ERC-1271)",
          w.check("A.8001 accept X1 by A (ECDSA)", w.coord, accept_ecdsa(w, x1, A, w.coord)),
          w.check("A.8001 accept X1 by C (ERC-1271)", w.coord, accept_owner_wallet(w, x1, w.coord)))
    digest1 = _keccak(b"app action 1")
    w.add("stage A: legacy signature checks of A",
          w.check("A.permit by A (ECDSA) spender R value 7", w.token, permit_calldata(w, A, R, 7, 0)),
          w.check("A.ecrecover app (A ECDSA)", w.ecrecover_app, app_calldata(A, digest1, ecdsa(A, digest1)),
                  returns=1),
          w.check("A.SignatureChecker app (A ECDSA)", w.sigcheck_app, app_calldata(A, digest1, ecdsa(A, digest1)),
                  returns=1))
    gate_msg = _keccak(b"gate message 1")
    t = w.T
    w.add("stage A: a secp256k1 claim of A accepted through HASCLAIM (control)", Transaction(
        sender=t, nonce=w.nonce(t), frames=[Frame.proof(t), Frame.proof(A, msg=gate_msg), Frame.verify(),
                                            Frame.sender(target=w.gate, data=word(A) + gate_msg)]))

    # Signed by A's ECDSA key before migration, submitted after it
    late_permit = permit_calldata(w, A, R, 9, 1)
    digest2 = _keccak(b"app action 2")
    late_app = app_calldata(A, digest2, ecdsa(A, digest2))
    late_sigcheck = app_calldata(A, digest2, ecdsa(A, digest2))
    late_accept_x2 = accept_ecdsa(w, x2, A, w.coord)
    late_trust_ac, _ = w.trust_sig_ecdsa(A, "a", "c")

    # Migration
    w.add("A migrates: set-delegate + init (op key, recovery key), atomic", w.migration(A, kA, kAr))

    # Stage B: after migration
    w.add("stage B: assets and on-chain permissions",
          w.check("B.ERC-20 balance of A", w.token, balance_of(A), returns=supply),
          w.check("B.ERC-20 allowance(A, probe) survives", w.token, sel("allowance(address,address)") + word(A)
                  + word(w.probe), returns=100),
          w.check("B.ERC-20 allowance(A, R) from the pre-migration permit survives", w.token,
                  sel("allowance(address,address)") + word(A) + word(R), returns=7),
          w.check("B.ERC-20 transferFrom(A, D, 1) by the old spender", w.token,
                  sel("transferFrom(address,address,uint256)") + word(A) + word(D) + word(1), returns=1),
          w.check("B.ERC-721 ownerOf(1) is A", w.nft, sel("ownerOf(uint256)") + word(1), returns=int.from_bytes(
              bytes(A), "big")),
          w.check("B.ERC-1155 balance of A", w.multi, sel("balanceOf(address,uint256)") + word(A) + word(1),
                  returns=10),
          w.check("B.ERC-1155 operator transfer by the old operator", w.multi,
                  sel("safeTransferFrom(address,address,uint256,uint256,bytes)") + encode(
                      ["address", "address", "uint256", "uint256", "bytes"], [str(A), str(D), 1, 1, b""])),
          w.check("B.ERC-721 operator transfer to the probe by the old operator", w.nft,
                  sel("transferFrom(address,address,uint256)") + word(A) + word(w.probe) + word(1)),
          w.check("B.ERC-721 safe transfer back into the migrated account (wallet hook)", w.nft,
                  sel("safeTransferFrom(address,address,uint256)") + word(w.probe) + word(A) + word(1)),
          w.check("B.ETH sent to the migrated account (1 wei)", A, b"", value=1),
          )
    w.add("stage B: signatures by the retired ECDSA key",
          w.check("B.permit signed before migration, submitted after", w.token, late_permit, ok=False),
          w.check("B.permit signed after migration", w.token, permit_calldata(w, A, R, 11, 1), ok=False),
          w.check("B.ecrecover app, signed before migration", w.ecrecover_app, late_app, ok=False),
          w.check("B.SignatureChecker app, signed before migration", w.sigcheck_app, late_sigcheck, ok=False),
          w.check("B.8001 accept X2 by A, ECDSA signed before migration", w.coord, late_accept_x2, ok=False),
          w.check("B.8107 setTrust a->c, ECDSA signed before migration", w.registry, late_trust_ac, ok=False))
    w.add("stage B: recorded relationships",
          w.check("B.8001 X1 acceptance by A still recorded", w.coord, x1.has_accepted_calldata(A), returns=1),
          w.check("B.8001 X1 status Proposed", w.coord, x1.status_calldata(), returns=STATUS["Proposed"]),
          w.check("B.8107 getTrust v->a still Full", w.registry, w.get_trust("v", "a"), returns=FULL),
          w.check("B.8107 getTrust a->b (issued by A as EOA) still Full", w.registry, w.get_trust("a", "b"),
                  returns=FULL),
          w.check("B.8107 gate admits A by address (path v->a)", w.registry, w.validate_address(A, ["v", "a"]),
                  returns=1),
          w.check("B.ENS a still owned by A", w.ens, sel("owner(bytes32)") + w.nodes["a"],
                  returns=int.from_bytes(bytes(A), "big")),
          w.check("B.ENS a still resolves to A", w.resolver, sel("addr(bytes32)") + w.nodes["a"],
                  returns=int.from_bytes(bytes(A), "big")))
    gate_msg2 = _keccak(b"gate message 2")
    w.add("stage B: the retired key's secp256k1 claim still accepted through HASCLAIM", Transaction(
        sender=t, nonce=w.nonce(t), frames=[Frame.proof(t), Frame.proof(A, msg=gate_msg2), Frame.verify(),
                                            Frame.sender(target=w.gate, data=word(A) + gate_msg2)]))
    w.add("stage B: A transfers 5 ERC-20 with its post-quantum key",
          w.pq_tx(A, kA, [(w.token, sel("transfer(address,uint256)") + word(D) + word(5))]))
    acc_b = accept_claim(w, x1, B, kB, w.coord)
    acc_a2 = accept_claim(w, x2, A, kA, w.coord)
    w.add("stage B: B accepts X1 (claim); A accepts X2 (claim)",
          w.check_with_claims("B.8001 accept X1 by B (claim)", w.coord, acc_b[0], [acc_b[1]], returns=1),
          w.check_with_claims("B.8001 accept X2 by migrated A (claim)", w.coord, acc_a2[0], [acc_a2[1]],
                              returns=0))
    w.add("stage B: X1 executes with A's pre-migration acceptance",
          w.check("B.8001 execute X1", w.coord, x1.execute_calldata(), returns=1))
    tr_ac = w.trust_claim(kA, "a", "c")
    w.add("stage B: A issues trust a->c with its post-quantum key (claim)",
          w.check_with_claims("B.8107 setTrust a->c by migrated A (claim)", w.registry, tr_ac[0], [tr_ac[1]]))
    w.add("stage B: state after operation",
          w.check("B.ERC-20 balance of A after transfers", w.token, balance_of(A), returns=supply - 6),
          w.check("B.8001 X1 status Executed", w.coord, x1.status_calldata(), returns=STATUS["Executed"]),
          w.check("B.8001 X2 status Proposed (B has not accepted)", w.coord, x2.status_calldata(), returns=STATUS["Proposed"]),
          w.check("B.8107 getTrust a->c Full", w.registry, w.get_trust("a", "c"), returns=FULL))

    # Stage C: operational key rotation, sent by a sponsor
    x3 = Intent(B, [A, B], nonce=2)
    pr3 = propose_claim(w, x3, kB, w.coord)
    w.add("stage C: X3 proposed by B", w.check_with_claims("C.8001 propose X3 by B (claim)", w.coord, pr3[0],
                                                           [pr3[1]]))
    stale_accept_x3 = accept_claim(w, x3, A, kA, w.coord)  # signed with the key about to be rotated out
    w.add("A rotates its operational key (recovery key signs, sponsor sends)", w.rotation(A, kAr, kA2, epoch=1))
    w.add("stage C: after rotation",
          w.check_with_claims("C.8001 accept X3 by A, proof by the rotated-out key", w.coord, stale_accept_x3[0],
                              [stale_accept_x3[1]], ok=False),
          w.check("C.8001 X2 acceptance by A (old key) still recorded", w.coord, x2.has_accepted_calldata(A), returns=1),
          w.check("C.8107 getTrust a->c still Full", w.registry, w.get_trust("a", "c"), returns=FULL),
          w.check("C.8107 gate still admits A", w.registry, w.validate_address(A, ["v", "a"]), returns=1))
    acc_x3 = accept_claim(w, x3, A, kA2, w.coord)
    w.add("stage C: A transacts and accepts with the new key",
          w.pq_tx(A, kA2, [(w.token, sel("transfer(address,uint256)") + word(D) + word(1))]),
          w.check_with_claims("C.8001 accept X3 by A with the new key", w.coord, acc_x3[0], [acc_x3[1]],
                              returns=0))

    # Stage D: recovery after a suspected compromise of the new operational key (the same rotate path)
    w.add("A recovers: recovery key installs a third operational key", w.rotation(A, kAr, kA3, epoch=2))
    acc_x3b = accept_claim(w, x3, B, kB, w.coord)
    w.add("stage D: after recovery",
          w.pq_tx(A, kA3, [(w.token, sel("transfer(address,uint256)") + word(D) + word(1))]),
          w.check_with_claims("D.8001 accept X3 by B (claim)", w.coord, acc_x3b[0], [acc_x3b[1]], returns=1),
          w.check("D.8001 execute X3 with A's acceptance from before recovery", w.coord, x3.execute_calldata(),
                  returns=1),
          w.check("D.ERC-20 balance of A", w.token, balance_of(A), returns=supply - 8),
          w.check("D.8107 getTrust v->a still Full", w.registry, w.get_trust("v", "a"), returns=FULL),
          w.check("D.8107 getTrust a->c still Full", w.registry, w.get_trust("a", "c"), returns=FULL),
          w.check("D.ENS a still resolves to A", w.resolver, sel("addr(bytes32)") + w.nodes["a"],
                  returns=int.from_bytes(bytes(A), "big")))
    w.write_manifest()
    post = w.post()
    post[A] = wallet_account(w, kA3, kAr, 3)
    post[B] = wallet_account(w, kB, w.keys["B_REC"], 1)
    # The HASCLAIM gate stored A under each message it accepted: before migration (control) and after it.
    post[w.gate] = Account(storage={int.from_bytes(gate_msg, "big"): int.from_bytes(bytes(A), "big"),
                                    int.from_bytes(gate_msg2, "big"): int.from_bytes(bytes(A), "big")})
    blockchain_test(pre=pre, blocks=w.blocks, post=post)


# ---------------------------------------------------------------------------------------------------------------
# H3: what the retired and rotated-out keys can no longer do (each case ends with the transaction it tests)
# ---------------------------------------------------------------------------------------------------------------

REFUSALS = [
    pytest.param("legacy_type2_after_migration", marks=pytest.mark.exception_test),
    "eip7702_authorization_after_migration",
    pytest.param("default_code_frame_after_migration", marks=pytest.mark.exception_test),
    pytest.param("old_operational_key_after_rotation", marks=pytest.mark.exception_test),
    "operational_key_cannot_rotate",
    "expired_rotation",
]


@pytest.mark.parametrize("case", REFUSALS)
def test_refused_after_change(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any, case: str) -> None:
    """The retired ECDSA key, and an operational key after rotation, are refused; the account is unchanged."""
    w = World(pre, request)
    w.setup(migrate_b=False)
    A, R = w.A, w.R
    kA, kA2, kAr = w.keys["A_OP"], w.keys["A_OP2"], w.keys["A_REC"]
    w.add("A migrates", w.migration(A, kA, kAr))
    after = wallet_account(w, kA, kAr, 1)
    a_nonce = w.nonces[Address(A)]
    call = (w.token, sel("transfer(address,uint256)") + word(w.D) + word(1))
    if case == "legacy_type2_after_migration":
        tx = Transaction(sender=A, nonce=a_nonce, to=w.token, data=call[1], gas_limit=200_000,
                         error=TransactionException.SENDER_NOT_EOA)
        w.add("refused: type-0 transaction signed by the retired key", tx, exception=tx.error)
    elif case == "eip7702_authorization_after_migration":
        auth = AuthorizationTuple(address=w.plain, nonce=a_nonce, signer=A, chain_id=CHAIN_ID)
        w.add("skipped: EIP-7702 authorisation signed by the retired key", Transaction(
            sender=R, nonce=w.nonce(R), to=w.plain, gas_limit=300_000, authorization_list=[auth]))
        after = wallet_account(w, kA, kAr, 1, nonce=a_nonce)
    elif case == "default_code_frame_after_migration":
        tx = Transaction(sender=A, nonce=a_nonce, frames=[
            Frame.proof(A), Frame.verify(gas_limit=60_000), Frame.sender(target=call[0], data=call[1])],
            error=TransactionException.TYPE_6_INVALID_FRAME_EXECUTION)
        w.add("refused: frame transaction approved by the retired key's secp256k1 claim", tx, exception=tx.error)
    elif case == "old_operational_key_after_rotation":
        w.add("A rotates", w.rotation(A, kAr, kA2, epoch=1))
        after = wallet_account(w, kA2, kAr, 2)
        tx = w.pq_tx(A, kA, [call], error=TransactionException.TYPE_6_INVALID_FRAME_EXECUTION)
        w.add("refused: transaction authorised by the rotated-out operational key", tx, exception=tx.error)
    elif case == "operational_key_cannot_rotate":
        drot = _keccak(ROTATE_TAG + word(CHAIN_ID) + word(A) + word(1) + bytes(w.keys["A_OP3"]) + word(FAR))
        w.add("reverted: the operational key signs Drot and calls rotate", Transaction(sender=A, nonce=w.nonce(A), frames=[
                Frame.proof(kA), Frame.proof(kA, msg=drot), Frame.verify(gas_limit=100_000),
                Frame.sender(target=A, data=ROTATE_SEL + bytes(w.keys["A_OP3"]) + word(FAR), gas_limit=200_000,
                             state_gas_limit=200_000)]))
    elif case == "expired_rotation":
        w.add("reverted: a rotation past its deadline", w.rotation(A, kAr, kA2, epoch=1, deadline=1),
              timestamp=10_000)
    else:
        raise ValueError(case)
    w.write_manifest({"case": case})
    blockchain_test(pre=pre, blocks=w.blocks, post={A: after})


# ---------------------------------------------------------------------------------------------------------------
# H4 and Phase 8: an account with no ETH migrates and recovers through a sponsor; a thief holds the operational key
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.exception_test
def test_sponsored_zero_eth_recovery(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any) -> None:
    """
    E has no ETH from start to end. A sponsor pays its migration; a thief who steals its operational key spends
    tokens, consumes nonces, records an ERC-8001 acceptance and an ERC-8107 attestation in E's name; the recovery
    key, sent by a sponsor, restores control without E's nonce; then the residue of the theft is examined.
    """
    w = World(pre, request, e_tokens=True)
    w.setup()
    E, S, T, B, D = w.E, w.S, w.T, w.B, w.D
    kE, kE2, kEr, kB = w.keys["E_OP"], w.keys["E_OP2"], w.keys["E_REC"], w.keys["B_OP"]
    supply = 1000 * 10**18
    w.add("E (0 ETH) migrates, sponsor S pays", w.migration(E, kE, kEr, sponsor=S))
    w.add("E transfers 1 token, sponsored", w.pq_tx(E, kE, [(w.e_token, sel("transfer(address,uint256)")
                                                             + word(D) + word(1))], sponsor=S))
    # The theft
    w.add("thief: transfers 100 tokens out of E with the stolen key, paying itself",
          w.pq_tx(E, kE, [(w.e_token, sel("transfer(address,uint256)") + word(T) + word(100))], sponsor=T))
    w.add("thief: spends two more of E's nonces",
          w.pq_tx(E, kE, [(w.e_token, sel("transfer(address,uint256)") + word(T) + word(0))], sponsor=T),
          w.pq_tx(E, kE, [(w.e_token, sel("transfer(address,uint256)") + word(T) + word(0))], sponsor=T))
    y = Intent(B, [B, E], nonce=1)
    py = propose_claim(w, y, kB, w.coord)
    acc_thief = accept_claim(w, y, E, kE, w.coord)
    tr_thief = w.trust_claim(kE, "e", "b")
    tr_unsubmitted = w.trust_claim(kE, "e", "c")
    w.add("thief: accepts B's intent Y and attests e->b in E's name (claims by the stolen key)",
          w.check_with_claims("8001 propose Y by B", w.coord, py[0], [py[1]]),
          w.check_with_claims("8001 accept Y by E, signed by the thief", w.coord, acc_thief[0], [acc_thief[1]],
                              returns=0),
          w.check_with_claims("8107 setTrust e->b, signed by the thief", w.registry, tr_thief[0], [tr_thief[1]]))
    nonce_before_recovery = w.nonces[Address(E)]
    # Recovery: the recovery key signs, S sends; E's nonce is not used
    w.add("E recovers: recovery key signs, S sends and pays", w.rotation(E, kEr, kE2, epoch=1, sponsor=S))
    revoke = sel("revokeTrust(bytes32,bytes32,bytes32,bytes32)") + w.nodes["e"] + w.nodes["b"] + bytes(32) + word(1)
    acc_b = accept_claim(w, y, B, kB, w.coord)
    w.add("after recovery: residue of the theft",
          w.check("8001 thief's acceptance of Y still recorded", w.coord, y.has_accepted_calldata(E), returns=1),
          w.check("8107 thief's e->b still Full", w.registry, w.get_trust("e", "b"), returns=FULL),
          w.check_with_claims("8107 thief's unsubmitted e->c refused after recovery", w.registry, tr_unsubmitted[0],
                              [tr_unsubmitted[1]], ok=False),
          w.check("token balance of E after the theft", w.e_token, balance_of(E), returns=supply - 101))
    w.add("E (new key, sponsored) revokes e->b",
          w.pq_tx(E, kE2, [(w.registry, revoke)], sponsor=S))
    w.add("after remediation",
          w.check("8107 e->b level None after revocation", w.registry, w.get_trust("e", "b"), returns=1),
          w.check_with_claims("8001 B accepts Y: Y becomes Ready with the thief's acceptance", w.coord, acc_b[0],
                              [acc_b[1]], returns=1),
          w.check("8001 Y executes on consent the thief gave", w.coord, y.execute_calldata(), returns=1),
          w.check("ENS e still owned by E", w.ens, sel("owner(bytes32)") + w.nodes["e"],
                  returns=int.from_bytes(bytes(E), "big")))
    tx = w.pq_tx(E, kE, [(w.e_token, sel("transfer(address,uint256)") + word(T) + word(1))], sponsor=T,
                 error=TransactionException.TYPE_6_INVALID_FRAME_EXECUTION)
    w.add("refused: the thief's key after recovery", tx, exception=tx.error)
    w.write_manifest({"nonce_before_recovery": nonce_before_recovery})
    post = w.post()
    post[E] = wallet_account(w, kE2, kEr, 2, balance=0, nonce=w.nonces[Address(E)])
    blockchain_test(pre=pre, blocks=w.blocks, post=post)


# ---------------------------------------------------------------------------------------------------------------
# Experiment 8001-F: one intent across five kinds of authority, on the vendored reference and on the errata
# ---------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("variant", ["vendored", "errata"])
def test_mixed_authorisation(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any, variant: str) -> None:
    """
    Participants: V (plain EOA, ECDSA), B (post-quantum, recovered before accepting), C (ERC-1271 owner wallet),
    P7 (EIP-7702 EOA whose delegate has no ERC-1271), PM (EIP-7702 EOA delegated to the post-quantum wallet with no
    key set yet: migration pending). Each accepts in the only way its account allows.
    """
    w = World(pre, request)
    w.setup()
    errata = variant == "errata"
    coord = w.coord_errata if errata else w.coord
    V, B, C = w.V, w.B, w.C
    P7 = pre.fund_eoa(amount=10**20, delegation=w.plain)
    PM = pre.fund_eoa(amount=10**20, delegation=w.wallet)
    kB2 = w.keys["B_OP2"]
    w.add("B rotates before the intent (recovered account)", w.rotation(B, w.keys["B_REC"], kB2, epoch=1))
    x = Intent(V, [V, B, C, P7, PM], nonce=1)
    acc_b = accept_claim(w, x, B, kB2, coord, errata)
    w.add("propose by V (ECDSA)", w.check("propose by V", coord, propose_ecdsa(w, x, V, coord, errata)))
    w.add("acceptances",
          w.check("accept V (EOA, ECDSA)", coord, accept_ecdsa(w, x, V, coord, errata), returns=0),
          w.check_with_claims("accept B (post-quantum, recovered; claim)", coord, acc_b[0], [acc_b[1]], returns=0),
          w.check("accept C (ERC-1271 smart account)", coord, accept_owner_wallet(w, x, coord, errata), returns=0),
          w.check("accept P7 (EIP-7702 EOA, ECDSA)", coord, accept_ecdsa(w, x, P7, coord, errata), ok=errata,
                  returns=0 if errata else None),
          w.check("accept PM (EIP-7702 EOA, migration pending, ECDSA)", coord, accept_ecdsa(w, x, PM, coord, errata),
                  ok=errata, returns=1 if errata else None))
    w.add("outcome",
          w.check("status", coord, x.status_calldata(), returns=STATUS["Ready"] if errata else STATUS["Proposed"]),
          w.check("execute", coord, x.execute_calldata(), ok=errata))
    w.write_manifest({"variant": variant})
    blockchain_test(pre=pre, blocks=w.blocks, post=w.post())


# ---------------------------------------------------------------------------------------------------------------
# Phase 7 and Experiment 8107-F: the combined ERC-8001 / ERC-8107 workflow, with trust evaluated at execution
# ---------------------------------------------------------------------------------------------------------------

WORKFLOW = {
    # case: expected outcome of execution
    "baseline": True,
    "migration_before_proposal": True,
    "migration_after_proposal": True,
    "migration_after_partial_acceptance": True,
    "migration_after_all_acceptances": True,
    "rotation_before_execution": True,
    "recovery_before_execution": True,
    "trust_expiry_before_execution": False,
    "trust_revoked_before_execution": False,
    "addr_record_changed_before_execution": False,
    "name_reassigned_before_execution": True,
}
TRUST_EXPIRY = 1_000_000


@pytest.mark.parametrize("case", list(WORKFLOW))
def test_trust_gated_workflow(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any, case: str) -> None:
    """
    A proposes an intent with B on a coordinator that applies an ERC-8107 gate (gatekeeper V, one edge, Marginal or
    better, expiry enforced) to every participant at execution. A's account changes at the point the case names.
    """
    w = World(pre, request)
    w.setup()
    A, B, V, D, T = w.A, w.B, w.V, w.D, w.T
    kA, kA2, kAr, kB = w.keys["A_OP"], w.keys["A_OP2"], w.keys["A_REC"], w.keys["B_OP"]
    gated = w.gated
    expiry = TRUST_EXPIRY if case == "trust_expiry_before_execution" else 0
    va, _ = w.trust_sig_ecdsa(V, "v", "a", expiry=expiry)
    vb, _ = w.trust_sig_ecdsa(V, "v", "b")
    w.add("V trusts a and b", w.check("setTrust v->a", w.registry, va), w.check("setTrust v->b", w.registry, vb))
    x = Intent(A, [A, B], nonce=1)
    migrated = False

    def migrate() -> None:
        nonlocal migrated
        w.add("A migrates", w.migration(A, kA, kAr))
        migrated = True

    def a_accept() -> Transaction:
        if migrated:
            c = accept_claim(w, x, A, kA, gated)
            return w.check_with_claims("accept A (claim)", gated, c[0], [c[1]])
        return w.check("accept A (ECDSA)", gated, accept_ecdsa(w, x, A, gated))

    if case == "migration_before_proposal":
        migrate()
    if migrated:
        pc = propose_claim(w, x, kA, gated)
        w.add("A proposes (claim)", w.check_with_claims("propose by A (claim)", gated, pc[0], [pc[1]]))
    else:
        w.add("A proposes (ECDSA)", w.check("propose by A (ECDSA)", gated, propose_ecdsa(w, x, A, gated)))
    if case == "migration_after_proposal":
        migrate()
    cb = accept_claim(w, x, B, kB, gated)
    w.add("B accepts (claim)", w.check_with_claims("accept B (claim)", gated, cb[0], [cb[1]]))
    if case == "migration_after_partial_acceptance":
        migrate()
    w.add("A accepts", a_accept())
    if case in ("migration_after_all_acceptances", "rotation_before_execution", "recovery_before_execution"):
        migrate()
    if case == "rotation_before_execution":
        w.add("A rotates", w.rotation(A, kAr, kA2, epoch=1))
    if case == "recovery_before_execution":
        w.add("A recovers", w.rotation(A, kAr, kA2, epoch=1))
    if case == "trust_revoked_before_execution":
        w.add("V revokes v->a", w.legacy(V, w.registry, sel("revokeTrust(bytes32,bytes32,bytes32,bytes32)")
                                         + w.nodes["v"] + w.nodes["a"] + bytes(32) + word(1)))
    if case == "addr_record_changed_before_execution":
        w.add("A points a's addr record elsewhere", w.legacy(A, w.resolver, sel("setAddr(bytes32,address)")
                                                             + w.nodes["a"] + word(T)))
    if case == "name_reassigned_before_execution":
        w.add("the parent (root owner) reassigns a to T; addr still A", w.legacy(
            D, w.ens, sel("setSubnodeOwner(bytes32,bytes32,address)") + bytes(32) + _keccak(b"a") + word(T)))
    ok = WORKFLOW[case]
    paths = encode(["bytes32[][]"], [[[w.nodes[n] for n in p] for p in (["v", "a"], ["v", "b"])]])
    # x.participants is sorted; give the paths in that order
    if x.participants[0] != Address(A):
        paths = encode(["bytes32[][]"], [[[w.nodes[n] for n in p] for p in (["v", "b"], ["v", "a"])]])
    exec_block: Dict[str, Any] = {"timestamp": 2 * TRUST_EXPIRY} if case == "trust_expiry_before_execution" else {}
    w.add("execution with the gate", w.check("execute (gate applied)", gated, x.execute_calldata(paths), ok=ok),
          **exec_block)
    w.add("status after", w.check("status", gated, x.status_calldata(),
                                  returns=STATUS["Executed"] if ok else STATUS["Ready"]))
    w.write_manifest({"case": case, "expected_execution": ok})
    blockchain_test(pre=pre, blocks=w.blocks, post=w.post())


# ---------------------------------------------------------------------------------------------------------------
# Experiments 8001-B and 8001-D details: proposer nonce, cancellation authority and expiry across migration
# ---------------------------------------------------------------------------------------------------------------


def test_erc8001_proposer_continuity(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any) -> None:
    """The proposer's nonce, cancellation authority and the expiry rules follow the address through migration."""
    w = World(pre, request)
    w.setup()
    A, B, T = w.A, w.B, w.T
    kA, kAr, kB = w.keys["A_OP"], w.keys["A_REC"], w.keys["B_OP"]
    y1 = Intent(A, [A, B], nonce=1)
    w.add("A proposes Y1 (ECDSA, nonce 1)", w.check("propose Y1", w.coord, propose_ecdsa(w, y1, A, w.coord)))
    w.add("A migrates", w.migration(A, kA, kAr))
    y_reuse = Intent(A, [A, B], nonce=1, payload=Payload(b"reuse"))
    y2 = Intent(A, [A, B], nonce=2)
    p_reuse, p2 = propose_claim(w, y_reuse, kA, w.coord), propose_claim(w, y2, kA, w.coord)
    w.add("after migration: nonce continuity",
          w.check_with_claims("propose with nonce 1 again (claim) is refused", w.coord, p_reuse[0], [p_reuse[1]],
                              ok=False),
          w.check_with_claims("propose Y2 with nonce 2 (claim)", w.coord, p2[0], [p2[1]]),
          w.check("agent nonce of A is 2", w.coord, sel("getAgentNonce(address)") + word(A), returns=2))
    w.add("a stranger cannot cancel Y1 before expiry",
          w.check("cancel Y1 by a stranger (via probe)", w.coord, y1.cancel_calldata(), ok=False))
    w.add("A cancels Y1 with its post-quantum key", w.pq_tx(A, kA, [(w.coord, y1.cancel_calldata())]))
    y3 = Intent(B, [A, B], nonce=1, expiry=5_000)
    p3 = propose_claim(w, y3, kB, w.coord)
    w.add("B proposes Y3 expiring at 5,000", w.check_with_claims("propose Y3", w.coord, p3[0], [p3[1]]))
    acc3 = accept_claim(w, y3, A, kA, w.coord)
    w.add("after Y3's expiry", w.check_with_claims("accept Y3 after expiry", w.coord, acc3[0], [acc3[1]], ok=False),
          w.check("anyone cancels Y3 after expiry", w.coord, y3.cancel_calldata()), timestamp=6_000)
    w.add("statuses",
          w.check("Y1 Cancelled", w.coord, y1.status_calldata(), returns=STATUS["Cancelled"]),
          w.check("Y2 Proposed", w.coord, y2.status_calldata(), returns=STATUS["Proposed"]),
          w.check("Y3 Expired (vendored sets Expired when cancelled after expiry)", w.coord, y3.status_calldata(),
                  returns=STATUS["Expired"]))
    del T
    w.write_manifest()
    blockchain_test(pre=pre, blocks=w.blocks, post=w.post())


# ---------------------------------------------------------------------------------------------------------------
# Phase 12: the cost of each step, one transaction per block, called directly (no probe)
# ---------------------------------------------------------------------------------------------------------------


def test_lifecycle_costs(blockchain_test: BlockchainTestFiller, pre: Alloc, request: Any) -> None:
    """Each block holds exactly one transaction, so its gas is the transaction's; outcomes are checked at the end."""
    w = World(pre, request, e_tokens=True)
    w.setup()
    A, B, C, V, R, S, D, E = w.A, w.B, w.C, w.V, w.R, w.S, w.D, w.E
    kA, kA2, kAr, kB, kE, kEr = (w.keys[n] for n in ("A_OP", "A_OP2", "A_REC", "B_OP", "E_OP", "E_REC"))
    transfer = sel("transfer(address,uint256)") + word(D) + word(1)

    def relay(target: Address, data: bytes, claims: List[Frame]) -> Transaction:
        return Transaction(sender=R, nonce=w.nonce(R), frames=[
            Frame.proof(R), *claims, Frame.verify(gas_limit=60_000),
            Frame.sender(target=target, data=data, gas_limit=4_000_000, state_gas_limit=3_000_000)])

    w.add("COST legacy: A ERC-20 transfer (type 0, ECDSA)", w.legacy(A, w.token, transfer, gas=200_000))
    w.add("COST legacy: A ERC-20 transfer as a frame transaction (default code, secp256k1 claim)", Transaction(
        sender=A, nonce=w.nonce(A), frames=[Frame.proof(A), Frame.verify(gas_limit=60_000),
                                            Frame.sender(target=w.token, data=transfer, state_gas_limit=400_000)]))
    x = Intent(A, [A, B, C], nonce=1)
    w.add("COST 8001 propose (ECDSA, EOA)", w.legacy(R, w.coord, propose_ecdsa(w, x, A, w.coord)))
    w.add("COST 8001 accept (ECDSA, EOA)", w.legacy(R, w.coord, accept_ecdsa(w, x, A, w.coord)))
    w.add("COST 8001 accept (ERC-1271 owner wallet)", w.legacy(R, w.coord, accept_owner_wallet(w, x, w.coord)))
    va, _ = w.trust_sig_ecdsa(V, "v", "a")
    w.add("COST 8107 setTrust (ECDSA, EOA)", w.legacy(R, w.registry, va))
    w.add("COST migration: A, self-paid (set-delegate + init, 2 leanSPHINCS proofs + 1 secp256k1)",
          w.migration(A, kA, kAr))
    w.add("COST migration: E with 0 ETH, sponsored", w.migration(E, kE, kEr, sponsor=S))
    w.add("COST pq: A ERC-20 transfer (leanSPHINCS)", w.pq_tx(A, kA, [(w.token, transfer)]))
    w.add("COST pq: E ERC-20 transfer, sponsored", w.pq_tx(E, kE, [(w.e_token, transfer)], sponsor=S))
    cb = accept_claim(w, x, B, kB, w.coord)
    w.add("COST 8001 accept (claim, post-quantum)", relay(w.coord, cb[0], [cb[1]]))
    w.add("COST 8001 execute (3 participants)", w.legacy(R, w.coord, x.execute_calldata()))
    x2 = Intent(A, [A, B], nonce=2)
    pc = propose_claim(w, x2, kA, w.coord)
    w.add("COST 8001 propose (claim, post-quantum)", relay(w.coord, pc[0], [pc[1]]))
    tb = w.trust_claim(kA, "a", "b")
    w.add("COST 8107 setTrust (claim, post-quantum)", relay(w.registry, tb[0], [tb[1]]))
    w.add("COST 8107 validateParticipantAddress (one edge) in a transaction",
          w.legacy(R, w.registry, w.validate_address(A, ["v", "a"])))
    w.add("COST rotation: sponsored, recovery key", w.rotation(A, kAr, kA2, epoch=1))
    w.add("COST pq: A ERC-20 transfer with the new key", w.pq_tx(A, kA2, [(w.token, transfer)]))
    w.add("outcomes",
          w.check("x executed", w.coord, x.status_calldata(), returns=STATUS["Executed"]),
          w.check("x2 proposed", w.coord, x2.status_calldata(), returns=STATUS["Proposed"]),
          w.check("v->a Full", w.registry, w.get_trust("v", "a"), returns=FULL),
          w.check("a->b Full", w.registry, w.get_trust("a", "b"), returns=FULL),
          w.check("A token balance", w.token, balance_of(A), returns=1000 * 10**18 - 4),
          w.check("E token balance", w.e_token, balance_of(E), returns=1000 * 10**18 - 1))
    w.write_manifest()
    post = w.post()
    post[A] = wallet_account(w, kA2, kAr, 2)
    post[E] = wallet_account(w, kE, kEr, 1, balance=0)
    blockchain_test(pre=pre, blocks=w.blocks, post=post)
