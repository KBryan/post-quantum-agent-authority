"""Direct block validation of PQAA frame transactions on Nethermind, with EELS computing every block
(Phase 5, Workstream D: mandate §8).

Run with the EELS virtualenv (see frame/README.md):
    <eels>/.venv/bin/python frame/nethermind_engine.py chainspec --run-dir DIR
    docker run ... (printed by the command above; a post-merge node with the Engine API)
    <eels>/.venv/bin/python frame/nethermind_engine.py <scenario> --run-dir DIR

How a block is made. EELS (the t8n of `execution_testing`, fork Bogota) executes the block's
transactions from the parent's post-state and returns every header commitment: state root, receipts
root, logs bloom, gas used, block-level access list (EIP-7928), requests. This module assembles the
execution payload from them, computes the block hash, and gives it to Nethermind with
`engine_newPayloadV5`. Nethermind executes the block itself and answers VALID or INVALID with a
reason. The mempool is never involved, so every result is about block validity (consensus), not
mempool policy.

  * VALID: Nethermind computed the same state root, receipts, access list and requests as EELS.
  * INVALID with "Transaction 0x<hash> at index <i> failed with error ...": Nethermind rejected that
    transaction. A transaction EELS rejects is still put in the block, with EELS's commitments for
    the block without it. Agreement requires Nethermind to name that transaction (hash and index),
    and the same block without the transaction, on the same parent, to be VALID (the control):
    then the header is sound and the transaction alone made the block invalid.
  * Any other INVALID reason (a header field, a root or access-list mismatch) is a disagreement.

Nethermind does not check the header's slot number (EIP-7843): agreement on it rests on EELS.

Genesis is the chainspec of frame/results/nethermind/chainspec.json (nethermind_run.py chainspec),
changed to a post-merge chain from genesis (terminal total difficulty 0, Ethash engine so that the
Merge plugin loads, genesis difficulty 0) and extended with the accounts the Phase 5 scenarios need.
EELS starts from the same accounts. The two genesis states agree: an empty block 1 has the same
state root and access list on both clients (checked by every scenario, `genesis` below).

Results go to frame/results/nethermind-engine/<scenario>.json.
"""

import argparse
import hashlib
import re
import hmac
import base64
import json
import pathlib
import secrets
import sys
import time
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import eels_run as er  # noqa: E402
import eels_rotation as erot  # noqa: E402
import nethermind_run as nr  # noqa: E402
from ethereum.crypto.hash import keccak256  # noqa: E402
from ethereum.merkle_patricia_trie import Trie, root, trie_set  # noqa: E402
from ethereum_rlp import rlp  # noqa: E402
from ethereum_types.bytes import Bytes  # noqa: E402
from ethereum_types.numeric import Uint  # noqa: E402
from execution_testing import Account, Address, Alloc, Environment, Hash  # noqa: E402
from execution_testing.client_clis.clis.execution_specs import ExecutionSpecsTransitionTool  # noqa: E402
from execution_testing.client_clis.transition_tool import TransitionTool  # noqa: E402
from execution_testing.forks import Bogota  # noqa: E402

OUT = ROOT / "results" / "nethermind-engine"
IMAGE = "nethermindeth/nethermind:master-71667a0"
CHAIN_ID = nr.CHAIN_ID
Z32 = "0x" + "00" * 32
EMPTY_OMMERS = keccak256(rlp.encode([]))
EMPTY_TRIE = bytes.fromhex("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421")
SLOT = 12  # seconds between blocks


# ---------------------------------------------------------------------------------------------
# Chainspec and node
# ---------------------------------------------------------------------------------------------

def extra_accounts() -> dict:
    """Accounts the Phase 5 scenarios add to the genesis of nethermind_run.py's chainspec."""
    from scenarios_p5 import genesis_accounts  # noqa: E402  (frame/scenarios_p5.py)
    return genesis_accounts()


def chainspec(run_dir: pathlib.Path) -> None:
    spec = json.loads((ROOT / "results" / "nethermind" / "chainspec.json").read_text())
    spec["name"] = "PqaaFramesEngine"
    spec["engine"] = {"Ethash": {"params": {"blockReward": {"0x0": "0x0"}, "minimumDifficulty": "0x0"}}}
    spec["params"]["terminalTotalDifficulty"] = "0x0"
    spec["genesis"]["difficulty"] = "0x0"
    for addr, acct in extra_accounts().items():
        assert addr not in spec["accounts"], addr
        spec["accounts"][addr] = acct
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "chainspec.json").write_text(json.dumps(spec, indent=2) + "\n")
    run_dir.mkdir(parents=True, exist_ok=True)
    # The rust-signer account holds keys made for this run directory: not in the committed chainspec.
    from scenarios_p5 import rust_accounts  # noqa: E402
    spec["accounts"].update(rust_accounts(run_dir))
    (run_dir / "chainspec.json").write_text(json.dumps(spec, indent=2) + "\n")
    jwt = run_dir / "jwt.hex"
    if not jwt.exists():
        jwt.write_text(secrets.token_hex(32))
    print("wrote", OUT / "chainspec.json", "and", run_dir)
    print(node_command(run_dir))


def node_command(run_dir: pathlib.Path, name="pqaa-nethermind-engine", rpc_port=8546, engine_port=8552) -> str:
    return (f"docker run --rm -d --name {name} -p 127.0.0.1:{rpc_port}:8545 -p 127.0.0.1:{engine_port}:8551 "
            f"-v {run_dir}:/pqaa {IMAGE} --config spaceneth --Init.ChainSpecPath /pqaa/chainspec.json "
            "--JsonRpc.Host 0.0.0.0 --JsonRpc.EnabledModules Eth,Net,Web3,TxPool,Debug,Trace "
            "--Merge.Enabled true --JsonRpc.EngineHost 0.0.0.0 --JsonRpc.EnginePort 8551 "
            "--JsonRpc.JwtSecretFile /pqaa/jwt.hex --Mining.Enabled false")


# ---------------------------------------------------------------------------------------------
# Engine API
# ---------------------------------------------------------------------------------------------

class Node:
    def __init__(self, rpc_url: str, engine_url: str, jwt_path: pathlib.Path):
        self.rpc_url, self.engine_url = rpc_url, engine_url
        self.secret = bytes.fromhex(jwt_path.read_text().strip())

    def _post(self, url, method, params, headers):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
        req = urllib.request.Request(url, body, {"content-type": "application/json", **headers})
        return json.load(urllib.request.urlopen(req, timeout=60))

    def _jwt(self) -> str:
        def b64(b):
            return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
        h = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        p = b64(json.dumps({"iat": int(time.time())}).encode())
        return f"{h}.{p}." + b64(hmac.new(self.secret, f"{h}.{p}".encode(), hashlib.sha256).digest())

    def engine(self, method, params):
        return self._post(self.engine_url, method, params, {"authorization": "Bearer " + self._jwt()})

    def rpc(self, method, params):
        return self._post(self.rpc_url, method, params, {})

    def block(self, tag):
        return self.rpc("eth_getBlockByNumber" if not str(tag).startswith("0x") or len(tag) < 66
                        else "eth_getBlockByHash", [tag, False])["result"]

    def new_payload(self, payload, requests) -> dict:
        r = self.engine("engine_newPayloadV5", [payload, [], Z32, ["0x" + x.hex() for x in requests]])
        return r.get("result") or {"status": "ERROR", "validationError": json.dumps(r.get("error"))}

    def forkchoice(self, head, safe=None, finalized=None) -> dict:
        fcs = {"headBlockHash": head, "safeBlockHash": safe or head, "finalizedBlockHash": finalized or Z32}
        r = self.engine("engine_forkchoiceUpdatedV4", [fcs, None])
        return r.get("result") or {"payloadStatus": {"status": "ERROR"}, "error": r.get("error")}

    def storage(self, addr, slot, tag="latest") -> int:
        return int(self.rpc("eth_getStorageAt", [str(addr), hex(slot), tag])["result"], 16)

    def nonce(self, addr, tag="latest") -> int:
        return int(self.rpc("eth_getTransactionCount", [str(addr), tag])["result"], 16)

    def balance(self, addr, tag="latest") -> int:
        return int(self.rpc("eth_getBalance", [str(addr), tag])["result"], 16)


# ---------------------------------------------------------------------------------------------
# Blocks, computed by EELS
# ---------------------------------------------------------------------------------------------

def _num(x) -> int:
    return int(x, 16) if str(x).startswith("0x") else int(x)


def genesis_alloc(spec: dict) -> Alloc:
    alloc = {}
    for a, v in spec["accounts"].items():
        kw = {}
        if "balance" in v:
            kw["balance"] = _num(v["balance"])
        if "nonce" in v:
            kw["nonce"] = _num(v["nonce"])
        if "code" in v:
            kw["code"] = bytes.fromhex(v["code"][2:])
        if "storage" in v:
            kw["storage"] = {_num(k): _num(x) for k, x in v["storage"].items()}
        alloc[Address(a if a.startswith("0x") else "0x" + a)] = Account(**kw)
    return Alloc(alloc)


def _b(h) -> bytes:
    return bytes.fromhex(h[2:]) if h and h != "0x" else b""


def _u(h) -> Uint:
    return Uint(int(h, 16))


def tx_root(raw_txs) -> bytes:
    t = Trie(secured=False, default=b"")
    for i, raw in enumerate(raw_txs):
        trie_set(t, rlp.encode(Uint(i)), Bytes(raw))
    return root(t)


def block_hash(p: dict, requests: list) -> str:
    """keccak256 of the RLP header (Amsterdam fields and EIP-7843 slot number), from the payload."""
    h = hashlib.sha256()
    for r in requests:
        if len(r) > 1:
            h.update(hashlib.sha256(r).digest())
    header = [_b(p["parentHash"]), EMPTY_OMMERS, _b(p["feeRecipient"]), _b(p["stateRoot"]),
              tx_root([_b(t) for t in p["transactions"]]), _b(p["receiptsRoot"]), _b(p["logsBloom"]), Uint(0),
              _u(p["blockNumber"]), _u(p["gasLimit"]), _u(p["gasUsed"]), _u(p["timestamp"]), _b(p["extraData"]),
              _b(p["prevRandao"]), b"\x00" * 8, _u(p["baseFeePerGas"]), EMPTY_TRIE, _u(p["blobGasUsed"]),
              _u(p["excessBlobGas"]), b"\x00" * 32, h.digest(), keccak256(_b(p["blockAccessList"])),
              _u(p["slotNumber"])]
    return "0x" + keccak256(rlp.encode(header)).hex()


class Block:
    """A block as both clients see it: the payload, EELS's view of it, and its post-state."""

    def __init__(self, payload, requests, alloc, eels_result, txs, labels):
        self.payload, self.requests, self.alloc, self.eels, self.txs = payload, requests, alloc, eels_result, txs
        self.labels = labels
        self.hash = payload["blockHash"]
        self.number = int(payload["blockNumber"], 16)
        rej = {int(r.index): str(r.error) for r in eels_result.rejected_transactions}
        self.eels_rejected = rej

    def receipt(self, i):
        """EELS receipt of transaction i (counting only included transactions)."""
        inc = [j for j in range(len(self.txs)) if j not in self.eels_rejected]
        return self.eels.receipts[inc.index(i)]


class Chain:
    """Blocks built on Nethermind's genesis by EELS; any block can be a parent (branches, reorgs)."""

    def __init__(self, node: Node, spec: dict):
        self.node = node
        g = node.block("0x0")
        self.genesis = dict(hash=g["hash"], number=0, timestamp=int(g["timestamp"], 16), gas_limit=int(g["gasLimit"], 16),
                            gas_used=0, base_fee=int(g["baseFeePerGas"], 16), excess_blob_gas=int(g["excessBlobGas"], 16),
                            blob_gas_used=int(g["blobGasUsed"], 16), slot=0, alloc=genesis_alloc(spec), hashes={0: g["hash"]})
        self.blocks = {g["hash"]: self.genesis}

    def build(self, parent_hash: str, txs: list, labels=None, fee_recipient=0) -> Block:
        par = self.blocks[parent_hash]
        number = par["number"] + 1
        env = Environment(number=number, timestamp=par["timestamp"] + SLOT, fee_recipient=Address(fee_recipient),
                          gas_limit=par["gas_limit"], prev_randao=0, parent_beacon_block_root=Hash(0),
                          block_hashes={n: Hash(_b(h)) for n, h in par["hashes"].items()}, withdrawals=[],
                          slot_number=number, parent_base_fee_per_gas=par["base_fee"], parent_gas_used=par["gas_used"],
                          parent_gas_limit=par["gas_limit"], parent_excess_blob_gas=par["excess_blob_gas"],
                          parent_blob_gas_used=par["blob_gas_used"], parent_timestamp=par["timestamp"],
                          parent_slot_number=par["slot"])
        out = ExecutionSpecsTransitionTool().evaluate(transition_tool_data=TransitionTool.TransitionToolData(
            alloc=par["alloc"], txs=txs, env=env, fork=Bogota, chain_id=CHAIN_ID, reward=0,
            blob_schedule=Bogota.blob_schedule(), state_test=False))
        r = out.result
        requests = [bytes(x) for x in (r.requests or [])]
        payload = {
            "parentHash": parent_hash, "feeRecipient": str(Address(fee_recipient)), "stateRoot": str(r.state_root),
            "receiptsRoot": str(r.receipts_root), "logsBloom": str(r.logs_bloom), "prevRandao": Z32,
            "blockNumber": hex(number), "gasLimit": hex(par["gas_limit"]), "gasUsed": hex(int(r.gas_used)),
            "timestamp": hex(par["timestamp"] + SLOT), "extraData": "0x", "baseFeePerGas": hex(int(r.base_fee_per_gas)),
            "blockHash": None, "transactions": ["0x" + bytes(t.rlp()).hex() for t in txs], "withdrawals": [],
            "blobGasUsed": hex(int(r.blob_gas_used or 0)), "excessBlobGas": hex(int(r.excess_blob_gas or 0)),
            "blockAccessList": str(r.block_access_list), "slotNumber": hex(number),
        }
        payload["blockHash"] = block_hash(payload, requests)
        post = out.alloc.materialize()
        b = Block(payload, requests, post, r, txs, labels or [])
        self.blocks[b.hash] = dict(hash=b.hash, number=number, timestamp=par["timestamp"] + SLOT,
                                   gas_limit=par["gas_limit"], gas_used=int(r.gas_used), base_fee=int(r.base_fee_per_gas),
                                   excess_blob_gas=int(r.excess_blob_gas or 0), blob_gas_used=int(r.blob_gas_used or 0),
                                   slot=number, alloc=post, hashes={**par["hashes"], number: b.hash}, block=b)
        return b

    def submit(self, b: Block) -> dict:
        return self.node.new_payload(b.payload, b.requests)

    def check(self, b: Block) -> dict:
        """Submit `b` and classify Nethermind's answer against EELS's (with the control, see classify)."""
        return classify(self.submit(b), b, self)


# Nethermind names a rejected transaction as "Transaction 0x<hash> at index <i> failed with error ...".
TX_ERROR = re.compile(r"^Transaction (0x[0-9a-f]{64}) at index (\d+)")
# Per-transaction rejections Nethermind reports without the transaction (a one-transaction block only).
TX_CODES = ("InvalidTxChainId",)


def _verdict(status: dict, block: Block) -> dict:
    """Nethermind's answer to one block, against EELS's. A rejection counts as agreement only when it
    names the transaction EELS rejected (hash and index), or, for a one-transaction block, is a known
    per-transaction code."""
    st, err = status.get("status"), status.get("validationError") or ""
    rejected = sorted(block.eels_rejected)
    hashes = [str(t.hash) for t in block.txs]
    named = None
    if "known to be a part of an invalid chain" in err:
        verdict = "cached"  # a verdict from an earlier run on this node, not an execution: start a fresh node
    elif st == "VALID":
        verdict = "valid"
    elif st == "INVALID" and (m := TX_ERROR.match(err)):
        named = int(m.group(2))
        verdict = "tx-invalid" if m.group(1) == hashes[named] else "tx-invalid-wrong-hash"
    elif st == "INVALID" and len(block.txs) == 1 and err.split(":")[0] in TX_CODES:
        named, verdict = 0, "tx-invalid"
    elif st == "INVALID":
        verdict = "other-invalid"  # a header or block-level fault: the clients disagree, or the harness is wrong
    else:
        verdict = "other:" + str(st)
    if not rejected:
        agree = verdict == "valid"
    else:
        # The block carries exactly one transaction EELS rejects, and Nethermind must name that one.
        agree = verdict == "tx-invalid" and len(rejected) == 1 and named == rejected[0]
    return dict(nethermind=st, nethermind_error=err[:300], verdict=verdict, nethermind_named_index=named,
                eels="valid" if not rejected else "tx-rejected", eels_rejected_index=rejected[0] if rejected else None,
                eels_error="; ".join(e[:160] for e in block.eels_rejected.values()), agree=agree)


def classify(status: dict, block: Block, chain: "Chain" = None) -> dict:
    """`_verdict`, and for a block with a transaction EELS rejects, a control: the submitted payload with
    that transaction removed (every other header field as submitted, block hash recomputed) must be
    VALID, so the header is sound apart from the transaction."""
    v = _verdict(status, block)
    if block.eels_rejected and chain is not None:
        p = dict(block.payload)
        p["transactions"] = [t for i, t in enumerate(block.payload["transactions"]) if i not in block.eels_rejected]
        p["blockHash"] = block_hash(p, block.requests)
        keep = [t for i, t in enumerate(block.txs) if i not in block.eels_rejected]
        c = Block(p, block.requests, block.alloc, block.eels, keep, [])
        c.eels_rejected = {}
        cv = _verdict(chain.submit(c), c)
        v.update(control=cv["verdict"], control_block=c.hash)
        v["agree"] = v["agree"] and cv["verdict"] == "valid"
    return v


def check_genesis(chain: Chain) -> dict:
    """An empty block 1: both clients must agree on everything (state root, access list, hash)."""
    b = chain.build(chain.genesis["hash"], [])
    row = dict(block=b.hash, **chain.check(b))
    assert row["agree"], f"the two clients disagree on an empty block on genesis: {row}"
    return row


def write(name: str, data) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    path = OUT / f"{name}.json"
    path.write_text(json.dumps(data, indent=2, default=str) + "\n")
    print("wrote", path)


def main() -> None:
    from scenarios_p5 import SCENARIOS  # noqa: E402
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["chainspec", *SCENARIOS])
    ap.add_argument("--run-dir", type=pathlib.Path, required=True, help="node directory: chainspec.json, jwt.hex")
    ap.add_argument("--rpc", default="http://127.0.0.1:8546")
    ap.add_argument("--engine", default="http://127.0.0.1:8552")
    a = ap.parse_args()
    if a.command == "chainspec":
        chainspec(a.run_dir)
        return
    node = Node(a.rpc, a.engine, a.run_dir / "jwt.hex")
    spec = json.loads((a.run_dir / "chainspec.json").read_text())
    spec["_run_dir"] = str(a.run_dir)
    ok = SCENARIOS[a.command](node, spec)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
