"""Merkle proof sizes for facts about a proof frame: one frame type, or a type of its own (EIPs #12845).

Three layouts of the same proof frame, all hashed with SHAKE256/320 (40-byte nodes):
    single    BasicFrame, as in #12845 @ 0bbcebe8: data = k || m || key || msg || u32be(proof length)
    original  ProofFrame of #12845 @ 7a7ed504, with key and msg as byte lists. The original had Bytes32 for
              both; claims now allow 32 to 64 bytes. ADAPTED, not an upstream type.
    flat      our sketch, proposed nowhere: target, limits, key, msg, proof_length; no mode, flags or value

A proof is the disclosed leaves plus the sibling nodes, counted as 40 bytes each (positions not counted).
Every proof discloses the verifier (target) and what identifies the frame as a proof frame: mode for
single, the union selector for the others.

Checks, all asserted: the `single` frame and payload roots equal txid.py's, which identity_vectors.py checks against
the upstream vectors; every counted proof recomputes the root; a SENDER frame with the same data has the
same data root, so a proof without mode does not show a claim; the three layouts give different roots.

    python3 frame/frame_layout_proofs.py --results DIR        # needs hashlib keccak-256 (OpenSSL >= 3.2)

Writes DIR/frame-layout-proofs.csv.
"""

import argparse
import csv
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import txid  # noqa: E402
from txid import CHUNK, PROOF, SENDER, VERIFY, ZERO, SszTx  # noqa: E402

TARGET = bytes.fromhex("22" * 20)
SENDER_ADDRESS = bytes.fromhex("11" * 20)
EXECUTION, PROOF_LENGTH = 3_100, 65
CLAIMS = [(32, 32), (36, 32), (40, 40), (64, 64)]  # (36, 32) is a leanSPHINCS key and a 32-byte message


class Node:
    def __init__(self, left=None, right=None, value=None, tag=None):
        self.left, self.right, self.tag = left, right, tag
        self.root = txid.h(left.root, right.root) if value is None else value.ljust(CHUNK, b"\0")


def leaf(value, tag=None):
    return Node(value=value, tag=tag)


def uint(v, size, tag=None):
    return leaf(v.to_bytes(size, "little"), tag)


def merkleize(nodes, size):
    nodes = list(nodes) + [leaf(ZERO) for _ in range(size - len(nodes))]
    while len(nodes) > 1:
        nodes = [Node(nodes[i], nodes[i + 1]) for i in range(0, len(nodes), 2)]
    return nodes[0]


def progressive(nodes, size=1):
    return Node(merkleize(nodes[:size], size), progressive(nodes[size:], size * 4)) if nodes else leaf(ZERO)


def container(nodes, active=None):
    bits = sum(a << i for i, a in enumerate(active or [1] * len(nodes)))
    return Node(progressive(nodes), leaf(bits.to_bytes((len(nodes) + 7) // 8, "little")))


def node_list(nodes):
    return Node(progressive(nodes), uint(len(nodes), 32))


def byte_list(data, tag):
    chunks = [leaf(c, f"{tag}{i}") for i, c in enumerate(txid.pack(data))]
    return Node(progressive(chunks), uint(len(data), 32, f"{tag}.length"))


def select(node, selector):
    return Node(node, leaf(bytes([selector]), "selector"))


def limits():
    return container([uint(EXECUTION, 8), uint(0, 8)])


def basic(mode, target, data):
    return select(container([uint(mode, 1, "mode"), uint(0, 1), leaf(target, "target"), limits(), uint(0, 32),
                             byte_list(data, "data")]), 0x01)


def claim_data(key, msg):
    return bytes([len(key), len(msg)]) + key + msg + PROOF_LENGTH.to_bytes(4, "big")


def single(key, msg):
    return basic(PROOF, TARGET, claim_data(key, msg))


def original(key, msg):
    claim = Node(byte_list(key, "key"), byte_list(msg, "msg"))
    return select(container([uint(PROOF, 1, "mode"), uint(0, 1), leaf(TARGET, "target"), limits(), leaf(ZERO),
                             leaf(ZERO), claim, uint(PROOF_LENGTH, 4, "proof_length")], [1, 1, 1, 1, 0, 0, 1, 1]), 0x03)


def flat(key, msg):
    return select(container([leaf(TARGET, "target"), limits(), byte_list(key, "key"), byte_list(msg, "msg"),
                             uint(PROOF_LENGTH, 4, "proof_length")]), 0x02)


def prove(root, tags):
    """(disclosed leaves, siblings, hashes) of the multiproof of `tags`. Recomputes the root from them."""
    found, count = set(), [0, 0, 0]

    def covers(n):
        return n.tag in tags or (n.left is not None and (covers(n.left) or covers(n.right)))

    def walk(n):
        if n.tag in tags:
            found.add(n.tag)
            count[0] += 1
            return n.root
        if not covers(n):
            count[1] += 1
            return n.root
        left, right = walk(n.left), walk(n.right)
        count[2] += 1
        return txid.h(left, right)

    assert walk(root) == root.root and found == set(tags) and count[0] == len(tags)
    return tuple(count)


def data_tags(start, end):
    return {f"data{i}" for i in range(start // CHUNK, (end - 1) // CHUNK + 1)}


def field_tags(name, size):
    return {f"{name}{i}" for i in range((size + CHUNK - 1) // CHUNK)} | {f"{name}.length"}


def queries(k, m):
    """What is proven -> (tags in single, tags in a layout with a field for each part)."""
    end = 2 + k + m
    key, msg = field_tags("key", k), field_tags("msg", m)
    return {
        "key": (data_tags(0, 2 + k), key),
        "key and message": (data_tags(0, end), key | msg),
        "proof length": (data_tags(0, 2) | data_tags(end, end + 4), {"proof_length"}),
        "all three": (data_tags(0, end + 4), key | msg | {"proof_length"}),
    }


def payload(frame):
    frames = [frame, basic(VERIFY, SENDER_ADDRESS, b""), basic(SENDER, TARGET, b"")]
    fees = container([uint(1, 32), uint(1, 32)])
    return select(container([uint(1, 32), node_list([]), uint(0, 8), leaf(SENDER_ADDRESS), node_list(frames), fees,
                             node_list([])]), 0x01)


def check_against_txid(key, msg):
    def fields(mode, target, data):
        return mode, 0, target, (EXECUTION, 0), 0, data

    frames = [fields(PROOF, TARGET, claim_data(key, msg)), fields(VERIFY, SENDER_ADDRESS, b""), fields(SENDER, TARGET, b"")]
    tx = SszTx(1, [], 0, SENDER_ADDRESS, frames, (1, 1), [], [bytes(PROOF_LENGTH)])
    assert single(key, msg).root == tx.frame_root(frames[0])
    assert payload(single(key, msg)).root == tx.payload_root()


def subtree(n, left_tag):
    """The node whose left descendants start with the leaf `left_tag`: here, a byte list's root."""
    if n.left is None:
        return None
    if n.right.tag == left_tag:
        return n
    return subtree(n.left, left_tag) or subtree(n.right, left_tag)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", required=True, type=pathlib.Path)
    out = ap.parse_args().results
    rows = []
    for k, m in CLAIMS:
        key, msg = b"\x44" * k, b"\x55" * m
        check_against_txid(key, msg)
        layouts = {"single": single(key, msg), "original": original(key, msg), "flat": flat(key, msg)}
        assert len({n.root for n in layouts.values()}) == 3

        call = basic(SENDER, TARGET, claim_data(key, msg))
        assert call.root != layouts["single"].root
        assert subtree(call, "data.length").root == subtree(layouts["single"], "data.length").root

        for what, (in_data, in_fields) in queries(k, m).items():
            for name, root in layouts.items():
                tags = in_data | {"mode", "target"} if name == "single" else in_fields | {"selector", "target"}
                leaves, siblings, hashes = prove(root, tags)
                rows.append(dict(key_bytes=k, msg_bytes=m, proven=what, layout=name, leaves=leaves, siblings=siblings,
                                 proof_bytes=(leaves + siblings) * CHUNK, hashes=hashes))

    # The rest of the path, from the first of three frames to the payload root, is the same for every layout.
    for make in (single, original, flat):
        frame = make(b"\x44" * 32, b"\x55" * 32)
        frame.tag = "frame"
        leaves, siblings, hashes = prove(payload(frame), {"frame"})
        rows.append(dict(key_bytes=32, msg_bytes=32, proven="frame root in payload", layout=make.__name__, leaves=leaves,
                         siblings=siblings, proof_bytes=siblings * CHUNK, hashes=hashes))

    out.mkdir(parents=True, exist_ok=True)
    with open(out / "frame-layout-proofs.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} rows, all checks passed")


if __name__ == "__main__":
    main()
