"""Which EIP-8141 revision the claim harnesses build transactions for.

PQAA_RULES=c1f411a6 (default)  master since 2026-12-19: ELIDED_FLAG in the preimage, transaction hash = signature hash
PQAA_RULES=d2bd6d42            the rules of Phase 9 and of the results recorded 2026-12-18 and 2026-12-19
PQAA_RULES=c3fefb29            EIPs PR #12845 @ c3fefb29 (open): SSZ tree hashes, explicit targets, no ELIDED_FLAG.
                               No client runs it yet: the images and EELS rows below stay those of c1f411a6, and only
                               frame/c3fefb29_builder.py uses it (for devnet/treehash/).

Used by nethermind_claim_z.py, nethermind_proof_floor.py, nethermind_recovery_floor.py, sponsor_sender.py and
proof_replacement.py. The client has to follow the same revision: each harness compares hashes with it.
"""
import os
import pathlib

import txid

RULES = os.environ.get("PQAA_RULES", "c1f411a6")
assert RULES in ("c1f411a6", "d2bd6d42", "c3fefb29"), f"unknown PQAA_RULES {RULES}"
NEW = RULES == "c1f411a6"  # the ELIDED_FLAG cases; they do not exist at c3fefb29
C3 = RULES == "c3fefb29"

# NethermindEth/nethermind PR #17101 @ cd4c64c9fb (open), on master de2a85f23e
IMAGE = "pqaa-nethermind:pr17101-cd4c64c"
EELS_ROWS = pathlib.Path(__file__).resolve().parent / "results" / "eels-claim-z-c1f411a6" / "claim-key-frames.csv"


def sig_hash_40(tx):
    if C3:
        return txid.c3_sig_hash_40(tx)
    return txid.rlp_m2_sig_hash_40(tx) if NEW else txid.rlp_sig_hash_40(tx)


def tx_hash(tx):
    if C3:
        return txid.c3_tx_hash(tx)
    return txid.rlp_m2_tx_hash(tx) if NEW else txid.rlp_m_tx_hash(tx)


def frames(frames, sender):
    """The frames as this revision encodes them: c3fefb29 has no null target."""
    return txid.c3_explicit(frames, sender) if C3 else frames


def frame_bytes(frame):
    """The bytes of one frame that the floor counts."""
    return txid.c3_floor_bytes(frame) if C3 else len(txid.rlp(frame))


def pick(new, old):
    return old if RULES == "d2bd6d42" else new
