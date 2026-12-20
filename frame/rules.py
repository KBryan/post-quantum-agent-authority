"""Which EIP-8141 revision the claim harnesses build transactions for.

PQAA_RULES=c1f411a6 (default)  master since 2026-12-19: ELIDED_FLAG in the preimage, transaction hash = signature hash
PQAA_RULES=d2bd6d42            the rules of Phase 9 and of the results recorded 2026-12-18 and 2026-12-19

Used by nethermind_claim_z.py, nethermind_proof_floor.py, nethermind_recovery_floor.py, sponsor_sender.py and
proof_replacement.py. The client has to follow the same revision: each harness compares hashes with it.
"""
import os
import pathlib

import txid

RULES = os.environ.get("PQAA_RULES", "c1f411a6")
assert RULES in ("c1f411a6", "d2bd6d42"), f"unknown PQAA_RULES {RULES}"
NEW = RULES == "c1f411a6"

# NethermindEth/nethermind PR #17101 @ cd4c64c9fb (open), on master de2a85f23e
IMAGE = "pqaa-nethermind:pr17101-cd4c64c"
EELS_ROWS = pathlib.Path(__file__).resolve().parent / "results" / "eels-claim-z-c1f411a6" / "claim-key-frames.csv"


def sig_hash_40(tx):
    return txid.rlp_m2_sig_hash_40(tx) if NEW else txid.rlp_sig_hash_40(tx)


def tx_hash(tx):
    return txid.rlp_m2_tx_hash(tx) if NEW else txid.rlp_m_tx_hash(tx)


def pick(new, old):
    return new if NEW else old
