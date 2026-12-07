"""G5 option 3 reference: the recovery digest Drec of a frame transaction
(docs/phase8-g5-option3-design.md §2).

Drec is what the recovery path of PqaaFrameAccountR.yul and PqaaFrameAccountRB.yul verifies the
recovery tree's LMS signature over:

    Drec = keccak256(TAG_REC, chainid, sender, retiring,
                     F, F x [mode, flags, resolvedTarget, executionGas, stateGas, value, keccak256(data)],
                     S, S x [scheme, resolvedSigner, msg, signatureLength],
                     B, B x blobVersionedHash)

It is strategy B's D (frame/strategy_b.py) with its own tag and, in place of the nonce, `retiring`:
the account's storage slot 0, the operational key the rotation retires. The nonce and the fees are
not in Drec; the fee cap is, as the second word of the recovery VERIFY frame's data
(RECOVERY_TAG || cap), which keccak256(data) of frame 0 commits. One recovery signature is then
valid at every nonce and every fee up to the cap while slot 0 holds `retiring`.
"""

from ethereum.crypto.hash import keccak256

import strategy_b as sb

TAG_REC = keccak256(b"PQAA frame transaction, recovery digest, v1")
# frame/ROTATION.md: keccak256("PQAA frame account: recovery approval, v1"), the account's recovery_tag().
RECOVERY_TAG = keccak256(b"PQAA frame account: recovery approval, v1")


def recovery_digest(tx: dict, retiring: bytes) -> bytes:
    """Drec of `tx` (the `pqaa frame-hash` JSON form) for an account whose slot 0 is `retiring`."""
    if len(retiring) != 32:
        raise ValueError("retiring is the 32-byte slot 0 word")
    return sb.digest_with(tx, TAG_REC, retiring)


def recovery_data(cap: int) -> bytes:
    """The recovery VERIFY frame's data: RECOVERY_TAG || cap (wei)."""
    return RECOVERY_TAG + sb._word(cap)
