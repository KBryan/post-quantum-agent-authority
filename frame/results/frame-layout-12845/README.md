# One frame type or a separate proof frame: Merkle proof sizes (EIPs #12845)

Recorded 2026-12-19, for #12845 @ `0bbcebe8`. Data: `frame-layout-proofs.csv` [TEST], 51 rows, hashlib only.

#12845 first had a separate `ProofFrame`. It was folded into `BasicFrame` after lightclient
[preferred a single frame type](https://github.com/ethereum/EIPs/pull/12845#discussion_r4851022993). This measures what
that costs someone who proves a fact about a proof frame. Proof up to the frame's root, 32-byte key and message:

| Proven | `single` (current) | `original` (adapted) | `flat` (our sketch) |
|---|---|---|---|
| key | 560 B, 13 hashes | 600 B, 14 hashes | 360 B, 8 hashes |
| key and message | 680 B, 16 hashes | 680 B, 16 hashes | 480 B, 11 hashes |
| proof length | 680 B, 16 hashes | 480 B, 11 hashes | 280 B, 6 hashes |

From the first of three frames to the payload root, every layout adds 8 hashes (320 B).

- **A separate type is not what makes a proof small.** The adapted original is slightly larger than the current layout
  for a 32-byte key, and smaller for a 40-byte key or the proof length. The flat layout gains by having fewer, shallower fields.
- **The key is easy to find in the current layout.** It starts at byte 2 of `data`, so a key of up to 38 bytes, including
  a 36-byte leanSPHINCS key, lies in the first 40-byte chunk.
- **A verifier must check `mode == PROOF` in the current layout.** A `SENDER` frame with the same `data` has the same
  `data` root, so a proof that leaves out `mode` does not show a claim.
- **Changing the layout later is a fork change.** The layouts give different frame roots, so the signature hash of every
  transaction with a proof frame would change. The `Frame` union makes room for a new type; it does not make the move free.

Limits:
- `original` is adapted: upstream had `Bytes32` for `key` and `msg`, and claims now allow 32 to 64 bytes.
- `flat` is a sketch that nobody has proposed upstream. It drops `mode`, `flags` and `value`.
- Sizes are 40 bytes per node, without positions or encoding. No gas was measured.
- PQAA makes no such proofs today. `HASCLAIM` checks claims during execution without one.

Reproduce: `<eels venv>/bin/python frame/frame_layout_proofs.py --results DIR`.
