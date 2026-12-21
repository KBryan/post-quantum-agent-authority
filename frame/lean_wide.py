"""The account change for leanSPHINCS at lean-sphincs 27c690a (EIP-8141 master 9d3f9505, #12845 @ 1d62dd5e).

leanSPHINCS takes a 40-byte key and only 40-byte messages, so a 40-byte key gets a 40-byte claim msg (a zero msg is
then the wide signature hash; the rotation digest is padded with 8 zero bytes). Every other key keeps a 32-byte msg.
No ABI or storage change. frame/build.py builds PqaaLeanAccountWide from it; lean_account_run.py uses it under
PQAA_RULES=1d62dd5e and patches each mutant's text the same way; frame/wide_msg_eels.py runs it on EELS.
"""
import pathlib

YUL = pathlib.Path(__file__).resolve().parent / "yul"

# [(text in lean_account.yul, replacement)]
PATCHES = [
    ("mstore8(0x101, 32)", "let m := add(32, mul(8, eq(k, 40))) // a 40-byte key signs 40-byte messages\n"
                           "            mstore8(0x101, m)"),
    ("mstore(add(0x102, k), msg) // over key1's zero padding",
     "mstore(add(0x122, k), 0) // the last 8 bytes of a 40-byte msg\n            mstore(add(0x102, k), msg) // over key1's zero padding"),
    ("add(34, k)", "add(add(2, k), m)"),
]


def apply(body):
    for a, b in PATCHES:
        assert body.count(a) == 1, a
        body = body.replace(a, b)
    return body


def body():
    return apply((YUL / "lean_account.yul").read_text())
