"""The account change for EIPs #13074 (open, head c4450318): a leanSPHINCS claim key is keccak256(public key), 32 bytes,
while its msg stays 40 bytes.

PqaaLeanAccountWide and PqaaClaimAccountR take the msg length from the key length (40 for a 40-byte key, 32 otherwise),
so with a 32-byte leanSPHINCS key they ask for a claim that the verifier never accepts. Here the account accepts a claim
with a msg of either length, as EIP-8141's default code does (proves_key): first 40 bytes, then 32. A zero msg stands for
the signature hash of that length, and the 32-byte rotation digest is padded with 8 zero bytes. Which length a proof can
have is the verifier's rule. The account names no verifier address, and also works with the 40-byte claim key of master.

No ABI or storage change. frame/build.py builds PqaaLeanAccountAnyMsg and PqaaClaimAccountRAnyMsg from these patches;
frame/any_msg_eels.py runs them.
"""

_LEAN_TEST = "if iszero(proves(verifier, 0x100, add(34, k))) { revert(0, 0) }"
_CLAIM_R_TEST = "if iszero(hasclaim(recVerifier, 0x100, add(add(2, recK), m))) { revert(0, 0) }"

# [(text in lean_account.yul, replacement)]
LEAN = [
    ("// Requires a proof of the claim k || 32 || key || msg by `verifier`.",
     "// Requires a proof of the claim k || m || key || msg by `verifier`, m = 40 (msg padded with zero bytes) or 32."),
    ("mstore8(0x101, 32)", "mstore8(0x101, 40)"),
    ("mstore(add(0x102, k), msg) // over key1's zero padding",
     "mstore(add(0x122, k), 0) // the last 8 bytes of a 40-byte msg\n            mstore(add(0x102, k), msg) // over key1's zero padding"),
    (_LEAN_TEST, "if iszero(proves(verifier, 0x100, add(42, k))) {\n                mstore8(0x101, 32)\n                "
     + _LEAN_TEST + "\n            }"),
]

# [(text in claim_account_r.yul, replacement)]
CLAIM_R = [
    ("""// The recovery key's proof of k || m || key || digest, where m is 40 for a 40-byte key (leanSPHINCS at
        // lean-sphincs 27c690a signs only 40-byte messages; the digest is padded with 8 zero bytes) and 32 otherwise.""",
     "// The recovery key's proof of k || m || key || digest, m = 40 (the digest padded with 8 zero bytes) or 32."),
    ("let m := add(32, mul(8, eq(recK, 40)))", "let m := 40"),
    (_CLAIM_R_TEST, _CLAIM_R_TEST.replace("{ revert(0, 0) }", "{") + "\n            m := 32\n            mstore8(0x101, m)\n            "
     + _CLAIM_R_TEST + "\n        }"),
]


def apply(body, patches):
    for a, b in patches:
        assert body.count(a) == 1, a
        body = body.replace(a, b)
    return body
