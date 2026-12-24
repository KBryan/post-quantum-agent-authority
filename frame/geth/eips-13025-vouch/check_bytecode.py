#!/usr/bin/env python3
"""Rebuilds the contracts and compares them with the bytecode in the patch. Usage: check_bytecode.py [path to solc 0.8.26]"""
import json
import pathlib
import re
import subprocess
import sys

here = pathlib.Path(__file__).resolve().parent
solc = sys.argv[1] if len(sys.argv) > 1 else "solc"
want = dict(re.findall(r'^\+\s*(hex\w+)\s*=\s*"([0-9a-f]+)"', (here / "geth-137e737c.patch").read_text(), re.M))


def compile(language, name, **settings):
    request = {
        "language": language,
        "sources": {name: {"content": (here / name).read_text()}},
        "settings": {"evmVersion": "cancun", "outputSelection": {"*": {"*": ["evm.deployedBytecode.object", "evm.bytecode.object"]}}, **settings},
    }
    out = json.loads(subprocess.run([solc, "--standard-json"], input=json.dumps(request), capture_output=True, text=True, check=True).stdout)
    if name not in out.get("contracts", {}):
        sys.exit("\n".join(e["formattedMessage"] for e in out["errors"]))
    return out["contracts"][name]


sol = compile("Solidity", "All.sol", viaIR=True, optimizer={"enabled": True, "runs": 200})
got = {f"hex{n}": sol[n]["evm"]["deployedBytecode"]["object"] for n in ("Keystore", "SecpAuthenticator", "Token", "Relay")}
creation = compile("Yul", "ClaimReader.yul", optimizer={"enabled": True})["ClaimReader"]["evm"]["bytecode"]["object"]
got["hexClaimReader"] = creation.split("fe", 1)[1]  # what follows the creation code

assert got.keys() == want.keys(), (got.keys(), want.keys())
bad = [n for n in want if got[n] != want[n]]
for n in want:
    print("DIFFERS" if n in bad else "same   ", n)
sys.exit(bool(bad))
