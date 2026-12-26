#!/usr/bin/env python3
"""Compiles the contracts with solc 0.8.28 (argument 1) into artifacts.json. With --check, compares instead."""
import json, pathlib, subprocess, sys
here = pathlib.Path(__file__).resolve().parent
def solc(src):
    out = json.loads(subprocess.run([sys.argv[1], "--standard-json"], input=json.dumps(src), capture_output=True, text=True, check=True).stdout)
    errors = [e["formattedMessage"] for e in out.get("errors", []) if e["severity"] == "error"]
    assert not errors, "\n".join(errors)
    return out["contracts"]
settings = {"optimizer": {"enabled": True, "runs": 200}, "evmVersion": "cancun", "metadata": {"bytecodeHash": "none", "appendCBOR": False}}
sel = {"*": {"*": ["abi", "evm.deployedBytecode.object"]}}
sol = solc({"language": "Solidity", "sources": {"K": {"content": (here / "Keystore.sol").read_text()}}, "settings": {**settings, "viaIR": True, "outputSelection": sel}})["K"]
yul = solc({"language": "Yul", "sources": {"F": {"content": (here / "Frames.yul").read_text()}}, "settings": {"optimizer": {"enabled": True}, "evmVersion": "cancun", "outputSelection": {"*": {"*": ["evm.deployedBytecode.object"]}}}})["F"]
code = {n: c["evm"]["deployedBytecode"]["object"] for n, c in {**sol, **yul}.items()}
res = {"code": {n: c for n, c in sorted(code.items()) if len(c) > 200 or n in ("Proxy", "Frames", "ThiefCode")},
       "abi": {n: sol[n]["abi"] for n in ("Store", "ClearVerifier", "DelayCancelNewer", "ApprovalLevel", "ThiefCode")}}
text = json.dumps(res, indent=1) + "\n"
f = here / "artifacts.json"
if "--check" in sys.argv:
    assert f.read_text() == text, "artifacts.json differs"
    print("artifacts.json matches the sources")
else:
    f.write_text(text); print({n: len(c) // 2 for n, c in res["code"].items()})
