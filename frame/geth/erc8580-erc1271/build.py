#!/usr/bin/env python3
"""Compiles the contracts with solc 0.8.28 (argument 1) into artifacts.json. With --check, compares instead."""
import json, pathlib, subprocess, sys
here = pathlib.Path(__file__).resolve().parent
erc8001 = here.parents[2] / "contracts/external/erc8001/contracts"  # the reference implementation of ERC-8001, unchanged
sources = {"t/erc8580-erc1271/Signatures.sol": here / "Signatures.sol", "t/erc8580-upgrade/Keystore.sol": here.parent / "erc8580-upgrade/Keystore.sol"}
sources |= {f"erc8001/{p.relative_to(erc8001)}": p for p in erc8001.rglob("*.sol")}
# The same verifier with a policy that signs only sighash and is_update. Its key signs zero in place of the root.
keystore = sources["t/erc8580-upgrade/Keystore.sol"].read_text()
assert keystore.count("abi.encode(message, st.root, st.update)") == 1
rootless = keystore.replace("abi.encode(message, st.root, st.update)", "abi.encode(message, bytes32(0), st.update)")
src = {"language": "Solidity", "sources": {**{n: {"content": p.read_text()} for n, p in sorted(sources.items())}, "t/Rootless.sol": {"content": rootless}},
       "settings": {"optimizer": {"enabled": True, "runs": 200}, "evmVersion": "cancun", "viaIR": True,
                    "metadata": {"bytecodeHash": "none", "appendCBOR": False},
                    "outputSelection": {"*": {"*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"]}}}}
out = json.loads(subprocess.run([sys.argv[1], "--standard-json"], input=json.dumps(src), capture_output=True, text=True, check=True).stdout)
errors = [e["formattedMessage"] for e in out.get("errors", []) if e["severity"] == "error"]
assert not errors, "\n".join(errors)
sig = out["contracts"]["t/erc8580-erc1271/Signatures.sol"]
coordination = out["contracts"]["erc8001/AgentCoordination.sol"]["AgentCoordination"]
code = {n: c["evm"]["deployedBytecode"]["object"] for n, c in sorted(sig.items())}
code["ClearVerifierRootless"] = out["contracts"]["t/Rootless.sol"]["ClearVerifier"]["evm"]["deployedBytecode"]["object"]
res = {"code": {n: c for n, c in code.items() if c},
       "init": {"AgentCoordination": coordination["evm"]["bytecode"]["object"]},  # its constructor sets the domain
       "abi": {"Signs": sig["DirectTagged"]["abi"], "Token": sig["Token"]["abi"], "Ballot": sig["Ballot"]["abi"], "AgentCoordination": coordination["abi"]}}
text = json.dumps(res, indent=1) + "\n"
f = here / "artifacts.json"
if "--check" in sys.argv:
    assert f.read_text() == text, "artifacts.json differs"
    print("artifacts.json matches the sources")
else:
    f.write_text(text); print({n: len(c) // 2 for n, c in res["code"].items()})
