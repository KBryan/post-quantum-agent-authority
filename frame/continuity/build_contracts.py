#!/usr/bin/env python3
"""Export the creation bytecode of the application contracts the continuity tests deploy on EELS.

    python3 frame/continuity/build_contracts.py      # writes frame/continuity/contracts.json; needs forge 1.8.5

The ERC-8001 and ERC-8107 sources are the repository's vendored copies, byte-identical to ethereum/ERCs master
5b768841 (checked 2026-12-20, docs/research/pq-authority-continuity/protocol-baseline.md). The ERC-8001 errata
variant is ERCs#2258 @ b4f55bd4 (open), as vendored in contracts/errata/erc8001/.
"""
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
CONTRACTS = ROOT / "contracts"
OUT = pathlib.Path(__file__).resolve().parent / "contracts.json"

TARGETS = {
    "AgentCoordination": "external/erc8001/contracts/AgentCoordination.sol:AgentCoordination",
    "AgentCoordinationErrata": "errata/erc8001/AgentCoordination.sol:AgentCoordination",
    "TrustRegistry": "external/erc8107/contracts/TrustRegistry.sol:TrustRegistry",
    "EnsRegistryStandIn": "test/utils/EnsStandIn.sol:EnsRegistryStandIn",
    "EnsResolverStandIn": "test/utils/EnsStandIn.sol:EnsResolverStandIn",
    "ContinuityToken": "test/continuity/ContinuityFixtures.sol:ContinuityToken",
    "ContinuityNft": "test/continuity/ContinuityFixtures.sol:ContinuityNft",
    "ContinuityMulti": "test/continuity/ContinuityFixtures.sol:ContinuityMulti",
    "EcrecoverApp": "test/continuity/ContinuityFixtures.sol:EcrecoverApp",
    "SignatureCheckerApp": "test/continuity/ContinuityFixtures.sol:SignatureCheckerApp",
    "OwnerWallet": "test/continuity/ContinuityFixtures.sol:OwnerWallet",
    "TrustGatedCoordination": "test/continuity/TrustGatedCoordination.sol:TrustGatedCoordination",
}


def main():
    version = subprocess.run(["forge", "--version"], capture_output=True, text=True, check=True).stdout.split("\n")[0]
    out = {"_forge": version, "_profile": "default (solc 0.8.30, via_ir, optimizer 10000, evm osaka)"}
    for name, target in TARGETS.items():
        code = subprocess.run(["forge", "inspect", target, "bytecode"], cwd=CONTRACTS, capture_output=True, text=True,
                              check=True).stdout.strip()
        assert code.startswith("0x") and len(code) > 2, (name, code[:20])
        out[name] = code
    OUT.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
    print(f"wrote {OUT} ({len(TARGETS)} contracts)")


if __name__ == "__main__":
    main()
