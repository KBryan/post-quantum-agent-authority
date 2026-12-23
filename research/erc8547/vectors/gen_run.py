#!/usr/bin/env python3
"""Write coordinations/runs/base-sepolia.json: a log of public executions, made afterwards and signed with the public test key."""
import json, pathlib
from datetime import datetime, timezone
from dilithium_py.ml_dsa import ML_DSA_65
from verifier import core
from verifier.core import hx, unhex

HERE = pathlib.Path(__file__).resolve().parent
SEED = unhex(json.loads((HERE / "upstream/test-vectors.json").read_text())["seed"])
CHAIN, DAY, REGISTRY = "eip155:84532", "2025-12-25", "eip155:84532:0x8004a169fb4a3325136eb29fa0ceb6d2e539a432"
COORDINATOR, USDC = "0xc5e3f06abc4fd34cc39d42b62064aa159cb4e8b5", "0x1b075faa8d7b86f2ccb2c87cc10b864271aa6fcd"    # VoxelVerseCoordination, its test token
BUYER = "0x94dee014e63227e7426ab01bb6f5c37b6547cf00"
ENTRIES = [  # block time, token, intentHash, transaction
    (1766642228, USDC, "0xa38da39a2db3442f0ae0dbcf64d36b7a9eed339cc39a674e7e4490b4e16c5f6b", "0x89b5a834004961b99ba114d4b4a9780536f3d2b4977fc74385d0073f2d272a78"),
    (1766644532, USDC, "0x4645262e0bc552c45e4cc61cb4b39f25bf863d88ff6cebc83baf09f148380cbc", "0xb94ad43563cd10355434eaefb131b8b1b26507900a929448138229c6b41da0e7"),
    (1766644850, USDC, "0x05e733a610989c1d9ddcbe97f8a3e9056d85d61015ff5c857717f5e56c212daf", "0xad1c27003cbd673d80a77da0c7fcf45a37bb6d3a072f1bdcd7e455d495bb17ff"),
    (1766645082, USDC, "0xfa4e6099bb8d5281fb9eb66ad91897171e015cd55c79d844d4b83860a80e45d0", "0x0b4d397e29233d94666215373f9c5650f880ec41dcff3f4482dfd9477ec8b032"),
    (1766645772, USDC, "0xe524dcfb1ad3ff0a8726163e27cb6bd8620fc3c0a3ced1af673990453580521a", "0x738676e4d430befe42b856d6f86bb247d88374a7e13175ee9e3ca273ba1c2a3c"),
    (1766646058, "", "0x1ba8526435ae85af88d9287c1e3be937bc48ca73ca21f1100849f658f7a1ef14", "0x2b0989c0f2a39905ff06e3114058bfce590fd15c755bcd6efa23e73a48ccb0f0"),              # accepted, never executed
    (1766646706, USDC, "0xea9e5a63a1fc3a9794bc99852a7aa21ea90390401fc1df7a1df991cb70e5278d", "0xd8a604215358a509c5d61d1359a5d696d0de6c85a225ed04ed9830917e5ed406"),
]
stamp = lambda t: datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
pk, sk = ML_DSA_65.key_derive(SEED)
att = {"agentRegistry": REGISTRY, "agentId": 1, "day": DAY, "alg": "ML-DSA-65", "publicKey": hx(pk),
       "entries": [f"{stamp(t)}|erc8001|{CHAIN}|{token}|{COORDINATOR}|{ih}|{tx}" for t, token, ih, tx in ENTRIES], "wallets": [BUYER]}
att["message"] = core.build_message(2, REGISTRY, 1, DAY, len(att["entries"]), hx(core.entries_root(att["entries"])), core.wallet_set_hash(att["wallets"]))
att["signature"] = hx(ML_DSA_65.sign(sk, att["message"].encode(), deterministic=True))
run = {"note": "Existing executions on a test network, logged afterwards to show the method. The signing key is the public test key of the core vectors, "
               "and the registry and agent 1 are placeholders, since no registry is deployed at that address on this network: the file says nothing about anybody's conduct.",
       "attestation": att, "coordinators": [{"address": COORDINATOR, "payloadHash": "eip712", "formats": []}]}
(HERE.parent / "coordinations/runs/base-sepolia.json").write_text(json.dumps(run, indent=1) + "\n")
