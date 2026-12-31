#!/usr/bin/env python3
"""Build the Yul objects in frame/yul with solc 0.8.30 (strict assembly, optimiser on).

Resolves `//@include <file>` lines, then writes the runtime bytecode of each object as hex to
frame/out/<Name>.hex. The harnesses are also copied to contracts/test/vectors, where the Foundry
differential test reads it.

Usage: python3 frame/build.py [--solc PATH]
"""

import argparse
import hashlib
import pathlib
import re
import shutil
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import any_msg  # noqa: E402
import lean_wide  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent
YUL = ROOT / "yul"
OUT = ROOT / "out"
VECTORS = ROOT.parent / "contracts" / "test" / "vectors"
OBJECTS = ["PqaaFrameAccount", "PqaaFrameAccountB", "PqaaFrameAccountR", "PqaaFrameAccountRB", "SigSponsor", "P256Sponsor", "LmsMemHarness", "LmsProofVerifier", "PqaaProofAccount", "PqaaProofAccountB",
           "LmsMemHarnessN24", "LmsProofVerifierN24",  # N24: test-only, specs/lms-sha256-192-measurement.md
           "LmsClaimVerifierA", "LmsClaimVerifierD", "PqaaClaimAccount",  # specs/lms-direct-key-claim.md
           "RecoveryFixture",  # test-only, nethermind_recovery_floor.py
           "RecoveryFixtureS", "RecoveryFixtureSGeth", "RecoveryFixtureSWide",  # test-only, sponsor_sender.py
           "PqaaLeanAccount", "PqaaLeanAccountGeth",  # docs/sponsor-sent-rotation-design.md; the first is its init code
           "PqaaClaimAccountZ",  # Phase 9: no TXPARAM signature hash (EIPs #12958)
           "PqaaLeanAccountWide",  # PqaaLeanAccount's init code with lean_wide.py: leanSPHINCS at lean-sphincs 27c690a
           "PqaaClaimAccountR",  # docs/sponsor-sent-rotation-lms-alternative.md; its init code
           "PqaaClaimAccountRGeth", "LmsClaimVerifierDGeth",  # test-only, claim_account_r_run.py prepare-geth
           "PqaaLeanAccountAnyMsg", "PqaaClaimAccountRAnyMsg"]  # init code with any_msg.py: EIPs #13074
DEFAULT_SOLC = pathlib.Path.home() / "Library/Application Support/svm/0.8.30/solc-0.8.30"


def expand(path: pathlib.Path) -> str:
    wide = path.name == "PqaaLeanAccountWide.yul"
    any_length = path.stem.endswith("AnyMsg")

    def include(m: re.Match) -> str:
        if wide and m.group(1) == "lean_account.yul":
            return lean_wide.body()
        body = (YUL / m.group(1)).read_text()
        if any_length:
            return any_msg.apply(body, {"lean_account.yul": any_msg.LEAN, "claim_account_r.yul": any_msg.CLAIM_R}[m.group(1)])
        return body

    if wide:
        path = YUL / "PqaaLeanAccount.yul"
    if any_length:
        path = YUL / path.name.replace("AnyMsg", "")
    return re.sub(r"^\s*//@include (\S+)\s*$", include, path.read_text(), flags=re.M)


def compile_yul(solc: str, source: str) -> str:
    out = subprocess.run(
        [solc, "--strict-assembly", "--evm-version", "osaka", "--optimize", "--bin", "-"],
        input=source,
        capture_output=True,
        text=True,
    )
    if out.returncode != 0:
        sys.exit(out.stderr)
    m = re.search(r"Binary representation:\s*\n([0-9a-f]+)", out.stdout)
    if not m:
        sys.exit("no bytecode in solc output:\n" + out.stdout)
    return m.group(1)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--solc", default=str(DEFAULT_SOLC))
    args = ap.parse_args()
    OUT.mkdir(exist_ok=True)
    for name in OBJECTS:
        code = compile_yul(args.solc, expand(YUL / f"{name}.yul"))
        (OUT / f"{name}.hex").write_text(code + "\n")
        digest = hashlib.sha256(bytes.fromhex(code)).hexdigest()[:16]
        print(f"{name}: {len(code) // 2} bytes, sha256 {digest}")
    shutil.copy(OUT / "LmsMemHarness.hex", VECTORS / "lms-mem-harness.hex")
    shutil.copy(OUT / "LmsMemHarnessN24.hex", VECTORS / "lms-mem-harness-n24.hex")


if __name__ == "__main__":
    main()
