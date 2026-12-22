#!/usr/bin/env python3
"""Rebuild chain/artifacts.json from pinned sources (needs network, git, npm, forge). The committed artifacts are
what the tests use, so this is only needed to audit them.

  python build.py WORKDIR
"""
import json, pathlib, shutil, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[2]
EXT = REPO / "contracts/external"
PINS = json.loads((HERE.parent / "vectors/pins.json").read_text())
work = pathlib.Path(sys.argv[1]).resolve()
work.mkdir(parents=True, exist_ok=True)
run = lambda *a, cwd=work: subprocess.run(a, cwd=cwd, check=True, stdout=subprocess.DEVNULL)

for name in ("erc-8004/erc-8004-contracts", "ensdomains/ens-contracts"):
    d = work / name.split("/")[1]
    if not d.exists():
        run("git", "init", "-q", str(d))
        run("git", "fetch", "-q", "--depth", "1", f"https://github.com/{name}", PINS["repositories"][name], cwd=d)
        run("git", "checkout", "-q", "FETCH_HEAD", cwd=d)
if not (work / "node_modules").exists():
    (work / "package.json").write_text("{}")
    run("npm", "i", "--silent", "--ignore-scripts", "@openzeppelin/contracts@5.4.0",
        "@openzeppelin/contracts-upgradeable@5.4.0", "oz4@npm:@openzeppelin/contracts@4.9.3")

WANT = {
    "study": ["StudyToken", "DigestAnchor", "LogAnchor", "StudyResolver", "PayingCoordination",
              "GatedPayingCoordination", "SmartAccount", "SmartAccountV2", "AccountProxy", "TrustRegistry"],
    "erc8004": ["HardhatMinimalUUPS", "ERC1967Proxy", "IdentityRegistryUpgradeable", "ValidationRegistryUpgradeable"],
    "ens": ["ENSRegistry", "BaseRegistrarImplementation"],
}
nm = work / "node_modules"


def project(name, files, remap, solc):
    p = work / f"build-{name}"
    shutil.rmtree(p, ignore_errors=True)
    (p / "src").mkdir(parents=True)
    for src, dst in files:
        out = p / "src" / dst
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, out) if src.is_dir() else shutil.copy(src, out)
    (p / "foundry.toml").write_text(
        f'[profile.default]\nsrc="src"\nout="out"\nlibs=[]\nsolc_version="{solc}"\nevm_version="prague"\n'
        'optimizer=true\noptimizer_runs=200\nvia_ir=true\nbytecode_hash="none"\ncbor_metadata=false\n'
        f'allow_paths=["{work}"]\nremappings={json.dumps(remap)}\n')
    run("forge", "build", "--root", str(p))
    return p / "out"


oz5 = f"@openzeppelin/contracts/={nm}/@openzeppelin/contracts/"
outs = {
    "study": project("study", [(HERE / "contracts/StudyContracts.sol", "StudyContracts.sol"),
                               (EXT / "erc8001/contracts", "erc8001"), (EXT / "erc8107/contracts", "erc8107")],
                     [oz5, "erc8001/=src/erc8001/", "erc8107/=src/erc8107/"], "0.8.30"),
    "erc8004": project("erc8004", [(work / "erc-8004-contracts/contracts" / f, f) for f in
                                   ("HardhatMinimalUUPS.sol", "ERC1967Proxy.sol", "IdentityRegistryUpgradeable.sol",
                                    "ValidationRegistryUpgradeable.sol")],
                       [oz5, f"@openzeppelin/contracts-upgradeable/={nm}/@openzeppelin/contracts-upgradeable/"], "0.8.30"),
    "ens": project("ens", [(work / "ens-contracts/contracts/registry/ENS.sol", "registry/ENS.sol"),
                           (work / "ens-contracts/contracts/registry/ENSRegistry.sol", "registry/ENSRegistry.sol"),
                           (work / "ens-contracts/contracts/ethregistrar/IBaseRegistrar.sol", "ethregistrar/IBaseRegistrar.sol"),
                           (work / "ens-contracts/contracts/ethregistrar/BaseRegistrarImplementation.sol",
                            "ethregistrar/BaseRegistrarImplementation.sol")],
                   [f"@openzeppelin/contracts/={nm}/oz4/"], "0.8.17"),
}
art = {}
for group, names in WANT.items():
    for n in names:
        f = next(x for x in outs[group].glob(f"*.sol/{n}.json"))
        j = json.loads(f.read_text())
        art[n] = {"abi": j["abi"], "bytecode": j["bytecode"]["object"]}
(HERE / "artifacts.json").write_text(json.dumps(art, separators=(",", ":"), sort_keys=True) + "\n")
print(f"{len(art)} contracts")
