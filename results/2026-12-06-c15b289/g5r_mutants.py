"""Build the G5-R mutation controls of R and RB: each drops or weakens one recovery-VERIFY precheck.
usage: g5r_mutants.py <repo> <outdir>"""
import sys, pathlib
repo, out = sys.argv[1], pathlib.Path(sys.argv[2])
sys.path.insert(0, str(pathlib.Path(repo) / "frame"))
import build
CALL = "check_new_key(framedataload(4, last), framedataload(36, last))"
FMT = ("if or(lt(shr(224, mk), 5), gt(shr(224, mk), 9)) { revert(0, 0) } "
       "if or(lt(and(shr(192, mk), 0xffffffff), 1), gt(and(shr(192, mk), 0xffffffff), 4)) { revert(0, 0) } "
       "if and(mk, 0xffffffffffffffff) { revert(0, 0) } if iszero(mr) { revert(0, 0) }")
CUR = "if eq(and(shr(64, mk), mm), and(shr(64, sload(0)), mm)) { revert(0, 0) }"
REC = "if eq(and(shr(64, mk), mm), and(shr(64, sload(3)), mm)) { revert(0, 0) }"
RET = "if sload(retired_slot(and(shr(64, mk), mm))) { revert(0, 0) }"
def inline(*checks):
    return ("{ let mk := framedataload(4, last) let mr := framedataload(36, last) "
            "let mm := sub(shl(128, 1), 1) " + " ".join(checks) + " }")
MUT = {
    "no-key-check": (CALL, ""),
    "no-format": (CALL, inline(CUR, REC, RET)),
    "no-current": (CALL, inline(FMT, REC, RET)),
    "no-recovery": (CALL, inline(FMT, CUR, RET)),
    "no-retired": (CALL, inline(FMT, CUR, REC)),
    "inline-all": (CALL, inline(FMT, CUR, REC, RET)),  # sanity: equivalent to the fix
    "no-exec-gas": ("if lt(frameparam(last, 0x01), rotate_exec_min()) { revert(0, 0) } // execution gas", ""),
    "exec-min-57000": ("function rotate_exec_min() -> g { g := 58000 }", "function rotate_exec_min() -> g { g := 57000 }"),
    "no-state-gas": ("if lt(frameparam(last, 0x09), mul(newSlots, 97920)) { revert(0, 0) }", ""),
    "state-one-slot": ("let newSlots := add(1, add(iszero(sload(2)), iszero(sload(5))))", "let newSlots := 1"),
}
out.mkdir(parents=True, exist_ok=True)
for obj, tag in (("PqaaFrameAccountR", "R"), ("PqaaFrameAccountRB", "RB")):
    src = build.expand(build.YUL / f"{obj}.yul")
    for name, (old, new) in MUT.items():
        assert src.count(old) == 1, (obj, name, src.count(old))
        (out / f"{tag}-{name}.hex").write_text(build.compile_yul(str(build.DEFAULT_SOLC), src.replace(old, new)) + "\n")
        print("built", tag, name)
