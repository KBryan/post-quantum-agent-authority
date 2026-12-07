"""Build a mutant of a frame account: expand its Yul, apply one replacement, compile to a hex file.
usage: mutant.py <repo> <Object> <old> <new> <out.hex>"""
import sys, pathlib
repo, obj, old, new, out = sys.argv[1:]
sys.path.insert(0, str(pathlib.Path(repo) / "frame"))
import build
src = build.expand(build.YUL / f"{obj}.yul")
assert src.count(old) == 1, (obj, old, src.count(old))
pathlib.Path(out).write_text(build.compile_yul(str(build.DEFAULT_SOLC), src.replace(old, new)) + "\n")
print("built", obj, "mutant ->", out)
