# C1: the merge drops bindings of burnt leaves without recording them (R8 as found).
import sys
p = sys.argv[1] + "/rust/src/keystore.rs"; s = open(p).read()
a = "                    dropped.push((n, *d, i));\n"
assert s.count(a) == 1; open(p, "w").write(s.replace(a, "                    let _ = i;\n"))
