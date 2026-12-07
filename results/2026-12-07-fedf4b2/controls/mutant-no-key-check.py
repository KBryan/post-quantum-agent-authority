# C1: rotated_n0 does not check that the log names this key (word and root).
import sys
p = sys.argv[1] + "/rust/src/frame.rs"; s = open(p).read()
a = "        if data[..32] != *word || data[32..] != pk.root {\n            continue;\n        }\n"
assert s.count(a) == 1; open(p, "w").write(s.replace(a, "        let _ = word;\n"))
