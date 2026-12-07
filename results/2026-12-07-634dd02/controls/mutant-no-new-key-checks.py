# C1: the new-key checks of check_rotation are skipped.
import sys
p = sys.argv[1] + "/rust/src/frame.rs"; s = open(p).read()
a = s.index("        // The new key (check_new_key).")
b = s.index("        // The rotate frame's gas (G5-R).")
open(p, "w").write(s[:a] + "        let _ = ctx;\n" + s[b:])
