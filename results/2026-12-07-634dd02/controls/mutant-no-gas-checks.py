# C2: the rotate frame's gas checks are skipped.
import sys
p = sys.argv[1] + "/rust/src/frame.rs"; s = open(p).read()
a = s.index("        // The rotate frame's gas (G5-R).")
b = s.index("        Ok(())\n    }\n\n    /// Whether a VERIFY frame on the sender carries")
open(p, "w").write(s[:a] + s[b:])
