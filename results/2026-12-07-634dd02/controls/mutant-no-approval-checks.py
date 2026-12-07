# C3: the approval-flag checks are skipped.
import sys
p = sys.argv[1] + "/rust/src/frame.rs"; s = open(p).read()
a = s.index("        // Approval (EELS attempt_approval)")
b = s.index("        // The new key (check_new_key).")
open(p, "w").write(s[:a] + s[b:])
