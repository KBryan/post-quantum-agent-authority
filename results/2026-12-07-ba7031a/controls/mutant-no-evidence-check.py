# M1: a plain retire accepts a directory with nothing of the key (the check is skipped).
import sys
p = sys.argv[1] + "/rust/src/keystore.rs"; s = open(p).read()
old = "            } else if empty {\n                return Err(Error::RetireNoEvidence { replica: d.clone() });\n            }"
assert s.count(old) == 1
open(p, "w").write(s.replace(old, "            }"))
