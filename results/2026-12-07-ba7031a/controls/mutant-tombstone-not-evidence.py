# M2: a tombstone does not count as evidence (only a state file does).
import sys
p = sys.argv[1] + "/rust/src/keystore.rs"; s = open(p).read()
old = "            if matches!(found, Ok(None)) {"
assert s.count(old) == 1
open(p, "w").write(s.replace(old, "            if matches!(found, Ok(None) | Err(())) {"))
