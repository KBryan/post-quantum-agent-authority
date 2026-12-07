# C2: rotated_n0 does not check the log's account against the transaction's sender.
import sys
p = sys.argv[1] + "/rust/src/frame.rs"; s = open(p).read()
a = "        if addr == account {"
assert s.count(a) == 1; open(p, "w").write(s.replace(a, "        if addr.len() == 20 || addr == account {"))
