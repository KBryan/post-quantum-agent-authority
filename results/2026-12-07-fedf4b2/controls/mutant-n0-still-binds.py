# C3: --n0 still binds an unbound key (today's behaviour before the fix).
import sys
p = sys.argv[1] + "/rust/src/main.rs"; s = open(p).read()
a = "                (Some(_), _, _) if unbound => {"
assert s.count(a) == 1; open(p, "w").write(s.replace(a, "                (Some(_), _, _) if unbound && false => {"))
