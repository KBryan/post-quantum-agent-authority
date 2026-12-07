# C2: the recovery output leaves out what it authorises (R12 as found).
import sys
p = sys.argv[1] + "/rust/src/main.rs"; s = open(p).read()
a = '''               "chainId": tx.chain_id, "sender": hx(&tx.sender), "cap": hx(&first.data[32..64]),
               "newKey": hx(&last.data[4..36]), "newRoot": hx(&last.data[36..68]),
               "sponsor": sponsor,
'''
assert s.count(a) == 1; s = s.replace(a, "")
s = s.replace("    let (first, last) = (&tx.frames[0], &tx.frames[tx.frames.len() - 1]);\n", "")
s = s.replace("    let sponsor = (tx.frames.len() == 3).then(|| tx.frames[1].target.map(|t| hx(&t))).flatten();\n", "")
open(p, "w").write(s)
