# Configurations of StoreForkEvidence.tla (tla/README.md §21, docs/phase8-r2-design.md).
base = dict(Leaves="3", MaxOps="14", RuleA="TRUE", Recreate="TRUE", RuleB="TRUE", Destroyed="FALSE")
cfgs = {
    "SFE_Bug_EmptyMountPoint": ("option A as built: an empty directory at a detached path can be retired", dict(RuleB="FALSE"), "TypeOK NoFork"),
    "SFE_RuleB": ("the fix: a plain retire needs this key's state file or tombstone", {}, "TypeOK NoFork"),
    "SFE_RuleB_Destroyed": ("the fix, and the operator names an empty directory destroyed (the boundary)", dict(Destroyed="TRUE"), "TypeOK NoFork"),
    "SFE_Can_Moved": ("canary: with the fix, a move still completes", {}, "Can_Moved"),
}
for name, (desc, over, inv) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* StoreForkEvidence config: {name} ({desc})", "CONSTANTS"] + [f"    {k} = {v}" for k, v in c.items()]
    out += ["SPECIFICATION Spec", f"INVARIANTS {inv}"]
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
