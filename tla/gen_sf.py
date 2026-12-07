# Configurations of StoreFork.tla (tla/README.md §20, docs/phase8-g3-design.md).
base = dict(Leaves="3", MaxOps="14", RuleA="TRUE", Recreate="FALSE")
cfgs = {
    "SF_Bug_RetireUnreachable": ("today's rules: a replica that cannot be reached may be retired", dict(RuleA="FALSE"), "TypeOK NoFork"),
    "SF_RuleA": ("the fix: a retire must mark every retired replica", {}, "TypeOK NoFork"),
    "SF_RuleA_Recreate": ("the fix, and the operator recreates a detached path (the namespace boundary)", dict(Recreate="TRUE"), "TypeOK NoFork"),
    "SF_Can_Moved": ("canary: with the fix, a move still completes", {}, "Can_Moved"),
}
for name, (desc, over, inv) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* StoreFork config: {name} ({desc})", "CONSTANTS"] + [f"    {k} = {v}" for k, v in c.items()]
    out += ["SPECIFICATION Spec", f"INVARIANTS {inv}"]
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
