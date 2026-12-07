# Configurations of RecoveryReplay.tla (tla/README.md §19, docs/phase8-g5r-design.md §5).
ALL = '{"format", "current", "recovery", "retired", "gas"}'
base = dict(NK='2', RecLeaves='4', MaxSigs='4', MaxN='5', Checks=ALL)
SAFE = "TypeOK NoReplay NoFailedRotation SoundKey"


def without(c):
    return "{" + ", ".join(f'"{x}"' for x in ["format", "current", "recovery", "retired", "gas"] if x != c) + "}"


cfgs = {
 "RV_Fixed": ("positive: VERIFY makes every rotate check", {}, SAFE),
 "RV_Can_RetiredKeySigned": ("canary: two rotations, then a rotation to a retired tree signed", {}, "Can_TwoRotationsAndARetiredKeySigned"),
 "RV_Bug_NoPrecheck": ("negative control: Drec without prechecks (G5-R as found)", dict(Checks="{}"), "NoReplay"),
}
for c in ["format", "current", "recovery", "retired", "gas"]:
    cfgs[f"RV_Bug_No_{c}"] = (f"negative control: every precheck but {c}", dict(Checks=without(c)), "NoReplay")
for name, (desc, over, inv) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* RecoveryReplay config: {name} ({desc})", "CONSTANTS"]
    out += [f"    {k} = {v}" for k, v in c.items()]
    out += ["SPECIFICATION Spec", f"INVARIANTS {inv}"]
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
