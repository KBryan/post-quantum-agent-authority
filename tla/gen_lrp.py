# Configurations of LeanReplace.tla (tla/README.md §27).
base = dict(Keys='{1, 2, 3}', MaxSigns='2', MaxTime='3', Life='1', MaxReorgs='1', First='"final"', Last='"next"', Outlive='TRUE')
ALL = "TypeOK Covered CanFinish"
cfgs = {
 "LRP_Safe": ("positive: the design", {}, ALL),
 "LRP_Safe_L": ("positive: three signings, four keys", dict(Keys='{1, 2, 3, 4}', MaxSigns='3'), ALL),
 "LRP_FromHead": ("negative control: from the head's epoch, not the final one", dict(First='"head"'), ALL),
 "LRP_FromHead_NoReorg": ("control: as above, no reorg", dict(First='"head"', MaxReorgs='0'), ALL),
 "LRP_HeadOnly": ("negative control: a plain override, one signature", dict(First='"head"', Last='"head"', MaxReorgs='0'), ALL),
 "LRP_NoNext": ("negative control: not one epoch further", dict(Last='"same"', MaxReorgs='0'), ALL),
 "LRP_NoOutlive": ("negative control: an older signature may outlive the new ones", dict(Outlive='FALSE', Life='1', MaxSigns='2'), ALL),
 "LRP_Can_Displace": ("canary: an older signature displaces the newest key", dict(Keys='{1, 2, 3, 4}', MaxSigns='3'), "NeverDisplaced"),
}
for name, (desc, over, inv) in cfgs.items():
    c = dict(base, **over)
    out = [f"\\* LeanReplace config: {name} ({desc})", "CONSTANTS"] + [f"    {k} = {v}" for k, v in c.items()]
    open(f"{name}.cfg", "w").write("\n".join(out + ["SPECIFICATION Spec", f"INVARIANTS {inv}"]) + "\n")
print(" ".join(cfgs))
