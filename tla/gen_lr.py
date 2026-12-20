# Configurations of LeanRotation.tla (tla/README.md §26).
base = dict(Keys='{1, 2, 3}', MaxSigs='3', MaxTime='5', Life='1', MaxReorgs='1', Bind='"epoch"', UseDeadline='TRUE',
            OpRotates='FALSE', OwnerWaits='"final"')
ALL = "TypeOK OnlyRecovery NoReplay NoDiscarded NotCancelled"
cfgs = {
 "LR_Safe": ("positive: the design", {}, ALL),
 "LR_Safe_L": ("positive: four signatures, two reorgs", dict(MaxSigs='4', MaxTime='6', MaxReorgs='2'), ALL),
 "LR_NoEpoch": ("negative control: a signature is bound to nothing", dict(Bind='"none"'), "TypeOK NoReplay"),
 "LR_CurrentKey": ("negative control: bound to the current key, not the epoch", dict(Bind='"key"', Life='5'), "TypeOK NoReplay"),
 "LR_NoDeadline": ("negative control: no deadline in the account", dict(UseDeadline='FALSE'), "TypeOK NoDiscarded"),
 "LR_OpRotates": ("negative control: the operational key can rotate", dict(OpRotates='TRUE'), "TypeOK OnlyRecovery"),
 "LR_OpRotates_Cancel": ("negative control: as above, it cancels a recovery", dict(OpRotates='TRUE'), "TypeOK NotCancelled"),
 "LR_WaitHead": ("negative control: the owner signs again once the head is past the deadline", dict(OwnerWaits='"head"'), "TypeOK NoDiscarded"),
 "LR_WaitHead_NoReorg": ("control: as above, without a reorg", dict(OwnerWaits='"head"', MaxReorgs='0'), ALL),
 "LR_NoWait": ("negative control: the owner signs again at once", dict(OwnerWaits='"no"', MaxReorgs='0'), "TypeOK NoDiscarded"),
 "LR_Can_Two": ("canary: two rotations land", {}, "NeverTwo"),
 "LR_Can_Returns": ("canary: the first key comes back", {}, "NeverReturns"),
}
for name, (desc, over, inv) in cfgs.items():
    c = dict(base, **over)
    out = [f"\\* LeanRotation config: {name} ({desc})", "CONSTANTS"] + [f"    {k} = {v}" for k, v in c.items()]
    open(f"{name}.cfg", "w").write("\n".join(out + ["SPECIFICATION Spec", f"INVARIANTS {inv}"]) + "\n")
print(" ".join(cfgs))
