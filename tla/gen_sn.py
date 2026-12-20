# Configurations of StartNonce.tla (tla/README.md §25).
base = dict(K='2', OldEnd='4', NewCap='4', Final0='1', Head0='2', Rule='"final"', WaitFinal='TRUE', MaxReorgs='2', MaxOps='3')
ALL = "TypeOK OneTimeUse NotLocked NotExhausted"
cfgs = {
 "SN_Final": ("positive: n0 is the finalized nonce, the new tree outlasts the old one", {}, ALL),
 "SN_Final_L": ("positive: as SN_Final, K = 4 as on chain", dict(K='4', OldEnd='8', NewCap='8', Head0='3', MaxReorgs='3', MaxOps='5'), ALL),
 "SN_Next": ("negative control: the nonce + 1, with no thief and no reorg", dict(Rule='"next"', Final0='2', OldEnd='2', MaxReorgs='0'), ALL),
 "SN_Next_Live": ("negative control: as SN_Next, liveness", dict(Rule='"next"', Final0='2', OldEnd='2', MaxReorgs='0'), "TypeOK OneTimeUse"),
 "SN_Head": ("negative control: the head's nonce, with a reorg", dict(Rule='"head"'), ALL),
 "SN_Head_NoReorg": ("control: the head's nonce, without a reorg", dict(Rule='"head"', MaxReorgs='0'), ALL),
 "SN_SmallTree": ("negative control: the new tree has as many windows as the old one has left", dict(NewCap='3'), ALL),
 "SN_SameSize_Unused": ("negative control: a same-size tree while the old one is unused", dict(Final0='0', Head0='0'), ALL),
 "SN_BeforeFinal": ("negative control: the new key signs before the rotation is final", dict(WaitFinal='FALSE'), ALL),
}
for name, (desc, over, inv) in cfgs.items():
    c = dict(base, **over)
    out = [f"\\* StartNonce config: {name} ({desc})", "CONSTANTS"] + [f"    {k} = {v}" for k, v in c.items()]
    out += ["SPECIFICATION Spec", f"INVARIANTS {inv}", "PROPERTIES Usable"]
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
