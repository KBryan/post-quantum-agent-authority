import sys
# Configurations of KeyStoreG1.tla (tla/README.md §17).  The bounds are KSM_Can_Equivocation's
# (two crashes, two leaves, two backups, no outage, no chain sync): the smallest of the KeyStoreMerge
# configurations at which Equivocation is reachable.
base = dict(Replicas='{"p", "w"}', Witness='"w"', N='2', Ops='{o1, o2}', NoOp='NoOp',
  MaxCrashes='2', MaxRestores='2', MaxBackups='2', MaxOutages='0', RollbackMode='"AMONO"',
  SerializeWrites='TRUE', WriteBackOnOpen='TRUE', ChainSyncOn='FALSE', Invalidator='NoOp',
  InvTargets='{}', InvPolicy='"ISSUED"', R='0', Rotator='NoOp', BugNoTail='FALSE',
  CMode='"DET"', CPool='{10, 11}', Contexts='{"x1", "x2"}', CtxRec='"x1"', MaxUpgrades='0',
  CtxCheck='TRUE', AckEarly='FALSE', BugBindNoCheck='FALSE', BugGenEarly='FALSE',
  RustBind='TRUE', Burn='Burn', BugRepairEquivocation='FALSE', BugNoBurn='FALSE',
  BurnOnEquivocation='TRUE', BugFreeConflict='FALSE', BugBurnNotSticky='FALSE')
SAFE = "TypeOKM P1 CrashWaste AP1 AP1BindB AP2"
PROPS = "MonoNext AP2Gen BurnFinal"
REUSE = "P1 AP2"  # one-time use only: a violation is a reused leaf, not a lost binding
cfgs = {
 "G1_Burn": ("positive: the G1 design", {}, SAFE, PROPS),
 "G1_Burn_C3": ("positive: the G1 design, three crashes and three restores", dict(MaxRestores='3', MaxCrashes='3'), SAFE, PROPS),
 "G1_Can_Repaired": ("canary: an Equivocation is repaired and the store is Ready", {}, "Can_RepairedEquivocation", None),
 "G1_Can_SignedAbove": ("canary: after the repair a higher leaf is released", {}, "Can_SignedAboveBurnt", None),
 "G1_Bug_FreeConflict": ("negative control: the conflicting leaf is cleared, not burnt", dict(BugFreeConflict='TRUE'), REUSE, "AP2Gen"),
 "G1_Bug_BurnNotSticky": ("negative control: a digest on another replica wins over Burn", dict(BugBurnNotSticky='TRUE'), REUSE, "AP2Gen"),
 "G1_Burn_R3": ("positive: the G1 design, three restores", dict(MaxRestores='3'), SAFE, PROPS),
 "G1_Bug_BurnNotSticky_R3": ("negative control: BugBurnNotSticky with three restores (a third restore brings a digest back)", dict(BugBurnNotSticky='TRUE', MaxRestores='3'), REUSE, "AP2Gen"),
 "G1_Bug_BurnNotSticky_C3": ("negative control: BugBurnNotSticky with three crashes and three restores", dict(BugBurnNotSticky='TRUE', MaxRestores='3', MaxCrashes='3'), REUSE, "AP2Gen"),
 "G1_Bug_PickDigest": ("negative control: KeyStore.tla's open, which keeps one of the two digests", dict(BurnOnEquivocation='FALSE', BugRepairEquivocation='TRUE'), SAFE, None),
}
for name, (desc, over, inv, prop) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* KeyStore config: {name} (KeyStoreG1; {desc})", "CONSTANTS"]
    out += [f"    {k} = {v}" for k, v in c.items()]
    out += ["SPECIFICATION SpecG1", f"INVARIANTS {inv}"]
    if prop: out.append(f"PROPERTIES {prop}")
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
