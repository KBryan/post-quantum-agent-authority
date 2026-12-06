import sys
# KSS_AMONO_Adopt's constants, plus KeyStoreMerge's.
base = dict(Replicas='{"p", "w"}', Witness='"w"', N='3', Ops='{o1, o2}', NoOp='NoOp',
  MaxCrashes='2', MaxRestores='2', MaxBackups='1', MaxOutages='1', RollbackMode='"AMONO"',
  SerializeWrites='TRUE', WriteBackOnOpen='TRUE', ChainSyncOn='TRUE', Invalidator='NoOp',
  InvTargets='{}', InvPolicy='"ISSUED"', R='0', Rotator='NoOp', BugNoTail='FALSE',
  CMode='"DET"', CPool='{10, 11}', Contexts='{"x1", "x2"}', CtxRec='"x1"', MaxUpgrades='0',
  CtxCheck='TRUE', AckEarly='FALSE', BugBindNoCheck='FALSE', BugGenEarly='FALSE',
  RustBind='TRUE', Burn='Burn', BugRepairEquivocation='FALSE', BugNoBurn='FALSE')
# KSS_Adopt_Small's bounds.
small = dict(N='2', MaxCrashes='1', MaxOutages='0', ChainSyncOn='FALSE', MaxUpgrades='1')
# Two crashes (the KSS_AMONO_Adopt trace needs them), two leaves, no outage, no chain sync.
mid = dict(N='2', MaxOutages='0', ChainSyncOn='FALSE')
SAFE = "TypeOKM P1 CrashWaste NoSyncJump AP1 AP1Bind AP2"
SAFE_S = "TypeOKM P1 CrashWaste AP1 AP1Bind AP2"
PROPS = "MonoNext AP2Gen BurnFinal"
cfgs = {
 "KSM_AMONO_Adopt": ("positive: the constants of KSS_AMONO_Adopt", {}, SAFE, PROPS),
 "KSM_Adopt_Small": ("positive: the constants of KSS_Adopt_Small", small, SAFE_S, PROPS),
 "KSM_Adopt_NoEquiv": ("positive: two crashes, two leaves, one backup; also NoEquivocation", mid, SAFE_S + " NoEquivocation", PROPS),
 "KSM_Bug_RepairEquivocation": ("negative control: KeyStore.tla's Open (both bug flags), the constants of KSS_AMONO_Adopt", dict(BugRepairEquivocation='TRUE', BugNoBurn='TRUE'), SAFE, None),
 "KSM_Bug_NoBurn": ("negative control: the merge rule before Phase 4, bounds of KSM_Adopt_NoEquiv", dict(mid, BugNoBurn='TRUE'), "NoEquivocation", None),
 "KSM_Can_Equivocation": ("canary: two backups, so a restore to a backup that agrees on the leaf (the Phase 4 residual)", dict(mid, MaxBackups='2'), "NoEquivocation", None),
 "KSM_Can_Burnt": ("canary: the merge burns a leaf, bounds of KSM_Adopt_Small", small, "Can_Burnt", None),
}
for name, (desc, over, inv, prop) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* KeyStore config: {name} (KeyStoreMerge; {desc})", "CONSTANTS"]
    out += [f"    {k} = {v}" for k, v in c.items()]
    out += ["SPECIFICATION SpecM", f"INVARIANTS {inv}"]
    if prop: out.append(f"PROPERTIES {prop}")
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
