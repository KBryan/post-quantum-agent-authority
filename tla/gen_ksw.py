# Configurations for KeyStoreWF.tla (tla/README.md §15).  Run from tla/.
base = dict(Replicas='{"p", "w"}', Witness='"w"', N='3', Ops='{o1, o2}', NoOp='NoOp',
  MaxCrashes='2', MaxRestores='2', MaxBackups='1', MaxOutages='1', RollbackMode='"AMONO"',
  SerializeWrites='TRUE', WriteBackOnOpen='TRUE', ChainSyncOn='TRUE', Invalidator='NoOp',
  InvTargets='{}', InvPolicy='"ISSUED"', R='0', Rotator='NoOp', BugNoTail='FALSE',
  CMode='"DET"', CPool='{10, 11}', Contexts='{"x1", "x2"}', CtxRec='"x1"', MaxUpgrades='0',
  CtxCheck='TRUE', AckEarly='FALSE', BugBindNoCheck='FALSE', BugGenEarly='FALSE',
  RustBind='TRUE', Burn='Burn', BugRepairEquivocation='FALSE', BugNoBurn='FALSE',
  WitnessFirst='TRUE')
# KSM_Adopt_NoEquiv's bounds; KSM_Can_Equivocation adds a second backup.
mid = dict(N='2', MaxOutages='0', ChainSyncOn='FALSE')
two = dict(mid, MaxBackups='2')
SAFE = "TypeOKM P1 CrashWaste NoSyncJump AP1 AP1Bind AP2 NoEquivocation"
SAFE_S = "TypeOKM P1 CrashWaste AP1 AP1Bind AP2 NoEquivocation"
PROPS = "MonoNext AP2Gen BurnFinal"
cfgs = {
 "KSW_AMONO_Adopt": ("positive: the constants of KSS_AMONO_Adopt", {}, SAFE, PROPS),
 "KSW_Adopt_NoEquiv": ("positive: the bounds of KSM_Adopt_NoEquiv (one backup)", mid, SAFE_S, PROPS),
 "KSW_TwoBackups": ("the residual's bounds (KSM_Can_Equivocation: two backups)", two, SAFE_S, PROPS),
 "KSW_ThreeBackups": ("three backups, three restores", dict(mid, MaxBackups='3', MaxRestores='3'), SAFE_S, PROPS),
 "KSW_Off_TwoBackups": ("control: WitnessFirst = FALSE, otherwise KSW_TwoBackups (= KSM_Can_Equivocation)", dict(two, WitnessFirst='FALSE'), "NoEquivocation", None),
 "KSW_Partial": ("limit: RollbackMode PARTIAL (the witness may be rolled back), two backups", dict(two, RollbackMode='"PARTIAL"'), "NoEquivocation", None),
 "KSW_Can_BothReleased": ("canary: both operations are signed under WitnessFirst", mid, "Can_BothReleased", None),
}
for name, (desc, over, inv, prop) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* KeyStore config: {name} (KeyStoreWF; {desc})", "CONSTANTS"]
    out += [f"    {k} = {v}" for k, v in c.items()]
    out += ["SPECIFICATION SpecW", f"INVARIANTS {inv}"]
    if prop: out.append(f"PROPERTIES {prop}")
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
