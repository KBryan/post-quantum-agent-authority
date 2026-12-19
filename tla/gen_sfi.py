# Configurations of StoreForkIdentity.tla (tla/README.md section 24, docs/phase8-r13-r18-design.md).
base = dict(Leaves="3", MaxOps="14", RuleA="TRUE", Recreate="TRUE", RuleB="TRUE", Destroyed="FALSE",
            Shadow="TRUE", RuleId="TRUE", Refresh="FALSE", Split="FALSE", RuleHandle="TRUE", AMonoAll="TRUE")
cfgs = {
    # Scripted controls (SFIShadowTrace, SFIRaceTrace): NoFork and Reached (the script completes).
    "SFI_Trace_Shadow_R2": ("SFIShadowTrace", "R13 as built: R2's evidence rule only", dict(RuleId="FALSE"), "SpecT", "TypeOK NoFork Reached"),
    "SFI_Trace_Shadow_RuleId": ("SFIShadowTrace", "R13 fix: the script is refused at the copy's retire", {}, "SpecT", "TypeOK NoFork Reached"),
    "SFI_Trace_Refresh_RuleId": ("SFIRefreshTrace", "R13 fix without A-MONO for the copy: the record is kept", dict(AMonoAll="FALSE"), "SpecT", "TypeOK NoFork Reached"),
    "SFI_Trace_Refresh": ("SFIRefreshTrace", "rejected variant without A-MONO for the copy: re-recorded on every write", dict(Refresh="TRUE", AMonoAll="FALSE"), "SpecT", "TypeOK NoFork Reached"),
    "SFI_Trace_Race_R2": ("SFIRaceTrace", "R18 as built: tombstone written by path after the check", dict(Split="TRUE", RuleHandle="FALSE", RuleId="FALSE"), "SpecT", "TypeOK NoFork Reached"),
    "SFI_Trace_Race_RuleId": ("SFIRaceTrace", "R13 fix alone does not close R18", dict(Split="TRUE", RuleHandle="FALSE"), "SpecT", "TypeOK NoFork Reached"),
    "SFI_Trace_Race_Handle": ("SFIRaceTrace", "R18 fix: the open aborts before the new replica set", dict(Split="TRUE"), "SpecT", "TypeOK NoFork Reached"),
    # Exhaustive runs (StoreForkIdentity).
    "SFI_RuleId": ("StoreForkIdentity", "R13 fix, stale copies beneath mounts", {}, "Spec", "TypeOK NoFork"),
    "SFI_RuleId_Handle": ("StoreForkIdentity", "R13 and R18 fixes, check and writes split", dict(Split="TRUE"), "Spec", "TypeOK NoFork"),
    # The same, small enough to finish. The counterexample to the model as first merged needs 7 operations.
    "SFI_RuleId_Ops7": ("StoreForkIdentity", "R13 fix, 7 operations", dict(MaxOps="7"), "Spec", "TypeOK NoFork"),
    "SFI_RuleId_Handle_Ops7": ("StoreForkIdentity", "R13 and R18 fixes, 7 operations", dict(Split="TRUE", MaxOps="7"), "Spec", "TypeOK NoFork"),
    "SFI_Can_Moved": ("StoreForkIdentity", "canary: with both fixes a move still completes", dict(Split="TRUE"), "Spec", "Can_Moved"),
}
for name, (mod, desc, over, spec, inv) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* StoreForkIdentity config: {name} ({desc}); module {mod}", "CONSTANTS"] + [f"    {k} = {v}" for k, v in c.items()]
    out += [f"SPECIFICATION {spec}", f"INVARIANTS {inv}"]
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
