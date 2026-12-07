# Configurations of RotationBindFrom.tla (tla/README.md §22).
base = dict(K='2', MaxNonce='3', Planned='0', MaxSigs='3', MaxDrops='1', Bind='"late"', RecMsg='"nonceFree"',
            BugRebindAfterUse='FALSE', CorrectAfterUse='FALSE', BindFrom='"log"')
L = dict(K='4', MaxNonce='5', MaxSigs='5', MaxDrops='3')
cfgs = {
 "RBF_Log": ("positive: n0 from the Rotated log, nonce-free recovery (as built)", {}, "TypeOK OneTimeUse OneRecoveryLeaf"),
 "RBF_Log_L": ("positive: as RBF_Log, K = 4 as on chain", L, "TypeOK OneTimeUse OneRecoveryLeaf"),
 "RBF_Log_Canonical": ("positive: n0 from the Rotated log, per-nonce recovery message", dict(RecMsg='"canonical"'), "TypeOK OneTimeUse"),
 "RBF_Operator": ("negative control: today, the operator's first --n0 binds (R3)", dict(BindFrom='"operator"'), "TypeOK OneTimeUse OneRecoveryLeaf"),
 "RBF_Operator_NoAttacker": ("negative control: today, R3 needs no attacker", dict(BindFrom='"operator"', MaxNonce='0'), "TypeOK OneTimeUse OneRecoveryLeaf"),
 "RBF_RotationTx": ("negative control: n0 = the signed rotation's nonce + 1, nonce-free recovery", dict(BindFrom='"rotationTx"'), "TypeOK OneTimeUse OneRecoveryLeaf"),
 "RBF_RotationTx_Canonical": ("control: n0 = the signed rotation's nonce + 1, per-nonce recovery message", dict(BindFrom='"rotationTx"', RecMsg='"canonical"'), "TypeOK OneTimeUse"),
}
for name, (desc, over, inv) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* RotationBindFrom config: {name} ({desc})", "CONSTANTS"]
    out += [f"    {k} = {v}" for k, v in c.items()]
    out += ["SPECIFICATION LiveSpecF", f"INVARIANTS {inv}", "PROPERTIES Usable"]
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
