# Configurations of RotationBind.tla (tla/README.md §17).
base = dict(K='2', MaxNonce='3', Planned='0', MaxSigs='3', MaxDrops='1', Bind='"late"', RecMsg='"nonceFree"',
            BugRebindAfterUse='FALSE', CorrectAfterUse='FALSE')
cfgs = {
 "RB_Late_NonceFree": ("positive: G4 design with G5 option 3", {}, "LiveSpec", "TypeOK OneTimeUse OneRecoveryLeaf", "Usable"),
 "RB_Late_NonceFree_L": ("positive: G4 design with G5 option 3, K = 4 as on chain", dict(K='4', MaxNonce='5', MaxSigs='5', MaxDrops='3'), "LiveSpec", "TypeOK OneTimeUse OneRecoveryLeaf", "Usable"),
 "RB_Late_Canonical_L": ("positive: G4 design with today's recovery message, K = 4", dict(K='4', MaxNonce='5', MaxSigs='5', MaxDrops='3', RecMsg='"canonical"'), "LiveSpec", "TypeOK OneTimeUse", "Usable"),
 "RB_Late_Canonical": ("positive: G4 design with today's recovery message", dict(RecMsg='"canonical"'), "LiveSpec", "TypeOK OneTimeUse", "Usable"),
 "RB_Canonical_RecLeaves": ("control: today's recovery message spends a leaf per lost race", dict(RecMsg='"canonical"'), "Spec", "OneRecoveryLeaf", None),
 "RB_Keygen": ("negative control: startNonce fixed at keygen (today, G4)", dict(Bind='"keygen"', RecMsg='"canonical"'), "LiveSpec", "TypeOK OneTimeUse", "Usable"),
 "RB_Keygen_Planned": ("control: startNonce fixed at keygen and no attacker: the planned nonce holds", dict(Bind='"keygen"', RecMsg='"canonical"', MaxNonce='0'), "LiveSpec", "TypeOK OneTimeUse", "Usable"),
 "RB_Keygen_CorrectAfterUse": ("negative control: correcting startNonce after the first signature (G4's Rust test)", dict(Bind='"keygen"', RecMsg='"canonical"', CorrectAfterUse='TRUE'), "LiveSpec", "TypeOK OneTimeUse", "Usable"),
 "RB_Bug_RebindAfterUse": ("negative control: binding again after use resets the next leaf", dict(BugRebindAfterUse='TRUE'), "Spec", "TypeOK OneTimeUse", None),
}
for name, (desc, over, spec, inv, prop) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* RotationBind config: {name} ({desc})", "CONSTANTS"]
    out += [f"    {k} = {v}" for k, v in c.items()]
    out += [f"SPECIFICATION {spec}", f"INVARIANTS {inv}"]
    if prop: out.append(f"PROPERTIES {prop}")
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
