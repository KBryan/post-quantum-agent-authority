# Configurations of RecoveryDrec.tla (tla/README.md §18, docs/phase8-g5-option3-design.md §6).
base = dict(OpNonces='3', RecLeaves='1', MaxBids='2', MaxSigs='1', MaxN='5', Msg='"nonceFree"', EpochBound='TRUE')
SAFE = "TypeOK RecoveryUsable OneRecoveryLeaf NoStaleRotation"
cfgs = {
 "RD_NonceFree": ("positive: Drec, one recovery leaf against 3 attacker nonces, 2 bids per nonce", {}, "LiveSpec", SAFE, "Progress"),
 "RD_NonceFree_L": ("positive: Drec, one leaf against 6 attacker nonces, 3 bids per nonce", dict(OpNonces='6', MaxBids='3', MaxN='8'), "LiveSpec", SAFE, "Progress"),
 "RD_NonceFree_TwoSigs": ("positive: Drec, the owner signs two different rotations; one lands, the other is dead", dict(MaxSigs='2', RecLeaves='2', MaxN='6'), "LiveSpec", SAFE, "Progress"),
 "RD_Can_LateRotation": ("canary: the one-leaf rotation lands after the attacker's last nonce", {}, "Spec", "Can_LateOneLeafRotation", None),
 "RD_Bug_NoEpoch": ("negative control: Drec without the retired tree; the second rotation lands later", dict(MaxSigs='2', RecLeaves='2', MaxN='6', EpochBound='FALSE'), "Spec", "NoStaleRotation", None),
 "RD_Canonical": ("negative control: today's message, one recovery leaf (G5)", dict(Msg='"canonical"'), "LiveSpec", "TypeOK RecoveryUsable", "Progress"),
 "RD_Canonical_Rebid": ("negative control: today's message, leaves > attacker nonces, but 2 bids per nonce (RR_Rebid)", dict(Msg='"canonical"', RecLeaves='4'), "LiveSpec", "TypeOK RecoveryUsable", "Progress"),
}
for name, (desc, over, spec, inv, prop) in cfgs.items():
    c = dict(base); c.update(over)
    out = [f"\\* RecoveryDrec config: {name} ({desc})", "CONSTANTS"]
    out += [f"    {k} = {v}" for k, v in c.items()]
    out += [f"SPECIFICATION {spec}", f"INVARIANTS {inv}"]
    if prop: out.append(f"PROPERTIES {prop}")
    open(f"{name}.cfg", "w").write("\n".join(out) + "\n")
print(" ".join(cfgs))
