#!/usr/bin/env python3
"""Write the FS_*.cfg TLC configurations for FrameSigner.tla (run from tla/)."""

BASE = dict(Domains='{"A"}', K=2, NPT=2, MaxTrees=2, MaxNonce=3, Frames='{"f1", "f2"}', Fees='{1, 2}',
            MaxReorgs=1, MaxDepth=2, MaxCrashes=1, MaxRestores=1, Strategy='"A"', DigestCommitsFrames='TRUE',
            CapCheck='TRUE', RangeCheck='TRUE', RotKeepsOld='FALSE', RotateWhenExhausted='FALSE',
            RotationOn='TRUE', SignerMode='"CORRECT"', SharedStore='TRUE', CompromiseRetired='TRUE',
            LeakNeedsFinality='TRUE', ProofLimits='{1}', SenderLimits='{1}', DigestCommitsProofLimit='TRUE',
            DigestCommitsSenderLimit='TRUE')
SAFE = ["TypeOK", "NoDoubleSign", "Authentic"]
TWO = {"Domains": '{"A", "B"}', "MaxNonce": 2, "MaxReorgs": 0, "CompromiseRetired": "FALSE"}
PL = {"Strategy": '"B"', "Frames": '{"f1"}', "ProofLimits": "{1, 2}", "SenderLimits": "{1, 2}"}
SMALL = {"MaxNonce": 2, "MaxReorgs": 0}
LIVE = {"MaxReorgs": 0, "MaxCrashes": 0, "CompromiseRetired": "FALSE", "Frames": '{"f1"}', "NPT": 1,
        "RotateWhenExhausted": "TRUE"}

CONFIGS = {
    # expected to hold
    "FS_Safe_A": ({}, SAFE, ["ConsumedMonotone"], "Spec"),
    "FS_Safe_B": ({"Strategy": '"B"'}, SAFE, ["ConsumedMonotone"], "Spec"),
    "FS_TwoChains_SharedStore": (TWO, SAFE, [], "Spec"),
    "FS_ReuseOld_Range_NoReorg": ({"SignerMode": '"REUSE_OLD"', "MaxReorgs": 0}, ["Authentic"], [], "Spec"),
    # expected to fail
    "FS_Bug_ReleaseFirst": ({"SignerMode": '"RELEASE_FIRST"'}, SAFE, [], "Spec"),
    "FS_Bug_ChainDerived": ({"SignerMode": '"CHAIN_DERIVED"'}, SAFE, [], "Spec"),
    "FS_Bug_UnconsumeOnReorg": ({"SignerMode": '"UNCONSUME_ON_REORG"'}, ["NoDoubleSign"], [], "Spec"),
    "FS_Bug_UnconsumeOnReorg_Mono": ({"SignerMode": '"UNCONSUME_ON_REORG"'}, [], ["ConsumedMonotone"], "Spec"),
    "FS_Bug_Restore": ({"SignerMode": '"RESTORE"'}, ["Authentic"], [], "Spec"),
    "FS_Bug_ReuseOld_NoRange": ({"SignerMode": '"REUSE_OLD"', "RangeCheck": "FALSE", "MaxReorgs": 0},
                                ["Authentic"], [], "Spec"),
    "FS_ReuseOld_Range_Reorg": ({"SignerMode": '"REUSE_OLD"'}, ["Authentic"], [], "Spec"),
    "FS_Bug_B_NoFrames": ({"Strategy": '"B"', "DigestCommitsFrames": "FALSE"}, ["Authentic"], [], "Spec"),
    "FS_Bug_B_NoCap": ({"Strategy": '"B"', "CapCheck": "FALSE"}, ["Authentic"], [], "Spec"),
    "FS_Bug_RotKeepsOld": ({"RotKeepsOld": "TRUE"}, ["Authentic"], [], "Spec"),
    "FS_Bug_LeakBeforeFinal": ({"LeakNeedsFinality": "FALSE"}, ["Authentic"], [], "Spec"),
    "FS_Bug_TwoChains_SeparateStores": ({**TWO, "SharedStore": "FALSE"}, ["NoDoubleSign", "Authentic"], [], "Spec"),
    # proof frames (specs/proof-frame-strategy-b.md §9): two proof limits and two SENDER limits;
    # Frames is one value so that sl stands in for the execution choice and the state space stays
    # near FS_Safe_B's.
    "FS_Safe_B_PL": ({**PL, "DigestCommitsProofLimit": "FALSE"}, SAFE, ["ConsumedMonotone"], "Spec"),
    "FS_Safe_A_PL": ({**PL, "Strategy": '"A"'}, SAFE, ["ConsumedMonotone"], "Spec"),
    # Companions that complete: MaxNonce = 2 and no reorgs (the full-size runs above exceed the
    # time budget; reorgs with a proof limit out of D are covered only by them).
    "FS_Safe_B_PL_Small": ({**PL, **SMALL, "DigestCommitsProofLimit": "FALSE"}, SAFE, ["ConsumedMonotone"], "Spec"),
    "FS_Safe_A_PL_Small": ({**PL, **SMALL, "Strategy": '"A"'}, SAFE, ["ConsumedMonotone"], "Spec"),
    "FS_Bug_B_SenderLimitOut": ({**PL, "DigestCommitsProofLimit": "FALSE", "DigestCommitsSenderLimit": "FALSE"},
                                ["Authentic"], [], "Spec"),
    "FS_Bug_B_NoCap_PL": ({**PL, "DigestCommitsProofLimit": "FALSE", "CapCheck": "FALSE"}, ["Authentic"], [], "Spec"),
    "FS_Can_B_PL_HighNeed": ({**PL, "DigestCommitsProofLimit": "FALSE"}, ["NoHighNeedIncluded"], [], "Spec"),
    # liveness
    "FS_Live_Rot": ({**LIVE, "MaxNonce": 3}, [], [], "LiveSpec"),
    "FS_Live_NoRot": ({**LIVE, "MaxNonce": 3, "RotationOn": "FALSE"}, [], [], "LiveSpec"),
    "FS_Live_K1_FeeFairness": ({**LIVE, "MaxNonce": 3, "K": 1}, [], [], "LiveSpec"),
    "FS_Live_NoFeeFairness": ({**LIVE, "MaxNonce": 3, "K": 1}, [], [], "LiveSpecNoFeeFairness"),
    "FS_Live_K2_NoFeeFairness": ({**LIVE, "MaxNonce": 3}, [], [], "LiveSpecNoFeeFairness"),
}

# FSA_*: the same model checked through FrameSignerAP.tla (definitions only, same state space)
# for AP3-AP7 (docs/authority-properties.md).  Run as: ./run.sh FrameSignerAP FSA_...
AP = ["TypeOK", "NoDoubleSign", "AP3Verifier", "AP4Leaf", "AP5F1", "AP7"]
CONFIGS.update({
    # expected to hold
    "FSA_Safe_A": ({}, AP, ["ConsumedMonotone"], "Spec"),
    "FSA_Safe_B": ({"Strategy": '"B"'}, AP, ["ConsumedMonotone"], "Spec"),
    "FSA_TwoChains_SharedStore": (TWO, AP, [], "Spec"),
    "FSA_LeakBeforeFinal_AP5": ({"LeakNeedsFinality": "FALSE"}, ["AP5F1"], [], "Spec"),
    "FSA_Live_Rot3": ({**LIVE, "MaxNonce": 4, "MaxTrees": 3}, [], [], "LiveSpec"),
    # expected to fail
    "FSA_Bug_ReuseOld_NoRange": ({"SignerMode": '"REUSE_OLD"', "RangeCheck": "FALSE", "MaxReorgs": 0},
                                 ["AP3Verifier"], [], "Spec"),
    "FSA_Bug_TwoChains_SeparateStores": ({**TWO, "SharedStore": "FALSE"}, ["AP4Leaf"], [], "Spec"),
    "FSA_Bug_RotKeepsOld": ({"RotKeepsOld": "TRUE"}, ["AP5F1"], [], "Spec"),
    # MaxTrees bounds how many trees exist; the model has no budget of recovery-key leaves.
    "FSA_Live_NoMoreTrees": ({**LIVE, "MaxNonce": 4}, [], [], "LiveSpec"),
})

# FSF_*: FrameSignerFin.tla, AP5 with a history of final rotations, and AP4Key.
# Run as: ./run.sh FrameSignerFin FSF_...
CONFIGS.update({
    "FSF_Safe_A": ({}, ["AP5"], [], "SpecFin"),                              # hold
    "FSF_Bug_ReorgPastFinal": ({"MaxReorgs": 2}, ["AP5"], [], "SpecFin"),    # violate: finality violated
    "FSF_SharedStore_AP4Key": (TWO, ["AP4Key"], [], "SpecFin"),              # violate: one key, two domains
})

for name, (over, inv, props, spec) in CONFIGS.items():
    c = {**BASE, **over}
    lines = ["\\* generated by gen_frame.py", f"SPECIFICATION {spec}", "CONSTANTS"]
    lines += [f"    {k} = {v}" for k, v in c.items()]
    if inv:
        lines += ["INVARIANTS"] + [f"    {i}" for i in inv]
    if spec.startswith("Live"):
        props = props + ["Progress"]
    if props:
        lines += ["PROPERTIES"] + [f"    {p}" for p in props]
    with open(f"{name}.cfg", "w") as f:
        f.write("\n".join(lines) + "\n")
