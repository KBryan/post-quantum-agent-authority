#!/usr/bin/env python3
"""Write the ProofReplacement.tla configurations (Phase 9). Expected verdicts are fixed here,
before any run; summarize_pr.py compares them with TLC's output.

    python3 tla/gen_proof_replacement.py        # writes tla/PR_*.cfg and tla/PR_expected.json
"""
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent

BASE = dict(Agents="{a1, a2}", NumNonces=2, K=2, Contents="{c1, c2}", MaxFee=1, Profile='"M"', Signer='"Safe"',
            Strategy='"A"', AllowReplace="TRUE", MaxReorgs=0, RestoreMode='"none"', ReleaseFirst="FALSE",
            RetryFreshLeaf="FALSE", MaxRequests=4)

# name: (overrides, invariants, expected) ; expected = "holds" or "VIOLATED: <invariant>"
CONFIGS = {
    # The signer of the repository: keyed by message, durable before release, A-MONO restore.
    # Everything the adversary can do is on: replacement, fee replacement, one reorg, backups.
    "PR_Safe_A_M":  (dict(MaxFee=2, MaxReorgs=1, RestoreMode='"monotone"'), "TypeOK OneTimeUse AuthBinding", "holds"),
    "PR_Safe_A_74": (dict(MaxFee=2, MaxReorgs=1, RestoreMode='"monotone"', Profile='"74"'), "TypeOK OneTimeUse AuthBinding", "holds"),
    "PR_Safe_B_M":  (dict(MaxFee=2, MaxReorgs=1, RestoreMode='"monotone"', Strategy='"B"'), "TypeOK OneTimeUse AuthBinding", "holds"),
    "PR_Safe_B_74": (dict(MaxFee=2, MaxReorgs=1, RestoreMode='"monotone"', Strategy='"B"', Profile='"74"'), "TypeOK OneTimeUse AuthBinding", "holds"),
    # Added after the first run, expectations written before these ran: a Safe signer that re-signs
    # a known message on a fresh leaf, so a second proof exists and replacement is exercised.
    "PR_Safe_A_74_FreshRetry": (dict(MaxFee=2, MaxReorgs=1, RestoreMode='"monotone"', Profile='"74"', RetryFreshLeaf="TRUE"),
                                "TypeOK OneTimeUse AuthBinding", "holds"),
    "PR_Safe_A_M_FreshRetry":  (dict(MaxFee=2, MaxReorgs=1, RestoreMode='"monotone"', RetryFreshLeaf="TRUE"),
                                "TypeOK OneTimeUse AuthBinding", "holds"),
    "PR_Canary_SwapIncluded_FreshRetry": (dict(Contents="{c1}", RetryFreshLeaf="TRUE"), "NoSwapIncluded", "VIOLATED: NoSwapIncluded"),
    # Larger bounds for the Safe signer (3 nonces, 6 requests, 2 reorgs).
    "PR_Safe_A_74_Large": (dict(NumNonces=3, MaxFee=2, MaxReorgs=2, RestoreMode='"monotone"', Profile='"74"',
                                RetryFreshLeaf="TRUE", MaxRequests=6), "TypeOK OneTimeUse AuthBinding", "holds"),
    "PR_Safe_B_M_Large":  (dict(NumNonces=3, MaxFee=2, MaxReorgs=2, RestoreMode='"monotone"', Strategy='"B"',
                                RetryFreshLeaf="TRUE", MaxRequests=6), "TypeOK OneTimeUse AuthBinding", "holds"),
    # Negative controls for the Safe signer: each removes one of its controls.
    "PR_Bug_ReleaseFirst": (dict(ReleaseFirst="TRUE"), "OneTimeUse", "VIOLATED: OneTimeUse"),
    "PR_Bug_NaiveRestore": (dict(RestoreMode='"naive"'), "OneTimeUse", "VIOLATED: OneTimeUse"),
    # The weakened signer: decisions from RPC lookups. No replacement, fee bump or reorg needed.
    "PR_Rpc_A_M":   (dict(Signer='"Rpc"', AllowReplace="FALSE"), "OneTimeUse", "VIOLATED: OneTimeUse"),
    "PR_Rpc_A_74":  (dict(Signer='"Rpc"', AllowReplace="FALSE", Profile='"74"'), "OneTimeUse", "VIOLATED: OneTimeUse"),
    "PR_Rpc_B_74":  (dict(Signer='"Rpc"', AllowReplace="FALSE", Profile='"74"', Strategy='"B"'), "OneTimeUse", "VIOLATED: OneTimeUse"),
    # What each identifier lets a signer infer, with replacement and one content (no competition).
    "PR_Infer_Payload_M":  (dict(Signer='"Rpc"', Contents="{c1}"), "PayloadInference", "VIOLATED: PayloadInference"),
    "PR_Infer_Payload_74": (dict(Signer='"Rpc"', Contents="{c1}", Profile='"74"'), "PayloadInference", "holds"),
    "PR_Infer_Proof_M":    (dict(Signer='"Rpc"', Contents="{c1}"), "ProofInference", "holds"),
    "PR_Infer_Proof_74":   (dict(Signer='"Rpc"', Contents="{c1}", Profile='"74"'), "ProofInference", "VIOLATED: ProofInference"),
    # Controls: the same inference without replacement.
    "PR_Infer_Payload_M_NoReplace": (dict(Signer='"Rpc"', Contents="{c1}", AllowReplace="FALSE"), "PayloadInference", "holds"),
    "PR_Infer_Proof_74_NoReplace":  (dict(Signer='"Rpc"', Contents="{c1}", Profile='"74"', AllowReplace="FALSE"), "ProofInference", "holds"),
    # Canaries (reachability): a replaced transaction is included; a window is exhausted.
    "PR_Canary_SwapIncluded": (dict(), "NoSwapIncluded", "VIOLATED: NoSwapIncluded"),
    # Added after the first run (the Safe canary held: its signer never makes a second proof of a
    # message, so Replace is never enabled). Expectation written before this config ran.
    "PR_Canary_SwapIncluded_Rpc": (dict(Signer='"Rpc"', Contents="{c1}"), "NoSwapIncluded", "VIOLATED: NoSwapIncluded"),
    "PR_Canary_Exhaust_A": (dict(Contents="{c1}", MaxFee=3), "NoExhaustion", "VIOLATED: NoExhaustion"),
    "PR_Exhaust_B":        (dict(Contents="{c1}", MaxFee=3, Strategy='"B"'), "NoExhaustion", "holds"),
}


def main():
    expected = {}
    for name, (over, invs, exp) in CONFIGS.items():
        c = dict(BASE, **over)
        lines = ["\\* generated by gen_proof_replacement.py; expected: " + exp, "SPECIFICATION Spec", "CONSTANTS"]
        lines += [f"    {k} = {v}" for k, v in c.items()]
        lines += ["INVARIANTS"] + [f"    {i}" for i in invs.split()]
        (HERE / f"{name}.cfg").write_text("\n".join(lines) + "\n")
        expected[name] = dict(constants=c, invariants=invs.split(), expected=exp)
    (HERE / "PR_expected.json").write_text(json.dumps(expected, indent=1) + "\n")
    print(f"{len(CONFIGS)} configurations")


if __name__ == "__main__":
    main()
