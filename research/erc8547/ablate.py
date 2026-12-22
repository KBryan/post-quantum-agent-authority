#!/usr/bin/env python3
"""Withhold one input at a time and count verdict changes over the corpus. Writes evidence/ablation.json.
An input whose absence changes nothing is not needed as a profile field; it was derived from something else."""
import copy, json
from run_verifier import HERE, load, run

PREDS = ["executed", "identity", "signing", "trust", "consent", "mandate", "attested", "authorised"]


def no_intent(d): d["claim"]["intentHash"] = None
def no_conditions(d): d["claim"]["conditions"] = []
def no_bindings(d): d["claim"]["bindings"] = []
def no_coordinator(d): d["evidence"]["contracts"]["coordinator"] = "0x" + "0" * 40
def no_order(d): d["evidence"]["blockPrecision"] = [d["evidence"]["contracts"][n] for n in ("trust", "ens", "registrar", "resolver")]
def no_trust_history(d): d["evidence"]["coverage"]["trust"] = 10**9
def no_proposal(d):
    for b in d["evidence"]["blocks"]:
        for t in b["transactions"]:
            t["input"] = "0x"
def no_anchor(d): d["claim"]["attestation"].pop("anchor", None)


CASES = {
    "intentHash in the entry": no_intent, "conditions document (mandate and trust policy)": no_conditions,
    "ERC-8373 statements": no_bindings, "a coordinator the verifier recognises": no_coordinator,
    "transaction and log order (block number only)": no_order, "trust registry history": no_trust_history,
    "intent and payload preimages (proposal calldata)": no_proposal, "anchor proof of the signed log": no_anchor,
}
ids = [x["id"] for x in json.loads((HERE / "vectors/expected.json").read_text()) if x["expected"]]
docs = {i: load(i) for i in ids}
base = {i: run(d)[0] for i, d in docs.items()}
out = []
for name, fn in CASES.items():
    changed = {p: [] for p in PREDS}
    for i in ids:
        d = copy.deepcopy(docs[i])
        fn(d)
        got = run(d)[0]
        for p in PREDS:
            if got[p] != base[i][p]:
                changed[p].append(f"{i}:{base[i][p][0].upper()}>{got[p][0].upper()}")
    out.append({"withheld": name, "changed": changed})
    print(f"{name:52}", {p: len(v) for p, v in changed.items() if v})
(HERE / "evidence/ablation.json").write_text(json.dumps(out, indent=1) + "\n")
flips = [x for r in out for v in r["changed"].values() for x in v if x[-3:] in ("T>F", "F>T")]
print("withholding evidence turned a decided value into its opposite:", flips)
