#!/usr/bin/env python3
"""Build results/results.json and matrix.md from the recorded runs: python3 model/summary.py (standard library only)."""
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
R = ROOT / "results"


def load(n):
    return json.loads((R / n).read_text())


model, clients, controls, agents = (load(f"{n}.json") for n in ("model", "clients", "controls", "agents"))
# id: (verdict, what is simulated or open). pass = the model behaves as the text says; unspecified = the text does not say, and the
# observation follows our choice; gap = the text permits an attack; blocked = nothing here can test it.
VERDICT = {
    "CR-01": ("pass", ""), "CR-02": ("pass", ""), "CR-03": ("pass", ""), "CR-04": ("pass", ""), "CR-05": ("pass", ""), "CR-06": ("pass", ""),
    "CR-07": ("pass", ""), "CR-08": ("pass", "which of two equal commitments is used is unspecified: the older, here"), "CR-09": ("pass", ""),
    "CR-10": ("pass", "expiry and burn only; blocked: the 2-second deadline and the attesters' rule"),
    "CR-11": ("pass", "the ledger is keyed by block number, so a missed slot is simulated by a later timestamp"),
    "CR-12": ("pass", "unspecified: how one reveal names several commitments; blocked: the shuffle"),
    "CR-13": ("unspecified", "over the reservation is invalid, here"), "CR-14": ("pass", ""), "CR-15": ("pass", ""), "CR-16": ("pass", ""),
    "EN-01": ("unspecified", "the text does not say what sender, nonce and fees mean in a reveal"),
    "EN-02": ("gap", "an observer uses up the commitment"), "EN-03": ("pass", "an account can close the gap itself"),
    "EN-04": ("pass", ""), "EN-05": ("gap", "the text says there is no risk once N-1 is confirmed, and does not define confirmed"),
    "EN-06": ("pass", "hidden only while the new key is unknown"), "EN-07": ("pass", "a proposal, not EIP-8209"), "GAS": ("pass", ""),
}
RUN = "python research/eip-8209-revised/model/run.py --results DIR --only "


def observed(t):
    """Each transaction's outcome, by chain."""
    out = []
    for c in t["chains"]:
        steps = [dict(what=s["what"], outcome=s["got"], **{k: s[k] for k in ("layer", "gas", "error") if k in s}) for s in c["steps"] if "got" in s]
        out.append(dict(case=c["label"] or t["title"], preconditions="account with leanSPHINCS keys; two funded payers", steps=steps))
    return out


tests = []
for t in model["tests"]:
    assert t["passed"], t["id"]
    v, note = VERDICT[t["id"]]
    tests.append(dict(id=t["id"], scenario=t["title"], specification=t["reference"], expected=t["expected"], observed=observed(t), verdict=v,
                      note=note, environment="reference model on EELS 468aed2e", command=RUN + t["id"]))
gas = {s["what"]: s for c in model["tests"][-1]["chains"] for s in c["steps"]}
en02 = next(t for t in model["tests"] if t["id"] == "EN-02")["chains"][0]["steps"][0]
money = next(t for t in model["tests"] if t["id"] == "CR-14")["chains"]
ceiling = next(t for t in model["tests"] if t["id"] == "CR-13")["chains"][0]["steps"][0]["rotation_ceiling"]
g = {k: gas[k]["gas"] for k in ("commit", "reveal", "public rotation")}
assert g == {"commit": 26_128, "reveal": 357_344, "public rotation": 367_504}
out = dict(
    retrieved="2026-12-23T02:30Z",
    specifications={
        "ethereum/EIPs HEAD": "255a0b123e449404e1fa8c732cd14a5afda3ca2b",
        "EIP-8209": dict(commit="643ad71e33f3da8282ef38d7a658d395fdd79086", sha256="3e0c77e27f9b5213616e89bea322ff36661a38d2f6c822dc25e5c36562b284ef"),
        "EIP-8209 before": dict(commit="cae82202be652e492ef28d2d03202a270a376dad", sha256="531f14afa80594cda7a2856a8d0762ba63c168e86182b62a5130925bd8167533"),
        "EIP-8141": dict(commit="3c628d5200", sha256="642292d8eacf2e2233b17e16a449a7be9919aef8aef87315771f690a5be8d7c6"),
    },
    clients={"model": model["eels"] + " + " + model["patch"], "native EELS": clients["fixtures"], **clients["images"]},
    tests=tests,
    agent_tests=[dict(id=t["label"][:5], scenario=t["label"][6:], passed=t["ok"]) for t in agents["tests"]],
    native=dict(kind=clients["kind"], agree=sum(r["ok"] for r in clients["replays"]), of=len(clients["replays"]), evidence="results/clients.json"),
    controls=controls,
    gas=dict(
        measured_in_the_model=dict(**g, reveal_frames=gas["reveal"]["frame_gas"], least_limit_warm=en02["sender_is_account"], least_limit_cold=en02["sender_is_other"]),
        measured_on_three_clients={"public rotation from ENTRY_POINT": 367_504},
        calculated=dict(hidden_rotation=g["commit"] + g["reveal"], most_a_reveal_can_be_charged=ceiling, reservation=1_000_000,
                        reveal_at_eip_intrinsic_9000=g["reveal"] - 3_000, commit_at_eip_intrinsic_9000=g["commit"] - 3_000),
        bytes=dict(commit=gas["commit"]["bytes"], reveal=gas["reveal"]["bytes"], leansphincs_proof=6_772),
        wei=[dict(case=c["label"], **{k: v for s in c["steps"] for k, v in s.items() if k.endswith("_wei")}) for c in money]),
    limitations=["No client implements EIP-8209: every COMMIT and REVEAL result is from our own model.",
                 "The merged rule is our own proposal, so the model and the text share an author.",
                 "Fork choice, shuffle, mempool, the two-second deadline and storage of commitments are not modelled.",
                 "EELS charges 12,000 intrinsic gas for a frame transaction, EIP-8141's text 9,000."])
(R / "results.json").write_text(json.dumps(out, indent=1) + "\n")

rows = ["# Conformance matrix", "", "Generated by `model/summary.py` from `results/model.json`. **Reference model, not a client.** Command for a row:",
        "`run.py --results DIR --only ID` (environment: [experiment.md](experiment.md)). \"Layer\" is who refused: the protocol, the account's code, or",
        "execution (out of gas). Gas is that of the transaction, in the order of the outcomes.", "",
        "| ID | Scenario | Expected | Observed | Verdict | Note |", "|---|---|---|---|---|---|"]
for t in tests:
    if t["id"] == "GAS":
        continue
    cells = []
    for c in t["observed"]:
        steps = [f"{s['what']}: **{s['outcome']}**" + (f" ({s['layer']})" if "layer" in s else "") + (f", {s['gas']:,}" if "gas" in s else "") for s in c["steps"]]
        if steps:
            cells.append((f"_{c['case']}_: " if len(t["observed"]) > 1 else "") + "; ".join(steps))
    rows.append(f"| {t['id']} | {t['scenario']} | {t['expected']} | {'<br>'.join(cells) or 'checks only, all hold'} | {t['verdict']} | {t['note']} |")
rows += ["", "Specification reference of each row:", ""] + [f"- {t['id']}: {t['specification']}" for t in tests if t["id"] != "GAS"]
(ROOT / "matrix.md").write_text("\n".join(rows) + "\n")
print(len(tests), "tests;", {v: sum(t["verdict"] == v for t in tests) for v in ("pass", "unspecified", "gap")})
