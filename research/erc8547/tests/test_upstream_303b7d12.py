"""The receipt vectors of ERCs#2319 at 303b7d12 (2026-12-22), and the entry form that revision adds, against the verifier
written for eeee9afd, unchanged. The other four vector files are byte-identical at both revisions. findings.md, F3 and F4."""
import json, pathlib
import pytest
from run_verifier import load, run
from test_review import resign
from verifier import core

UP = pathlib.Path(__file__).resolve().parents[1] / "vectors"
R = json.loads((UP / "upstream-303b7d12/receipt-vectors.json").read_text())
OLD = json.loads((UP / "upstream/receipt-vectors.json").read_text())
TOKENS = {t.rsplit(":", 1)[1].lower() for t in R["tokens"]}


def step4(c, tokens=TOKENS):
    return core.step4(c["entry"], R["day"], c["receipt"], set(R["wallets"]), tokens, R["agentRegistryChain"])


@pytest.mark.parametrize("c", R["cases"], ids=lambda c: c["id"])
def test_step4_with_the_files_own_token_list(c):
    assert step4(c) == (c["expect"]["result"], c["expect"]["reason"])


def test_f3_is_repaired():
    """P4 passes and F11 fails because of the list alone: each flips when its token is taken off or put on."""
    by = {c["id"]: c for c in R["cases"]}
    assert set(by) - {c["id"] for c in OLD["cases"]} == {"F11", "O3"}
    assert step4(by["P4"], set())[0] == "fail"
    assert step4(by["F11"], {"0x" + "44" * 20})[0] == "pass"


def relayed(fid):
    """The fixture's log rewritten in the new form: the hash after the chain, the coordinator, then an empty last field."""
    d = load(fid)
    f = d["claim"]["attestation"]["entries"][0].split("|")
    resign(d, entries=["|".join([*f[:3], f[-1], d["evidence"]["contracts"]["coordinator"], ""])])
    return d


@pytest.mark.parametrize("fid", ["D02b", "D02c"])
def test_f4_relayed_execution_no_longer_fails_the_day(fid):
    before, after = run(load(fid))[0], run(relayed(fid))[0]
    assert (before["response"], after["response"]) == (0, 100)
    assert after["integrity"] == after["completeness"] == "true"
    assert before["authorised"] == after["authorised"] == "true"
    # The core makes no claim about the action any more, so its two action-time results go from true to unknown.
    for k in ("historicalAttribution", "actionTimeAuthority"):
        assert (before[k], after[k]) == ("true", "unknown")


def test_f4_the_right_form_depends_on_the_validators_list():
    """D02 and D02b are the same execution under two token lists. Neither form of the entry suits both."""
    get = lambda d: tuple(run(d)[0][k] for k in ("response", "completeness"))
    assert get(load("D02")) == (100, "true")                     # hash cited, token listed
    assert get(load("D02b")) == (0, "true")                      # hash cited, token not listed
    assert get(relayed("D02b")) == (100, "true")                 # hash in an earlier field, token not listed
    assert get(relayed("D02")) == (100, "false")                 # hash in an earlier field, token listed
