"""The study's own fixtures, and cross-cutting properties of the predicates."""
import copy, json
import pytest
from run_verifier import HERE, load, run
from verifier.evidence import Evidence
from verifier.predicates import k_and

X = [x for x in json.loads((HERE / "vectors/expected.json").read_text()) if x["expected"]]


@pytest.mark.parametrize("x", X, ids=lambda x: x["id"])
def test_fixture(x):
    got, trace = run(load(x["id"]))
    for k, v in x["expected"].items():
        if v is not None and v != "ambiguous":
            assert got[k] == v, (k, trace)


def cut(doc, n):
    d = copy.deepcopy(doc)
    d["evidence"]["finalized"] = n
    return d


@pytest.mark.parametrize("x", [x for x in X if x["id"] != "E06"], ids=lambda x: x["id"])
def test_no_later_state_rewrites_a_decided_predicate(x):
    """Replay the same evidence to every later final head from the first at which the predicate is decided. A decided
    value may never change. Only the predicates evaluated at the execution's position are claimed to be stable."""
    doc = load(x["id"])
    blocks = [b["number"] for b in doc["evidence"]["blocks"]]
    start = next(b["number"] for b in doc["evidence"]["blocks"] if b["timestamp"] >= doc["claim"]["window"][0])
    seen = {}
    for n in range(start, blocks[-1] + 1):
        got, _ = run(cut(doc, n))
        for k in ("executed", "identity", "signing", "trust", "consent", "mandate", "authorised"):
            if got[k] in ("true", "false"):
                assert seen.setdefault(k, got[k]) == got[k], (k, n)
            else:
                assert k not in seen, (k, n, "decided, then unknown")
    assert seen or x["id"] == "E06"


@pytest.mark.parametrize("name,pred", [("trust", "trust"), ("ens", "trust"), ("registrar", "trust"), ("resolver", "trust"),
                                       ("identity", "identity"), ("identity", "signing"), ("coordinator", "consent")])
@pytest.mark.parametrize("fid", ["A01", "A04", "B07", "C02", "C06"])
def test_missing_history_is_unknown_never_false(fid, name, pred):
    doc = load(fid)
    doc["evidence"]["coverage"][name] = doc["evidence"]["deployed"][name] + 1
    got, _ = run(doc)
    assert got[pred] == "unknown"
    assert got["authorised"] in ("unknown", "false")


def test_missing_conditions_document_is_unknown():
    doc = load("A01")
    doc["claim"]["conditions"] = []
    got, _ = run(doc)
    assert (got["mandate"], got["trust"], got["consent"], got["authorised"]) == ("unknown", "unknown", "true", "unknown")
    doc = load("A01")                                             # a substituted document is not the committed one
    doc["claim"]["conditions"][0]["mandate"]["maxAmount"] = "999999"
    assert run(doc)[0]["mandate"] == "unknown"


def test_archive_reads_at_block_granularity_mislead():
    """Finding F2. C10a/C10b: what an archive node says for block N and N-1, against the order inside block N."""
    reads = {f: [r["admitted"] for r in load(f)["evidence"]["stateReads"]] for f in ("C10a", "C10b", "C06", "C09b")}
    assert reads["C10a"] == [True, False] and run(load("C10a"))[0]["trust"] == "true"
    assert reads["C10b"] == [True, False] and run(load("C10b"))[0]["trust"] == "false"
    # Re-registration: the registry view still admits, as ERC-8107 documents; continuity is the coordinator's check.
    assert reads["C06"] == reads["C09b"] == [True, True]
    assert run(load("C06"))[0]["trust"] == run(load("C09b"))[0]["trust"] == "false"


def test_kleene():
    t, f, u = "true", "false", "unknown"
    assert k_and([t, t]) == t and k_and([t, u]) == u and k_and([u, f]) == f and k_and([f, t]) == f


def test_same_evidence_same_verdict():
    a = load("A01")
    assert run(a) == run(copy.deepcopy(a))
    assert Evidence(a["evidence"]).logs[0]["pos"] <= Evidence(a["evidence"]).logs[-1]["pos"]
