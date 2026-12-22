"""The published ERC-8547 vectors (ERCs#2319 at eeee9afd) against the independent verifier. Names follow the 15 items
of the brief; docs: README.md, "Reproduction results"."""
import copy, json, pathlib
import pytest
from verifier import core
from verifier.core import hx, k256, unhex

UP = pathlib.Path(__file__).resolve().parents[1] / "vectors/upstream"
V = {n: json.loads((UP / f"{n}-vectors.json").read_text()) for n in ("test", "report", "receipt", "request", "key")}
T = V["test"]
REG, AGENT = "eip155:4663:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432", 21409


def msg(v, **kw):
    return core.build_message(v, REG, AGENT, "2026-12-04", 3, T["entriesRoot"], **kw)


def test_01_canonical_messages():
    assert msg(1) == T["message"]
    assert msg(2, wallets_hash=core.wallet_set_hash(T["v2"]["wallets"])) == T["v2"]["message"]
    v3 = T["v3"]
    wh = core.wallet_set_hash(v3.get("wallets", T["v2"]["wallets"]))
    assert msg(3, wallets_hash=wh, resolves=core.resolutions_hash(v3["resolutions"], "2026-12-04")) == v3["message"]


def test_01_agent_id_is_exact():
    assert f'"agentId":{2**256 - 1},' in core.build_message(1, REG, 2**256 - 1, "2026-12-04", 0, hx(core.EMPTY_ROOT))
    with pytest.raises(ValueError):
        core.build_message(1, REG, float(AGENT), "2026-12-04", 0, "0x")


@pytest.mark.parametrize("backend", [core.sig_dilithium, core.sig_openssl])
@pytest.mark.parametrize("v", ["v1", "v2", "v3"])
def test_02_mldsa_vectors(backend, v):
    d = T if v == "v1" else T[v]
    pk, m, s = unhex(T["publicKey"]), d["message"].encode(), unhex(d["signature"])
    assert backend("ML-DSA-65", pk, m, s)
    assert not backend("ML-DSA-65", pk, m + b" ", s)
    assert not backend("ML-DSA-65", pk, m, bytes([s[0] ^ 1]) + s[1:])
    assert not backend("ML-DSA-65", bytes([pk[0] ^ 1]) + pk[1:], m, s)
    assert not backend("ML-DSA-65", pk, m, s[:-1])


def test_02_deterministic_keygen_and_signature():
    from dilithium_py.ml_dsa import ML_DSA_65
    pk, sk = ML_DSA_65.key_derive(unhex(T["seed"]))
    assert hx(pk) == T["publicKey"] and hx(k256(pk)) == T["publicKeyHash"]
    assert hx(ML_DSA_65.sign(sk, T["message"].encode(), deterministic=True)) == T["signature"]


def test_03_merkle_root_and_proof():
    leaves = [unhex(x) for x in T["dayTree"]["leaves"]]
    assert hx(core.entries_root(T["entries"])) == T["entriesRoot"]
    assert hx(core.merkle_root(leaves)) == T["dayTree"]["root"]
    assert core.merkle_proof(leaves, 1) == T["dayTree"]["proofForIndex1"]
    for n in range(1, 12):                                        # every size and index, lone last nodes included
        ls = [k256(bytes([i])) for i in range(n)]
        for i in range(n):
            assert core.fold(ls[i], core.merkle_proof(ls, i)) == core.merkle_root(ls)


def test_04_05_leaf_formats():
    assert hx(core.leaf(T["message"].encode())) == T["messageLeaf"]
    v2 = next(v for k, v in T.items() if k.lower().startswith("attestationleaf"))
    v2 = v2 if isinstance(v2, str) else next(x for x in v2.values() if isinstance(x, str) and x.startswith("0x"))
    sig = unhex(T["signature"])
    assert hx(core.leaf_v2(T["message"], sig)) == v2
    assert core.leaf_v2(T["message"], sig[:-1] + bytes([sig[-1] ^ 1])) != core.leaf_v2(T["message"], sig)
    assert hx(k256(sig)) == T["signatureHash"]


def test_06_empty_day():
    assert hx(core.entries_root([])) == T["emptyRoot"] == hx(k256(b"\x02"))


@pytest.mark.parametrize("c", V["report"]["cases"], ids=lambda c: c["id"])
def test_07_09_reports_conforming(c):
    b = core.report_bytes(c["report"])
    assert b.decode() == c["bytes"] and hx(k256(b)) == c["responseHash"]


@pytest.mark.parametrize("c", V["report"]["negative"], ids=lambda c: c["id"])
def test_07_09_reports_non_conforming(c):
    if c["id"] == "N3":                                           # well formed, but wrong for the evidence of U1
        assert core.report_bytes(c["report"]) == V["report"]["cases"][0]["bytes"].encode()
        assert c["responseHash"] != V["report"]["cases"][1]["responseHash"]
    else:
        with pytest.raises(ValueError):
            core.report_bytes(c["report"])


@pytest.mark.parametrize("c", V["request"]["cases"], ids=lambda c: c["id"])
def test_08_request_hash(c):
    if c["id"] == "R2":
        with pytest.raises(ValueError):
            core.request_hash(c["payload"])
    else:
        assert core.request_hash(c["payload"]) == c["requestHash"]
        assert (c["requestHash"] == V["request"]["cases"][0]["requestHash"]) == (c["id"] == "R0")


def test_08_request_through_reference_registry():
    """A01 sent its request through the ERC-8004 reference registry: the stored hash is the payload's."""
    from run_verifier import load
    d = load("A01")
    t0 = core.topic("ValidationRequest(address,uint256,string,bytes32)")
    logs = [l for b in d["evidence"]["blocks"] for t in b["transactions"] for l in t["logs"] if l["topics"][0] == t0]
    assert [l["topics"][3] for l in logs] == [core.request_hash(d["request"])]


@pytest.mark.parametrize("c", V["key"]["cases"], ids=lambda c: c["day"])
def test_key_in_effect(c):
    assert core.key_for_day(V["key"]["file"]["postQuantum"], c["day"]) == c["key"]


def test_key_equal_until_refused():
    with pytest.raises(ValueError):
        core.key_for_day(V["key"]["nonConforming"]["postQuantum"], "2026-12-01")


R = V["receipt"]
TOKENS = {"0x" + "33" * 20}


@pytest.mark.parametrize("c", R["cases"], ids=lambda c: c["id"])
def test_step4_with_the_named_token_on_the_list(c):
    got = core.step4(c["entry"], R["day"], c["receipt"], set(R["wallets"]), TOKENS, R["agentRegistryChain"])
    assert got == (c["expect"]["result"], c["expect"]["reason"])


def test_step4_vector_file_names_no_token_list():
    """Finding F3. The text (since 6a03ef95) accepts P4 only if its contract is on the validator's published list. The
    vector file states no list, and without one the text gives 'fail' where the vector says 'pass'."""
    assert not {"tokens", "tokenList"} & set(R) and "list" not in R["notes"].replace("listed EntryPoint", "")
    differ = [c["id"] for c in R["cases"] if core.step4(
        c["entry"], R["day"], c["receipt"], set(R["wallets"]), set(), R["agentRegistryChain"])[0] != c["expect"]["result"]]
    assert differ == ["P4"]


def test_14_uncited_entries():
    kinds = {c["id"]: core.step4(c["entry"], R["day"], c["receipt"], set(R["wallets"]), TOKENS, 4663)[0] for c in R["cases"]}
    assert [i for i, k in kinds.items() if k == "uncited"] == ["O1", "O2"]


def test_10_epoch_records_chain():
    """No vector is published for epoch records; this checks our reading of the form, not interoperability."""
    a = core.epoch_record(REG, AGENT, 0, "0x" + "aa" * 20, ["0x" + "aa" * 20], None, bytes(32))
    b = core.epoch_record(REG, AGENT, 1, "0x" + "bb" * 20, ["0x" + "bb" * 20], (7, 2, 5), k256(a.encode()))
    assert '"from":null' in a and '"from":{"block":7,"tx":2,"log":5}' in b and hx(k256(a.encode())) in b


def test_registry_letter_case_changes_the_signed_bytes():
    """Finding F7. The draft does not say in which letter case the registry address is written."""
    low = REG.lower()
    assert core.build_message(1, low, AGENT, "2026-12-04", 3, T["entriesRoot"]) != T["message"]
    att = copy.deepcopy(V["request"]["cases"][0]["payload"]["attestation"])
    att["agentId"] = int(att["agentId"])
    assert core.integrity(att)[0] == "true"
    att["agentRegistry"] = low
    assert core.integrity(att)[0] == "false"
