// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.30;

import {Test, Vm} from "forge-std/Test.sol";
import {AgentCoordination} from "external/erc8001/contracts/AgentCoordination.sol";
import {IAgentCoordination as I, Status} from "external/erc8001/contracts/IAgentCoordination.sol";
import {AgentCoordination as Proposed2258} from "../erc8001-2258/AgentCoordination.sol";
import {TrustRegistry} from "external/erc8107/contracts/TrustRegistry.sol";
import {ITrustRegistry, TrustAttestation, TrustLevel} from "external/erc8107/contracts/ITrustRegistry.sol";
import {EnsRegistryStandIn, EnsResolverStandIn} from "utils/EnsStandIn.sol";
import {EpochWallet, PolicyCoordinator, Authority} from "../src/Fixtures.sol";

/// The functional matrix of ../../interoperability.md. Every row that is checked is also written to ../results/forge.jsonl.
contract TemporalTest is Test {
    enum Event { None, Rotate, Revoke, RevokeRestore, Recover }
    enum Verdict { Unknown, Invalid, Valid }

    string constant OUT = "../results/forge.jsonl";
    uint256 constant GATE_KEY = 0x9a7e;
    uint64 constant EXPIRY = 1_000_000 + 1000;
    address guardian = makeAddr("guardian");
    address stranger = makeAddr("stranger");

    // Participants in canonical order; key[a] signs for a now.
    address[] ps;
    mapping(address => uint256) key;
    uint256 fresh = 0xbeef00;

    EnsRegistryStandIn ens;
    EnsResolverStandIn resolver;
    TrustRegistry registry;
    bytes32 gate;
    mapping(address => bytes32) node;
    uint64 trustNonce;

    function setUp() public {
        vm.warp(1_000_000);
    }

    // ---- participants and signatures ----------------------------------------------------------------------------

    function _signer() internal returns (address a) {
        a = vm.addr(++fresh);
        key[a] = fresh;
    }

    /// kinds: 'E' an account with a key and no code, 'C' an ERC-1271 account.
    function _participants(string memory kinds) internal {
        delete ps;
        for (uint256 i; i < bytes(kinds).length; ++i) {
            address a = _signer();
            if (bytes(kinds)[i] == "C") {
                uint256 k = key[a];
                a = address(new EpochWallet(a, guardian));
                key[a] = k;
            }
            ps.push(a);
            for (uint256 j = ps.length - 1; j > 0 && ps[j] < ps[j - 1]; --j) (ps[j], ps[j - 1]) = (ps[j - 1], ps[j]);
        }
    }

    function _wallet() internal view returns (EpochWallet) {
        for (uint256 i; i < ps.length; ++i) if (ps[i].code.length > 0) return EpochWallet(ps[i]);
        revert("no wallet");
    }

    function _sign(address by, bytes32 digest) internal view returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key[by], digest);
        return abi.encodePacked(r, s, v);
    }

    function _change(Event e) internal {
        EpochWallet w = _wallet();
        address old = w.signer();
        if (e == Event.Rotate) {
            address next = _signer();
            vm.prank(old);
            w.setSigner(next);
            key[address(w)] = key[next];
        }
        if (e == Event.Revoke || e == Event.RevokeRestore || e == Event.Recover) {
            vm.prank(guardian);
            w.setSigner(address(0));
        }
        if (e == Event.RevokeRestore || e == Event.Recover) {
            address next = e == Event.Recover ? _signer() : old;
            vm.prank(guardian);
            w.setSigner(next);
            key[address(w)] = key[next];
        }
    }

    // ---- the lifecycle ------------------------------------------------------------------------------------------

    function _payload(AgentCoordination c) internal view returns (I.CoordinationPayload memory p) {
        uint64[] memory epochs = new uint64[](ps.length);
        for (uint256 i; i < ps.length; ++i) if (ps[i].code.length > 0) epochs[i] = EpochWallet(ps[i]).authorityEpoch();
        p.coordinationData = abi.encode(epochs);
        c;
    }

    function _propose(AgentCoordination c) internal returns (bytes32 id, I.CoordinationPayload memory p) {
        p = _payload(c);
        I.AgentIntent memory it = I.AgentIntent(c.getPayloadHash(p), EXPIRY, c.getAgentNonce(ps[0]) + 1, ps[0], 0, 0, ps);
        id = c.proposeCoordination(it, _sign(ps[0], c.getTypedDataDigest(c.getIntentHash(it))), p);
    }

    function _attest(AgentCoordination c, bytes32 id, address by, uint64 expiry)
        internal view returns (I.AcceptanceAttestation memory a)
    {
        a = I.AcceptanceAttestation(id, by, 0, expiry, 0, "");
        a.signature = _sign(by, c.getTypedDataDigest(c.getAcceptanceHash(a)));
    }

    function _acceptAll(AgentCoordination c, bytes32 id, uint64 expiry) internal {
        for (uint256 i; i < ps.length; ++i) {
            I.AcceptanceAttestation memory a = _attest(c, id, ps[i], expiry);
            vm.prank(ps[i]); // #2258 checks the caller
            c.acceptCoordination(id, a);
        }
    }

    function _status(AgentCoordination c, bytes32 id) internal view returns (Status s) {
        (s,,,,) = c.getCoordinationStatus(id);
    }

    function _name(Status s) internal pure returns (string memory) {
        return ["None", "Proposed", "Ready", "Executed", "Cancelled", "Expired"][uint256(s)];
    }

    function _is(AgentCoordination c, bytes32 id, Status want) internal view {
        assertEq(_name(_status(c, id)), _name(want));
    }

    function _versions() internal returns (AgentCoordination[2] memory v) {
        v[0] = new AgentCoordination();
        v[1] = AgentCoordination(address(new Proposed2258()));
    }

    function _row(string memory test, string memory what, string memory from, string memory want, string memory got, string memory to) internal {
        string memory o = "r";
        vm.serializeString(o, "test", test);
        vm.serializeString(o, "case", what);
        vm.serializeString(o, "initial", from);
        vm.serializeString(o, "expected", want);
        vm.serializeString(o, "observed", got);
        vm.writeLine(OUT, vm.serializeString(o, "final", to));
        assertEq(got, want, what);
    }

    function _try(AgentCoordination c, bytes32 id, I.CoordinationPayload memory p, bytes memory data) internal returns (string memory) {
        try c.executeCoordination(id, p, data) returns (bool ok, bytes memory) {
            assertTrue(ok);
            return "executes";
        } catch Error(string memory why) {
            return string.concat("refused: ", why);
        }
    }

    // ---- tests --------------------------------------------------------------------------------------------------

    string[2] VERSION = ["published", "#2258"];

    function test_Lifecycle() public {
        string[3] memory kinds = ["EE", "CC", "EC"];
        for (uint256 k; k < 3; ++k) {
            AgentCoordination[2] memory v = _versions();
            for (uint256 i; i < 2; ++i) {
                _participants(kinds[k]);
                string memory what = string.concat(VERSION[i], ", ", kinds[k]);
                (bytes32 id, I.CoordinationPayload memory p) = _propose(v[i]);
                _is(v[i], id, Status.Proposed);
                _row("lifecycle", string.concat(what, ": execute before the acceptances"), "Proposed", "refused: Not ready", _try(v[i], id, p, ""), _name(_status(v[i], id)));
                _acceptAll(v[i], id, EXPIRY);
                _is(v[i], id, Status.Ready);
                _row("lifecycle", string.concat(what, ": execute"), "Ready", "executes", _try(v[i], id, p, ""), _name(_status(v[i], id)));
                _is(v[i], id, Status.Executed);
                _row("lifecycle", string.concat(what, ": execute again"), "Executed", "refused: Not ready", _try(v[i], id, p, ""), _name(_status(v[i], id)));
            }
        }
    }

    function _tryCancel(AgentCoordination c, bytes32 id, address by) internal returns (string memory) {
        vm.prank(by);
        try c.cancelCoordination(id, "") { return "cancels"; } catch Error(string memory why) { return string.concat("refused: ", why); }
    }

    function test_Cancellation() public {
        AgentCoordination[2] memory v = _versions();
        for (uint256 i; i < 2; ++i) {
            _participants("EC");
            (bytes32 id, I.CoordinationPayload memory p) = _propose(v[i]);
            _acceptAll(v[i], id, EXPIRY);
            _row("cancel", string.concat(VERSION[i], ": participant who did not propose"), "Ready", "refused: Not authorised", _tryCancel(v[i], id, ps[1]), _name(_status(v[i], id)));
            _row("cancel", string.concat(VERSION[i], ": proposer"), "Ready", "cancels", _tryCancel(v[i], id, ps[0]), _name(_status(v[i], id)));
            _is(v[i], id, Status.Cancelled);
            _row("cancel", string.concat(VERSION[i], ": execute afterwards"), "Cancelled", "refused: Not ready", _try(v[i], id, p, ""), _name(_status(v[i], id)));
        }
    }

    function test_Expiry() public {
        AgentCoordination[2] memory v = _versions();
        for (uint256 i; i < 2; ++i) {
            _participants("EC");
            vm.warp(1_000_000);
            (bytes32 id, I.CoordinationPayload memory p) = _propose(v[i]);
            _acceptAll(v[i], id, EXPIRY - 100);
            uint256 snap = vm.snapshotState();
            vm.warp(EXPIRY - 101);
            _row("expiry", string.concat(VERSION[i], ": last second before an acceptance lapses"), "Ready", "executes", _try(v[i], id, p, ""), _name(_status(v[i], id)));
            vm.revertToState(snap);
            // The published reference takes `<=` where the text says "expired" (erratum E4 of docs/erc-8001-errata.md).
            vm.warp(EXPIRY - 100);
            string memory from = _name(_status(v[i], id));
            _row("expiry", string.concat(VERSION[i], ": at the expiry of an acceptance"), from, i == 0 ? "executes" : "refused: Acceptance expired", _try(v[i], id, p, ""), _name(_status(v[i], id)));
            vm.revertToState(snap);
            vm.warp(EXPIRY - 99);
            _is(v[i], id, i == 0 ? Status.Ready : Status.Expired); // erratum E6
            _row("expiry", string.concat(VERSION[i], ": an acceptance has lapsed"), _name(_status(v[i], id)), "refused: Acceptance expired", _try(v[i], id, p, ""), _name(_status(v[i], id)));
            vm.warp(EXPIRY + 1);
            _is(v[i], id, i == 0 ? Status.Ready : Status.Expired); // erratum E3
            _row("expiry", string.concat(VERSION[i], ": the intent has expired"), _name(_status(v[i], id)), "refused: Intent expired", _try(v[i], id, p, ""), _name(_status(v[i], id)));
            from = _name(_status(v[i], id));
            _row("expiry", string.concat(VERSION[i], ": a stranger cancels after expiry"), from, "cancels", _tryCancel(v[i], id, stranger), _name(_status(v[i], id)));
            _is(v[i], id, i == 0 ? Status.Expired : Status.Cancelled); // the text asks for Cancelled (erratum E5)
            _row("expiry", string.concat(VERSION[i], ": execute after that"), _name(_status(v[i], id)), "refused: Not ready", _try(v[i], id, p, ""), _name(_status(v[i], id)));
        }
    }

    function _fresh(PolicyCoordinator c, bytes32 id) internal view returns (bytes memory) {
        bytes[] memory sigs = new bytes[](ps.length);
        bytes32[][] memory paths = new bytes32[][](ps.length);
        for (uint256 i; i < ps.length; ++i) {
            sigs[i] = _sign(ps[i], c.executeDigest(id));
            paths[i] = new bytes32[](2);
            (paths[i][0], paths[i][1]) = (gate, node[ps[i]]);
        }
        return abi.encode(sigs, paths);
    }

    string[5] EVENT = ["no change", "rotation", "revocation", "revocation, then restored", "freeze and recovery to another key"];
    string[3] MODEL = ["Snapshot", "Live", "Epoch"];

    /// Authority changes between the last acceptance and the execution.
    function test_AuthorityMatrix() public {
        bool[5][3] memory runs = [
            [true, true, true, true, true],     // Snapshot
            [true, true, false, true, true],    // Live
            [true, false, false, false, false]  // Epoch
        ];
        Verdict[5] memory continuity = [Verdict.Valid, Verdict.Valid, Verdict.Invalid, Verdict.Invalid, Verdict.Invalid];
        for (uint256 m; m < 3; ++m) for (uint256 e; e < 5; ++e) {
            _participants("EC");
            PolicyCoordinator c = new PolicyCoordinator(Authority(m), ITrustRegistry(address(0)), 0);
            (bytes32 id, I.CoordinationPayload memory p) = _propose(c);
            _acceptAll(c, id, EXPIRY);
            vm.recordLogs();
            _change(Event(e));
            Vm.Log[] memory logs = vm.getRecordedLogs();
            uint64 now_ = _wallet().authorityEpoch();
            string memory want = runs[m][e] ? "executes" : m == 1 ? "refused: authority: live" : "refused: authority: epoch";
            _row("authority", string.concat(MODEL[m], ": ", EVENT[e]), "Ready", want, _try(c, id, p, _fresh(c, id)), _name(_status(c, id)));
            if (m == 0) {
                // Model C has no contract here: no on-chain state records an interval. An observer replays the account's events.
                _row("authority", string.concat("Continuous: ", EVENT[e], ", whole history"), "Ready", _v(continuity[e]), _v(_replay(logs, 0, now_)), "not enforced");
                if (logs.length > 0) {
                    Vm.Log[] memory part = new Vm.Log[](logs.length - 1);
                    for (uint256 i; i < part.length; ++i) part[i] = logs[i + 1];
                    _row("authority", string.concat("Continuous: ", EVENT[e], ", first event missing"), "Ready", _v(Verdict.Unknown), _v(_replay(part, 0, now_)), "not enforced");
                }
            }
        }
    }

    function _v(Verdict v) internal pure returns (string memory) {
        return v == Verdict.Valid ? "Valid" : v == Verdict.Invalid ? "Invalid" : "Unknown";
    }

    /// Was the account able to sign in every state since epoch `from`? The counter shows whether an event is missing.
    /// With an event missing the answer is Unknown here even if an event that is present shows a frozen account.
    function _replay(Vm.Log[] memory logs, uint64 from, uint64 to) internal pure returns (Verdict) {
        if (logs.length != to - from) return Verdict.Unknown;
        for (uint256 i; i < logs.length; ++i) {
            if (abi.decode(logs[i].data, (address)) == address(0)) return Verdict.Invalid;
        }
        return Verdict.Valid;
    }

    /// The signature is judged when it is submitted, not when it is made. A participant who loses authority first is out.
    function test_ChangeBeforeAcceptance() public {
        string[5] memory wants = ["accepted", "refused: Bad acceptance signature", "refused: Bad acceptance signature", "accepted", "refused: Bad acceptance signature"];
        for (uint256 e; e < 5; ++e) {
            _participants("CC");
            AgentCoordination c = new AgentCoordination();
            (bytes32 id,) = _propose(c);
            address who = address(_wallet());
            I.AcceptanceAttestation memory a = _attest(c, id, who, EXPIRY);
            _change(Event(e));
            string memory got;
            try c.acceptCoordination(id, a) { got = "accepted"; } catch Error(string memory why) { got = string.concat("refused: ", why); }
            _row("before-acceptance", string.concat("signed, then ", EVENT[e], ", then submitted"), "Proposed", wants[e], got, _name(_status(c, id)));
        }
    }

    // ---- ERC-8107 as a separate choice --------------------------------------------------------------------------

    function _trustSetup() internal {
        ens = new EnsRegistryStandIn();
        resolver = new EnsResolverStandIn(ens);
        registry = new TrustRegistry(address(ens), address(0));
        bytes32 eth = ens.setSubnodeOwner(0, keccak256("eth"), address(this));
        gate = ens.setSubnodeOwner(eth, keccak256("gate"), vm.addr(GATE_KEY));
        trustNonce = 0;
        for (uint256 i; i < ps.length; ++i) {
            bytes32 label = bytes32(i + 1);
            ens.setSubnodeRecord(eth, label, address(this), address(resolver), 0);
            bytes32 n = keccak256(abi.encodePacked(eth, label));
            resolver.setAddr(n, ps[i]);
            node[ps[i]] = n;
            TrustAttestation memory t = TrustAttestation(gate, n, TrustLevel.Full, 0, EXPIRY, ++trustNonce);
            (uint8 v, bytes32 r, bytes32 s) = vm.sign(GATE_KEY, registry.hashAttestation(t));
            registry.setTrust(t, abi.encodePacked(r, s, v));
        }
    }

    function test_TrustIsIndependent() public {
        for (uint256 x; x < 24; ++x) {
            (uint256 m, bool trusts, bool revoke, bool withdraw) = (x / 8, x & 4 > 0, x & 2 > 0, x & 1 > 0);
            _participants("EC");
            _trustSetup();
            PolicyCoordinator c = new PolicyCoordinator(Authority(m), ITrustRegistry(trusts ? address(registry) : address(0)), gate);
            (bytes32 id, I.CoordinationPayload memory p) = _propose(c);
            _acceptAll(c, id, EXPIRY);
            if (revoke) _change(Event.Revoke);
            if (withdraw) {
                vm.prank(vm.addr(GATE_KEY));
                registry.revokeTrust(gate, node[address(_wallet())], 0, 0);
            }
            string memory want = revoke && m == 1 ? "refused: authority: live" : revoke && m == 2 ? "refused: authority: epoch"
                : withdraw && trusts ? "refused: trust" : "executes";
            _row("trust", string.concat(MODEL[m], trusts ? " + ERC-8107 gate" : ", no trust policy", ": ", revoke ? "authority revoked, " : "authority kept, ", withdraw ? "trust withdrawn" : "trust kept"),
                "Ready", want, _try(c, id, p, _fresh(c, id)), _name(_status(c, id)));
        }
    }

    // ---- what the execution leaves behind -----------------------------------------------------------------------

    /// The coordinator's logs are the same whether the participant still had authority, or trust, or not.
    function test_LogsDoNotShowAuthorityOrTrust() public {
        _participants("EC");
        _trustSetup();
        AgentCoordination c = new AgentCoordination();
        uint256 snap = vm.snapshotState();
        bytes32[3] memory seen;
        string[3] memory what = ["nothing changes", "authority is revoked before execution", "trust is withdrawn before execution"];
        for (uint256 k; k < 3; ++k) {
            vm.recordLogs();
            (bytes32 id, I.CoordinationPayload memory p) = _propose(c);
            _acceptAll(c, id, EXPIRY);
            if (k == 1) _change(Event.Revoke);
            if (k == 2) {
                vm.prank(vm.addr(GATE_KEY));
                registry.revokeTrust(gate, node[address(_wallet())], 0, 0);
            }
            c.executeCoordination(id, p, "");
            Vm.Log[] memory logs = vm.getRecordedLogs();
            uint256 n;
            for (uint256 i; i < logs.length; ++i) if (logs[i].emitter == address(c)) {
                seen[k] = keccak256(abi.encode(seen[k], logs[i].topics, logs[i].data));
                ++n;
            }
            assertEq(n, 5); // proposed, accepted twice, ready, executed
            _row("evidence", string.concat("coordinator logs when ", what[k]), "Ready", "same logs", seen[k] == seen[0] ? "same logs" : "other logs", _name(_status(c, id)));
            vm.revertToState(snap);
        }
    }
}
