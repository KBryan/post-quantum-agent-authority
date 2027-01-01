// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Authority continuity study, second migration path: EIP-8585 codeless post-quantum EOAs
// (docs/research/pq-authority-continuity/eip-8585-codeless-migration.md).
//
// The applications are the real contracts. Only the ECRECOVER precompile is simulated: for each input a test uses,
// its output is computed by Eip8585Model and installed with vm.mockCall. Evidence class: experimentally simulated.

import {Test} from "forge-std/Test.sol";
import {EnsRegistryStandIn} from "../utils/EnsStandIn.sol";
import {TrustRegistry} from "../../external/erc8107/contracts/TrustRegistry.sol";
import {TrustAttestation, TrustLevel} from "../../external/erc8107/contracts/ITrustRegistry.sol";
import {AgentCoordination} from "../../external/erc8001/contracts/AgentCoordination.sol";
import {AgentCoordination as AgentCoordinationErrata} from "../../errata/erc8001/AgentCoordination.sol";
import {IAgentCoordination} from "../../external/erc8001/contracts/IAgentCoordination.sol";
import {IAgentCoordination as IAgentCoordinationErrata} from "../../errata/erc8001/IAgentCoordination.sol";
import {ContinuityToken, OwnerWallet, SignatureCheckerApp} from "./ContinuityFixtures.sol";
import {Eip8585Model} from "./Eip8585Model.sol";

contract Eip8585CodelessTest is Test {
    uint256 constant A_PK = 0xA11CE;
    address constant LEAN = address(0x100003); // stands for LEANSPHINCS_VERIFIER
    bytes32 constant SIG_HASH = keccak256("a frame transaction of A");
    bytes constant K1 = abi.encodePacked(keccak256("k1"));
    bytes constant K2 = abi.encodePacked(keccak256("k2"));

    enum App {
        Erc8001Vendored,
        Erc8001Errata,
        Erc8107,
        Permit,
        SignatureChecker
    }

    address a;
    Eip8585Model model;
    Eip8585Model.Rule rule = Eip8585Model.Rule.As8585;
    TrustRegistry registry;
    ContinuityToken token;
    SignatureCheckerApp sigApp;
    AgentCoordination coord;
    AgentCoordinationErrata coordErrata;
    bytes32 aNode;
    bytes32 bNode;

    function setUp() public {
        a = vm.addr(A_PK);
        model = new Eip8585Model();
        EnsRegistryStandIn ens = new EnsRegistryStandIn();
        registry = new TrustRegistry(address(ens), address(0));
        aNode = ens.setSubnodeOwner(bytes32(0), keccak256("a"), a);
        bNode = ens.setSubnodeOwner(bytes32(0), keccak256("b"), address(0xB0B));
        token = new ContinuityToken(a, 1000 ether);
        sigApp = new SignatureCheckerApp();
        coord = new AgentCoordination();
        coordErrata = new AgentCoordinationErrata();
    }

    // ---- Helpers ---------------------------------------------------------------------------------------------

    /// A's ECDSA key sets K1: the migration.
    function _migrate() internal {
        model.prove(model.SECP256K1_VERIFIER(), abi.encode(a), SIG_HASH);
        model.prove(LEAN, K1, SIG_HASH);
        model.setKey(a, LEAN, K1, SIG_HASH);
        model.newTransaction();
    }

    function _rotate() internal {
        model.prove(LEAN, K1, SIG_HASH);
        model.prove(LEAN, K2, SIG_HASH);
        model.setKey(a, LEAN, K2, SIG_HASH);
        model.newTransaction();
    }

    /// An EIP-7702 delegate without ERC-1271.
    function _delegate7702() internal {
        vm.etch(a, abi.encodePacked(hex"ef0100", address(0x9A11E7)));
    }

    /// Stand-in for 0xef0101 || wallet, which revm refuses to write (see No8151Counterfactual.t.sol).
    function _moveToEf0101() internal {
        vm.etch(a, abi.encodePacked(hex"fe0101", address(0x9A11E7)));
    }

    /// Installs the simulated precompile's answer for one input.
    function _install(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal {
        // An earlier answer for the same input would also answer the recovery below.
        vm.clearMockedCalls();
        address recovered = r == 0 ? address(0) : ecrecover(digest, v, r, s);
        if (r != 0) assertEq(recovered, a, "the real precompile recovers A");
        vm.mockCall(address(1), abi.encode(digest, uint256(v), r, s), model.output(rule, digest, v, r, s, recovered));
    }

    function _ecdsa(bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(A_PK, digest);
        _install(digest, v, r, s);
        return abi.encodePacked(r, s, v);
    }

    /// The r = 0 form: the signature names the account, the proof is in the transaction.
    function _named(bytes32 digest) internal returns (bytes memory) {
        bytes32 s = bytes32(uint256(uint160(a)));
        _install(digest, 27, 0, s);
        return abi.encodePacked(bytes32(0), s, uint8(27));
    }

    function _proveFor(address account, bytes memory key, bytes32 digest) internal {
        model.prove(LEAN, key, model.boundMessage(account, digest));
    }

    function _intent() internal view returns (IAgentCoordination.AgentIntent memory it) {
        it.payloadHash = keccak256(abi.encode(bytes32(uint256(1)), bytes32(0), bytes(""), bytes32(0), 0, bytes("")));
        it.expiry = type(uint64).max;
        it.nonce = 1;
        it.agentId = a;
        it.participants = new address[](1);
        it.participants[0] = a;
    }

    function _intentE() internal view returns (IAgentCoordinationErrata.AgentIntent memory) {
        IAgentCoordination.AgentIntent memory it = _intent();
        return IAgentCoordinationErrata.AgentIntent(
            it.payloadHash, it.expiry, it.nonce, it.agentId, it.coordinationType, it.coordinationValue, it.participants
        );
    }

    function _attestation() internal view returns (TrustAttestation memory) {
        return TrustAttestation(aNode, bNode, TrustLevel.Full, bytes32(0), 0, 1);
    }

    function _digest(App app) internal view returns (bytes32) {
        if (app == App.Erc8001Vendored) return coord.getTypedDataDigest(coord.getIntentHash(_intent()));
        if (app == App.Erc8001Errata) return coordErrata.getTypedDataDigest(coordErrata.getIntentHash(_intentE()));
        if (app == App.Erc8107) return registry.hashAttestation(_attestation());
        if (app == App.SignatureChecker) return keccak256("action");
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                a,
                address(this),
                uint256(7),
                uint256(0),
                type(uint256).max
            )
        );
        return keccak256(abi.encodePacked(hex"1901", token.DOMAIN_SEPARATOR(), structHash));
    }

    /// Submits A's signature to the application. External, so that a refusal can be caught.
    function submit(App app, bytes calldata sig) external {
        if (app == App.Erc8001Vendored) {
            IAgentCoordination.CoordinationPayload memory p;
            p.version = bytes32(uint256(1));
            coord.proposeCoordination(_intent(), sig, p);
        } else if (app == App.Erc8001Errata) {
            IAgentCoordinationErrata.CoordinationPayload memory p;
            p.version = bytes32(uint256(1));
            coordErrata.proposeCoordination(_intentE(), sig, p);
        } else if (app == App.Erc8107) {
            registry.setTrust(_attestation(), sig);
        } else if (app == App.Permit) {
            token.permit(a, address(this), 7, type(uint256).max, uint8(sig[64]), bytes32(sig[:32]), bytes32(sig[32:64]));
        } else {
            sigApp.act(a, _digest(app), sig);
        }
    }

    function _check(App app, bytes memory sig, bool accepted, string memory why) internal {
        uint256 snap = vm.snapshotState();
        // The 0xef0101 stand-in halts and consumes the gas it is given, so each submission gets its own limit.
        try this.submit{gas: 10_000_000}(app, sig) {
            assertTrue(accepted, string.concat("accepted, expected refusal: ", why, " app ", vm.toString(uint8(app))));
        } catch {
            assertFalse(
                accepted, string.concat("refused, expected acceptance: ", why, " app ", vm.toString(uint8(app)))
            );
        }
        vm.revertToState(snap);
    }

    function _all() internal pure returns (bool[5] memory x) {
        x = [true, true, true, true, true];
    }

    function _none() internal pure returns (bool[5] memory x) {}

    function _expectEcdsa(bool[5] memory want, string memory why) internal {
        for (uint8 i; i < 5; i++) {
            _check(App(i), _ecdsa(_digest(App(i))), want[i], why);
        }
    }

    function _expectNamed(bytes memory key, bool[5] memory want, string memory why) internal {
        for (uint8 i; i < 5; i++) {
            bytes32 d = _digest(App(i));
            _proveFor(a, key, d);
            _check(App(i), _named(d), want[i], why);
        }
    }

    // ---- Control ---------------------------------------------------------------------------------------------

    function test_control_ecdsaWorksBeforeMigration() public {
        _expectEcdsa(_all(), "ECDSA before migration");
    }

    // ---- C1, C2: codeless account with a record --------------------------------------------------------------

    function test_codeless_newKeyAcceptedEverywhere() public {
        _migrate();
        _expectNamed(K1, _all(), "r = 0 with a proof of the current key");
    }

    function test_codeless_retiredEcdsaRefusedEverywhere() public {
        _migrate();
        _expectEcdsa(_none(), "retired ECDSA key, codeless");
    }

    function test_codeless_namedFormNeedsTheRightProof() public {
        _migrate();
        for (uint8 i; i < 5; i++) {
            bytes32 d = _digest(App(i));
            _check(App(i), _named(d), false, "no proof");
            _proveFor(address(0xBEEF), K1, d);
            _check(App(i), _named(d), false, "proof bound to another account");
            model.prove(LEAN, K1, d);
            _check(App(i), _named(d), false, "proof over the bare hash");
            _proveFor(a, K1, d);
            model.newTransaction();
            _check(App(i), _named(d), false, "proof in an earlier transaction");
        }
    }

    function test_codeless_rotatedOutKeyRefused() public {
        _migrate();
        _rotate();
        _expectNamed(K1, _none(), "rotated-out key");
        _expectNamed(K2, _all(), "current key");
    }

    // ---- C3: the code-length rule no longer protects ---------------------------------------------------------

    /// A keystore without the ECRECOVER change. In the 0xef0101 study ERC-8001 and SignatureChecker refused the
    /// retired key even then, because the account had code. Here the account has none.
    function test_codeless_withoutEcrecoverChange_allAcceptRetiredKey() public {
        _migrate();
        rule = Eip8585Model.Rule.Unchanged;
        _expectEcdsa(_all(), "ECRECOVER unchanged");
        rule = Eip8585Model.Rule.Only8151;
        _expectEcdsa(_all(), "EIP-8151 alone: empty code passes its check");
    }

    // ---- C4: record plus EIP-7702 delegation -----------------------------------------------------------------

    function test_delegated_newKeyReachesEcdsaFirstAppsOnly() public {
        _migrate();
        _delegate7702();
        // vendored ERC-8001 and SignatureChecker ask the delegate, which has no ERC-1271
        _expectNamed(K1, [false, true, true, true, false], "delegated, r = 0");
        _expectEcdsa(_none(), "delegated, retired ECDSA key");
    }

    // ---- C5: record, then 0xef0101 ---------------------------------------------------------------------------

    function test_ef0101AfterRecord_retiredEcdsaReturns() public {
        _migrate();
        _expectEcdsa(_none(), "before the move");
        _moveToEf0101();
        _expectEcdsa([false, false, true, true, false], "EIP-8585 as written, after the move");
    }

    function test_ef0101AfterRecord_closedByEitherFix() public {
        _migrate();
        _moveToEf0101();
        rule = Eip8585Model.Rule.Both;
        _expectEcdsa(_none(), "with EIP-8151");
        rule = Eip8585Model.Rule.Record8585;
        _expectEcdsa(_none(), "record test without the EOA condition");
    }

    /// The proposed rule changes nothing for the accounts EIP-8585 already covers.
    function test_recordRule_sameForEoas() public {
        rule = Eip8585Model.Rule.Record8585;
        _expectEcdsa(_all(), "no record");
        _migrate();
        _expectEcdsa(_none(), "codeless");
        _expectNamed(K1, _all(), "codeless, r = 0");
        _delegate7702();
        _expectEcdsa(_none(), "delegated");
    }

    // ---- C6: a contract wallet whose owner migrates ----------------------------------------------------------

    function test_ownerWallet_followsItsOwnersKey() public {
        OwnerWallet w = new OwnerWallet(a);
        bytes32 d = keccak256("wallet action");
        assertEq(w.isValidSignature(d, _ecdsa(d)), bytes4(0x1626ba7e));
        _migrate();
        assertEq(w.isValidSignature(d, _ecdsa(d)), bytes4(0xffffffff));
        _proveFor(a, K1, d);
        assertEq(w.isValidSignature(d, _named(d)), bytes4(0x1626ba7e));
    }

    // ---- C7: one key is the whole authority ------------------------------------------------------------------

    function test_thiefOfTheKeyReplacesIt() public {
        _migrate();
        bytes memory thief = abi.encodePacked(keccak256("thief"));
        model.prove(LEAN, K1, SIG_HASH); // stolen
        model.prove(LEAN, thief, SIG_HASH);
        model.setKey(a, LEAN, thief, SIG_HASH);
        model.newTransaction();

        model.prove(LEAN, K1, SIG_HASH);
        model.prove(LEAN, K2, SIG_HASH);
        vm.expectRevert(bytes("not authenticated"));
        model.setKey(a, LEAN, K2, SIG_HASH);
    }

    /// The EIP's social recovery example: key = 1 of {owner key, guardian key}. It recovers a lost owner key. A
    /// stolen one proves the same virtual key as the guardians do, so the thief can remove the guardians.
    function test_socialRecoveryExample_lossYes_theftNo() public {
        address threshold = model.THRESHOLD_VERIFIER();
        bytes memory guardian = abi.encodePacked(keccak256("guardians"));
        Eip8585Model.Record[] memory members = new Eip8585Model.Record[](2);
        members[0] = Eip8585Model.Record(LEAN, K1);
        members[1] = Eip8585Model.Record(LEAN, guardian);
        bytes memory virtualKey = model.virtualKey(1, members);

        model.prove(model.SECP256K1_VERIFIER(), abi.encode(a), SIG_HASH);
        model.prove(LEAN, K1, SIG_HASH);
        model.proveThreshold(1, members, SIG_HASH);
        model.setKey(a, threshold, virtualKey, SIG_HASH);
        model.newTransaction();
        uint256 snap = vm.snapshotState();

        // Loss: the guardians alone set a new key.
        model.prove(LEAN, guardian, SIG_HASH);
        model.proveThreshold(1, members, SIG_HASH);
        model.prove(LEAN, K2, SIG_HASH);
        model.setKey(a, LEAN, K2, SIG_HASH);
        vm.revertToState(snap);

        // Theft: the owner key alone sets the thief's key, and the guardians are out.
        bytes memory thief = abi.encodePacked(keccak256("thief"));
        model.prove(LEAN, K1, SIG_HASH);
        model.proveThreshold(1, members, SIG_HASH);
        model.prove(LEAN, thief, SIG_HASH);
        model.setKey(a, LEAN, thief, SIG_HASH);
        model.newTransaction();

        model.prove(LEAN, guardian, SIG_HASH);
        model.proveThreshold(1, members, SIG_HASH);
        model.prove(LEAN, K2, SIG_HASH);
        vm.expectRevert(bytes("not authenticated"));
        model.setKey(a, LEAN, K2, SIG_HASH);
    }
}
