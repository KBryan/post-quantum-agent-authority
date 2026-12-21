// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Authority continuity study, counterfactual without EIP-8151
// (docs/research/pq-authority-continuity/legacy-compatibility.md §4).
//
// Foundry's EVM implements neither EIP-7851 nor EIP-8151. Writing the ECDSA-disabled indicator
// 0xef0101 || wallet into an EOA with vm.etch therefore shows what a contract that authenticates
// by ecrecover does when ecrecover is NOT restricted by account code: the ECDSA-first paths below
// never execute the account's code, so for them the missing 0xef0101 semantics change nothing.
// The ERC-1271 paths DO execute it; the stand-in halts on its first byte, so there the result stands
// for a wallet that rejects ECDSA, and is labelled so. EELS devnets/hegota/0, which implements both
// EIPs, gives the result WITH EIP-8151 (frame/continuity/test_authority_continuity.py).
// Evidence class: experimentally simulated.

import {Test} from "forge-std/Test.sol";
import {EnsRegistryStandIn, EnsResolverStandIn} from "../utils/EnsStandIn.sol";
import {TrustRegistry} from "../../external/erc8107/contracts/TrustRegistry.sol";
import {TrustAttestation, TrustLevel} from "../../external/erc8107/contracts/ITrustRegistry.sol";
import {AgentCoordination} from "../../external/erc8001/contracts/AgentCoordination.sol";
import {AgentCoordination as AgentCoordinationErrata} from "../../errata/erc8001/AgentCoordination.sol";
import {IAgentCoordination} from "../../external/erc8001/contracts/IAgentCoordination.sol";
import {IAgentCoordination as IAgentCoordinationErrata} from "../../errata/erc8001/IAgentCoordination.sol";
import {ContinuityToken, EcrecoverApp, SignatureCheckerApp} from "./ContinuityFixtures.sol";

contract No8151CounterfactualTest is Test {
    uint256 constant A_PK = 0xA11CE;
    uint256 constant B_PK = 0xB0B;
    address a;
    address b;
    address wallet = address(0x9A11E7);

    EnsRegistryStandIn ens;
    EnsResolverStandIn resolver;
    TrustRegistry registry;
    ContinuityToken token;
    EcrecoverApp ecrecoverApp;
    SignatureCheckerApp sigApp;
    AgentCoordination coord;
    AgentCoordinationErrata coordErrata;

    bytes32 aNode;
    bytes32 bNode;

    function setUp() public {
        a = vm.addr(A_PK);
        b = vm.addr(B_PK);
        ens = new EnsRegistryStandIn();
        resolver = new EnsResolverStandIn(ens);
        registry = new TrustRegistry(address(ens), address(0));
        aNode = ens.setSubnodeOwner(bytes32(0), keccak256("a"), a);
        bNode = ens.setSubnodeOwner(bytes32(0), keccak256("b"), b);
        token = new ContinuityToken(a, 1000 ether);
        ecrecoverApp = new EcrecoverApp();
        sigApp = new SignatureCheckerApp();
        coord = new AgentCoordination();
        coordErrata = new AgentCoordinationErrata();
    }

    /// The retired key. revm refuses to write the ECDSA-disabled indicator 0xef0101 || wallet ("Unsupported
    /// Eip7702 version"), so A gets a 23-byte stand-in that starts with INVALID instead. Under EIP-8151 both are in
    /// the same code class (rejected: neither empty nor 0xef0100), and the ECDSA-first paths read only code.length.
    function _retire() internal {
        vm.etch(a, abi.encodePacked(hex"fe0101", wallet));
        assertEq(a.code.length, 23);
    }

    /// A's code is an EIP-7702 delegation indicator: the key is still in force (migration pending).
    function _delegate7702() internal {
        vm.etch(a, abi.encodePacked(hex"ef0100", wallet));
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _trust(bytes32 trustor, bytes32 trustee, uint64 nonce) internal pure returns (TrustAttestation memory) {
        return TrustAttestation(trustor, trustee, TrustLevel.Full, bytes32(0), 0, nonce);
    }

    // ---- ERC-8107: "MUST attempt ECDSA recovery before ERC-1271" -------------------------------------------

    function test_erc8107_retiredKeyStillAttests_without8151() public {
        TrustAttestation memory att = _trust(aNode, bNode, 1);
        bytes memory sig = _sign(A_PK, registry.hashAttestation(att)); // signed before retirement
        _retire();
        registry.setTrust(att, sig);
        (TrustLevel level,) = registry.getTrust(aNode, bNode, bytes32(0));
        assertEq(uint8(level), uint8(TrustLevel.Full), "retired ECDSA key attests through ECDSA-first");
    }

    function test_erc8107_retiredKeySignsAfterRetirement_without8151() public {
        _retire();
        TrustAttestation memory att = _trust(aNode, bNode, 1);
        registry.setTrust(att, _sign(A_PK, registry.hashAttestation(att))); // signed after retirement
        (TrustLevel level,) = registry.getTrust(aNode, bNode, bytes32(0));
        assertEq(uint8(level), uint8(TrustLevel.Full));
    }

    // ---- ERC-2612 permit and the two application patterns ---------------------------------------------------

    function _permitDigest(address owner, address spender, uint256 value, uint256 nonce)
        internal
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                keccak256("Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"),
                owner,
                spender,
                value,
                nonce,
                type(uint256).max
            )
        );
        return keccak256(abi.encodePacked(hex"1901", token.DOMAIN_SEPARATOR(), structHash));
    }

    function test_permit_retiredKeyStillGrantsAllowance_without8151() public {
        _retire();
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(A_PK, _permitDigest(a, address(this), 7, 0));
        token.permit(a, address(this), 7, type(uint256).max, v, r, s);
        assertEq(token.allowance(a, address(this)), 7);
        token.transferFrom(a, address(this), 7);
        assertEq(token.balanceOf(address(this)), 7, "funds move on the retired key's signature");
    }

    function test_ecrecoverApp_acceptsRetiredKey_without8151() public {
        _retire();
        bytes32 d = keccak256("action");
        assertTrue(ecrecoverApp.act(a, d, _sign(A_PK, d)));
    }

    /// OpenZeppelin v5.4 SignatureChecker branches on code length, so ECDSA is never tried for an account with code.
    function test_signatureCheckerApp_rejectsRetiredKey_independentOf8151() public {
        _retire();
        bytes32 d = keccak256("action");
        bytes memory sig = _sign(A_PK, d);
        vm.expectRevert(bytes("bad signature"));
        sigApp.act(a, d, sig);
    }

    // ---- ERC-8001: code.length decides, so ECDSA is not tried for an account with code ------------------------

    function _intent(address proposer) internal pure returns (IAgentCoordination.AgentIntent memory it) {
        address[] memory ps = new address[](1);
        ps[0] = proposer;
        it.payloadHash = keccak256(abi.encode(bytes32(uint256(1)), bytes32(0), bytes(""), bytes32(0), 0, bytes("")));
        it.expiry = type(uint64).max;
        it.nonce = 1;
        it.agentId = proposer;
        it.participants = ps;
    }

    function _payload() internal pure returns (IAgentCoordination.CoordinationPayload memory p) {
        p.version = bytes32(uint256(1));
    }

    function _intentE(address proposer) internal pure returns (IAgentCoordinationErrata.AgentIntent memory e) {
        IAgentCoordination.AgentIntent memory it = _intent(proposer);
        e = IAgentCoordinationErrata.AgentIntent(
            it.payloadHash, it.expiry, it.nonce, it.agentId, it.coordinationType, it.coordinationValue, it.participants
        );
    }

    function _payloadE() internal pure returns (IAgentCoordinationErrata.CoordinationPayload memory p) {
        p.version = bytes32(uint256(1));
    }

    /// Vendored reference: an account with code goes to ERC-1271. With 0xef0101 that call runs the wallet
    /// on a real chain; here the stand-in halts, which stands for a wallet that rejects ECDSA.
    function test_erc8001_vendored_rejectsRetiredKey_independentOf8151() public {
        IAgentCoordination.AgentIntent memory it = _intent(a);
        bytes memory sig = _sign(A_PK, coord.getTypedDataDigest(coord.getIntentHash(it)));
        _retire();
        vm.expectRevert(bytes("Bad intent signature"));
        coord.proposeCoordination(it, sig, _payload());
    }

    /// Errata (ERCs#2258): ECDSA for 0xef0100 only, so 0xef0101 is treated like a contract account.
    function test_erc8001_errata_rejectsRetiredKey_independentOf8151() public {
        IAgentCoordinationErrata.AgentIntent memory it = _intentE(a);
        bytes memory sig = _sign(A_PK, coordErrata.getTypedDataDigest(coordErrata.getIntentHash(it)));
        _retire();
        vm.expectRevert(bytes("Bad intent signature"));
        coordErrata.proposeCoordination(it, sig, _payloadE());
    }

    /// Control: the same signature with 0xef0100 (EIP-7702, key still in force) is accepted by the errata only.
    function test_erc8001_errata_accepts7702Key_vendoredDoesNot() public {
        IAgentCoordinationErrata.AgentIntent memory itE = _intentE(a);
        IAgentCoordination.AgentIntent memory it = _intent(a);
        bytes memory sig = _sign(A_PK, coordErrata.getTypedDataDigest(coordErrata.getIntentHash(itE)));
        bytes memory sigV = _sign(A_PK, coord.getTypedDataDigest(coord.getIntentHash(it)));
        _delegate7702();
        coordErrata.proposeCoordination(itE, sig, _payloadE());
        // The vendored reference calls ERC-1271 on the delegate, which has no code: the call succeeds with no return
        // data, and the try statement's decoding reverts outside its catch, so the revert carries no reason.
        vm.expectRevert(bytes(""));
        coord.proposeCoordination(it, sigV, _payload());
    }

    // ---- Recorded state does not depend on the key -----------------------------------------------------------

    function test_recordedRelationshipsIgnoreRetirement() public {
        TrustAttestation memory att = _trust(aNode, bNode, 1);
        registry.setTrust(att, _sign(A_PK, registry.hashAttestation(att)));
        vm.prank(a);
        token.approve(address(this), 5);
        _retire();
        (TrustLevel level,) = registry.getTrust(aNode, bNode, bytes32(0));
        assertEq(uint8(level), uint8(TrustLevel.Full));
        assertEq(token.allowance(a, address(this)), 5);
        assertEq(ens.owner(aNode), a);
    }
}
