// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";
import {console} from "forge-std/console.sol";
import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";
import {EnsRegistryStandIn, EnsResolverStandIn} from "./utils/EnsStandIn.sol";
import {TrustRegistry} from "../external/erc8107/contracts/TrustRegistry.sol";
import {
    TrustAttestation,
    TrustLevel,
    TrustPath,
    ValidationParams
} from "../external/erc8107/contracts/ITrustRegistry.sol";

interface IEnsLike {
    function owner(bytes32 node) external view returns (address);
    function resolver(bytes32 node) external view returns (address);
    function setSubnodeOwner(bytes32 node, bytes32 label, address owner) external returns (bytes32);
    function setSubnodeRecord(bytes32 node, bytes32 label, address owner, address resolver, uint64 ttl) external;
}

interface IResolverLike {
    function setAddr(bytes32 node, address a) external;
    function addr(bytes32 node) external view returns (address payable);
}

/// Research benchmark, test-only: anyone may deploy a pseudonym account at its CREATE2 address.
contract PseudonymFactory {
    function deploy(bytes32 salt, bytes32 keyId) external returns (address) {
        return address(new PQAuthorityAccount{salt: salt}(keyId));
    }
}

/// Architecture B gas study (docs/research/arch-b-gas-study.md). Research only; skipped unless
/// ARCH_B_GAS=1. Run with --isolate so every top-level call is its own transaction and
/// vm.lastCallGas() includes intrinsic gas and the calldata floor:
///   ARCH_B_GAS=1 forge test --match-contract ArchBGasStudy --isolate -vv --gas-limit 9223372036854775807
/// Local mode uses the ENS stand-in. Fork mode (ARCH_B_FORK=1 and MAINNET_RPC_URL) uses mainnet ENS.
contract ArchBGasStudy is PQAABase {
    using LmsTestSigner for LmsTestSigner.Key;

    // Same constants as Erc8107Fork.t.sol.
    address constant MAINNET_ENS = 0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e;
    address constant NAME_WRAPPER = 0xD4416b13d2b3a9aBae7AcD5D6C2BbDBE25686401;
    bytes32 constant ETH_NODE = 0x93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae;
    bytes32 constant TRUST_TYPEHASH = keccak256(
        "TrustAttestation(bytes32 trustorNode,bytes32 trusteeNode,uint8 level,bytes32 scope,uint64 expiry,uint64 nonce)"
    );
    bytes32 constant COORD_TYPE = keccak256("arch-b.coordination");
    uint64 constant EPOCH = 1 days;

    bool fork;
    IEnsLike ens;
    IResolverLike resolver;
    TrustRegistry registry;
    PseudonymFactory factory;
    bytes32 regDomain;

    LmsTestSigner.Key d1; // issuer delegate: ENS calls
    LmsTestSigner.Key d2; // issuer delegate: TrustAttestation approvals
    uint256 g1;
    uint256 g2;
    bytes32[] ensItems;
    bytes32[] approveItems;

    bytes32 issuerNode;
    bytes32 gateNode;
    uint256 gatePk = 0xA11CE;
    address coordinator = address(0xC00D);
    uint64 epochEnd;

    function setUp() public {
        if (!vm.envOr("ARCH_B_GAS", false)) {
            vm.skip(true);
            return;
        }
        fork = vm.envOr("ARCH_B_FORK", false);
        master = _key("archb-issuer-master");
        d1 = _key("archb-issuer-d1");
        d2 = _key("archb-issuer-d2");
        account = new PQAuthorityAccount(_keyId(master)); // the issuer's account
        factory = new PseudonymFactory();

        bytes32 issuerLabel = keccak256("archb-issuer");
        bytes32 gateLabel = keccak256("archb-gate");
        if (fork) {
            vm.createSelectFork(vm.envString("MAINNET_RPC_URL"));
            emit log_named_uint("fork block", block.number);
            ens = IEnsLike(MAINNET_ENS);
            // resolver.eth's address record names the public resolver.
            bytes32 rNode = keccak256(abi.encodePacked(ETH_NODE, keccak256("resolver")));
            resolver = IResolverLike(IResolverLike(ens.resolver(rNode)).addr(rNode));
            emit log_named_address("resolver", address(resolver));
            registry = TrustRegistry(
                vm.deployCode(
                    "TrustRegistry.sol:TrustRegistry", abi.encode(address(ens), NAME_WRAPPER, uint256(50_000))
                )
            );
            address ethRegistrar = ens.owner(ETH_NODE);
            vm.startPrank(ethRegistrar);
            issuerNode = ens.setSubnodeOwner(ETH_NODE, issuerLabel, address(account));
            gateNode = ens.setSubnodeOwner(ETH_NODE, gateLabel, vm.addr(gatePk));
            vm.stopPrank();
        } else {
            EnsRegistryStandIn reg = new EnsRegistryStandIn();
            ens = IEnsLike(address(reg));
            resolver = IResolverLike(address(new EnsResolverStandIn(reg)));
            registry = new TrustRegistry(address(ens), address(0));
            bytes32 eth = ens.setSubnodeOwner(bytes32(0), keccak256("eth"), address(this));
            assertEq(eth, ETH_NODE);
            issuerNode = ens.setSubnodeOwner(ETH_NODE, issuerLabel, address(account));
            gateNode = ens.setSubnodeOwner(ETH_NODE, gateLabel, vm.addr(gatePk));
        }

        regDomain = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("TrustRegistry"),
                keccak256("1"),
                block.chainid,
                address(registry)
            )
        );
        ensItems.push(_callItem(address(ens), IEnsLike.setSubnodeRecord.selector));
        ensItems.push(_callItem(address(resolver), IResolverLike.setAddr.selector));
        approveItems.push(_approveItem(regDomain, TRUST_TYPEHASH));
        g1 = _grant(master, _grantReq(0, 0, _keyId(d1), _scope(ensItems), 0, 0, 32), _noProofs());
        g2 = _grant(master, _grantReq(0, 1, _keyId(d2), _scope(approveItems), 0, 0, 32), _noProofs());

        // One-off: the gatekeeper (an EOA here; one-off cost, not measured) trusts the issuer, and
        // the coordinator gates its coordination type on paths that pass through the issuer.
        epochEnd = uint64(block.timestamp + EPOCH);
        TrustAttestation memory ga = TrustAttestation({
            trustorNode: gateNode,
            trusteeNode: issuerNode,
            level: TrustLevel.Full,
            scope: bytes32(0),
            expiry: 0,
            nonce: 1
        });
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(gatePk, registry.hashAttestation(ga));
        registry.setTrust(ga, abi.encodePacked(r, s, v));
        bytes32[] memory anchors = new bytes32[](1);
        anchors[0] = issuerNode;
        vm.prank(coordinator);
        registry.setIdentityGate(
            COORD_TYPE,
            gateNode,
            ValidationParams({
                maxPathLength: 2,
                minEdgeTrust: TrustLevel.Full,
                scope: bytes32(0),
                enforceExpiry: true,
                requiredAnchors: anchors
            })
        );
    }

    // ───────────────────────────── recording ─────────────────────────────

    function _record(string memory step, uint256 i) internal view {
        Vm.Gas memory g = vm.lastCallGas();
        console.log(
            string.concat(
                "ARCHB,",
                fork ? "fork," : "standin,",
                step,
                ",",
                vm.toString(i),
                ",",
                vm.toString(uint256(g.gasTotalUsed)),
                ",",
                vm.toString(int256(g.gasRefunded))
            )
        );
    }

    // ───────────────────────────── steps ─────────────────────────────

    function _pseudonymKey(uint256 i) internal view returns (LmsTestSigner.Key memory k, bytes32[] memory path) {
        (k, path) = LmsTestSigner.syntheticKey(
            keccak256(abi.encode("archb-pseudonym", i)), bytes16(keccak256(abi.encode("archb-I", i))), LMS_H5, OTS_W4, 0
        );
    }

    function _label(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode("archb-p", i));
    }

    /// R1: deploy the pseudonym's account through the factory.
    function _deploy(uint256 i) internal returns (PQAuthorityAccount p) {
        (LmsTestSigner.Key memory k,) = _pseudonymKey(i);
        p = PQAuthorityAccount(payable(factory.deploy(bytes32(i), _keyId(k))));
        _record("R1_deploy", i);
        assertEq(p.masterKeyId(), _keyId(k));
    }

    /// R2a and R2b: the issuer creates the pseudonym's subname and points it at the account.
    function _name(uint256 i, address p) internal returns (bytes32 node) {
        bytes memory call1 = abi.encodeCall(
            IEnsLike.setSubnodeRecord, (issuerNode, _label(i), address(account), address(resolver), uint64(0))
        );
        assertTrue(_exec(d1, g1, 2 * i, address(ens), 0, call1, _single(_proof(ensItems, 0))));
        _record("R2a_subname", i);
        node = keccak256(abi.encodePacked(issuerNode, _label(i)));
        assertTrue(
            _exec(
                d1,
                g1,
                2 * i + 1,
                address(resolver),
                0,
                abi.encodeCall(IResolverLike.setAddr, (node, p)),
                _single(_proof(ensItems, 1))
            )
        );
        _record("R2b_setaddr", i);
        assertEq(registry.resolveAgent(node), p);
    }

    function _attestation(bytes32 node, uint256 i) internal view returns (TrustAttestation memory) {
        return TrustAttestation({
            trustorNode: issuerNode,
            trusteeNode: node,
            level: TrustLevel.Full,
            scope: bytes32(0),
            expiry: epochEnd,
            nonce: uint64(i + 1)
        });
    }

    /// R3: the issuer's delegate approves the attestation (ERC-1271 bind-then-verify).
    function _approve(TrustAttestation memory att, uint256 i) internal {
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: g2,
            nonce: i,
            domainSeparator: regDomain,
            typeHash: TRUST_TYPEHASH,
            encodedData: abi.encode(
                att.trustorNode, att.trusteeNode, uint8(att.level), att.scope, att.expiry, att.nonce
            ),
            approvalExpiry: uint64(block.timestamp + 1 hours),
            deadline: uint64(block.timestamp + 1 hours)
        });
        PQAuthorityAccount.Auth memory a = _auth(d2, i, _approveHash(r), _single(_proof(approveItems, 0)));
        bytes32 d = account.approveTyped(r, a);
        _record("R3_approve", i);
        assertEq(d, registry.hashAttestation(att));
    }

    function _path(bytes32 node) internal view returns (TrustPath memory p) {
        p.nodes = new bytes32[](3);
        p.nodes[0] = gateNode;
        p.nodes[1] = issuerNode;
        p.nodes[2] = node;
    }

    /// A1: the pseudonym's first approval, as before any ERC-8001 action (master key, leaf 0).
    function _firstApproval(uint256 i, PQAuthorityAccount p) internal {
        (LmsTestSigner.Key memory k, bytes32[] memory path) = _pseudonymKey(i);
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: 0,
            nonce: 0,
            domainSeparator: keccak256("arch-b.coordinator-domain"),
            typeHash: keccak256("arch-b.acceptance"),
            encodedData: abi.encode(keccak256("intent"), uint64(block.timestamp + 1 hours), uint256(0), bytes32(0)),
            approvalExpiry: uint64(block.timestamp + 1 hours),
            deadline: uint64(block.timestamp + 1 hours)
        });
        bytes32 digest = p.hashTypedData(_approveHash(r));
        PQAuthorityAccount.Auth memory a;
        a.publicKey = k.publicKey();
        a.signature = abi.encodePacked(
            uint32(0), LmsTestSigner.signLms(k, 0, abi.encodePacked(digest), LmsTestSigner.randomiser(k, 0), path)
        );
        a.proofs = _noProofs();
        bytes32 d = p.approveTyped(r, a);
        _record("A1_first_approval", i);
        assertEq(p.isValidSignature(d, ""), bytes4(0x1626ba7e));
    }

    /// One epoch for k pseudonyms: R1, R2a, R2b and R3 for each, then one R4 batch, then V1 and A1
    /// for the first two, then the epoch ends and the paths stop validating (CP4 by expiry).
    function _epoch(uint256 k) internal {
        TrustAttestation[] memory atts = new TrustAttestation[](k);
        bytes[] memory sigs = new bytes[](k);
        address[] memory ps = new address[](k);
        bytes32[] memory nodes = new bytes32[](k);
        for (uint256 i; i < k; ++i) {
            PQAuthorityAccount p = _deploy(i);
            ps[i] = address(p);
            nodes[i] = _name(i, address(p));
            atts[i] = _attestation(nodes[i], i);
            _approve(atts[i], i);
        }
        registry.setTrustBatch(atts, sigs);
        _record(string.concat("R4_batch_k", vm.toString(k)), k);

        uint256 checks = k < 2 ? k : 2;
        for (uint256 i; i < checks; ++i) {
            bool ok = registry.validateParticipantAddress(coordinator, COORD_TYPE, ps[i], _path(nodes[i]));
            _record("V1_validate", i);
            assertTrue(ok);
            _firstApproval(i, PQAuthorityAccount(payable(ps[i])));
        }

        // CP4 by epoch: once the attestations expire, the same paths no longer validate.
        vm.warp(epochEnd + 1);
        for (uint256 i; i < checks; ++i) {
            assertFalse(registry.validateParticipantAddress(coordinator, COORD_TYPE, ps[i], _path(nodes[i])));
        }
    }

    function test_epoch_k1() public {
        _epoch(1);
    }

    function test_epoch_k4() public {
        _epoch(4);
    }

    function test_epoch_k16() public {
        _epoch(16);
    }
}
