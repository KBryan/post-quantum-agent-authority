// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";
import {TrustRegistry} from "../external/erc8107/contracts/TrustRegistry.sol";
import {TrustAttestation, TrustLevel} from "../external/erc8107/contracts/ITrustRegistry.sol";

interface IENSRegistry {
    function owner(bytes32 node) external view returns (address);
    function setSubnodeOwner(bytes32 node, bytes32 label, address owner) external returns (bytes32);
}

/// Identity + trust layers on REAL mainnet ENS (fork). A PQ account owns an ENS name, manages it
/// through PQ-authorised `execute`, and signs ERC-8107 trust attestations through the UNMODIFIED
/// reference TrustRegistry via ERC-1271 bind-then-verify.
/// Requires MAINNET_RPC_URL (any non-archive endpoint works; the fork is taken at the latest block).
/// Registering the .eth name is simulated by impersonating the .eth registrar on the fork.
contract Erc8107ForkTest is PQAABase {
    using LmsTestSigner for LmsTestSigner.Key;

    IENSRegistry constant ENS = IENSRegistry(0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e);
    address constant NAME_WRAPPER = 0xD4416b13d2b3a9aBae7AcD5D6C2BbDBE25686401;
    uint256 constant RESOLVE_GAS = 50_000;
    bytes32 constant ETH_NODE = 0x93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae;
    bytes32 constant TRUST_TYPEHASH = keccak256(
        "TrustAttestation(bytes32 trustorNode,bytes32 trusteeNode,uint8 level,bytes32 scope,uint64 expiry,uint64 nonce)"
    );

    TrustRegistry registry;
    LmsTestSigner.Key agent;
    bytes32 trustorNode;
    bytes32 trusteeNode;
    uint256 grantId;
    bytes32[] items;

    function setUp() public {
        string memory rpc = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(rpc);
        emit log_named_uint("fork block", block.number);

        master = _key("ens-master");
        agent = _key("ens-agent");
        account = new PQAuthorityAccount(_keyId(master));
        // ERCs master's TrustRegistry takes (ens, nameWrapper); the Last Call proposal (ethereum/ERCs#2099)
        // adds resolveGas_ and its reference tests pass 50_000, the old fixed RESOLVE_GAS. Deploying from
        // the artifact with all three encoded works for both: a two-argument constructor decodes its
        // arguments and ignores the trailing word. The test cannot see which constructor ran, so a
        // constructor other than these two would go unnoticed here: scripts/erc8107-replay.sh checks
        // the constructor (KNOWN_CTORS) before running this test. Switch back to
        // `new TrustRegistry(...)` once the vendored copy has the three-argument constructor.
        registry = TrustRegistry(
            vm.deployCode("TrustRegistry.sol:TrustRegistry", abi.encode(address(ENS), NAME_WRAPPER, RESOLVE_GAS))
        );

        // Simulated registration: pqaa-<random>.eth owned (registry level) by the PQ account.
        bytes32 label = keccak256(abi.encodePacked("pqaa-demo-", vm.toString(block.number)));
        address ethRegistrar = ENS.owner(ETH_NODE);
        vm.prank(ethRegistrar);
        trustorNode = ENS.setSubnodeOwner(ETH_NODE, label, address(account));
        assertEq(ENS.owner(trustorNode), address(account));

        // The PQ master itself creates a subname for a peer agent: ENS management is PQ-authorised.
        bytes memory call =
            abi.encodeCall(IENSRegistry.setSubnodeOwner, (trustorNode, keccak256("peer"), address(0xBEEF)));
        assertTrue(_exec(master, 0, 0, address(ENS), 0, call, _noProofs()));
        trusteeNode = keccak256(abi.encodePacked(trustorNode, keccak256("peer")));
        assertEq(ENS.owner(trusteeNode), address(0xBEEF));

        // Master grants the agent key: may only approve TrustAttestation messages for this registry.
        bytes32 dom = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("TrustRegistry"),
                keccak256("1"),
                block.chainid,
                address(registry)
            )
        );
        items.push(_approveItem(dom, TRUST_TYPEHASH));
        grantId = _grant(master, _grantReq(0, 1, _keyId(agent), _scope(items), 0, 0, 10), _noProofs());
    }

    function _attestation(uint64 nonce) internal view returns (TrustAttestation memory) {
        return TrustAttestation({
            trustorNode: trustorNode,
            trusteeNode: trusteeNode,
            level: TrustLevel.Full,
            scope: bytes32(0),
            expiry: uint64(block.timestamp + 30 days),
            nonce: nonce
        });
    }

    function _approveAttestation(TrustAttestation memory att, uint256 leaf) internal returns (bytes32) {
        bytes32 dom = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("TrustRegistry"),
                keccak256("1"),
                block.chainid,
                address(registry)
            )
        );
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: grantId,
            nonce: leaf,
            domainSeparator: dom,
            typeHash: TRUST_TYPEHASH,
            encodedData: abi.encode(
                att.trustorNode, att.trusteeNode, uint8(att.level), att.scope, att.expiry, att.nonce
            ),
            approvalExpiry: uint64(block.timestamp + 1 hours),
            deadline: uint64(block.timestamp + 1 hours)
        });
        return account.approveTyped(r, _auth(agent, leaf, _approveHash(r), _single(_proof(items, 0))));
    }

    function test_pq_controller_sets_trust_on_mainnet_ens() public {
        TrustAttestation memory att = _attestation(1);
        bytes32 d = _approveAttestation(att, 0);
        assertEq(d, registry.hashAttestation(att), "digest must match ERC-8107");

        vm.prank(address(0x5E1A7E5)); // any relayer
        registry.setTrust(att, ""); // ECDSA recovery fails on empty bytes -> ERC-1271 path
        (TrustLevel level,) = registry.getTrust(trustorNode, trusteeNode, bytes32(0));
        assertEq(uint8(level), uint8(TrustLevel.Full));
    }

    function test_revoked_agent_cannot_attest() public {
        TrustAttestation memory att = _attestation(1);
        _approveAttestation(att, 0);
        uint64 dl = uint64(block.timestamp + 1 hours);
        account.revoke(0, 2, grantId, dl, _auth(master, 2, _revokeHash(0, 2, grantId, dl), _noProofs()));
        vm.expectRevert();
        registry.setTrust(att, "");
    }
}
