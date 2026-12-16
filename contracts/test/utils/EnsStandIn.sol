// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// TEST-ONLY stand-in for the ENS registry (ERC-137) and a forward address resolver, for local gas
/// runs without a mainnet fork (docs/research/arch-b-gas-study.md). It is NOT the ENS code: it
/// keeps one storage record per node and one address per node, so its gas is a lower bound on what
/// the mainnet registry and public resolver cost for the same calls. Results from it are labelled
/// as stand-in results.
contract EnsRegistryStandIn {
    struct Record {
        address owner;
        address resolver;
        uint64 ttl;
    }

    mapping(bytes32 => Record) internal records;
    mapping(address => mapping(address => bool)) internal operators;

    constructor() {
        records[bytes32(0)].owner = msg.sender;
    }

    modifier authorised(bytes32 node) {
        address o = records[node].owner;
        require(o == msg.sender || operators[o][msg.sender], "not authorised");
        _;
    }

    function setSubnodeOwner(bytes32 node, bytes32 label, address owner_)
        external
        authorised(node)
        returns (bytes32 sub)
    {
        sub = keccak256(abi.encodePacked(node, label));
        records[sub].owner = owner_;
    }

    function setSubnodeRecord(bytes32 node, bytes32 label, address owner_, address resolver_, uint64 ttl_)
        external
        authorised(node)
    {
        bytes32 sub = keccak256(abi.encodePacked(node, label));
        records[sub].owner = owner_;
        if (resolver_ != records[sub].resolver) records[sub].resolver = resolver_;
        if (ttl_ != records[sub].ttl) records[sub].ttl = ttl_;
    }

    function setApprovalForAll(address operator, bool approved) external {
        operators[msg.sender][operator] = approved;
    }

    function owner(bytes32 node) external view returns (address) {
        return records[node].owner;
    }

    function resolver(bytes32 node) external view returns (address) {
        return records[node].resolver;
    }

    function isApprovedForAll(address owner_, address operator) external view returns (bool) {
        return operators[owner_][operator];
    }
}

contract EnsResolverStandIn {
    EnsRegistryStandIn public immutable ens;
    mapping(bytes32 => address) internal addrs;

    constructor(EnsRegistryStandIn ens_) {
        ens = ens_;
    }

    function setAddr(bytes32 node, address a) external {
        address o = ens.owner(node);
        require(o == msg.sender || ens.isApprovedForAll(o, msg.sender), "not authorised");
        addrs[node] = a;
    }

    function addr(bytes32 node) external view returns (address payable) {
        return payable(addrs[node]);
    }
}
