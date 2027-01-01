// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// TEST-ONLY model of the EIP-8585 rules that decide what ECRECOVER returns
/// (docs/research/pq-authority-continuity/eip-8585-codeless-migration.md).
/// Text modelled: ethereum/EIPs 13161a65, EIPS/eip-8585.md.
///
/// A claim is recorded with `prove`, which stands for a PROOF frame whose proof verified. No signature scheme
/// other than secp256k1 recovery is executed, and gas is not modelled.
contract Eip8585Model {
    address public constant SECP256K1_VERIFIER = address(0x100001);
    address public constant THRESHOLD_VERIFIER = address(0x100002);

    enum Rule {
        Unchanged, // today's precompile: a keystore exists, ECRECOVER does not read it
        Only8151, // EIP-8151's code check, no keystore check
        As8585, // EIP-8585 as written: empty if the signer has a record AND is an EOA
        Record8585, // proposed: empty if the signer has a record, whatever its code
        Both // EIP-8585 as written and EIP-8151
    }

    struct Record {
        address verifier;
        bytes key;
    }

    mapping(address => Record) internal records;
    mapping(bytes32 => bool) internal claims;
    uint256 internal txId; // claims hold only within one transaction

    function newTransaction() external {
        txId++;
    }

    function prove(address verifier, bytes memory key, bytes32 message) public {
        claims[keccak256(abi.encode(txId, verifier, key, message))] = true;
    }

    /// threshold_verifier of the EIP's examples: proves `virtualKey(t, members)` once t members are proved.
    function proveThreshold(uint256 t, Record[] memory members, bytes32 message) external {
        uint256 n;
        for (uint256 i; i < members.length; i++) {
            if (proves(members[i].verifier, members[i].key, message)) n++;
        }
        require(n >= t, "threshold not met");
        prove(THRESHOLD_VERIFIER, virtualKey(t, members), message);
    }

    function virtualKey(uint256 t, Record[] memory members) public pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode(t, members)));
    }

    function proves(address verifier, bytes memory key, bytes32 message) public view returns (bool) {
        return claims[keccak256(abi.encode(txId, verifier, key, message))];
    }

    function hasRecord(address account) public view returns (bool) {
        return records[account].verifier != address(0);
    }

    function isEoa(address account) public view returns (bool) {
        bytes memory c = account.code;
        return c.length == 0 || (c.length == 23 && c[0] == 0xef && c[1] == 0x01 && c[2] == 0x00);
    }

    /// `authenticates` for an account with a record, or for its original ECDSA key. The derived-address branch of
    /// new post-quantum EOAs is left out: this study is about existing accounts.
    function authenticates(address account, bytes32 message) public view returns (bool) {
        Record storage r = records[account];
        if (r.verifier != address(0)) return proves(r.verifier, r.key, message);
        return proves(SECP256K1_VERIFIER, abi.encode(account), message);
    }

    /// One transaction of `account` that calls setKey: the current key authenticates it, the new key is proved.
    function setKey(address account, address verifier, bytes calldata key, bytes32 sigHash) external {
        require(isEoa(account), "not an EOA");
        require(authenticates(account, sigHash), "not authenticated");
        require(proves(verifier, key, sigHash), "new key not proved");
        records[account] = Record(verifier, key);
    }

    function boundMessage(address account, bytes32 hash) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1900", account, hash));
    }

    /// Output of the precompile under `rule`. `recovered` is what today's precompile returns for the input.
    function output(Rule rule, bytes32 hash, uint8 v, bytes32 r, bytes32 s, address recovered)
        external
        view
        returns (bytes memory)
    {
        bool is8585 = rule == Rule.As8585 || rule == Rule.Record8585 || rule == Rule.Both;
        if (r == 0 && is8585) {
            if (v != 27 || uint256(s) >> 160 != 0) return "";
            address account = address(uint160(uint256(s)));
            return
                isEoa(account) && authenticates(account, boundMessage(account, hash)) ? abi.encode(account) : bytes("");
        }
        if (recovered == address(0)) return "";
        if ((rule == Rule.Only8151 || rule == Rule.Both) && !isEoa(recovered)) return "";
        if (hasRecord(recovered)) {
            if (rule == Rule.Record8585) return "";
            if (is8585 && isEoa(recovered)) return "";
        }
        return abi.encode(recovered);
    }
}
