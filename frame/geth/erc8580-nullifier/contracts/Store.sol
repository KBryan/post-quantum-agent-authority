// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

interface IUpdateVerifier {
    function verifyProof(bytes calldata proof, uint256[5] calldata input) external view;
}

/// Policy store of the commitment and nullifier proposal (ERCs#2413, comment 8290899452). Commitments go into an
/// append-only SHA-256 tree so an update can prove its current commitment privately; spent nonces go into
/// `nullifiers`.
contract Store {
    uint256 public constant DEPTH = 8;
    uint256 public constant MAX_ROOT_AGE = 64;

    IUpdateVerifier public immutable verifier;
    mapping(uint256 => bool) public commitments;
    mapping(uint256 => bool) public nullifiers;
    mapping(bytes32 => bool) public knownRoot;
    mapping(bytes32 => uint256) public replacedAt;
    bytes32 public root;
    uint256 public nextIndex;
    bytes32[DEPTH] private filled;
    bytes32[DEPTH] private zeros;

    event Updated(uint256 nullifier, uint256 newCommitment, bytes32 citedRoot);

    constructor(IUpdateVerifier v) {
        verifier = v;
        bytes32 z = bytes32(0);
        for (uint256 d = 0; d < DEPTH; d++) {
            zeros[d] = z;
            z = sha256(abi.encodePacked(z, z));
        }
        root = z;
        knownRoot[z] = true;
    }

    function isRecent(bytes32 r) public view returns (bool) {
        return knownRoot[r] && (r == root || block.number <= replacedAt[r] + MAX_ROOT_AGE);
    }

    /// True if the commitment is in the store (or is 0, the default policy) and its nonce is not spent.
    function isLive(uint256 commitment, uint256 nullifier) external view returns (bool) {
        return (commitment == 0 || commitments[commitment]) && !nullifiers[nullifier];
    }

    function update(uint256 nullifier, uint256 newCommitment, bytes32 citedRoot, bytes calldata proof) external {
        require(isRecent(citedRoot), "root");
        require(!nullifiers[nullifier], "nullified");
        require(newCommitment != 0 && !commitments[newCommitment], "commitment");
        uint256 sighash = uint256(keccak256(abi.encode(block.chainid, address(this), nullifier, newCommitment))) >> 3;
        uint256 r = uint256(citedRoot);
        verifier.verifyProof(proof, [nullifier, newCommitment, r >> 128, r & type(uint128).max, sighash]);
        nullifiers[nullifier] = true;
        commitments[newCommitment] = true;
        _insert(bytes32(newCommitment));
        emit Updated(nullifier, newCommitment, citedRoot);
    }

    function _insert(bytes32 leaf) private {
        uint256 i = nextIndex;
        require(i < 2 ** DEPTH, "full");
        bytes32 cur = leaf;
        for (uint256 d = 0; d < DEPTH; d++) {
            if (i % 2 == 0) {
                filled[d] = cur;
                cur = sha256(abi.encodePacked(cur, zeros[d]));
            } else {
                cur = sha256(abi.encodePacked(filled[d], cur));
            }
            i /= 2;
        }
        nextIndex++;
        replacedAt[root] = block.number;
        root = cur;
        knownRoot[cur] = true;
    }
}
