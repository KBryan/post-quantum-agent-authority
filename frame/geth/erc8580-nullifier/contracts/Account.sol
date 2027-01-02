// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {Store} from "./Store.sol";

interface IEscapeVerifier {
    function verifyProof(bytes calldata proof, uint256[4] calldata input) external view;
}

/// An account that spends through the escape hatch: it reads the store in the current state instead of
/// taking a branch against a recent root. With `checkNullifier` false it only checks that the commitment is in
/// the store, which is the variant that does not need nAn.
contract Account {
    Store public immutable store;
    IEscapeVerifier public immutable verifier;
    uint256 public immutable senderPolicyHash;
    bool public immutable checkNullifier;
    uint256 public nonce;

    event Spent(uint256 commitment, uint256 nullifier, address to, uint256 value);

    constructor(Store s, IEscapeVerifier v, uint256 sph, bool check) payable {
        store = s;
        verifier = v;
        senderPolicyHash = sph;
        checkNullifier = check;
    }

    receive() external payable {}

    function sighashFor(address to, uint256 value) public view returns (uint256) {
        return uint256(keccak256(abi.encode(block.chainid, address(this), to, value, nonce))) >> 3;
    }

    function escapeSpend(address to, uint256 value, uint256 commitment, uint256 nullifier, bytes calldata proof)
        external
    {
        if (checkNullifier) {
            require(store.isLive(commitment, nullifier), "not live");
        } else {
            require(commitment == 0 || store.commitments(commitment), "unknown commitment");
        }
        verifier.verifyProof(proof, [commitment, nullifier, senderPolicyHash, sighashFor(to, value)]);
        nonce++;
        (bool ok,) = to.call{value: value}("");
        require(ok, "transfer");
        emit Spent(commitment, nullifier, to, value);
    }
}
