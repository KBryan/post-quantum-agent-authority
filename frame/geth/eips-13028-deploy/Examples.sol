// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.26;
import {IAuthenticator} from "../eips-13025-vouch/All.sol";

// The two example authenticators of EIP-8571, with the constructor arguments of the first as constants.

interface ILeanSphincs {
    function verify(bytes calldata pk, bytes calldata message, bytes calldata sig) external pure returns (bool);
}

contract LeanSphincsAuthenticator is IAuthenticator {
    /// LEANSPHINCS_VERIFIER of EIP-8141.
    address private constant PROTOCOL_VERIFIER = address(0x81a3);
    uint256 private constant KEY_LENGTH = 40;
    uint256 private constant SIGNATURE_LENGTH = 6772;
    /// The gas of one call to the claim reader. In a transaction without frames the call halts and uses all of it.
    uint256 private constant CLAIM_GAS = 2000;

    /// The claim reader.
    address private constant _claims = address(0xC1A1);
    /// The leanSPHINCS verifier that runs in the EVM.
    ILeanSphincs private constant _verifier = ILeanSphincs(address(0xC1A2));


    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id) {
        if (data.length < KEY_LENGTH) return 0;
        bytes calldata key = data[:KEY_LENGTH];
        bytes memory message = abi.encodePacked(hash, bytes8(0));
        bool signed;
        if (data.length == KEY_LENGTH) {
            // The signature is in a proof frame.
            signed = _proven(key, message);
        } else if (data.length == KEY_LENGTH + SIGNATURE_LENGTH) {
            // The signature is in `data`.
            signed = _verifier.verify(key, message, data[KEY_LENGTH:]);
        }
        if (signed) id = keccak256(key);
    }

    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id) {
        // A message of 40 zero bytes stands for the hash of the transaction.
        if (data.length == KEY_LENGTH && _proven(data, new bytes(40))) id = keccak256(data);
    }

    /// Whether a proof frame of this transaction proves that `key` signed `message`. A call that fails is no claim.
    function _proven(bytes calldata key, bytes memory message) private view returns (bool) {
        (bool ok, bytes memory answer) =
            _claims.staticcall{gas: CLAIM_GAS}(abi.encodePacked(PROTOCOL_VERIFIER, uint8(40), uint8(40), key, message));
        return ok && answer.length == 32 && uint256(bytes32(answer)) == 1;
    }
}

contract MultisigAuthenticator is IAuthenticator {
    /// One key of the group: its id and the authenticator of its key type.
    struct Member {
        address authenticator;
        bytes32 id;
    }

    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 id) {
        return _group(data, false, hash);
    }

    function authenticateTransaction(bytes calldata data) external view returns (bytes32 id) {
        return _group(data, true, 0);
    }

    /// The id of the group in `data` if enough of its members signed, or zero.
    function _group(bytes calldata data, bool ofTransaction, bytes32 hash) private view returns (bytes32) {
        (uint256 threshold, Member[] memory members, bytes[] memory memberData) =
            abi.decode(data, (uint256, Member[], bytes[]));
        if (threshold == 0 || memberData.length != members.length) return 0;
        uint256 signed;
        bytes32 last;
        for (uint256 i; i < members.length; i++) {
            Member memory member = members[i];
            // The ids are in ascending order, so no key is in the list twice and counted twice.
            if (member.id <= last) return 0;
            last = member.id;
            // A member without data did not sign.
            if (memberData[i].length == 0) continue;
            IAuthenticator authenticator = IAuthenticator(member.authenticator);
            bytes32 signer = ofTransaction
                ? authenticator.authenticateTransaction(memberData[i])
                : authenticator.authenticate(hash, memberData[i]);
            if (signer == member.id) signed++;
        }
        return signed >= threshold ? keccak256(abi.encode(threshold, members)) : bytes32(0);
    }
}
