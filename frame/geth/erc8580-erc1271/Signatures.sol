// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

import {ApprovalLevel, Statement, Frame, STORE, VERIFIER, RECENT_ROOT, STATE_ROOT_SOURCE_ID, MAX_ROOT_AGE} from "../erc8580-upgrade/Keystore.sol";

// Test contracts: ERC-1271 for accounts controlled by ERC-8580 (ethereum/ERCs#2413 at fff889cf). Not for production.

/// Both designs, with everything that they share. `ApprovalLevel` is the account of ../erc8580-upgrade.
abstract contract Signs is ApprovalLevel {
    /// The sighash that the policy signs for a hash given by an app.
    function sighash(bytes32 hash) public view virtual returns (bytes32);
    /// is_update of the proof.
    function level() internal pure virtual returns (bool) { return false; }
    /// Is there a valid proof of st for message?
    function proven(Statement memory st, bytes32 message, bytes memory body) internal view virtual returns (bool);

    /// signature = abi.encode(slot of the root, root, body); body is empty if the proof is in a frame.
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (uint64 slot, bytes32 root, bytes memory body) = abi.decode(signature, (uint64, bytes32, bytes));
        // The recent root contract accepts this call from any code, not only as a frame. It checks the root and its age.
        (bool fresh,) = RECENT_ROOT.staticcall(abi.encodePacked(STATE_ROOT_SOURCE_ID, slot, root, MAX_ROOT_AGE));
        if (!fresh) return 0xffffffff;
        Statement memory st = Statement(
            false, level(), keccak256(abi.encodePacked(uint64(block.chainid), address(this))), root, senderPolicyHash, 0, 0
        );
        return proven(st, sighash(hash), body) ? this.isValidSignature.selector : bytes4(0xffffffff);
    }
}

/// Design A: the proof is in the signature, and the account calls the verifier.
abstract contract Direct is Signs {
    function proven(Statement memory st, bytes32 message, bytes memory body) internal view override returns (bool ok) {
        (ok,) = VERIFIER.staticcall(abi.encodePacked(uint8(32), uint8(32), keccak256(abi.encode(st)), message, body));
    }
}

/// Design B: the proof is in a proof frame of the same transaction.
abstract contract Framed is Signs {
    function proven(Statement memory st, bytes32 message, bytes memory) internal view override returns (bool) {
        return Frame.proven(st, message);
    }
}

/// sighash is the app's hash, unchanged.
abstract contract Raw is Signs {
    function sighash(bytes32 hash) public pure override returns (bytes32) { return hash; }
}

/// sighash binds the purpose, the chain and the account.
abstract contract Tagged is Signs {
    function sighash(bytes32 hash) public view override returns (bytes32) {
        return keccak256(abi.encode(keccak256("ERC-8580 ERC-1271 signature"), block.chainid, address(this), hash));
    }
}

contract DirectRaw is Direct, Raw {}
contract DirectTagged is Direct, Tagged {}
contract FramedRaw is Framed, Raw {}
contract FramedTagged is Framed, Tagged {}
/// A signature needs the approval that `set` needs.
contract DirectTaggedUpdate is Direct, Tagged {
    function level() internal pure override returns (bool) { return true; }
}

/// Design A with an expiry that the policy signs and the account checks. signature = expiry (32 bytes) || abi.encode(slot, root, proof).
contract DirectExpiring is ApprovalLevel {
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        uint256 expiry = uint256(bytes32(signature[:32]));
        if (block.timestamp > expiry) return 0xffffffff;
        (uint64 slot, bytes32 root, bytes memory body) = abi.decode(signature[32:], (uint64, bytes32, bytes));
        (bool ok,) = RECENT_ROOT.staticcall(abi.encodePacked(STATE_ROOT_SOURCE_ID, slot, root, MAX_ROOT_AGE));
        if (!ok) return 0xffffffff;
        Statement memory st = Statement(
            false, false, keccak256(abi.encodePacked(uint64(block.chainid), address(this))), root, senderPolicyHash, 0, 0
        );
        bytes32 message = keccak256(abi.encode(keccak256("ERC-8580 ERC-1271 signature with expiry"), block.chainid, address(this), expiry, hash));
        (ok,) = VERIFIER.staticcall(abi.encodePacked(uint8(32), uint8(32), keccak256(abi.encode(st)), message, body));
        return ok ? this.isValidSignature.selector : bytes4(0xffffffff);
    }
}

interface IERC1271 { function isValidSignature(bytes32, bytes calldata) external view returns (bytes4); }

/// A token with a permit that takes ERC-1271 signatures. The signed message names the owner.
contract Token {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => uint256) public nonces;

    function digest(address owner, address spender, uint256 value, uint256 deadline) public view returns (bytes32) {
        return keccak256(abi.encode("permit", block.chainid, address(this), owner, spender, value, nonces[owner], deadline));
    }
    function permit(address owner, address spender, uint256 value, uint256 deadline, bytes calldata signature) external {
        require(block.timestamp <= deadline, "deadline");
        bytes32 d = digest(owner, spender, value, deadline);
        require(IERC1271(owner).isValidSignature(d, signature) == IERC1271.isValidSignature.selector, "bad signature");
        nonces[owner]++;
        allowance[owner][spender] = value;
    }
    function transferFrom(address from, address to, uint256 value) external {
        allowance[from][msg.sender] -= value;
        balanceOf[from] -= value;
        balanceOf[to] += value;
    }
}

/// An app whose signed message does not name the signer.
contract Ballot {
    mapping(address => uint256) public choices;

    function digest(uint256 choice) public view returns (bytes32) {
        return keccak256(abi.encode("vote", block.chainid, address(this), choice));
    }
    function vote(address voter, uint256 choice, bytes calldata signature) external {
        require(IERC1271(voter).isValidSignature(digest(choice), signature) == IERC1271.isValidSignature.selector, "bad signature");
        choices[voter] = choice;
    }
}
