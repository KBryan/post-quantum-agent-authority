// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// TEST-ONLY fixtures for the authority continuity study
// (docs/research/pq-authority-continuity/). They are deployed by
// frame/continuity/ on EELS and by contracts/test/continuity/*.t.sol in Foundry.
// Each is a plain OpenZeppelin token or a minimal application that authenticates
// an account by signature, so that its behaviour across a change of account
// authority can be observed. None of them is part of the PQAA account.

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {ERC20Permit} from "@openzeppelin/contracts/token/ERC20/extensions/ERC20Permit.sol";
import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import {ERC1155} from "@openzeppelin/contracts/token/ERC1155/ERC1155.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

/// ERC-20 with ERC-2612 permit (OpenZeppelin): permit authenticates with ecrecover only.
contract ContinuityToken is ERC20Permit {
    constructor(address holder, uint256 amount) ERC20("Continuity", "CTY") ERC20Permit("Continuity") {
        _mint(holder, amount);
    }
}

/// ERC-721 (OpenZeppelin), token 1 minted to `holder`.
contract ContinuityNft is ERC721 {
    constructor(address holder) ERC721("ContinuityNft", "CNFT") {
        _mint(holder, 1);
    }
}

/// ERC-1155 (OpenZeppelin), 10 of id 1 minted to `holder` without the receiver hook.
contract ContinuityMulti is ERC1155 {
    constructor(address holder) ERC1155("") {
        _mint(holder, 1, 10, "");
    }
}

/// An application that accepts a signed authorisation by ecrecover alone, as
/// pre-ERC-1271 applications do (e.g. off-chain order books, login challenges).
contract EcrecoverApp {
    mapping(address => uint256) public actions;

    function act(address user, bytes32 digest, bytes calldata signature) external returns (bool) {
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, signature);
        require(err == ECDSA.RecoverError.NoError && recovered == user, "bad signature");
        actions[user] += 1;
        return true;
    }
}

/// An application that accepts a signature through OpenZeppelin's SignatureChecker (v5.4): ECDSA for an
/// account without code, ERC-1271 for any account with code. This is the rule of the ERC-8001 reference, not
/// the ECDSA-first rule ERC-8107 requires.
contract SignatureCheckerApp {
    mapping(address => uint256) public actions;

    function act(address user, bytes32 digest, bytes calldata signature) external returns (bool) {
        require(SignatureChecker.isValidSignatureNow(user, digest, signature), "bad signature");
        actions[user] += 1;
        return true;
    }
}

/// An ERC-1271 smart account controlled by one secp256k1 owner key (participant C of the
/// study). It is a contract from deployment, never an EOA.
contract OwnerWallet {
    address public immutable owner;

    constructor(address owner_) {
        owner = owner_;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, signature);
        return err == ECDSA.RecoverError.NoError && recovered == owner ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }

    function execute(address target, bytes calldata data) external returns (bytes memory) {
        require(msg.sender == owner, "not owner");
        (bool ok, bytes memory ret) = target.call(data);
        require(ok, "call failed");
        return ret;
    }
}
