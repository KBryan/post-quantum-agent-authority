// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// Stand-ins for the default account code of EIP-8141: `isValidSignature` for one fixed ECDSA key.
/// They differ only in the message that the key signs. There is no Keystore and no authenticator.
abstract contract StandIn {
    address constant KEY = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8; // anvil's public test key 1

    function message(bytes32 hash) public view virtual returns (bytes32);

    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4) {
        if (sig.length != 65) return 0xffffffff;
        address signer = ecrecover(message(hash), uint8(sig[64]), bytes32(sig[:32]), bytes32(sig[32:64]));
        return signer == KEY ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}

/// The message of EIPs#13025.
contract AsWritten is StandIn {
    function message(bytes32 hash) public view override returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1900", address(this), hash));
    }
}

/// The same message with the chain ID added.
contract WithChainId is StandIn {
    function message(bytes32 hash) public view override returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1900", address(this), block.chainid, hash));
    }
}
