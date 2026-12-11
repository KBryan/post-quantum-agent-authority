// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LmsVerifierN24} from "./LmsVerifierN24.sol";

/// @dev Exposes the test-only N24 verifier over calldata.
contract LmsN24Harness {
    function verify(bytes calldata pub, bytes calldata sig, bytes calldata message)
        external
        view
        returns (bool ok, uint256 q)
    {
        return LmsVerifierN24.verify(pub, sig, message);
    }

    /// Gas of the verification alone over a 32-byte digest, measured inside this call, as
    /// LmsHarness.verifySingleLevelGas does for N32 (it includes the same abi.encodePacked of the
    /// digest that LmsVerifier.verifySingleLevel makes).
    function verifyGas(bytes calldata pub, bytes calldata sig, bytes32 digest)
        external
        view
        returns (bool ok, uint256 gasUsed)
    {
        uint256 g = gasleft();
        (ok,) = LmsVerifierN24.verify(pub, sig, abi.encodePacked(digest));
        gasUsed = g - gasleft();
    }
}
