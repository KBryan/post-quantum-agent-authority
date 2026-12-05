// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LmsVerifier} from "../../src/LmsVerifier.sol";
import {LmsVerifierReference} from "./LmsVerifierReference.sol";

/// @dev Exposes the library over calldata so tests can measure and call it directly.
contract LmsHarness {
    function verifyHss(bytes calldata pub, bytes calldata sig, bytes calldata message)
        external
        view
        returns (bool ok, uint256 index)
    {
        return LmsVerifier.verifyHss(pub, sig, message);
    }

    function verifySingleLevel(bytes calldata pub, bytes calldata sig, bytes32 digest)
        external
        view
        returns (bool ok, uint256 q)
    {
        return LmsVerifier.verifySingleLevel(pub, sig, digest);
    }

    /// Gas of the verification alone, measured inside this call. Measuring from the caller would
    /// also charge the caller's memory expansion when it ABI-encodes the arguments, which grows
    /// with whatever the caller allocated before (in a test, the signer's work).
    function verifySingleLevelGas(bytes calldata pub, bytes calldata sig, bytes32 digest)
        external
        view
        returns (bool ok, uint256 gasUsed)
    {
        uint256 g = gasleft();
        (ok,) = LmsVerifier.verifySingleLevel(pub, sig, digest);
        gasUsed = g - gasleft();
    }

    /// The pre-assembly verifier, kept as the oracle for differential tests.
    function referenceVerifyHss(bytes calldata pub, bytes calldata sig, bytes calldata message)
        external
        view
        returns (bool ok, uint256 index)
    {
        return LmsVerifierReference.verifyHss(pub, sig, message);
    }
}
