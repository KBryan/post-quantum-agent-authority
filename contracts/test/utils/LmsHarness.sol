// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LmsVerifier} from "../../src/LmsVerifier.sol";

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
}
