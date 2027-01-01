// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {ReachContract} from "../../verum/agent-commerce/generated/CommercePolicy.main.sol";

/// CommerceWorld deploys the generated policy from its artifact. `forge test` compiles only tests and what they import, so this file
/// has to be a test: without it a clean build has no such artifact.
contract GeneratedPolicyTest is Test {
    function test_the_generated_policy_fits_on_a_chain() public pure {
        assertLe(type(ReachContract).runtimeCode.length, 24_576); // EIP-170
    }
}
