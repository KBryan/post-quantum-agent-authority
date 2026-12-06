// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";

/// Deploys one PQAuthorityAccount on Sepolia (testnet only; see scripts/sepolia/README.md).
///
///   PQAA_MASTER_KEY_ID  the keyId printed by `pqaa keygen` for a testnet LMS key
///
/// The deployer key never appears here: pass it to forge as an encrypted keystore account
/// (`--account <name>`). The script refuses any chain other than Sepolia, unless
/// PQAA_REHEARSAL=true, which also allows a local anvil chain (31337) for a dry rehearsal.
contract DeploySepolia is Script {
    uint256 internal constant SEPOLIA = 11155111;
    uint256 internal constant ANVIL = 31337;

    function run() external returns (PQAuthorityAccount account) {
        bool rehearsal = vm.envOr("PQAA_REHEARSAL", false);
        require(block.chainid == SEPOLIA || (rehearsal && block.chainid == ANVIL), "DeploySepolia: not Sepolia");
        bytes32 keyId = vm.envBytes32("PQAA_MASTER_KEY_ID");
        require(keyId != bytes32(0), "DeploySepolia: PQAA_MASTER_KEY_ID is zero");

        vm.startBroadcast();
        account = new PQAuthorityAccount(keyId);
        vm.stopBroadcast();

        require(account.masterKeyId() == keyId, "DeploySepolia: master key mismatch");
        console.log("chainId", block.chainid);
        console.log("PQAuthorityAccount", address(account));
        console.logBytes32(keyId);
    }
}
