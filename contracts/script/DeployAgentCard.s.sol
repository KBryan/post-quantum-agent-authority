// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {AgentCard} from "../src/AgentCard.sol";

/// A worthless test token with 6 decimals. Its whole supply goes to one account.
contract DemoToken is ERC20 {
    constructor(address to) ERC20("PQAA Demo Dollar (worthless)", "DEMO") {
        _mint(to, 1_000e6);
    }

    function decimals() public pure override returns (uint8) {
        return 6;
    }
}

/// Deploys a DemoToken and an AgentCard on Sepolia (testnet only; scripts/sepolia/agent-card-demo.md),
/// with the demo limits of specs/agent-spending-card.md.
///
///   PQAA_ACCOUNT  the PQAuthorityAccount that owns the card and gets the tokens
///
/// It refuses any chain other than Sepolia, unless PQAA_REHEARSAL=true, which also allows anvil (31337).
contract DeployAgentCard is Script {
    uint256 internal constant SEPOLIA = 11155111;
    uint256 internal constant ANVIL = 31337;

    function run() external returns (DemoToken token, AgentCard card) {
        bool rehearsal = vm.envOr("PQAA_REHEARSAL", false);
        require(block.chainid == SEPOLIA || (rehearsal && block.chainid == ANVIL), "DeployAgentCard: not Sepolia");
        address account = vm.envAddress("PQAA_ACCOUNT");
        require(account.code.length != 0, "DeployAgentCard: PQAA_ACCOUNT has no code");

        AgentCard.Config memory c;
        c.account = account;
        c.payees = new address[](3);
        c.payees[0] = _payee("shop");
        c.payees[1] = _payee("data");
        c.payees[2] = _payee("api");
        c.maxPerPayment = 5e6;
        c.maxPerPeriod = 50e6;
        c.period = 7 days;
        c.maxTotal = 200e6;
        c.expiry = block.timestamp + 30 days;

        vm.startBroadcast();
        token = new DemoToken(account);
        c.token = token;
        card = new AgentCard(c);
        vm.stopBroadcast();

        console.log("DemoToken", address(token));
        console.log("AgentCard", address(card));
    }

    /// Addresses that nobody holds a key for: the demo's payees only receive worthless tokens.
    function _payee(string memory name) internal pure returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked("pqaa.demo.", name)))));
    }
}
