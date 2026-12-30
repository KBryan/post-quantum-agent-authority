// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {AgentCard} from "../../src/AgentCard.sol";
import {ReachContract, T6} from "../../verum/agent-card/generated/AgentCard.main.sol";
import {PQAABase} from "../utils/PQAABase.sol";

contract TestToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    event Transfer(address indexed from, address indexed to, uint256 value);

    function mint(address to, uint256 v) external {
        balanceOf[to] += v;
    }

    function approve(address s, uint256 v) external returns (bool) {
        allowance[msg.sender][s] = v;
        return true;
    }

    function transfer(address to, uint256 v) external virtual returns (bool) {
        _move(msg.sender, to, v);
        return true;
    }

    function transferFrom(address f, address to, uint256 v) external virtual returns (bool) {
        allowance[f][msg.sender] -= v;
        _move(f, to, v);
        return true;
    }

    function _move(address f, address to, uint256 v) internal {
        balanceOf[f] -= v;
        balanceOf[to] += v;
        emit Transfer(f, to, v);
    }
}

/// The two implementations of specs/agent-spending-card.md behind one set of helpers, so that every
/// test runs against both. Both sides take calls from `account` only.
abstract contract AgentCardBase is PQAABase {
    enum Impl {
        SOLIDITY,
        VERUM
    }

    uint256 constant PER_PAYMENT = 5e6;
    uint256 constant PER_PERIOD = 50e6;
    uint256 constant PERIOD = 7 days;
    uint256 constant TOTAL = 200e6;
    uint256 constant LIFE = 30 days;
    uint256 constant T0 = 1_800_000_000;

    address constant SHOP = address(0x5401);
    address constant DATA = address(0x5402);
    address constant API = address(0x5403);
    address constant THIEF = address(0xBAD);

    function _config(address owner, address token) internal view returns (AgentCard.Config memory c) {
        c.account = owner;
        c.token = IERC20(token);
        c.payees = new address[](3);
        c.payees[0] = SHOP;
        c.payees[1] = DATA;
        c.payees[2] = API;
        c.maxPerPayment = PER_PAYMENT;
        c.maxPerPeriod = PER_PERIOD;
        c.period = PERIOD;
        c.maxTotal = TOTAL;
        c.expiry = block.timestamp + LIFE;
    }

    function _deploy(Impl impl, AgentCard.Config memory c) internal returns (address) {
        if (impl == Impl.SOLIDITY) return address(new AgentCard(c));
        address payable[16] memory payees;
        for (uint256 i; i < 16; ++i) {
            payees[i] = payable(c.payees[i < c.payees.length ? i : 0]); // repeat the first to fill the list
        }
        return address(
            new ReachContract(
                T6(
                    0,
                    payable(c.account),
                    payable(address(c.token)),
                    payees,
                    c.maxPerPayment,
                    c.maxPerPeriod,
                    c.period,
                    c.maxTotal,
                    c.expiry
                )
            )
        );
    }

    function _paySel(Impl impl) internal pure returns (bytes4) {
        return impl == Impl.SOLIDITY ? AgentCard.pay.selector : bytes4(keccak256("Card_pay(address,uint256,bytes32)"));
    }

    function _freezeSel(Impl impl) internal pure returns (bytes4) {
        return impl == Impl.SOLIDITY ? AgentCard.freeze.selector : bytes4(keccak256("Card_freeze()"));
    }

    function _closeSel(Impl impl) internal pure returns (bytes4) {
        return impl == Impl.SOLIDITY ? AgentCard.close.selector : bytes4(keccak256("Card_close()"));
    }

    function _payData(Impl impl, address payee, uint256 amount, bytes32 ref) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(_paySel(impl), payee, amount, ref);
    }
}
