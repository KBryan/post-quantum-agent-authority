// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {AgentCardBase, TestToken} from "./AgentCardBase.sol";
import {PQAuthorityAccount} from "../../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "../utils/LmsTestSigner.sol";

/// A card behind a real PQAuthorityAccount with three LMS keys: the owner's, the agent's and the freezer's.
abstract contract AgentCardSigned is AgentCardBase {
    using LmsTestSigner for LmsTestSigner.Key;

    LmsTestSigner.Key agent;
    LmsTestSigner.Key freezer;
    TestToken token;
    address card;
    uint256 agentGrant;
    uint256 freezeGrant;
    uint256 leaf; // the agent key's next leaf

    uint256 constant ON_CARD = 200e6;
    uint256 constant IN_ACCOUNT = 1_000e6;

    function _impl() internal pure virtual returns (Impl);

    function setUp() public {
        vm.warp(T0);
        master = _key("master");
        agent = _key("agent");
        freezer = _key("freezer");
        account = new PQAuthorityAccount(_keyId(master));
        token = new TestToken();
        card = _deploy(_impl(), _config(address(account), address(token)));
        agentGrant = _grantFor(0, agent, _paySel(_impl()));
        freezeGrant = _grantFor(1, freezer, _freezeSel(_impl()));

        // The owner funds the card with a signed transfer; the account keeps more tokens and ether.
        token.mint(address(account), ON_CARD + IN_ACCOUNT);
        vm.deal(address(account), 10 ether);
        assertTrue(_run(master, 0, 2, address(token), abi.encodeCall(TestToken.transfer, (card, ON_CARD))));
    }

    /// A grant for one function of the card: a one-item scope, so its root is the item and its proof empty.
    function _grantFor(uint256 q, LmsTestSigner.Key memory k, bytes4 selector) internal returns (uint256) {
        PQAuthorityAccount.GrantRequest memory r = _grantReq(0, q, _keyId(k), _callItem(card, selector), 0, 0, 32);
        r.validUntil = uint64(T0 + LIFE);
        return _grant(master, r, _noProofs());
    }

    function _proofFor(uint256 grantId) internal pure returns (bytes32[][] memory) {
        return grantId == 0 ? _noProofs() : _single(new bytes32[](0));
    }

    function _request(uint256 grantId, uint256 q, address target, bytes memory data)
        internal
        view
        returns (PQAuthorityAccount.ExecuteRequest memory)
    {
        return PQAuthorityAccount.ExecuteRequest({
            grantId: grantId,
            nonce: q,
            target: target,
            value: 0,
            data: data,
            callGas: 1_500_000, // a payment writes several new storage slots, which cost more at Amsterdam
            deadline: uint64(block.timestamp + 10 minutes)
        });
    }

    /// Signs with `k` and submits. Returns whether the inner call succeeded.
    function _run(LmsTestSigner.Key memory k, uint256 grantId, uint256 q, address target, bytes memory data)
        internal
        returns (bool ok)
    {
        PQAuthorityAccount.ExecuteRequest memory r = _request(grantId, q, target, data);
        PQAuthorityAccount.Auth memory a = _auth(k, q, _execHash(r), _proofFor(grantId));
        vm.prank(address(0x4E1A)); // anyone may submit
        (ok,) = account.execute(r, a);
    }

    function _runExpect(
        LmsTestSigner.Key memory k,
        uint256 grantId,
        uint256 q,
        address target,
        bytes memory data,
        bytes4 err
    ) internal {
        PQAuthorityAccount.ExecuteRequest memory r = _request(grantId, q, target, data);
        PQAuthorityAccount.Auth memory a = _auth(k, q, _execHash(r), _proofFor(grantId));
        vm.expectRevert(err);
        account.execute(r, a);
    }

    function _agentPays(address payee, uint256 amount, bytes32 ref) internal returns (bool) {
        return _run(agent, agentGrant, leaf++, card, _payData(_impl(), payee, amount, ref));
    }
}
