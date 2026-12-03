// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

/// Random sequences of operations, with an independent ghost model of what *should* be allowed.
/// Violations are recorded as flags and asserted by the invariants (spec section 8: P2, P4, P5, P6).
contract Handler is PQAABase {
    using LmsTestSigner for LmsTestSigner.Key;

    address payable constant BOB = payable(address(0xB0B));
    LmsTestSigner.Key[3] keys; // 0 = master, 1..2 = agents
    uint256[3] nextLeaf;
    bytes32[] items;

    // ghost model
    uint256[] public grantIds;
    mapping(uint256 => uint256) public keyOf; // grant -> key index
    mapping(uint256 => uint256) public initialBudget;
    mapping(uint256 => uint256) public maxUses;
    mapping(uint256 => uint256) public spent; // value through g or descendants
    mapping(uint256 => uint256) public uses;
    mapping(uint256 => bool) public ghostRevoked;
    mapping(uint256 => uint256) public parentOf;
    uint256 public totalSent;

    bool public violationReplay;
    bool public violationRevoked;
    bool public violationLeafReuse;
    bool public violationOverspend;

    PQAuthorityAccount.ExecuteRequest lastReq;
    PQAuthorityAccount.Auth lastAuth;
    bool haveLast;

    constructor(
        PQAuthorityAccount acct,
        LmsTestSigner.Key memory m,
        LmsTestSigner.Key memory a1,
        LmsTestSigner.Key memory a2
    ) {
        account = acct;
        keys[0] = m;
        keys[1] = a1;
        keys[2] = a2;
        items.push(_callItem(BOB, bytes4(0)));
        items.push(_delegateItem());
    }

    function _take(uint256 k) internal returns (bool ok, uint256 leaf) {
        if (nextLeaf[k] >= 32) return (false, 0);
        return (true, nextLeaf[k]++);
    }

    function _proofs(uint256 g, uint256 itemIdx) internal view returns (bytes32[][] memory p) {
        uint256 depth;
        for (uint256 c = g; c != 0; c = parentOf[c]) {
            depth++;
        }
        p = new bytes32[][](depth);
        for (uint256 i; i < depth; ++i) {
            p[i] = _proof(items, itemIdx);
        }
    }

    function _chainRevoked(uint256 g) internal view returns (bool) {
        for (uint256 c = g; c != 0; c = parentOf[c]) {
            if (ghostRevoked[c]) return true;
        }
        return false;
    }

    function masterGrant(uint8 agent, uint96 perCall, uint96 budget, uint8 usesSeed) external {
        uint256 ai = 1 + (agent % 2);
        (bool ok, uint256 leaf) = _take(0);
        if (!ok) return;
        PQAuthorityAccount.GrantRequest memory r = _grantReq(
            0,
            leaf,
            _keyId(keys[ai]),
            _scope(items),
            uint256(perCall) % 3 ether,
            uint256(budget) % 5 ether,
            uint32(1 + usesSeed % 8)
        );
        try account.grant(r, _auth(keys[0], leaf, _grantHash(r), _noProofs())) returns (uint256 id) {
            _record(id, ai, 0, r);
        } catch {}
    }

    function subGrant(uint256 parentSeed, uint8 agent, uint96 perCall, uint96 budget, uint8 usesSeed) external {
        if (grantIds.length == 0) return;
        uint256 p = grantIds[parentSeed % grantIds.length];
        uint256 signer = keyOf[p];
        (bool ok, uint256 leaf) = _take(signer);
        if (!ok) return;
        uint256 ai = 1 + (agent % 2);
        PQAuthorityAccount.GrantRequest memory r = _grantReq(
            p,
            leaf,
            _keyId(keys[ai]),
            _scope(items),
            uint256(perCall) % 3 ether,
            uint256(budget) % 5 ether,
            uint32(1 + usesSeed % 8)
        );
        try account.grant(r, _auth(keys[signer], leaf, _grantHash(r), _proofs(p, 1))) returns (uint256 id) {
            if (_chainRevoked(p)) violationRevoked = true;
            _record(id, ai, p, r);
            for (uint256 c = p; c != 0; c = parentOf[c]) {
                uses[c]++;
            }
        } catch {}
    }

    function exec(uint256 grantSeed, uint96 valueSeed) external {
        if (grantIds.length == 0) return;
        uint256 g = grantIds[grantSeed % grantIds.length];
        uint256 k = keyOf[g];
        (bool ok, uint256 leaf) = _take(k);
        if (!ok) return;
        uint256 value = uint256(valueSeed) % 2 ether;
        PQAuthorityAccount.ExecuteRequest memory r = PQAuthorityAccount.ExecuteRequest({
            grantId: g,
            nonce: leaf,
            target: BOB,
            value: value,
            data: "",
            callGas: 50_000,
            deadline: uint64(block.timestamp + 1 hours)
        });
        PQAuthorityAccount.Auth memory a = _auth(keys[k], leaf, _execHash(r), _proofs(g, 0));
        try account.execute(r, a) returns (bool success, bytes memory) {
            if (_chainRevoked(g)) violationRevoked = true;
            for (uint256 c = g; c != 0; c = parentOf[c]) {
                uses[c]++;
                if (success) spent[c] += value;
                if (spent[c] > initialBudget[c] || uses[c] > maxUses[c]) violationOverspend = true;
            }
            if (success) totalSent += value;
            lastReq = r;
            lastAuth = a;
            haveLast = true;
        } catch {}
    }

    function revoke(uint256 grantSeed) external {
        if (grantIds.length == 0) return;
        uint256 g = grantIds[grantSeed % grantIds.length];
        (bool ok, uint256 leaf) = _take(0);
        if (!ok) return;
        uint64 dl = uint64(block.timestamp + 1 hours);
        try account.revoke(0, leaf, g, dl, _auth(keys[0], leaf, _revokeHash(0, leaf, g, dl), _noProofs())) {
            ghostRevoked[g] = true;
        } catch {}
    }

    function warp(uint32 dt) external {
        vm.warp(block.timestamp + (dt % 2 hours));
    }

    /// P2/P3: re-submitting an accepted operation must always fail.
    function replay() external {
        if (!haveLast) return;
        try account.execute(lastReq, lastAuth) {
            violationReplay = true;
        } catch {}
    }

    /// P2: a second, different signature from an already-consumed leaf (simulated signer bug) must fail.
    function reuseLeaf(uint96 valueSeed) external {
        if (!haveLast) return;
        PQAuthorityAccount.ExecuteRequest memory r = lastReq;
        r.value = uint256(valueSeed) % 1 ether;
        r.deadline = uint64(block.timestamp + 1 hours);
        try account.execute(r, _auth(keys[keyOf[r.grantId]], r.nonce, _execHash(r), _proofs(r.grantId, 0))) {
            violationLeafReuse = true;
        } catch {}
    }

    function _record(uint256 id, uint256 ai, uint256 parent, PQAuthorityAccount.GrantRequest memory r) internal {
        grantIds.push(id);
        keyOf[id] = ai;
        parentOf[id] = parent;
        initialBudget[id] = r.valueBudget;
        maxUses[id] = r.maxUses;
    }

    function grantCount() external view returns (uint256) {
        return grantIds.length;
    }
}

contract PQAuthorityInvariantTest is Test {
    Handler handler;
    PQAuthorityAccount acct;
    uint256 constant FUNDING = 1000 ether;

    function setUp() public {
        LmsTestSigner.Key memory m = LmsTestSigner.keygen(keccak256("inv-master"), bytes16(uint128(1)), 5, 3);
        LmsTestSigner.Key memory a1 = LmsTestSigner.keygen(keccak256("inv-a1"), bytes16(uint128(2)), 5, 3);
        LmsTestSigner.Key memory a2 = LmsTestSigner.keygen(keccak256("inv-a2"), bytes16(uint128(3)), 5, 3);
        acct = new PQAuthorityAccount(keccak256(abi.encodePacked(uint8(1), LmsTestSigner.publicKey(m))));
        vm.deal(address(acct), FUNDING);
        handler = new Handler(acct, m, a1, a2);
        targetContract(address(handler));
    }

    function invariant_no_replay() public view {
        assertFalse(handler.violationReplay(), "P2/P3 replay accepted");
    }

    function invariant_no_leaf_reuse() public view {
        assertFalse(handler.violationLeafReuse(), "P2 second signature from a consumed leaf accepted");
    }

    function invariant_revocation() public view {
        assertFalse(handler.violationRevoked(), "P5 operation through revoked chain succeeded");
    }

    function invariant_bounded() public view {
        assertFalse(handler.violationOverspend(), "P4/P6 budget or uses exceeded on some ancestor");
    }

    /// On-chain budgets equal the ghost model exactly, for every grant ever created.
    function invariant_budget_accounting() public view {
        uint256 n = handler.grantCount();
        for (uint256 i; i < n; ++i) {
            uint256 g = handler.grantIds(i);
            PQAuthorityAccount.Grant memory gr = acct.getGrant(g);
            assertEq(gr.valueBudget, handler.initialBudget(g) - handler.spent(g), "budget");
            assertEq(uint256(gr.usesLeft), handler.maxUses(g) - handler.uses(g), "uses");
        }
    }

    function invariant_balance_conservation() public view {
        assertEq(address(acct).balance, FUNDING - handler.totalSent());
    }
}
