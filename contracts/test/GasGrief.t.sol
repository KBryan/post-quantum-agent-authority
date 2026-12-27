// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {PQAABase} from "./utils/PQAABase.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

/// Honest target that needs nearly all of the gas the signer asked for.
contract GasHungry {
    uint256 public hits;

    fallback() external payable {
        if (gasleft() < 480_000) revert("underfunded");
        hits += 1;
    }
}

/// Records the gas it receives. With value, the EVM adds the 2,300 stipend, the same at every outer gas limit.
contract Meter {
    uint256 public got;

    fallback() external payable {
        got = gasleft();
    }
}

/// Succeeds with the whole signed callGas (CALL_GAS, plus the 2,300 stipend of a call with value) and
/// reverts early with even slightly less, so the post-check in execute cannot see the shortfall.
contract NeedsFullCallGas {
    fallback() external payable {
        if (gasleft() < 502_200) revert("underfunded");
    }
}

/// Honest targets for the P8 cases: one reverts on purpose, one uses all the gas it is given.
contract Target {
    function fail() external payable {
        revert("nope");
    }

    function burn() external payable {
        while (true) {}
    }
}

/// Same calldata either way; a storage flag chooses whether poke() returns at once or uses all its gas.
contract Switch {
    bool public burnMode;

    function setBurn(bool b) external {
        burnMode = b;
    }

    function poke() external payable {
        if (burnMode) {
            while (true) {}
        }
    }
}

/// Returns `size` bytes of zeros: a return bomb when size is large. The memory it returns from is
/// paid for out of its own callGas.
contract ReturnBomb {
    uint256 public size;

    function setSize(uint256 s) external {
        size = s;
    }

    fallback() external {
        uint256 s = size;
        assembly {
            return(0, s)
        }
    }
}

/// P8/P9: the pre-call check `gasleft() >= callGas + callGas/63 + 10_000` runs before r.data is
/// copied to memory for the CALL. With large calldata the copy costs more than the 10_000 margin,
/// so a relayer can pick a gas limit at which execute() succeeds (leaf + use consumed) while the
/// inner call gets less than callGas and fails.
contract GasGriefTest is PQAABase {
    using LmsTestSigner for LmsTestSigner.Key;

    GasHungry target;

    function setUp() public {
        master = _key("master");
        account = new PQAuthorityAccount(_keyId(master));
        target = new GasHungry();
    }

    function test_relayer_burns_leaf_with_large_calldata() public {
        // Zero-filled: memory expansion for the copy depends only on length. (With every byte set
        // to 0xab, execute() runs out of gas before reaching the gas check at every limit below
        // ~2.4M, and above it the inner call is fully funded, so that variant never shows the bug.)
        bytes memory data = new bytes(100_004);
        data[0] = 0xde; // any selector: the target has only a fallback

        PQAuthorityAccount.ExecuteRequest memory r = PQAuthorityAccount.ExecuteRequest({
            grantId: 0,
            nonce: 3,
            target: address(target),
            value: 0,
            data: data,
            callGas: 500_000,
            deadline: type(uint64).max
        });
        PQAuthorityAccount.Auth memory a = _auth(master, 3, _execHash(r), _noProofs());
        bytes memory cd = abi.encodeCall(PQAuthorityAccount.execute, (r, a));

        // Lowest gas at which the outer call goes through.
        uint256 lo = 100_000;
        uint256 hi = 30_000_000;
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            uint256 snap = vm.snapshotState();
            (bool ok,) = address(account).call{gas: mid}(cd);
            vm.revertToState(snap);
            if (ok) hi = mid;
            else lo = mid;
        }

        (bool outerOk, bytes memory ret) = address(account).call{gas: hi}(cd);
        assertTrue(outerOk, "outer call should succeed at the threshold");
        (bool innerOk,) = abi.decode(ret, (bool, bytes));
        assertTrue(account.isNonceUsed(_keyId(master), 3), "leaf consumed");
        // Expected to FAIL against the current contract: the inner call was under-funded.
        assertTrue(innerOk, "relayer under-funded the inner call but the leaf was burnt");
    }

    // ───────── full forwarding at the tightest gas limit ─────────

    uint256 constant CALL_GAS = 500_000;
    uint256 nextNonce = 10;

    function _request(address to, uint256 value, bytes memory data) internal returns (bytes memory cd, uint256 nonce) {
        nonce = nextNonce++;
        PQAuthorityAccount.ExecuteRequest memory r = PQAuthorityAccount.ExecuteRequest({
            grantId: 0,
            nonce: nonce,
            target: to,
            value: value,
            data: data,
            callGas: CALL_GAS,
            deadline: type(uint64).max
        });
        cd = abi.encodeCall(PQAuthorityAccount.execute, (r, _auth(master, nonce, _execHash(r), _noProofs())));
    }

    /// Calls execute with `gas`, with every address in `cold` made cold first (as in a fresh transaction).
    function _call(bytes memory cd, uint256 gas, address[] memory cold) internal returns (bool ok, bytes memory ret) {
        for (uint256 i; i < cold.length; ++i) {
            vm.cool(cold[i]);
        }
        (ok, ret) = address(account).call{gas: gas}(cd);
    }

    /// Lowest outer gas limit at which execute does not revert.
    function _lowestOk(bytes memory cd, address[] memory cold) internal returns (uint256 hi) {
        uint256 lo = 50_000;
        hi = 30_000_000;
        while (hi - lo > 1) {
            uint256 mid = (lo + hi) / 2;
            uint256 snap = vm.snapshotState();
            (bool ok,) = _call(cd, mid, cold);
            vm.revertToState(snap);
            if (ok) hi = mid;
            else lo = mid;
        }
    }

    /// At the lowest gas limit execute accepts, the target receives exactly what it receives with
    /// ample gas: the whole signed callGas.
    function _assertFullForwarding(address to, address meterAt, uint256 value, uint256 len, address[] memory cold)
        internal
    {
        vm.deal(address(account), 10 ether);
        bytes memory data = new bytes(len);
        (bytes memory cd, uint256 nonce) = _request(to, value, data);

        uint256 snap = vm.snapshotState();
        (bool okAmple,) = _call(cd, 20_000_000, cold);
        assertTrue(okAmple);
        uint256 gotAmple = Meter(payable(meterAt)).got();
        vm.revertToState(snap);

        uint256 tight = _lowestOk(cd, cold);
        (bool ok, bytes memory ret) = _call(cd, tight, cold);
        assertTrue(ok, "execute at the tightest limit");
        (bool inner,) = abi.decode(ret, (bool, bytes));
        assertTrue(inner, "inner call");
        assertTrue(account.isNonceUsed(_keyId(master), nonce), "leaf consumed");
        assertEq(Meter(payable(meterAt)).got(), gotAmple, "target received less than callGas");
    }

    function _cold(address a, address b) internal pure returns (address[] memory c) {
        c = new address[](2);
        c[0] = a;
        c[1] = b;
    }

    function test_tightest_gas_forwards_full_callGas_large_calldata() public {
        Meter m = new Meter();
        _assertFullForwarding(address(m), address(m), 0, 100_004, _cold(address(m), address(m)));
    }

    function test_tightest_gas_forwards_full_callGas_value_cold_target() public {
        Meter m = new Meter();
        _assertFullForwarding(address(m), address(m), 1, 0, _cold(address(m), address(m)));
    }

    function test_tightest_gas_forwards_full_callGas_value_large_calldata() public {
        Meter m = new Meter();
        _assertFullForwarding(address(m), address(m), 1 ether, 100_004, _cold(address(m), address(m)));
    }

    /// EIP-7702: an EOA delegated to Meter. CALL also pays to load the delegate's code.
    function test_tightest_gas_forwards_full_callGas_delegated_eoa_with_value() public {
        Meter impl = new Meter();
        address eoa = address(0xA11CE);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", address(impl)));
        _assertFullForwarding(eoa, eoa, 1 ether, 4_004, _cold(eoa, address(impl)));
    }

    /// forge-config: default.fuzz.runs = 24
    function testFuzz_tightest_gas_forwards_full_callGas(uint256 len, bool withValue) public {
        len = bound(len, 0, 120_000);
        Meter m = new Meter();
        _assertFullForwarding(address(m), address(m), withValue ? 1 : 0, len, _cold(address(m), address(m)));
    }

    /// The attack the tests above rule out: at the lowest gas limit execute accepts, a relayer
    /// must not be able to make a target fail that succeeds with the signed callGas.
    function _assertLeafNotBurnt(address to, address codeAt) internal {
        vm.deal(address(account), 10 ether);
        address[] memory cold = _cold(to, codeAt);
        (bytes memory cd, uint256 nonce) = _request(to, 1, "");
        (bool ok, bytes memory ret) = _call(cd, _lowestOk(cd, cold), cold);
        assertTrue(ok, "execute at the tightest limit");
        assertTrue(account.isNonceUsed(_keyId(master), nonce), "leaf consumed");
        (bool inner,) = abi.decode(ret, (bool, bytes));
        assertTrue(inner, "leaf burnt: the inner call was under-funded");
    }

    function test_relayer_cannot_burn_leaf_with_value_delegated_eoa() public {
        address impl = address(new NeedsFullCallGas());
        address eoa = address(0xA11CE);
        vm.etch(eoa, abi.encodePacked(hex"ef0100", impl));
        _assertLeafNotBurnt(eoa, impl);
    }

    // ───────── honest failures are still consumed (P8 unchanged) ─────────

    /// Item 5: a target that reverts on purpose, with ample gas, consumes the leaf and one use and
    /// refunds the value budget; the account keeps its ETH.
    function test_honest_inner_failure_with_ample_gas_consumes_leaf_and_refunds_value() public {
        Target t = new Target();
        LmsTestSigner.Key memory agent = _key("agent");
        bytes32[] memory items = new bytes32[](2);
        items[0] = _callItem(address(t), Target.fail.selector);
        items[1] = _delegateItem();
        uint256 g = _grant(master, _grantReq(0, 20, _keyId(agent), _scope(items), 1 ether, 5 ether, 10), _noProofs());
        vm.deal(address(account), 10 ether);

        assertFalse(
            _exec(agent, g, 0, address(t), 0.5 ether, abi.encodeCall(Target.fail, ()), _single(_proof(items, 0)))
        );
        assertTrue(account.isNonceUsed(_keyId(agent), 0), "leaf consumed");
        PQAuthorityAccount.Grant memory gr = account.getGrant(g);
        assertEq(gr.valueBudget, 5 ether, "value budget refunded");
        assertEq(gr.usesLeft, 9, "one use consumed");
        assertEq(address(account).balance, 10 ether, "no ETH left the account");
    }

    /// Item 6: a target that uses all of its callGas, with ample outer gas: the post-check does
    /// not fire (far more than callGas/63 remains), so the failure is honest and the leaf is consumed.
    function test_target_exhausting_callGas_with_ample_gas_consumes_leaf() public {
        Target t = new Target();
        (bytes memory cd, uint256 nonce) = _request(address(t), 0, abi.encodeCall(Target.burn, ()));
        (bool ok, bytes memory ret) = address(account).call{gas: 5_000_000}(cd);
        assertTrue(ok);
        (bool inner,) = abi.decode(ret, (bool, bytes));
        assertFalse(inner);
        assertTrue(account.isNonceUsed(_keyId(master), nonce));
    }

    /// Item 6, tight: one signed request, so signature verification costs the same at every limit.
    /// The lowest limit at which execute succeeds is the same whether the target returns at once or
    /// uses all of its gas, and at that limit an exhausting target's failure is consumed.
    function test_target_exhausting_callGas_at_tightest_gas() public {
        Switch sw = new Switch();
        address[] memory cold = _cold(address(sw), address(sw));
        (bytes memory cd, uint256 nonce) = _request(address(sw), 0, abi.encodeCall(Switch.poke, ()));
        uint256 tight = _lowestOk(cd, cold);
        sw.setBurn(true);
        uint256 burnLowest = _lowestOk(cd, cold);
        // The post-check never fires here: the pre-CALL check leaves more than callGas/63 behind
        // once the target has used all of callGas, so an honest exhaustion is consumed (P8).
        assertEq(burnLowest, tight, "an exhausting target needs no extra outer gas");
        (bool ok, bytes memory ret) = _call(cd, tight, cold);
        assertTrue(ok, "execute at the tightest limit");
        (bool inner,) = abi.decode(ret, (bool, bytes));
        assertFalse(inner, "target used all of callGas");
        assertTrue(account.isNonceUsed(_keyId(master), nonce), "leaf consumed");
    }

    // ───────── return bombs (threat model T7) ─────────

    /// execute copies the target's return data into memory and returns it, so the account pays to
    /// expand its own memory for it, outside callGas. A target that returns a large buffer makes the
    /// whole transaction run out of gas at a limit that suffices for a quiet target. Nothing is
    /// consumed: the leaf stays unused and the request can be resubmitted with more gas.
    function test_return_bomb_reverts_whole_execute_and_consumes_nothing() public {
        ReturnBomb b = new ReturnBomb();
        address[] memory cold = _cold(address(b), address(b));
        (bytes memory cd, uint256 nonce) = _request(address(b), 0, "");
        uint256 quiet = _lowestOk(cd, cold);

        b.setSize(400_000);
        (bool ok,) = _call(cd, quiet, cold);
        assertFalse(ok, "a limit enough for a quiet target is not enough for the bomb");
        assertFalse(account.isNonceUsed(_keyId(master), nonce), "leaf not consumed");

        uint256 bombLowest = _lowestOk(cd, cold);
        emit log_named_uint("extra outer gas for a 400,000-byte return", bombLowest - quiet);
        assertGt(bombLowest, quiet + CALL_GAS, "the bomb costs the relayer more than callGas again");

        bytes memory ret;
        (ok, ret) = _call(cd, bombLowest, cold);
        assertTrue(ok, "with enough gas the request lands");
        (bool inner,) = abi.decode(ret, (bool, bytes));
        assertTrue(inner, "inner call");
        assertTrue(account.isNonceUsed(_keyId(master), nonce), "leaf consumed");
    }
}
