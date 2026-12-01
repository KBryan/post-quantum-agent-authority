// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsHarness} from "./utils/LmsHarness.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

/// Verification-only gas for every permitted (LMS height, LM-OTS Winternitz) pair, L = 1, 32-byte message.
/// Uses synthetic keys (only the signing leaf is real), which give exactly the same verification work.
/// Run: forge test --match-contract GasBench -vv
contract GasBench is Test {
    function test_bench_verify_matrix() public {
        LmsHarness h = new LmsHarness();
        string memory csv = "lms_h,ots_w,sig_bytes,verify_gas_avg,verify_gas_min,verify_gas_max\n";
        for (uint32 lt = 5; lt <= 9; ++lt) {
            for (uint32 ot = 1; ot <= 4; ++ot) {
                uint256 sum;
                uint256 mn = type(uint256).max;
                uint256 mx;
                uint256 len;
                uint256 samples = 8;
                for (uint256 s; s < samples; ++s) {
                    (LmsTestSigner.Key memory k, bytes32[] memory path) = LmsTestSigner.syntheticKey(
                        keccak256(abi.encode(lt, ot, s)), bytes16(uint128(lt * 100 + ot)), lt, ot, s
                    );
                    bytes32 d = keccak256(abi.encode("msg", s));
                    bytes memory sig = abi.encodePacked(
                        uint32(0),
                        LmsTestSigner.signLms(k, s, abi.encodePacked(d), LmsTestSigner.randomiser(k, s), path)
                    );
                    bytes memory pub = LmsTestSigner.publicKey(k);
                    uint256 g = gasleft();
                    (bool ok,) = h.verifySingleLevel(pub, sig, d);
                    uint256 used = g - gasleft();
                    assertTrue(ok);
                    sum += used;
                    if (used < mn) mn = used;
                    if (used > mx) mx = used;
                    len = sig.length;
                }
                csv = string.concat(
                    csv,
                    vm.toString(5 * (lt - 4)),
                    ",",
                    vm.toString(uint256(1) << (ot - 1)),
                    ",",
                    vm.toString(len),
                    ",",
                    vm.toString(sum / samples),
                    ",",
                    vm.toString(mn),
                    ",",
                    vm.toString(mx),
                    "\n"
                );
            }
        }
        emit log(csv);
    }
}
