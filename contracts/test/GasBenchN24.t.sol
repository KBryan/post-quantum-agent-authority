// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsN24Harness} from "./utils/LmsN24Harness.sol";
import {LmsTestSignerN24} from "./utils/LmsTestSignerN24.sol";

/// GasBench for the test-only SHA-256/192 verifier (RFC 9858; specs/lms-sha256-192-measurement.md,
/// ticket 3). Same method as GasBench.t.sol, so the rows compare with bench/verify-matrix.csv:
/// L = 1, a 32-byte message, gas measured inside the harness call (LmsN24Harness.verifyGas),
/// synthetic keys, 32 signatures per cell, and a least-squares fit gas = base + per_hash * hashes.
/// W1 is left out: no independent implementation was available to check N24/W1 (hbs-lms 0.1.1
/// uses a different checksum shift for it), and its signatures are too large to matter here.
/// Run: forge test --match-contract GasBenchN24 -vv --gas-limit 9223372036854775807
contract GasBenchN24 is Test {
    uint256 internal constant SAMPLES = 32;

    function _sample(LmsN24Harness h, uint32 lt, uint32 ot, uint256 s)
        internal
        view
        returns (uint256 gasUsed, uint256 hashes, uint256 len)
    {
        bytes32 d = keccak256(abi.encode("msg", s));
        LmsTestSignerN24.Signed memory x = LmsTestSignerN24.sign(
            bytes24(keccak256(abi.encode(lt, ot, s))), bytes16(uint128(lt * 100 + ot)), lt, ot, s, abi.encodePacked(d)
        );
        bool ok;
        (ok, gasUsed) = h.verifyGas(x.pub, x.sig, d);
        assertTrue(ok);
        hashes = x.chainHashes;
        len = x.sig.length;
    }

    /// Adds one sample to a: [sumGas, minGas, maxGas, sumHashes, maxHashes, sumHH, sumHG, sigLen],
    /// then releases the memory the sample allocated.
    function _accumulate(uint256[8] memory a, LmsN24Harness h, uint32 lt, uint32 ot, uint256 s) internal view {
        uint256 fmp;
        assembly ("memory-safe") {
            fmp := mload(0x40)
        }
        (uint256 g, uint256 n, uint256 len) = _sample(h, lt, ot, s);
        assembly ("memory-safe") {
            mstore(0x40, fmp)
        }
        a[0] += g;
        if (g < a[1]) a[1] = g;
        if (g > a[2]) a[2] = g;
        a[3] += n;
        if (n > a[4]) a[4] = n;
        a[5] += n * n;
        a[6] += n * g;
        a[7] = len;
    }

    function _row(LmsN24Harness h, uint32 lt, uint32 ot) internal view returns (string memory) {
        uint256[8] memory a;
        a[1] = type(uint256).max;
        for (uint256 s; s < SAMPLES; ++s) {
            _accumulate(a, h, lt, ot, s);
        }
        uint256 num = SAMPLES * a[6] - a[3] * a[0];
        uint256 den = SAMPLES * a[5] - a[3] * a[3];
        uint256 perHash = num / den;
        uint256 base = (a[0] - perHash * a[3]) / SAMPLES;
        string memory row = string.concat(
            vm.toString(5 * (uint256(lt) - 9)), ",", vm.toString(uint256(1) << (ot - 5)), ",", vm.toString(a[7]), ","
        );
        row = string.concat(row, vm.toString(a[0] / SAMPLES), ",", vm.toString(a[1]), ",", vm.toString(a[2]), ",");
        return string.concat(
            row,
            vm.toString(a[3] / SAMPLES),
            ",",
            vm.toString(a[4]),
            ",",
            vm.toString(base),
            ",",
            vm.toString(perHash),
            "\n"
        );
    }

    function test_bench_verify_matrix_n24() public {
        LmsN24Harness h = new LmsN24Harness();
        string memory csv =
            "lms_h,ots_w,sig_bytes,verify_gas_avg,verify_gas_min,verify_gas_max,chain_hashes_avg,chain_hashes_max,fit_base_gas,fit_gas_per_hash\n";
        for (uint32 lt = 10; lt <= 14; ++lt) {
            for (uint32 ot = 6; ot <= 8; ++ot) {
                csv = string.concat(csv, _row(h, lt, ot));
            }
        }
        emit log(csv);
    }
}
