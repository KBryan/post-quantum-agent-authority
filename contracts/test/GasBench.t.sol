// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsHarness} from "./utils/LmsHarness.sol";
import {LmsTestSigner} from "./utils/LmsTestSigner.sol";

/// Verification-only gas for every permitted (LMS height, LM-OTS Winternitz) pair, L = 1, 32-byte message.
/// Gas is measured inside the harness call, around the library call only (see
/// LmsHarness.verifySingleLevelGas), so it excludes ABI decoding, the call itself, and the
/// caller's memory expansion.
/// Uses synthetic keys (only the signing leaf is real), which give exactly the same verification work.
/// The cost depends on the signature through its chain-hash count, so each row also reports the
/// count and a least-squares fit gas = base + per_hash * hashes over the row's samples.
/// Run: forge test --match-contract GasBench -vv
contract GasBench is Test {
    uint256 internal constant SAMPLES = 32;

    /// Returns scalars only, so the caller can release everything this allocated (the signer
    /// allocates freely; 640 signatures would otherwise exhaust test memory).
    function _sample(LmsHarness h, uint32 lt, uint32 ot, uint256 s)
        internal
        view
        returns (uint256 gasUsed, uint256 hashes, uint256 len)
    {
        (LmsTestSigner.Key memory k, bytes32[] memory path) =
            LmsTestSigner.syntheticKey(keccak256(abi.encode(lt, ot, s)), bytes16(uint128(lt * 100 + ot)), lt, ot, s);
        bytes32 d = keccak256(abi.encode("msg", s));
        bytes memory message = abi.encodePacked(d);
        bytes32 c = LmsTestSigner.randomiser(k, s);
        bytes memory sig = abi.encodePacked(uint32(0), LmsTestSigner.signLms(k, s, message, c, path));
        bool ok;
        (ok, gasUsed) = h.verifySingleLevelGas(LmsTestSigner.publicKey(k), sig, d);
        assertTrue(ok);
        hashes = LmsTestSigner.verifierChainHashes(k, s, message, c);
        len = sig.length;
    }

    /// Adds one sample to a: [sumGas, minGas, maxGas, sumHashes, maxHashes, sumHH, sumHG, sigLen],
    /// then releases the memory the sample allocated (a was allocated before, so it is kept).
    function _accumulate(uint256[8] memory a, LmsHarness h, uint32 lt, uint32 ot, uint256 s) internal view {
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

    function _row(LmsHarness h, uint32 lt, uint32 ot) internal view returns (string memory) {
        uint256[8] memory a;
        a[1] = type(uint256).max;
        for (uint256 s; s < SAMPLES; ++s) {
            _accumulate(a, h, lt, ot, s);
        }
        // slope = (n*sumHG - sumH*sumG) / (n*sumHH - sumH^2); base = (sumG - slope*sumH) / n
        uint256 num = SAMPLES * a[6] - a[3] * a[0];
        uint256 den = SAMPLES * a[5] - a[3] * a[3];
        uint256 perHash = num / den;
        uint256 base = (a[0] - perHash * a[3]) / SAMPLES;
        string memory row = string.concat(
            vm.toString(5 * (uint256(lt) - 4)), ",", vm.toString(uint256(1) << (ot - 1)), ",", vm.toString(a[7]), ","
        );
        row = string.concat(
            row, vm.toString(a[0] / SAMPLES), ",", vm.toString(a[1]), ",", vm.toString(a[2]), ","
        );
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

    function test_bench_verify_matrix() public {
        LmsHarness h = new LmsHarness();
        string memory csv =
            "lms_h,ots_w,sig_bytes,verify_gas_avg,verify_gas_min,verify_gas_max,chain_hashes_avg,chain_hashes_max,fit_base_gas,fit_gas_per_hash\n";
        for (uint32 lt = 5; lt <= 9; ++lt) {
            for (uint32 ot = 1; ot <= 4; ++ot) {
                csv = string.concat(csv, _row(h, lt, ot));
            }
        }
        emit log(csv);
    }
}
