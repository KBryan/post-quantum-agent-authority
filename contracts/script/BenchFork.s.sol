// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Script, console} from "forge-std/Script.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";
import {LmsTestSigner} from "../test/utils/LmsTestSigner.sol";

/// End-to-end receipts on a pinned mainnet fork (see bench/README.md for the exact commands).
/// For each (H, W) it deploys an account and broadcasts ONE master `execute` that sends 1 wei to an EOA.
/// Then, for each (H, W), it deploys a second account and broadcasts ONE master `approveTyped`.
/// Signatures come from synthetic keys (only the signing leaf is real), so verification work is exact.
/// The executes come first, so that adding the approvals leaves their addresses and digests unchanged.
contract BenchFork is Script {
    function run() external {
        uint256 pk = vm.envUint("BENCH_PK");
        address payable sink = payable(address(0x000000000000000000000000000000000000dEaD));
        uint32[3] memory heights = [uint32(6), uint32(7), uint32(8)]; // H10, H15, H20
        for (uint256 hi; hi < heights.length; ++hi) {
            for (uint32 ot = 2; ot <= 4; ++ot) {
                uint256 q = 3;
                (LmsTestSigner.Key memory k, bytes32[] memory path) = LmsTestSigner.syntheticKey(
                    keccak256(abi.encode("bench", heights[hi], ot)),
                    bytes16(uint128(heights[hi] * 16 + ot)),
                    heights[hi],
                    ot,
                    q
                );
                bytes memory pub = LmsTestSigner.publicKey(k);
                vm.startBroadcast(pk);
                PQAuthorityAccount acct = new PQAuthorityAccount(keccak256(abi.encodePacked(uint8(1), pub)));
                (bool funded,) = address(acct).call{value: 1 ether}("");
                require(funded);
                vm.stopBroadcast();

                PQAuthorityAccount.ExecuteRequest memory r = PQAuthorityAccount.ExecuteRequest({
                    grantId: 0,
                    nonce: q,
                    target: sink,
                    value: 1,
                    data: "",
                    callGas: 50_000,
                    deadline: uint64(block.timestamp + 1 days)
                });
                bytes32 sh = keccak256(
                    abi.encode(
                        acct.EXECUTE_TYPEHASH(),
                        r.grantId,
                        r.nonce,
                        r.target,
                        r.value,
                        keccak256(r.data),
                        r.callGas,
                        r.deadline
                    )
                );
                bytes32 digest = acct.hashTypedData(sh);
                PQAuthorityAccount.Auth memory a;
                a.publicKey = pub;
                a.signature = abi.encodePacked(
                    uint32(0),
                    LmsTestSigner.signLms(k, q, abi.encodePacked(digest), LmsTestSigner.randomiser(k, q), path)
                );
                a.proofs = new bytes32[][](0);
                vm.startBroadcast(pk);
                acct.execute(r, a);
                vm.stopBroadcast();
                console.log("config lmsType=%s otsType=%s sigBytes=%s", heights[hi], ot, a.signature.length);
            }
        }
        for (uint256 hi; hi < heights.length; ++hi) {
            for (uint32 ot = 2; ot <= 4; ++ot) {
                _approve(pk, heights[hi], ot);
            }
        }
    }

    function _approve(uint256 pk, uint32 lt, uint32 ot) internal {
        uint256 q = 3;
        (LmsTestSigner.Key memory k, bytes32[] memory path) = LmsTestSigner.syntheticKey(
            keccak256(abi.encode("bench-approve", lt, ot)), bytes16(uint128(lt * 16 + ot)), lt, ot, q
        );
        bytes memory pub = LmsTestSigner.publicKey(k);
        vm.startBroadcast(pk);
        PQAuthorityAccount acct = new PQAuthorityAccount(keccak256(abi.encodePacked(uint8(1), pub)));
        vm.stopBroadcast();

        // Six words of message, the size of an ERC-8107 TrustAttestation.
        PQAuthorityAccount.ApproveRequest memory r = PQAuthorityAccount.ApproveRequest({
            grantId: 0,
            nonce: q,
            domainSeparator: keccak256("bench domain"),
            typeHash: keccak256("bench type"),
            encodedData: abi.encode(
                keccak256("trustor"), keccak256("trustee"), uint256(3), bytes32(0), uint256(1 << 32), uint256(1)
            ),
            approvalExpiry: uint64(block.timestamp + 1 days),
            deadline: uint64(block.timestamp + 1 days)
        });
        bytes32 sh = keccak256(
            abi.encode(
                acct.APPROVE_TYPEHASH(),
                r.grantId,
                r.nonce,
                r.domainSeparator,
                r.typeHash,
                keccak256(r.encodedData),
                r.approvalExpiry,
                r.deadline
            )
        );
        PQAuthorityAccount.Auth memory a;
        a.publicKey = pub;
        a.signature = abi.encodePacked(
            uint32(0),
            LmsTestSigner.signLms(k, q, abi.encodePacked(acct.hashTypedData(sh)), LmsTestSigner.randomiser(k, q), path)
        );
        a.proofs = new bytes32[][](0);
        vm.startBroadcast(pk);
        acct.approveTyped(r, a);
        vm.stopBroadcast();
    }
}
