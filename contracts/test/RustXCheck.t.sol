// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {LmsHarness} from "./utils/LmsHarness.sol";
import {PQAuthorityAccount} from "../src/PQAuthorityAccount.sol";

contract Target {
    uint256 public x;

    function set(uint256 v) external {
        x = v;
    }
}

contract RustXCheck is Test {
    LmsHarness h;
    string j;
    string constant BIN = "../rust/target/release/pqaa"; // build first: cargo build --release (in rust/)

    function setUp() public {
        h = new LmsHarness();
        j = vm.readFile("test/vectors/rust-lms.json");
    }

    function testLmsPositive() public view {
        uint256 total;
        for (uint256 i = 0; i < 8; i++) {
            string memory p = string.concat(".lms[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(j, string.concat(p, ".publicKey"));
            assertEq(keccak256(abi.encodePacked(uint8(1), pk)), vm.parseJsonBytes32(j, string.concat(p, ".keyId")));
            uint256 n = i < 4 ? 3 : 4;
            for (uint256 k = 0; k < n; k++) {
                string memory s = string.concat(p, ".signatures[", vm.toString(k), "]");
                bytes32 m = vm.parseJsonBytes32(j, string.concat(s, ".message"));
                bytes memory sig = vm.parseJsonBytes(j, string.concat(s, ".signature"));
                (bool ok, uint256 q) = h.verifySingleLevel(pk, sig, m);
                assertTrue(ok, string.concat("positive ", s));
                assertEq(q, vm.parseJsonUint(j, string.concat(s, ".q")));
                total++;
            }
        }
        assertEq(total, 28);
    }

    function testLmsNegative() public view {
        for (uint256 i = 0; i < 27; i++) {
            string memory p = string.concat(".negative[", vm.toString(i), "]");
            bytes memory pk = vm.parseJsonBytes(j, string.concat(p, ".publicKey"));
            bytes memory m = vm.parseJsonBytes(j, string.concat(p, ".message"));
            bytes memory sig = vm.parseJsonBytes(j, string.concat(p, ".signature"));
            (bool ok,) = h.verifyHss(pk, sig, m);
            assertFalse(ok, vm.parseJsonString(j, string.concat(p, ".name")));
        }
    }

    function testEip712Kats() public {
        for (uint256 d = 0; d < 2; d++) {
            string memory p = string.concat(".eip712.domains[", vm.toString(d), "]");
            vm.chainId(vm.parseJsonUint(j, string.concat(p, ".chainId")));
            address va = vm.parseJsonAddress(j, string.concat(p, ".verifyingContract"));
            PQAuthorityAccount impl = new PQAuthorityAccount(bytes32(uint256(1)));
            vm.etch(va, address(impl).code);
            PQAuthorityAccount a = PQAuthorityAccount(payable(va));
            assertEq(a.domainSeparator(), vm.parseJsonBytes32(j, string.concat(p, ".domainSeparator")));

            string memory e = string.concat(p, ".ops.execute");
            for (uint256 t = 0; t < 2; t++) {
                bytes32 sh = keccak256(
                    abi.encode(
                        a.EXECUTE_TYPEHASH(),
                        vm.parseJsonUint(j, string.concat(e, ".grantId")),
                        vm.parseJsonUint(j, string.concat(e, ".nonce")),
                        vm.parseJsonAddress(j, string.concat(e, ".target")),
                        vm.parseJsonUint(j, string.concat(e, ".value")),
                        keccak256(vm.parseJsonBytes(j, string.concat(e, ".data"))),
                        vm.parseJsonUint(j, string.concat(e, ".callGas")),
                        uint64(vm.parseJsonUint(j, string.concat(e, ".deadline")))
                    )
                );
                assertEq(sh, vm.parseJsonBytes32(j, string.concat(e, ".structHash")));
                assertEq(a.hashTypedData(sh), vm.parseJsonBytes32(j, string.concat(e, ".digest")));
                e = string.concat(p, ".ops.executeEmptyDataMaxValues");
            }
            e = string.concat(p, ".ops.approveTyped");
            bytes32 shA = keccak256(
                abi.encode(
                    a.APPROVE_TYPEHASH(),
                    vm.parseJsonUint(j, string.concat(e, ".grantId")),
                    vm.parseJsonUint(j, string.concat(e, ".nonce")),
                    vm.parseJsonBytes32(j, string.concat(e, ".domainSeparator")),
                    vm.parseJsonBytes32(j, string.concat(e, ".typeHash")),
                    keccak256(vm.parseJsonBytes(j, string.concat(e, ".encodedData"))),
                    uint64(vm.parseJsonUint(j, string.concat(e, ".approvalExpiry"))),
                    uint64(vm.parseJsonUint(j, string.concat(e, ".deadline")))
                )
            );
            assertEq(a.hashTypedData(shA), vm.parseJsonBytes32(j, string.concat(e, ".digest")));
            assertEq(
                keccak256(
                    abi.encodePacked(
                        hex"1901",
                        vm.parseJsonBytes32(j, string.concat(e, ".domainSeparator")),
                        keccak256(
                            abi.encodePacked(
                                vm.parseJsonBytes32(j, string.concat(e, ".typeHash")),
                                vm.parseJsonBytes(j, string.concat(e, ".encodedData"))
                            )
                        )
                    )
                ),
                vm.parseJsonBytes32(j, string.concat(e, ".approvalDigest"))
            );

            e = string.concat(p, ".ops.grant");
            PQAuthorityAccount.GrantRequest memory g = PQAuthorityAccount.GrantRequest({
                grantId: vm.parseJsonUint(j, string.concat(e, ".grantId")),
                nonce: vm.parseJsonUint(j, string.concat(e, ".nonce")),
                delegateKeyId: vm.parseJsonBytes32(j, string.concat(e, ".delegateKeyId")),
                scopeRoot: vm.parseJsonBytes32(j, string.concat(e, ".scopeRoot")),
                maxValuePerCall: vm.parseJsonUint(j, string.concat(e, ".maxValuePerCall")),
                valueBudget: vm.parseJsonUint(j, string.concat(e, ".valueBudget")),
                maxUses: uint32(vm.parseJsonUint(j, string.concat(e, ".maxUses"))),
                validAfter: uint64(vm.parseJsonUint(j, string.concat(e, ".validAfter"))),
                validUntil: uint64(vm.parseJsonUint(j, string.concat(e, ".validUntil"))),
                deadline: uint64(vm.parseJsonUint(j, string.concat(e, ".deadline")))
            });
            assertEq(a.hashTypedData(a.grantStructHash(g)), vm.parseJsonBytes32(j, string.concat(e, ".digest")));

            e = string.concat(p, ".ops.revoke");
            assertEq(
                a.hashTypedData(
                    keccak256(
                        abi.encode(
                            a.REVOKE_TYPEHASH(),
                            vm.parseJsonUint(j, string.concat(e, ".grantId")),
                            vm.parseJsonUint(j, string.concat(e, ".nonce")),
                            vm.parseJsonUint(j, string.concat(e, ".targetGrantId")),
                            uint64(vm.parseJsonUint(j, string.concat(e, ".deadline")))
                        )
                    )
                ),
                vm.parseJsonBytes32(j, string.concat(e, ".digest"))
            );
            e = string.concat(p, ".ops.rotate");
            assertEq(
                a.hashTypedData(
                    keccak256(
                        abi.encode(
                            a.ROTATE_TYPEHASH(),
                            vm.parseJsonUint(j, string.concat(e, ".grantId")),
                            vm.parseJsonUint(j, string.concat(e, ".nonce")),
                            vm.parseJsonBytes32(j, string.concat(e, ".newKeyId")),
                            uint64(vm.parseJsonUint(j, string.concat(e, ".deadline")))
                        )
                    )
                ),
                vm.parseJsonBytes32(j, string.concat(e, ".digest"))
            );
            e = string.concat(p, ".ops.invalidate");
            bytes32 shI = keccak256(
                abi.encode(
                    a.INVALIDATE_TYPEHASH(),
                    vm.parseJsonUint(j, string.concat(e, ".grantId")),
                    vm.parseJsonUint(j, string.concat(e, ".nonce")),
                    keccak256(abi.encodePacked(vm.parseJsonUintArray(j, string.concat(e, ".targetNonces")))),
                    uint64(vm.parseJsonUint(j, string.concat(e, ".deadline")))
                )
            );
            assertEq(shI, vm.parseJsonBytes32(j, string.concat(e, ".structHash")));
            assertEq(a.hashTypedData(shI), vm.parseJsonBytes32(j, string.concat(e, ".digest")));
        }
    }

    function _ffi(string memory cmd) internal returns (string memory) {
        string[] memory c = new string[](3);
        c[0] = "sh";
        c[1] = "-c";
        c[2] = cmd;
        return string(vm.ffi(c));
    }

    /// End to end: rust keygen -> account -> `pqaa digest execute` -> `pqaa reserve/sign` -> execute.
    /// Rust CLI signs, Solidity account accepts. Run: PQAA_FFI=true forge test --profile ffi --match-test Ffi
    function testFfiEndToEnd() public {
        if (!vm.envOr("PQAA_FFI", false)) {
            vm.skip(true);
            return;
        }
        string memory dir = string.concat("/tmp/xcheck-key-", vm.toString(block.timestamp + gasleft()));
        _ffi(string.concat("rm -rf ", dir));
        string memory kg = _ffi(string.concat(BIN, " keygen --dir ", dir, " --lms H5 --ots W4 --witness ", dir, "-w"));
        bytes memory pk = vm.parseJsonBytes(kg, ".publicKey");
        PQAuthorityAccount a = new PQAuthorityAccount(vm.parseJsonBytes32(kg, ".keyId"));
        Target t = new Target();
        for (uint256 i = 0; i < 3; i++) {
            uint256 leaf = vm.parseJsonUint(_ffi(string.concat(BIN, " reserve --dir ", dir)), ".leaf");
            assertEq(leaf, i);
            bytes memory data = abi.encodeCall(Target.set, (100 + i));
            string memory dj = _ffi(
                string.concat(
                    BIN,
                    " digest execute --chain-id ",
                    vm.toString(block.chainid),
                    " --account ",
                    vm.toString(address(a)),
                    " --grant-id 0 --nonce ",
                    vm.toString(leaf),
                    " --target ",
                    vm.toString(address(t)),
                    " --value 0 --data ",
                    vm.toString(data),
                    " --call-gas 100000 --deadline ",
                    vm.toString(block.timestamp + 100)
                )
            );
            bytes32 digest = vm.parseJsonBytes32(dj, ".digest");
            string memory sj = _ffi(
                string.concat(
                    BIN, " sign --dir ", dir, " --leaf ", vm.toString(leaf), " --digest ", vm.toString(digest)
                )
            );
            PQAuthorityAccount.Auth memory auth = PQAuthorityAccount.Auth({
                publicKey: pk, signature: vm.parseJsonBytes(sj, ".signature"), proofs: new bytes32[][](0)
            });
            PQAuthorityAccount.ExecuteRequest memory r = PQAuthorityAccount.ExecuteRequest({
                grantId: 0,
                nonce: leaf,
                target: address(t),
                value: 0,
                data: data,
                callGas: 100000,
                deadline: uint64(block.timestamp + 100)
            });
            (bool ok,) = a.execute(r, auth);
            assertTrue(ok);
            assertEq(t.x(), 100 + i);
            vm.expectRevert();
            a.execute(r, auth); // single use
        }
        _ffi(string.concat("rm -rf ", dir, " ", dir, "-w"));
    }
}
