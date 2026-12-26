// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.28;

// Test contracts for ERC-8580 (ethereum/ERCs#2413 at b17f7a06). Not for production.

address constant STORE = 0x0000000000000000000000000000000000008580;
address constant VERIFIER = 0x0000000000000000000000000000000000008581;
address constant FRAMES = 0x0000000000000000000000000000000000008582;
address constant RECENT_ROOT = 0x0000000000000000000000000000000000008272; // TBD in EIPs#13018
bytes32 constant STATE_ROOT_SOURCE_ID = 0xf170e9b86725f5669ab53b352cceabb23d292fd68f9cea74cd85f381a3fc4fb2;
uint64 constant MAX_ROOT_AGE = 64;

/// The public inputs of POLICY_KEYSTORE_PROGRAM, except `sighash`, which is the message of the claim.
/// `fromStore` says that senderPolicyHash is NULL; the ERC does not define an encoding of NULL.
/// `update` is is_update. The ERC derives it from NULL, so there it equals fromStore. Here it is an input of its own, as
/// suggested in https://github.com/ethereum/ERCs/pull/2413#issuecomment-8101667712; an account as drafted passes false.
struct Statement {
    bool fromStore;
    bool update;
    bytes32 senderCommitment;
    bytes32 root;
    bytes32 senderPolicyHash;
    bytes32 policyKeyPublic;
    bytes32 policyHashPublic;
}

/// The private inputs. A real proof would hide them.
struct Witness {
    bytes32 policyKey;
    bytes32 secret;
    bytes32 salt;
    bytes32 policyHash;
    bytes policy; // the test policy, two P-256 keys: one to spend || one for is_update (they can be the same)
    bytes32 r;
    bytes32 s;
    bytes[] accountProof;
    bytes[] storageProof;
}

library Frame {
    function call_(bytes memory input) private view returns (bytes memory out) {
        bool ok;
        (ok, out) = FRAMES.staticcall(input);
        require(ok, "frame instruction");
    }
    function param(uint256 index, uint256 p) internal view returns (uint256) {
        return abi.decode(call_(abi.encodePacked(uint8(1), index, p)), (uint256));
    }
    function data(uint256 index, uint256 length) internal view returns (bytes memory) {
        return call_(abi.encodePacked(uint8(2), index, length));
    }
    function slot() internal view returns (uint64) {
        return uint64(abi.decode(call_(abi.encodePacked(uint8(3))), (uint256)));
    }
    /// message 0 stands for the signature hash of the transaction (EIP-8141).
    function proven(Statement memory st, bytes32 message) internal view returns (bool) {
        bytes memory claim = abi.encodePacked(uint8(32), uint8(32), keccak256(abi.encode(st)), message);
        return abi.decode(call_(abi.encodePacked(uint8(0), VERIFIER, claim)), (uint256)) == 1;
    }
}

/// The policy store of the ERC. policyCommitments[A] is at KECCAK256(A, 0).
contract Store {
    mapping(bytes32 => bytes32) public policyCommitments;
    mapping(bytes32 => uint64) public nonces;

    function set(bytes32 a, bytes32 commitment) external {
        require(commitment != 0, "zero commitment");
        bytes8 chain = bytes8(uint64(block.chainid));
        Statement memory st = Statement(
            true, true, keccak256(abi.encodePacked(chain, address(this))), 0, 0, a, policyCommitments[a]
        );
        bytes32 sighash = keccak256(abi.encodePacked(chain, address(this), a, nonces[a], commitment));
        require(Frame.proven(st, sighash), "no keystore proof");
        policyCommitments[a] = commitment;
        nonces[a]++;
    }
}

/// Runs the checks of POLICY_KEYSTORE_PROGRAM on witnesses in the clear, as the contract verifier of a PROOF frame.
contract ClearVerifier {
    fallback() external payable {
        require(msg.data[0] == 0x20 && msg.data[1] == 0x20, "claim lengths");
        bytes32 message = bytes32(msg.data[34:66]);
        (Statement memory st, Witness memory w) = abi.decode(msg.data[66:], (Statement, Witness));
        require(keccak256(abi.encode(st)) == bytes32(msg.data[2:34]), "public inputs");

        if (st.fromStore) {
            require(st.update, "is_update");
            require(st.policyKeyPublic == w.policyKey && st.policyHashPublic == w.policyHash, "update inputs");
        } else {
            // The escape hatch (policy_key in the clear) is not used in these tests.
            require(st.policyKeyPublic == 0 && st.policyHashPublic == 0, "escape hatch");
            require(st.senderPolicyHash == keccak256(abi.encode(w.salt, w.policyKey)), "sender_policy_hash");
            // An absence proof, for a default policy that was never replaced, is not implemented either.
            require(w.policyHash != 0, "absence proof");
            bytes32 slotKey = keccak256(abi.encode(w.policyKey, uint256(0)));
            require(MPT.storageAt(st.root, STORE, slotKey, w.accountProof, w.storageProof) == w.policyHash, "branch");
        }
        bytes32 expected = w.policyHash == 0 ? w.policyKey : w.policyHash;
        require(expected == keccak256(abi.encode(w.secret, keccak256(w.policy))), "policy");
        // The policy itself, with sighash, root and is_update as public inputs.
        require(w.policy.length == 128, "policy length");
        bytes32[4] memory k = abi.decode(w.policy, (bytes32[4]));
        (bytes32 x, bytes32 y) = st.update ? (k[2], k[3]) : (k[0], k[1]);
        (bool ok, bytes memory out) =
            address(0x100).staticcall(abi.encodePacked(keccak256(abi.encode(message, st.root, st.update)), w.r, w.s, x, y));
        require(ok && out.length == 32 && abi.decode(out, (uint256)) == 1, "policy signature");
    }

    /// Only for the ABI encoder of the tests.
    function format(Statement calldata, Witness calldata) external pure {}
}

/// Inclusion proofs in Ethereum's state trie.
library MPT {
    function storageAt(bytes32 root, address a, bytes32 key, bytes[] memory ap, bytes[] memory sp)
        internal pure returns (bytes32)
    {
        bytes memory account = get(root, keccak256(abi.encodePacked(a)), ap);
        (uint256[] memory at, uint256[] memory len, uint256 n) = list(account);
        require(n == 4 && len[2] == 32, "account");
        bytes memory v = get(word(account, at[2]), keccak256(abi.encodePacked(key)), sp);
        (uint256 p, uint256 l, bool isList) = item(v, 0);
        require(!isList && l > 0 && l <= 32 && p + l == v.length, "value");
        return word(v, p) >> (8 * (32 - l));
    }

    function get(bytes32 expected, bytes32 key, bytes[] memory proof) private pure returns (bytes memory) {
        uint256 depth;
        for (uint256 i; i < proof.length; i++) {
            bytes memory node = proof[i];
            require(keccak256(node) == expected, "node hash");
            (uint256[] memory at, uint256[] memory len, uint256 n) = list(node);
            if (n == 17) {
                uint256 c = nibble(key, depth++);
                require(len[c] == 32, "no child");
                expected = word(node, at[c]);
                continue;
            }
            require(n == 2, "node");
            uint256 kind = uint8(node[at[0]]) >> 4;
            for (uint256 j = kind & 1 == 1 ? 1 : 2; j < 2 * len[0]; j++) {
                uint256 b = uint8(node[at[0] + j / 2]);
                require((j & 1 == 0 ? b >> 4 : b & 15) == nibble(key, depth++), "path");
            }
            if (kind >= 2) {
                require(depth == 64 && i == proof.length - 1, "leaf");
                return slice(node, at[1], len[1]);
            }
            require(len[1] == 32, "extension");
            expected = word(node, at[1]);
        }
        revert("incomplete proof");
    }

    function nibble(bytes32 key, uint256 i) private pure returns (uint256) {
        require(i < 64, "depth");
        return (uint256(key) >> (252 - 4 * i)) & 15;
    }

    function list(bytes memory b) private pure returns (uint256[] memory at, uint256[] memory len, uint256 n) {
        (uint256 p, uint256 l, bool isList) = item(b, 0);
        require(isList && p + l == b.length, "list");
        at = new uint256[](17);
        len = new uint256[](17);
        while (p < b.length) {
            require(n < 17, "items");
            (at[n], len[n], isList) = item(b, p);
            require(!isList, "embedded node");
            p = at[n] + len[n];
            n++;
        }
        require(p == b.length, "list end");
    }

    function item(bytes memory b, uint256 p) private pure returns (uint256 at, uint256 len, bool isList) {
        uint256 c = uint8(b[p]);
        if (c < 0x80) return (p, 1, false);
        isList = c >= 0xc0;
        uint256 short = c - (isList ? 0xc0 : 0x80);
        if (short < 56) return (p + 1, short, isList);
        uint256 n = short - 55;
        for (uint256 i = 1; i <= n; i++) len = (len << 8) | uint8(b[p + i]);
        return (p + 1 + n, len, isList);
    }

    function word(bytes memory b, uint256 p) private pure returns (bytes32 w) {
        assembly { w := mload(add(add(b, 32), p)) }
    }

    function slice(bytes memory b, uint256 p, uint256 l) private pure returns (bytes memory out) {
        require(p + l <= b.length, "slice");
        out = new bytes(l);
        for (uint256 i; i < l; i++) out[i] = b[p + i];
    }
}

/// The account at a fixed address. Its code is behind `implementation`, so changing it changes the account's code.
contract Proxy {
    address implementation;
    receive() external payable {}
    fallback() external payable {
        address impl = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let ok := delegatecall(gas(), impl, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            if iszero(ok) { revert(0, returndatasize()) }
            return(0, returndatasize())
        }
    }
}

/// `index` is always the frame that calls the recent root contract.
/// AsProposed is the upgrade described in https://github.com/ethereum/ERCs/pull/2413#issuecomment-8076222116
contract AsProposed {
    address implementation;      // slot 0
    bytes32 senderPolicyHash;    // slot 1
    bytes32 pending;             // slot 2: hash of the code to change to
    uint64 s1;                   // slot 3: root slot of the proof that scheduled it
    uint64 earliest;             // also in slot 3

    function authorized(uint256 index) internal view returns (uint64) { return authorized(index, false); }

    /// Checks the recent root frame and the keystore proof over this transaction. Returns the slot of the root.
    function authorized(uint256 index, bool update) internal view returns (uint64 slot) {
        require(
            Frame.param(index, 0) == uint160(RECENT_ROOT) && Frame.param(index, 2) == 1 && Frame.param(index, 3) == 0
                && Frame.param(index, 9) == 0 && Frame.param(index, 4) == 80 && Frame.param(index, 5) == 1,
            "root frame"
        );
        bytes memory t = Frame.data(index, 80);
        bytes32 source; bytes32 root; uint64 maxAge;
        assembly {
            source := mload(add(t, 32))
            slot := shr(192, mload(add(t, 64)))
            root := mload(add(t, 72))
            maxAge := shr(192, mload(add(t, 104)))
        }
        require(source == STATE_ROOT_SOURCE_ID, "root source");
        require(maxAge == MAX_ROOT_AGE, "max_age");
        Statement memory st = Statement(
            false, update, keccak256(abi.encodePacked(uint64(block.chainid), address(this))), root, senderPolicyHash, 0, 0
        );
        require(Frame.proven(st, 0), "no keystore proof");
    }

    function spend(uint256 index, address payable to, uint256 value) external {
        authorized(index);
        (bool ok,) = to.call{value: value}("");
        require(ok, "transfer");
    }

    function scheduleUpgrade(uint256 index, bytes32 codeHash) external virtual {
        s1 = authorizedUpgrade(index);
        pending = codeHash;
    }

    /// As drafted, an upgrade needs the same approval as a payment.
    function authorizedUpgrade(uint256 index) internal view virtual returns (uint64) { return authorized(index); }

    function executeUpgrade(uint256 index, address code) external virtual {
        uint64 s2 = authorizedUpgrade(index);
        require(pending != 0, "nothing pending");
        require(code.codehash == pending, "code hash");
        require(s2 > s1 + MAX_ROOT_AGE, "s2 too early");
        implementation = code;
        pending = 0;
    }
}

/// Both upgrade steps need a proof with is_update = true, the approval that `set` needs. There is no delay beyond MAX_ROOT_AGE.
contract ApprovalLevel is AsProposed {
    function authorizedUpgrade(uint256 index) internal view virtual override returns (uint64) {
        return authorized(index, true);
    }

    /// Any call from the account, with the approval of a payment.
    function execute(uint256 index, address to, bytes calldata data) external {
        authorized(index);
        (bool ok, bytes memory out) = to.call(data);
        if (!ok) assembly { revert(add(out, 32), mload(out)) }
    }
}

/// Wrong on purpose: the upgrade steps trust any call from the account itself, and do not ask for is_update = true.
contract SelfCallOnly is ApprovalLevel {
    function authorizedUpgrade(uint256 index) internal view override returns (uint64) {
        require(msg.sender == address(this), "not a self call");
        return authorized(index);
    }
}

/// Adds a delay, and optionally cancellation, with or without the rule that a root must be newer than the last one.
abstract contract Delayed is AsProposed {
    uint64 constant DELAY = 100;
    function canCancel() internal pure virtual returns (bool);
    function needsNewer() internal pure virtual returns (bool);

    function use(uint256 index) private returns (uint64 slot) {
        slot = authorized(index);
        if (needsNewer()) require(slot > s1, "root not newer");
        s1 = slot;
    }
    function scheduleUpgrade(uint256 index, bytes32 codeHash) external override {
        use(index);
        pending = codeHash;
        earliest = Frame.slot() + DELAY;
    }
    function cancelUpgrade(uint256 index) external {
        require(canCancel(), "no cancellation");
        use(index);
        pending = 0;
    }
    function executeUpgrade(uint256 index, address code) external override {
        uint64 s2 = authorized(index);
        require(pending != 0, "nothing pending");
        require(code.codehash == pending, "code hash");
        require(s2 > s1 + MAX_ROOT_AGE, "s2 too early");
        require(Frame.slot() >= earliest, "delay");
        implementation = code;
        pending = 0;
    }
}
contract DelayOnly is Delayed {
    function canCancel() internal pure override returns (bool) { return false; }
    function needsNewer() internal pure override returns (bool) { return false; }
}
contract DelayCancel is Delayed {
    function canCancel() internal pure override returns (bool) { return true; }
    function needsNewer() internal pure override returns (bool) { return false; }
}
contract DelayCancelNewer is Delayed {
    function canCancel() internal pure override returns (bool) { return true; }
    function needsNewer() internal pure override returns (bool) { return true; }
}

/// What the thief upgrades the account to: anyone who knows of it can take everything, with no proof.
contract ThiefCode {
    function drain(address payable to) external { selfbalanceTo(to); }
    function selfbalanceTo(address payable to) private {
        (bool ok,) = to.call{value: address(this).balance}("");
        require(ok);
    }
}
/// What the user upgrades to.
contract NewCode is AsProposed { function version() external pure returns (uint256) { return 2; } }
