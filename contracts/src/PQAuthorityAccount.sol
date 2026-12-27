// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ReentrancyGuardTransient} from "@openzeppelin/contracts/utils/ReentrancyGuardTransient.sol";
import {LmsVerifier} from "./LmsVerifier.sol";

/// @title PQAuthorityAccount
/// @notice ERC-1271 smart account whose authority is held by post-quantum, stateful hash-based keys
///         (RFC 8554 LMS). Authority is explicit (Merkle-committed scope), bounded (value, uses, time),
///         revocable (grant chains, epochs), and single-use (each LMS leaf authorises at most one operation).
/// @dev    Normative reference: docs/protocol-spec.md. Section numbers in comments refer to it.
contract PQAuthorityAccount is EIP712, IERC1271, ReentrancyGuardTransient {
    // ───────────────────────────── constants ─────────────────────────────

    uint8 public constant ALG_LMS_SHA256 = 1;
    uint256 public constant MAX_DEPTH = 4;
    /// @notice Upper bound on what `execute` spends between its last gas check and the CALL
    ///         forwarding gas, at Amsterdam prices: cold target 3,000 (EIP-8038), a delegated
    ///         target's code another 3,000 (EIP-7702), value transfer 11,300, plus a few opcodes and
    ///         a margin (2,700 together). Osaka charges less (2,600, 2,600 and 9,000). A fork that
    ///         raises the sum above this constant lets a relayer under-fund the call again.
    ///         Not counted: the charge for sending value to an empty account, which has no code, so
    ///         the gas forwarded to it is irrelevant; if `execute` cannot pay that charge, the whole
    ///         call reverts.
    uint256 public constant CALL_OVERHEAD = 3_000 + 3_000 + 11_300 + 2_700;

    bytes32 public constant SCOPE_CALL = keccak256("pqaa.scope.call");
    bytes32 public constant SCOPE_TRANSFER = keccak256("pqaa.scope.transfer");
    bytes32 public constant SCOPE_APPROVE = keccak256("pqaa.scope.approve");
    bytes32 public constant SCOPE_DELEGATE = keccak256("pqaa.scope.delegate");

    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        "Execute(uint256 grantId,uint256 nonce,address target,uint256 value,bytes data,uint256 callGas,uint64 deadline)"
    );
    bytes32 public constant APPROVE_TYPEHASH = keccak256(
        "ApproveTyped(uint256 grantId,uint256 nonce,bytes32 domainSeparator,bytes32 typeHash,bytes encodedData,uint64 approvalExpiry,uint64 deadline)"
    );
    bytes32 public constant GRANT_TYPEHASH = keccak256(
        "Grant(uint256 grantId,uint256 nonce,bytes32 delegateKeyId,bytes32 scopeRoot,uint256 maxValuePerCall,uint256 valueBudget,uint32 maxUses,uint64 validAfter,uint64 validUntil,uint64 deadline)"
    );
    bytes32 public constant REVOKE_TYPEHASH =
        keccak256("Revoke(uint256 grantId,uint256 nonce,uint256 targetGrantId,uint64 deadline)");
    bytes32 public constant ROTATE_TYPEHASH =
        keccak256("Rotate(uint256 grantId,uint256 nonce,bytes32 newKeyId,uint64 deadline)");
    bytes32 public constant INVALIDATE_TYPEHASH =
        keccak256("Invalidate(uint256 grantId,uint256 nonce,uint256[] targetNonces,uint64 deadline)");

    // ───────────────────────────── types ─────────────────────────────

    struct Grant {
        uint256 parent;
        bytes32 keyId;
        bytes32 scopeRoot;
        uint256 maxValuePerCall;
        uint256 valueBudget;
        uint64 validAfter;
        uint64 validUntil;
        uint64 epoch;
        uint32 usesLeft;
        uint8 depth;
        bool revoked;
    }

    struct Approval {
        uint256 grantId;
        uint64 epoch;
        uint64 expiry;
    }

    /// @dev Authentication envelope (section 6). proofs[i] is the scope proof for chain level i
    ///      (i = 0 is the authorising grant itself). Empty for master operations.
    struct Auth {
        bytes publicKey;
        bytes signature;
        bytes32[][] proofs;
    }

    struct ExecuteRequest {
        uint256 grantId;
        uint256 nonce;
        address target;
        uint256 value;
        bytes data;
        uint256 callGas;
        uint64 deadline;
    }

    struct ApproveRequest {
        uint256 grantId;
        uint256 nonce;
        bytes32 domainSeparator;
        bytes32 typeHash;
        bytes encodedData;
        uint64 approvalExpiry;
        uint64 deadline;
    }

    struct GrantRequest {
        uint256 grantId; // authorising (parent) grant; 0 = master
        uint256 nonce;
        bytes32 delegateKeyId;
        bytes32 scopeRoot;
        uint256 maxValuePerCall;
        uint256 valueBudget;
        uint32 maxUses;
        uint64 validAfter;
        uint64 validUntil;
        uint64 deadline;
    }

    // ───────────────────────────── state (section 4) ─────────────────────────────

    bytes32 public masterKeyId;
    uint64 public epoch;
    uint256 public nextGrantId = 1;

    mapping(bytes32 keyId => mapping(uint256 word => uint256 bits)) private _used;
    mapping(uint256 grantId => Grant) private _grants;
    mapping(bytes32 digest => Approval) private _approvals;

    // ───────────────────────────── events / errors ─────────────────────────────

    event Authorised(bytes32 indexed keyId, uint256 indexed nonce, uint256 indexed grantId, bytes32 opType);
    event Executed(uint256 indexed grantId, address indexed target, uint256 value, bool success);
    event TypedApproval(bytes32 indexed digest, uint256 indexed grantId, uint64 expiry);
    event GrantCreated(uint256 indexed grantId, uint256 indexed parent, bytes32 indexed keyId, bytes32 scopeRoot);
    event GrantRevoked(uint256 indexed grantId, uint256 indexed byGrantId);
    event MasterRotated(bytes32 indexed newKeyId, uint64 epoch);
    event LeafInvalidated(bytes32 indexed keyId, uint256 indexed nonce);

    error Expired();
    error UnknownGrant();
    error WrongKey();
    error NonceUsed();
    error BadSignature();
    error Revoked();
    error StaleEpoch();
    error OutsideWindow();
    error UsesExhausted();
    error ValueExceeded();
    error OutOfScope();
    error BadProofCount();
    error MasterOnly();
    error NotAncestor();
    error InvalidParameters();
    error DepthExceeded();
    error AlreadyApproved();
    error InsufficientGas();
    error BadCalldata();

    constructor(bytes32 initialMasterKeyId) EIP712("PQAA", "1") {
        if (initialMasterKeyId == bytes32(0)) revert InvalidParameters();
        masterKeyId = initialMasterKeyId;
        emit MasterRotated(initialMasterKeyId, 0);
    }

    receive() external payable {}

    // ───────────────────────────── operations (section 6.3) ─────────────────────────────

    /// @notice Perform a call authorised by the master or a grant. The leaf and one use are consumed
    ///         even if the inner call fails; value is deducted from budgets only on success.
    function execute(ExecuteRequest calldata r, Auth calldata auth)
        external
        nonReentrant
        returns (bool success, bytes memory result)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                EXECUTE_TYPEHASH, r.grantId, r.nonce, r.target, r.value, keccak256(r.data), r.callGas, r.deadline
            )
        );
        _authenticate(r.grantId, r.nonce, r.deadline, structHash, auth, "Execute");
        if (r.grantId != 0) _authorise(r.grantId, _callLeaf(r.target, r.data), r.value, auth.proofs);

        // A relayer must not be able to burn the authorisation by under-funding the inner call:
        // if the signed callGas cannot be forwarded in full, revert so that nothing is consumed.
        // 1. Pre-check: cheap early rejection of a gas limit that is plainly too low.
        // 2. Copy r.data to memory, then check again immediately before the CALL. The copy's
        //    memory expansion grows with r.data, so no fixed margin taken before it can bound it.
        //    After the copy, only the CALL's own charge (CALL_OVERHEAD) precedes forwarding, and
        //    the 63/64 rule forwards all of callGas when callGas + callGas/63 + 1 remains.
        // 3. Post-check: if the call failed with at most callGas/63 left, it may have been capped
        //    by the 63/64 rule, so revert rather than consume. This alone does not suffice: a
        //    target that checks gasleft() and reverts early hands its gas back.
        if (gasleft() < r.callGas + r.callGas / 63 + 10_000) revert InsufficientGas();
        bytes memory data = r.data;
        if (gasleft() < r.callGas + r.callGas / 63 + 1 + CALL_OVERHEAD) revert InsufficientGas();
        (success, result) = r.target.call{gas: r.callGas, value: r.value}(data);
        if (!success && gasleft() <= r.callGas / 63) revert InsufficientGas();
        if (!success && r.grantId != 0 && r.value != 0) _refundValue(r.grantId, r.value);
        emit Executed(r.grantId, r.target, r.value, success);
    }

    /// @notice Create a standing ERC-1271 approval for one EIP-712 message of a permitted type in a
    ///         permitted domain (bind-then-verify, section 6.4). Replaces a still-valid approval of the
    ///         same message only when made through that approval's grant or one above it.
    function approveTyped(ApproveRequest calldata r, Auth calldata auth)
        external
        nonReentrant
        returns (bytes32 digest)
    {
        bytes32 structHash = keccak256(
            abi.encode(
                APPROVE_TYPEHASH,
                r.grantId,
                r.nonce,
                r.domainSeparator,
                r.typeHash,
                keccak256(r.encodedData),
                r.approvalExpiry,
                r.deadline
            )
        );
        _authenticate(r.grantId, r.nonce, r.deadline, structHash, auth, "ApproveTyped");
        if (r.grantId != 0) {
            _authorise(r.grantId, _leaf(abi.encode(SCOPE_APPROVE, r.domainSeparator, r.typeHash)), 0, auth.proofs);
        }
        if (r.approvalExpiry <= block.timestamp) revert InvalidParameters();

        digest = keccak256(
            abi.encodePacked(hex"1901", r.domainSeparator, keccak256(abi.encodePacked(r.typeHash, r.encodedData)))
        );
        // A valid approval may be replaced (extended or shortened) only through its own grant or a grant
        // above it; the master is above every grant. Anyone else, such as a sibling or a sub-delegate with
        // the same scope item, gets AlreadyApproved and cannot shorten it or tie it to a grant of theirs.
        Approval memory prev = _approvals[digest];
        if (_approvalValid(prev) && !_atOrAbove(r.grantId, prev.grantId)) revert AlreadyApproved();
        _approvals[digest] = Approval({grantId: r.grantId, epoch: epoch, expiry: r.approvalExpiry});
        emit TypedApproval(digest, r.grantId, r.approvalExpiry);
    }

    /// @notice Delegate bounded authority to a new key. Sub-delegation requires the delegate scope item.
    function grant(GrantRequest calldata r, Auth calldata auth) external nonReentrant returns (uint256 id) {
        _authenticate(r.grantId, r.nonce, r.deadline, _grantStructHash(r), auth, "Grant");
        uint8 depth = 1;
        if (r.grantId != 0) {
            _authorise(r.grantId, _leaf(abi.encode(SCOPE_DELEGATE)), 0, auth.proofs);
            depth = _grants[r.grantId].depth + 1;
            if (depth > MAX_DEPTH) revert DepthExceeded();
        }
        if (r.delegateKeyId == bytes32(0) || r.validAfter >= r.validUntil || r.maxUses == 0) {
            revert InvalidParameters();
        }
        id = nextGrantId++;
        _grants[id] = Grant({
            parent: r.grantId,
            keyId: r.delegateKeyId,
            scopeRoot: r.scopeRoot,
            maxValuePerCall: r.maxValuePerCall,
            valueBudget: r.valueBudget,
            validAfter: r.validAfter,
            validUntil: r.validUntil,
            epoch: epoch,
            usesLeft: r.maxUses,
            depth: depth,
            revoked: false
        });
        emit GrantCreated(id, r.grantId, r.delegateKeyId, r.scopeRoot);
    }

    /// @notice Permanently revoke a grant (and therefore all its descendants). Authorised by the master,
    ///         or by the key of the grant itself or of any ancestor, even if that grant is no longer live.
    function revoke(uint256 grantId, uint256 nonce, uint256 targetGrantId, uint64 deadline, Auth calldata auth)
        external
        nonReentrant
    {
        bytes32 structHash = keccak256(abi.encode(REVOKE_TYPEHASH, grantId, nonce, targetGrantId, deadline));
        _authenticate(grantId, nonce, deadline, structHash, auth, "Revoke");
        if (_grants[targetGrantId].keyId == bytes32(0)) revert UnknownGrant();
        if (grantId != 0) {
            uint256 cur = targetGrantId;
            while (cur != grantId) {
                if (cur == 0) revert NotAncestor();
                cur = _grants[cur].parent;
            }
        }
        _grants[targetGrantId].revoked = true;
        emit GrantRevoked(targetGrantId, grantId);
    }

    /// @notice Replace the master key. Bumps the epoch, which invalidates every grant and approval.
    function rotate(uint256 grantId, uint256 nonce, bytes32 newKeyId, uint64 deadline, Auth calldata auth)
        external
        nonReentrant
    {
        if (grantId != 0) revert MasterOnly();
        bytes32 structHash = keccak256(abi.encode(ROTATE_TYPEHASH, grantId, nonce, newKeyId, deadline));
        _authenticate(grantId, nonce, deadline, structHash, auth, "Rotate");
        if (newKeyId == bytes32(0)) revert InvalidParameters();
        masterKeyId = newKeyId;
        epoch += 1;
        emit MasterRotated(newKeyId, epoch);
    }

    /// @notice Mark leaves of the signing key as used, so that operations already signed with them
    ///         (but not yet included) can never be accepted. Signed with a fresh leaf, never with a
    ///         leaf it invalidates. A key can invalidate only its own leaves. Authorised by the master
    ///         or by a grant's key, even if that grant is no longer live; consumes no uses. Leaves
    ///         that are already used are skipped, so a cancel that loses the race still lands.
    function invalidate(
        uint256 grantId,
        uint256 nonce,
        uint256[] calldata targetNonces,
        uint64 deadline,
        Auth calldata auth
    ) external nonReentrant {
        if (targetNonces.length == 0) revert InvalidParameters();
        bytes32 structHash = keccak256(
            abi.encode(INVALIDATE_TYPEHASH, grantId, nonce, keccak256(abi.encodePacked(targetNonces)), deadline)
        );
        bytes32 keyId = _authenticate(grantId, nonce, deadline, structHash, auth, "Invalidate");
        for (uint256 i; i < targetNonces.length; ++i) {
            uint256 n = targetNonces[i];
            if (isNonceUsed(keyId, n)) continue;
            _used[keyId][n >> 8] |= uint256(1) << (n & 0xff);
            emit LeafInvalidated(keyId, n);
        }
    }

    // ───────────────────────────── ERC-1271 (section 6.4) ─────────────────────────────

    /// @dev No cryptography here: the PQ signature was verified, and its leaf consumed, in approveTyped.
    function isValidSignature(bytes32 hash, bytes calldata) external view returns (bytes4) {
        return _approvalValid(_approvals[hash]) ? IERC1271.isValidSignature.selector : bytes4(0xffffffff);
    }

    // ───────────────────────────── views ─────────────────────────────

    function keyIdOf(bytes calldata publicKey) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(ALG_LMS_SHA256, publicKey));
    }

    function isNonceUsed(bytes32 keyId, uint256 nonce) public view returns (bool) {
        return (_used[keyId][nonce >> 8] >> (nonce & 0xff)) & 1 == 1;
    }

    function getGrant(uint256 grantId) external view returns (Grant memory) {
        return _grants[grantId];
    }

    function getApproval(bytes32 digest) external view returns (Approval memory) {
        return _approvals[digest];
    }

    function isLive(uint256 grantId) public view returns (bool) {
        return _live(grantId);
    }

    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    function hashTypedData(bytes32 structHash) external view returns (bytes32) {
        return _hashTypedDataV4(structHash);
    }

    function grantStructHash(GrantRequest calldata r) external pure returns (bytes32) {
        return _grantStructHash(r);
    }

    // ───────────────────────────── internals ─────────────────────────────

    /// @dev Section 6.1 steps 1–5. Consumes (keyId, nonce) on success and returns keyId.
    function _authenticate(
        uint256 grantId,
        uint256 nonce,
        uint64 deadline,
        bytes32 structHash,
        Auth calldata auth,
        bytes32 opType
    ) internal returns (bytes32 keyId) {
        if (block.timestamp > deadline) revert Expired();
        keyId = keccak256(abi.encodePacked(ALG_LMS_SHA256, auth.publicKey));
        bytes32 expected;
        if (grantId == 0) {
            expected = masterKeyId;
        } else {
            expected = _grants[grantId].keyId;
            if (expected == bytes32(0)) revert UnknownGrant();
        }
        if (keyId != expected) revert WrongKey();
        if (isNonceUsed(keyId, nonce)) revert NonceUsed();
        (bool ok, uint256 q) =
            LmsVerifier.verifySingleLevel(auth.publicKey, auth.signature, _hashTypedDataV4(structHash));
        if (!ok || q != nonce) revert BadSignature();
        _used[keyId][nonce >> 8] |= uint256(1) << (nonce & 0xff);
        emit Authorised(keyId, nonce, grantId, opType);
    }

    /// @dev Section 6.2: check every grant on the chain and consume one use (and `value`) from each.
    function _authorise(uint256 grantId, bytes32 leaf, uint256 value, bytes32[][] calldata proofs) internal {
        uint256 cur = grantId;
        uint256 level;
        while (cur != 0) {
            Grant storage g = _grants[cur];
            _checkLive(g);
            if (g.usesLeft == 0) revert UsesExhausted();
            if (value > g.maxValuePerCall || value > g.valueBudget) revert ValueExceeded();
            if (level >= proofs.length) revert BadProofCount();
            if (!MerkleProof.verifyCalldata(proofs[level], g.scopeRoot, leaf)) revert OutOfScope();
            g.usesLeft -= 1;
            g.valueBudget -= value;
            cur = g.parent;
            ++level;
        }
        if (level != proofs.length) revert BadProofCount();
    }

    function _refundValue(uint256 grantId, uint256 value) internal {
        for (uint256 cur = grantId; cur != 0; cur = _grants[cur].parent) {
            _grants[cur].valueBudget += value;
        }
    }

    function _checkLive(Grant storage g) internal view {
        if (g.keyId == bytes32(0)) revert UnknownGrant();
        if (g.revoked) revert Revoked();
        if (g.epoch != epoch) revert StaleEpoch();
        if (block.timestamp < g.validAfter || block.timestamp > g.validUntil) revert OutsideWindow();
    }

    function _live(uint256 grantId) internal view returns (bool) {
        for (uint256 cur = grantId; cur != 0; cur = _grants[cur].parent) {
            Grant storage g = _grants[cur];
            if (
                g.keyId == bytes32(0) || g.revoked || g.epoch != epoch || block.timestamp < g.validAfter
                    || block.timestamp > g.validUntil
            ) return false;
        }
        return true;
    }

    /// @dev True if g is the master (0), grant a itself, or an ancestor of grant a. Bounded by MAX_DEPTH.
    function _atOrAbove(uint256 g, uint256 a) internal view returns (bool) {
        if (g == 0) return true;
        for (uint256 cur = a; cur != 0; cur = _grants[cur].parent) {
            if (cur == g) return true;
        }
        return false;
    }

    function _approvalValid(Approval memory a) internal view returns (bool) {
        return a.expiry != 0 && block.timestamp <= a.expiry && a.epoch == epoch && (a.grantId == 0 || _live(a.grantId));
    }

    /// @dev Empty calldata is a plain transfer and has its own item, so that permission to send
    ///      value to a target never covers calldata whose selector happens to be 0x00000000.
    function _callLeaf(address target, bytes calldata data) internal pure returns (bytes32) {
        if (data.length == 0) return _leaf(abi.encode(SCOPE_TRANSFER, target));
        if (data.length < 4) revert BadCalldata();
        return _leaf(abi.encode(SCOPE_CALL, target, bytes4(data[0:4])));
    }

    /// @dev OpenZeppelin StandardMerkleTree leaf encoding: keccak(keccak(item)).
    function _leaf(bytes memory item) internal pure returns (bytes32) {
        return keccak256(bytes.concat(keccak256(item)));
    }

    function _grantStructHash(GrantRequest calldata r) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(
                GRANT_TYPEHASH,
                r.grantId,
                r.nonce,
                r.delegateKeyId,
                r.scopeRoot,
                r.maxValuePerCall,
                r.valueBudget,
                r.maxUses,
                r.validAfter,
                r.validUntil,
                r.deadline
            )
        );
    }
}
