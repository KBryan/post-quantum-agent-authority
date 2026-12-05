// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LmsVerifier} from "../../src/LmsVerifier.sol";

/// @notice TEST-ONLY LMS signer (RFC 8554, Appendix A key derivation). Never use outside tests:
///         it keeps no state, so it will happily reuse leaves when asked.
///         It is validated by reproducing RFC 8554 Test Case 2 (see LmsSignerKat.t.sol).
library LmsTestSigner {
    uint16 private constant D_PBLC = 0x8080;
    uint16 private constant D_MESG = 0x8181;
    uint16 private constant D_LEAF = 0x8282;
    uint16 private constant D_INTR = 0x8383;

    struct Key {
        bytes32 seed;
        bytes16 id; // I
        uint32 lmsType;
        uint32 otsType;
        uint256 h;
        LmsVerifier.OtsParams ots;
        bytes32[] tree; // tree[r] for r in [1, 2^(h+1)); empty for synthetic keys
        bytes32 root;
    }

    function params(uint32 lmsType, uint32 otsType)
        internal
        pure
        returns (uint256 h, LmsVerifier.OtsParams memory ots)
    {
        bool ok;
        (ok, h) = LmsVerifier.lmsHeight(lmsType);
        require(ok, "lms type");
        (ok, ots) = LmsVerifier.otsParams(otsType);
        require(ok, "ots type");
    }

    /// Full key generation (only practical for small h).
    function keygen(bytes32 seed, bytes16 id, uint32 lmsType, uint32 otsType) internal view returns (Key memory k) {
        k.seed = seed;
        k.id = id;
        k.lmsType = lmsType;
        k.otsType = otsType;
        (k.h, k.ots) = params(lmsType, otsType);
        uint256 leaves = uint256(1) << k.h;
        k.tree = new bytes32[](2 * leaves);
        for (uint256 q; q < leaves; ++q) {
            k.tree[leaves + q] = sha256(abi.encodePacked(id, uint32(leaves + q), D_LEAF, otsPublicKey(k, q)));
        }
        for (uint256 r = leaves - 1; r >= 1; --r) {
            k.tree[r] = sha256(abi.encodePacked(id, uint32(r), D_INTR, k.tree[2 * r], k.tree[2 * r + 1]));
        }
        k.root = k.tree[1];
    }

    /// HSS (L = 1) public key bytes: u32(1) || lmsType || otsType || I || T1.
    function publicKey(Key memory k) internal pure returns (bytes memory) {
        return abi.encodePacked(uint32(1), k.lmsType, k.otsType, k.id, k.root);
    }

    function lmsPublicKey(Key memory k) internal pure returns (bytes memory) {
        return abi.encodePacked(k.lmsType, k.otsType, k.id, k.root);
    }

    /// Deterministic randomiser C (PQAA spec section 3.3).
    function randomiser(Key memory k, uint256 q) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(k.id, uint32(q), uint16(0xFFFD), uint8(0xFF), k.seed));
    }

    function otsPublicKey(Key memory k, uint256 q) internal view returns (bytes32) {
        uint256 p = k.ots.p;
        uint256 top = (uint256(1) << k.ots.w) - 1;
        bytes memory z = new bytes(22 + 32 * p);
        bytes memory prefix = abi.encodePacked(k.id, uint32(q), D_PBLC);
        for (uint256 i; i < 22; ++i) {
            z[i] = prefix[i];
        }
        for (uint256 i; i < p; ++i) {
            bytes32 y = _chain(k.id, q, i, 0, top, _secret(k, q, i));
            assembly { mstore(add(add(z, 54), mul(32, i)), y) }
        }
        return sha256(z);
    }

    /// LMS signature at leaf q over `message`, with an explicit randomiser C.
    /// `path` must be the authentication path (h entries).
    function signLms(Key memory k, uint256 q, bytes memory message, bytes32 c, bytes32[] memory path)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digestQ = sha256(abi.encodePacked(k.id, uint32(q), D_MESG, c, message));
        uint256 w = k.ots.w;
        uint256 maxDigit = (uint256(1) << w) - 1;
        uint256 sum;
        for (uint256 i; i < 256 / w; ++i) {
            sum += maxDigit - _coef(digestQ, 0, i, w);
        }
        uint256 cksm = (sum << k.ots.ls) & 0xffff;
        bytes memory ys = new bytes(32 * k.ots.p);
        for (uint256 i; i < k.ots.p; ++i) {
            bytes32 y = _chain(k.id, q, i, 0, _coef(digestQ, cksm, i, w), _secret(k, q, i));
            assembly { mstore(add(add(ys, 32), mul(32, i)), y) }
        }
        bytes memory pathBytes;
        for (uint256 i; i < path.length; ++i) {
            pathBytes = bytes.concat(pathBytes, path[i]);
        }
        return abi.encodePacked(uint32(q), k.otsType, c, ys, k.lmsType, pathBytes);
    }

    /// Number of chain hashes a verifier performs for the signature at leaf q over `message` with
    /// randomiser C: the sum over all p digits a_i of (2^w - 1 - a_i). Uses this signer's own digit
    /// code, not the verifier's.
    function verifierChainHashes(Key memory k, uint256 q, bytes memory message, bytes32 c)
        internal
        pure
        returns (uint256 n)
    {
        bytes32 digestQ = sha256(abi.encodePacked(k.id, uint32(q), D_MESG, c, message));
        uint256 w = k.ots.w;
        uint256 maxDigit = (uint256(1) << w) - 1;
        uint256 sum;
        for (uint256 i; i < 256 / w; ++i) {
            sum += maxDigit - _coef(digestQ, 0, i, w);
        }
        uint256 cksm = (sum << k.ots.ls) & 0xffff;
        for (uint256 i; i < k.ots.p; ++i) {
            n += maxDigit - _coef(digestQ, cksm, i, w);
        }
    }

    function authPath(Key memory k, uint256 q) internal pure returns (bytes32[] memory path) {
        path = new bytes32[](k.h);
        uint256 r = (uint256(1) << k.h) + q;
        for (uint256 i; i < k.h; ++i) {
            path[i] = k.tree[r ^ 1];
            r >>= 1;
        }
    }

    /// HSS (L = 1) signature with the deterministic randomiser.
    function sign(Key memory k, uint256 q, bytes memory message) internal view returns (bytes memory) {
        return abi.encodePacked(uint32(0), signLms(k, q, message, randomiser(k, q), authPath(k, q)));
    }

    function signDigest(Key memory k, uint256 q, bytes32 digest) internal view returns (bytes memory) {
        return sign(k, q, abi.encodePacked(digest));
    }

    /// Synthetic key for gas benchmarks at large heights: only leaf `q` is real; its siblings are
    /// pseudo-random values nobody knows preimages for. Verification work is identical to a real key
    /// of the same parameters, but this key can sign only at leaf `q`.
    function syntheticKey(bytes32 seed, bytes16 id, uint32 lmsType, uint32 otsType, uint256 q)
        internal
        view
        returns (Key memory k, bytes32[] memory path)
    {
        k.seed = seed;
        k.id = id;
        k.lmsType = lmsType;
        k.otsType = otsType;
        (k.h, k.ots) = params(lmsType, otsType);
        path = new bytes32[](k.h);
        uint256 r = (uint256(1) << k.h) + q;
        bytes32 tmp = sha256(abi.encodePacked(id, uint32(r), D_LEAF, otsPublicKey(k, q)));
        for (uint256 i; i < k.h; ++i) {
            path[i] = keccak256(abi.encode(seed, "sibling", i));
            tmp = (r & 1 == 1)
                ? sha256(abi.encodePacked(id, uint32(r >> 1), D_INTR, path[i], tmp))
                : sha256(abi.encodePacked(id, uint32(r >> 1), D_INTR, tmp, path[i]));
            r >>= 1;
        }
        k.root = tmp;
    }

    function _secret(Key memory k, uint256 q, uint256 i) private pure returns (bytes32) {
        return sha256(abi.encodePacked(k.id, uint32(q), uint16(i), uint8(0xFF), k.seed));
    }

    /// Apply the chain function for j in [from, to). Uses scratch memory above the free pointer
    /// without allocating, so long loops do not grow memory.
    function _chain(bytes16 id, uint256 q, uint256 i, uint256 from, uint256 to, bytes32 x)
        private
        view
        returns (bytes32 out)
    {
        assembly {
            let buf := mload(0x40)
            mstore(buf, id)
            mstore(add(buf, 16), shl(224, q))
            mstore(add(buf, 20), shl(240, i))
            mstore(add(buf, 23), x)
            for { let j := from } lt(j, to) { j := add(j, 1) } {
                mstore8(add(buf, 22), j)
                if iszero(staticcall(gas(), 0x02, buf, 55, add(buf, 23), 32)) { revert(0, 0) }
            }
            out := mload(add(buf, 23))
        }
    }

    function _coef(bytes32 digestQ, uint256 cksm, uint256 i, uint256 w) private pure returns (uint256) {
        uint256 bitPos = i * w;
        uint256 byteIdx = bitPos >> 3;
        uint256 b;
        if (byteIdx < 32) b = uint8(digestQ[byteIdx]);
        else if (byteIdx == 32) b = cksm >> 8;
        else b = cksm & 0xff;
        return (b >> (8 - ((bitPos & 7) + w))) & ((uint256(1) << w) - 1);
    }
}
