// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title LmsVerifierReference (test only)
/// @notice The verifier as of 603b2fa, before the assembly rewrite. Kept unchanged as the oracle
///         for differential tests of src/LmsVerifier.sol. Not deployed.
///         Stateless verifier for Leighton-Micali hash-based signatures (RFC 8554, NIST SP 800-208)
///         with SHA-256, M = N = 32. Supports HSS with 1 <= L <= 8 levels.
/// @dev    Verification only. It never consumes keys; single-use enforcement is the caller's job.
///         Every malformed input returns ok = false and never reverts, except when the SHA-256
///         precompile call itself fails, which can only happen when gas runs out.
library LmsVerifierReference {
    // RFC 8554 section 3.3 / Table 1 and 2 type codes.
    uint32 internal constant LMOTS_SHA256_N32_W1 = 1;
    uint32 internal constant LMOTS_SHA256_N32_W8 = 4;
    uint32 internal constant LMS_SHA256_M32_H5 = 5;
    uint32 internal constant LMS_SHA256_M32_H25 = 9;

    // Domain-separation constants (RFC 8554 section 7.1).
    uint16 private constant D_PBLC = 0x8080;
    uint16 private constant D_MESG = 0x8181;
    uint16 private constant D_LEAF = 0x8282;
    uint16 private constant D_INTR = 0x8383;

    uint256 internal constant LMS_PUBLIC_KEY_LENGTH = 56; // u32 lmsType || u32 otsType || I[16] || T1[32]
    uint256 internal constant HSS_PUBLIC_KEY_LENGTH = 60; // u32 L || LMS public key
    uint256 internal constant MAX_LEVELS = 8;

    struct OtsParams {
        uint256 w; // Winternitz parameter (bits per digit)
        uint256 p; // number of n-byte chains
        uint256 ls; // checksum left shift
    }

    /// @notice LM-OTS parameters for a type code (RFC 8554 Table 1).
    function otsParams(uint32 otsType) internal pure returns (bool ok, OtsParams memory prm) {
        if (otsType == 1) return (true, OtsParams(1, 265, 7));
        if (otsType == 2) return (true, OtsParams(2, 133, 6));
        if (otsType == 3) return (true, OtsParams(4, 67, 4));
        if (otsType == 4) return (true, OtsParams(8, 34, 0));
        return (false, prm);
    }

    /// @notice LMS tree height for a type code (RFC 8554 Table 2).
    function lmsHeight(uint32 lmsType) internal pure returns (bool ok, uint256 h) {
        if (lmsType < LMS_SHA256_M32_H5 || lmsType > LMS_SHA256_M32_H25) return (false, 0);
        return (true, 5 * (lmsType - 4));
    }

    /// @notice Byte length of one LMS signature made under `lmsPub` (RFC 8554 section 5.4).
    function lmsSignatureLength(bytes calldata lmsPub) internal pure returns (bool ok, uint256 len) {
        if (lmsPub.length != LMS_PUBLIC_KEY_LENGTH) return (false, 0);
        (bool okH, uint256 h) = lmsHeight(uint32(bytes4(lmsPub[0:4])));
        (bool okO, OtsParams memory prm) = otsParams(uint32(bytes4(lmsPub[4:8])));
        if (!okH || !okO) return (false, 0);
        return (true, 4 + (4 + 32 + 32 * prm.p) + 4 + 32 * h);
    }

    /// @notice Verify an HSS signature (RFC 8554 Algorithm 6).
    /// @return ok    true iff the signature is valid for `message` under `pub`
    /// @return index the global signature index over all levels (0 if !ok)
    function verifyHss(bytes calldata pub, bytes calldata sig, bytes memory message)
        internal
        view
        returns (bool ok, uint256 index)
    {
        if (pub.length != HSS_PUBLIC_KEY_LENGTH || sig.length < 4) return (false, 0);
        uint256 levels = uint32(bytes4(pub[0:4]));
        if (levels == 0 || levels > MAX_LEVELS) return (false, 0);
        if (uint32(bytes4(sig[0:4])) != levels - 1) return (false, 0);

        bytes calldata curPub = pub[4:60];
        uint256 off = 4;
        for (uint256 lvl; lvl < levels; ++lvl) {
            bool last = lvl == levels - 1;
            (bool okLvl, uint256 q, uint256 h, uint256 next) = _verifyLevel(curPub, sig, off, last, message);
            if (!okLvl) return (false, 0);
            index = (index << h) | q;
            if (!last) {
                curPub = sig[next - LMS_PUBLIC_KEY_LENGTH:next];
                off = next;
            }
        }
        return (true, index);
    }

    /// @notice Verify a single-level HSS signature (L = 1) over a 32-byte digest.
    /// @return ok true iff valid; q the leaf index used
    function verifySingleLevel(bytes calldata pub, bytes calldata sig, bytes32 digest)
        internal
        view
        returns (bool ok, uint256 q)
    {
        if (pub.length != HSS_PUBLIC_KEY_LENGTH || uint32(bytes4(pub[0:4])) != 1) return (false, 0);
        return verifyHss(pub, sig, abi.encodePacked(digest));
    }

    /// @dev One HSS level: an LMS signature at `off`, followed (unless `last`) by the next level's
    ///      public key, which is the message signed at this level. Returns the offset after it.
    function _verifyLevel(bytes calldata curPub, bytes calldata sig, uint256 off, bool last, bytes memory message)
        private
        view
        returns (bool ok, uint256 q, uint256 h, uint256 next)
    {
        (bool okLen, uint256 len) = lmsSignatureLength(curPub);
        if (!okLen) return (false, 0, 0, 0);
        uint256 end = off + len;
        if (last) {
            if (sig.length != end) return (false, 0, 0, 0); // exact length, no trailing bytes
            (ok, q, h) = _verifyLms(curPub, sig[off:end], message);
            return (ok, q, h, end);
        }
        if (sig.length < end + LMS_PUBLIC_KEY_LENGTH) return (false, 0, 0, 0);
        (ok, q, h) = _verifyLms(curPub, sig[off:end], sig[end:end + LMS_PUBLIC_KEY_LENGTH]);
        return (ok, q, h, end + LMS_PUBLIC_KEY_LENGTH);
    }

    /// @dev RFC 8554 Algorithm 6a. `lmsSig` must be exactly one LMS signature (length pre-checked).
    function _verifyLms(bytes calldata lmsPub, bytes calldata lmsSig, bytes memory message)
        private
        view
        returns (bool ok, uint256 q, uint256 h)
    {
        uint32 lmsType = uint32(bytes4(lmsPub[0:4]));
        uint32 otsType = uint32(bytes4(lmsPub[4:8]));
        (, h) = lmsHeight(lmsType);
        (, OtsParams memory prm) = otsParams(otsType);

        q = uint32(bytes4(lmsSig[0:4]));
        if (uint32(bytes4(lmsSig[4:8])) != otsType) return (false, 0, h); // OTS type must match key
        uint256 yOff = 8 + 32; // after q, ots type, C
        uint256 typeOff = yOff + 32 * prm.p;
        if (uint32(bytes4(lmsSig[typeOff:typeOff + 4])) != lmsType) return (false, 0, h);
        if (q >= (uint256(1) << h)) return (false, 0, h);

        bytes16 id = bytes16(lmsPub[8:24]);
        bytes32 kc = _otsCandidate(id, q, prm, bytes32(lmsSig[8:40]), lmsSig[yOff:typeOff], message);

        // Algorithm 6a step 4: climb the tree from leaf node 2^h + q.
        uint256 node = (uint256(1) << h) + q;
        bytes32 tmp = sha256(abi.encodePacked(id, uint32(node), D_LEAF, kc));
        uint256 pathOff = typeOff + 4;
        for (uint256 i; i < h; ++i) {
            bytes32 sibling = bytes32(lmsSig[pathOff + 32 * i:pathOff + 32 * i + 32]);
            tmp = (node & 1 == 1)
                ? sha256(abi.encodePacked(id, uint32(node >> 1), D_INTR, sibling, tmp))
                : sha256(abi.encodePacked(id, uint32(node >> 1), D_INTR, tmp, sibling));
            node >>= 1;
        }
        return (tmp == bytes32(lmsPub[24:56]), q, h);
    }

    /// @dev RFC 8554 Algorithm 4b: compute the candidate OTS public key Kc.
    function _otsCandidate(
        bytes16 id,
        uint256 q,
        OtsParams memory prm,
        bytes32 c,
        bytes calldata y,
        bytes memory message
    ) private view returns (bytes32 kc) {
        bytes32 digestQ = sha256(abi.encodePacked(id, uint32(q), D_MESG, c, message));
        uint256 w = prm.w;
        uint256 maxDigit = (uint256(1) << w) - 1;

        // Checksum (RFC 8554 section 4.4) over the 256/w digits of Q.
        uint256 sum;
        uint256 digits = 256 / w;
        for (uint256 i; i < digits; ++i) {
            sum += maxDigit - _coef(digestQ, 0, i, w);
        }
        uint256 cksm = (sum << prm.ls) & 0xffff;

        // Scratch memory:
        //   chain buffer  [0,55):  I(16) || u32 q || u16 i || u8 j || tmp(32)
        //   public buffer [64,..): I(16) || u32 q || u16 D_PBLC || z[0] || ... || z[p-1]
        uint256 p = prm.p;
        uint256 buf;
        uint256 pub;
        uint256 yBase;
        assembly ("memory-safe") {
            buf := mload(0x40)
            pub := add(buf, 64)
            mstore(0x40, add(pub, add(64, mul(32, p))))
            mstore(buf, id)
            mstore(add(buf, 16), shl(224, q))
            mstore(pub, id)
            mstore(add(pub, 16), shl(224, q))
            mstore(add(pub, 20), shl(240, D_PBLC))
            yBase := y.offset
        }

        for (uint256 i; i < p; ++i) {
            uint256 a = _coef(digestQ, cksm, i, w);
            assembly ("memory-safe") {
                mstore(add(buf, 20), shl(240, i))
                calldatacopy(add(buf, 23), add(yBase, mul(32, i)), 32)
                for { let j := a } lt(j, maxDigit) { j := add(j, 1) } {
                    mstore8(add(buf, 22), j)
                    // tmp = H(I || q || i || j || tmp), written back in place
                    if iszero(staticcall(gas(), 0x02, buf, 55, add(buf, 23), 32)) { revert(0, 0) }
                }
                mstore(add(pub, add(22, mul(32, i))), mload(add(buf, 23)))
            }
        }

        assembly ("memory-safe") {
            if iszero(staticcall(gas(), 0x02, pub, add(22, mul(32, p)), 0x00, 32)) { revert(0, 0) }
            kc := mload(0x00)
        }
    }

    /// @dev coef(Q || u16(cksm), i, w) as in RFC 8554 section 3.1.3.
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
