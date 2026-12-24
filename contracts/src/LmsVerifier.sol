// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title LmsVerifier
/// @notice Stateless verifier for Leighton-Micali hash-based signatures (RFC 8554, NIST SP 800-208)
///         with SHA-256, M = N = 32. Supports HSS with 1 <= L <= 8 levels.
/// @dev    Verification only. It never consumes keys; single-use enforcement is the caller's job.
///         Every malformed input returns ok = false and never reverts, except when the SHA-256
///         precompile call itself fails, which can only happen when gas runs out.
library LmsVerifier {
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
        // The path (h siblings of 32 bytes) ends exactly at the end of lmsSig, whose length the
        // caller checked, so every calldataload below is in bounds.
        // Scratch past the free memory pointer (not retained):
        //   leaf:     I(16) || u32 r || u16 D_LEAF || Kc         (54 bytes)
        //   interior: I(16) || u32 r || u16 D_INTR || left || right (86 bytes)
        bytes32 tmp;
        uint256 path = typeOff + 4;
        assembly ("memory-safe") {
            let b := mload(0x40)
            let node := add(shl(h, 1), q)
            mstore(b, id)
            mstore(add(b, 16), shl(224, node))
            mstore(add(b, 20), shl(240, D_LEAF))
            mstore(add(b, 22), kc)
            if iszero(staticcall(gas(), 0x02, b, 54, 0x00, 32)) { revert(0, 0) }
            tmp := mload(0x00)
            path := add(lmsSig.offset, path)
            for { let i := 0 } lt(i, h) { i := add(i, 1) } {
                let sibling := calldataload(add(path, shl(5, i)))
                mstore(add(b, 16), shl(224, shr(1, node)))
                mstore(add(b, 20), shl(240, D_INTR))
                switch and(node, 1)
                case 1 {
                    mstore(add(b, 22), sibling)
                    mstore(add(b, 54), tmp)
                }
                default {
                    mstore(add(b, 22), tmp)
                    mstore(add(b, 54), sibling)
                }
                if iszero(staticcall(gas(), 0x02, b, 86, 0x00, 32)) { revert(0, 0) }
                tmp := mload(0x00)
                node := shr(1, node)
            }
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
        uint256 w = prm.w;
        uint256 p = prm.p;
        uint256 ls = prm.ls;
        assembly ("memory-safe") {
            // Q = H(I || u32 q || u16 D_MESG || C || message), built in scratch past the free
            // memory pointer (overwritten by the buffers below).
            let fmp := mload(0x40)
            let mlen := mload(message)
            mstore(fmp, id)
            mstore(add(fmp, 16), shl(224, q))
            mstore(add(fmp, 20), shl(240, D_MESG))
            mstore(add(fmp, 22), c)
            mcopy(add(fmp, 54), add(message, 32), mlen)
            if iszero(staticcall(gas(), 0x02, fmp, add(54, mlen), 0x00, 32)) { revert(0, 0) }
            let digestQ := mload(0x00)

            // coef(Q || u16 cksm, i, w) (RFC 8554 section 3.1.3) reads digits most-significant
            // first. The first n = 256/w digits come from Q, the remaining p - n from the 16-bit
            // checksum: w=1: 9, w=2: 5, w=4: 3, w=8: 2 digits, at most 16 bits in every case.
            let mask := sub(shl(w, 1), 1)
            let n := div(256, w)

            // Checksum (RFC 8554 section 4.4): sum over Q's digits of (mask - digit), i.e.
            // n * mask - (sum of digits). The digit sum is a SWAR reduction: at width k, add each
            // field to its neighbour into a field of width 2k. m_k = (2^256 - 1) / (2^(2k) - 1)
            // * (2^k - 1) has the low k bits of every 2k-bit block set (k = 128 gives the low 128
            // bits). Sums never overflow their field: the total is at most
            // n * mask, from 256 at w = 1 to 8160 at w = 8.
            let x := digestQ
            for { let k := w } lt(k, 256) { k := shl(1, k) } {
                let m := mul(div(not(0), sub(shl(shl(1, k), 1), 1)), sub(shl(k, 1), 1))
                x := add(and(x, m), and(shr(k, x), m))
            }
            let cksm := and(shl(ls, sub(mul(n, mask), x)), 0xffff)

            // chain buffer  [buf, buf+55):  I(16) || u32 q || u16 i || u8 j || tmp(32)
            // public buffer [pub, ...):     I(16) || u32 q || u16 D_PBLC || z[0] || ... || z[p-1]
            let buf := fmp
            let pub := add(buf, 64)
            mstore(0x40, add(pub, add(64, mul(32, p))))
            mstore(buf, id)
            mstore(add(buf, 16), shl(224, q))
            mstore(pub, id)
            mstore(add(pub, 16), shl(224, q))
            mstore(add(pub, 20), shl(240, D_PBLC))

            // Two segments of digits, each read most-significant first by shifting a source word
            // left by w after every digit: n digits from Q, then p - n digits from the checksum
            // placed in the top 16 bits. y has exactly 32 * p bytes (the caller sliced it), so
            // every copy is in bounds.
            let yPtr := y.offset
            let zPtr := add(pub, 22)
            let i := 0
            let src := digestQ
            let cnt := n
            for { let seg := 0 } lt(seg, 2) { seg := add(seg, 1) } {
                for {} cnt { cnt := sub(cnt, 1) } {
                    let a := shr(sub(256, w), src)
                    src := shl(w, src)
                    mstore(add(buf, 20), shl(240, i))
                    calldatacopy(add(buf, 23), yPtr, 32)
                    for {} lt(a, mask) { a := add(a, 1) } {
                        mstore8(add(buf, 22), a)
                        // tmp = H(I || q || i || j || tmp), written back in place
                        if iszero(staticcall(gas(), 0x02, buf, 55, add(buf, 23), 32)) { revert(0, 0) }
                    }
                    mstore(zPtr, mload(add(buf, 23)))
                    yPtr := add(yPtr, 32)
                    zPtr := add(zPtr, 32)
                    i := add(i, 1)
                }
                src := shl(240, cksm)
                cnt := sub(p, n)
            }

            if iszero(staticcall(gas(), 0x02, pub, add(22, mul(32, p)), 0x00, 32)) { revert(0, 0) }
            kc := mload(0x00)
        }
    }
}
