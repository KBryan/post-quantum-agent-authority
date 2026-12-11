// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title LmsVerifierN24
/// @notice TEST-ONLY verifier for LMS over SHA-256/192 (RFC 9858: LMS_SHA256_M24_H5..H25 with
///         LMOTS_SHA256_N24_W1..W8), in HSS form with L = 1. It exists to measure these parameter
///         sets (specs/lms-sha256-192-measurement.md). The repository has rejected them for
///         deployment (docs/pq-scheme-evaluation.md), so nothing under src/ may import this file.
/// @dev    Adapted from src/LmsVerifier.sol. The differences:
///         - every node, C and y[i] is n = 24 bytes, so the buffers are 47 bytes (chain), 46
///           (leaf), 70 (interior) and 22 + 24p (public-key compression);
///         - SHA-256/192 is SHA-256 with the final 64 bits omitted (RFC 9858 §2.1). The precompile
///           returns 32 bytes. The 8 extra bytes are never part of a later hash input (each
///           buffer's hashed length stops before them, or the next write covers them first), and
///           Q and the root are masked to 192 bits before use;
///         - Q supplies 8n / w = 192 / w digits, not 256 / w.
///         Every malformed input returns ok = false and never reverts, except when the SHA-256
///         precompile call itself fails, which can only happen when gas runs out.
library LmsVerifierN24 {
    uint256 internal constant N = 24;
    // HSS public key, L = 1: u32 L || u32 lmsType || u32 otsType || I[16] || T1[24]
    uint256 internal constant HSS_PUBLIC_KEY_LENGTH = 52;

    uint16 private constant D_PBLC = 0x8080;
    uint16 private constant D_MESG = 0x8181;
    uint16 private constant D_LEAF = 0x8282;
    uint16 private constant D_INTR = 0x8383;

    /// The top 192 bits of a word: SHA-256/192 of a SHA-256 output.
    uint256 private constant HIGH192 = 0xffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000;

    struct OtsParams {
        uint256 w;
        uint256 p;
        uint256 ls;
    }

    /// @notice LM-OTS parameters for an RFC 9858 N24 type code (Table 1). N32 codes are refused.
    function otsParams(uint32 otsType) internal pure returns (bool ok, OtsParams memory prm) {
        if (otsType == 5) return (true, OtsParams(1, 200, 8));
        if (otsType == 6) return (true, OtsParams(2, 101, 6));
        if (otsType == 7) return (true, OtsParams(4, 51, 4));
        if (otsType == 8) return (true, OtsParams(8, 26, 0));
        return (false, prm);
    }

    /// @notice Tree height for an RFC 9858 M24 type code (Table 2). N32 codes are refused.
    function lmsHeight(uint32 lmsType) internal pure returns (bool ok, uint256 h) {
        if (lmsType < 10 || lmsType > 14) return (false, 0);
        return (true, 5 * (lmsType - 9));
    }

    /// @notice Verify an L = 1 HSS signature over `message`.
    /// @return ok true iff valid; q the leaf index used (0 if !ok)
    function verify(bytes calldata pub, bytes calldata sig, bytes memory message)
        internal
        view
        returns (bool ok, uint256 q)
    {
        if (pub.length != HSS_PUBLIC_KEY_LENGTH || uint32(bytes4(pub[0:4])) != 1) return (false, 0);
        if (sig.length < 4 || uint32(bytes4(sig[0:4])) != 0) return (false, 0); // Nspk = L - 1
        uint32 lmsType = uint32(bytes4(pub[4:8]));
        uint32 otsType = uint32(bytes4(pub[8:12]));
        (bool okH, uint256 h) = lmsHeight(lmsType);
        (bool okO, OtsParams memory prm) = otsParams(otsType);
        if (!okH || !okO) return (false, 0);
        // u32 q || u32 otsType || C[24] || y[24p] || u32 lmsType || path[24h], exact length
        if (sig.length != 4 + 4 + 4 + N * (prm.p + 1) + 4 + N * h) return (false, 0);
        bytes calldata s = sig[4:];

        q = uint32(bytes4(s[0:4]));
        if (uint32(bytes4(s[4:8])) != otsType) return (false, 0);
        uint256 yOff = 8 + N;
        uint256 typeOff = yOff + N * prm.p;
        if (uint32(bytes4(s[typeOff:typeOff + 4])) != lmsType) return (false, 0);
        if (q >= (uint256(1) << h)) return (false, 0);

        bytes16 id = bytes16(pub[12:28]);
        // bytes32(bytes24-slice) pads with zeros on the right.
        bytes32 c = bytes32(s[8:8 + N]);
        bytes32 kc = _otsCandidate(id, q, prm, c, s[yOff:typeOff], message);

        // RFC 8554 Algorithm 6a step 4, with 24-byte nodes. Scratch past the free memory pointer:
        //   leaf:     I(16) || u32 r || u16 D_LEAF || Kc[24]              (46 bytes)
        //   interior: I(16) || u32 r || u16 D_INTR || left[24] || right[24] (70 bytes)
        // Each 32-byte store of a node leaves 8 garbage bytes after it. They fall either past the
        // hashed length (leaf: 46..54; right: 70..78) or under the right node, which is always
        // written after the left one. calldataload of a sibling reads 8 bytes past it (the next
        // sibling, or zeros past the end of calldata): same reasoning.
        bytes32 tmp;
        uint256 path = typeOff + 4;
        assembly ("memory-safe") {
            let b := mload(0x40)
            let node := add(shl(h, 1), q)
            mstore(b, id)
            mstore(add(b, 16), shl(224, node))
            mstore(add(b, 20), shl(240, D_LEAF))
            mstore(add(b, 22), kc)
            if iszero(staticcall(gas(), 0x02, b, 46, 0x00, 32)) { revert(0, 0) }
            tmp := mload(0x00)
            path := add(s.offset, path)
            for { let i := 0 } lt(i, h) { i := add(i, 1) } {
                let sibling := calldataload(add(path, mul(24, i)))
                mstore(add(b, 16), shl(224, shr(1, node)))
                mstore(add(b, 20), shl(240, D_INTR))
                switch and(node, 1)
                case 1 {
                    mstore(add(b, 22), sibling)
                    mstore(add(b, 46), tmp)
                }
                default {
                    mstore(add(b, 22), tmp)
                    mstore(add(b, 46), sibling)
                }
                if iszero(staticcall(gas(), 0x02, b, 70, 0x00, 32)) { revert(0, 0) }
                tmp := mload(0x00)
                node := shr(1, node)
            }
            tmp := and(tmp, HIGH192)
        }
        if (tmp != bytes32(bytes24(pub[28:52]))) return (false, 0);
        return (true, q);
    }

    /// @dev RFC 8554 Algorithm 4b with n = 24: the candidate OTS public key Kc (top 192 bits
    ///      valid; the low 64 bits are not cleared and are never hashed).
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
            // Q = H(I || u32 q || u16 D_MESG || C[24] || message). C's low 8 bytes are zero and
            // the message is copied over them.
            let fmp := mload(0x40)
            let mlen := mload(message)
            mstore(fmp, id)
            mstore(add(fmp, 16), shl(224, q))
            mstore(add(fmp, 20), shl(240, D_MESG))
            mstore(add(fmp, 22), c)
            mcopy(add(fmp, 46), add(message, 32), mlen)
            if iszero(staticcall(gas(), 0x02, fmp, add(46, mlen), 0x00, 32)) { revert(0, 0) }
            let digestQ := and(mload(0x00), HIGH192)

            // coef(Q || u16 cksm, i, w): the first n = 192/w digits come from Q, the remaining
            // p - n from the checksum (w=1: 8, w=2: 5, w=4: 3, w=8: 2), at most 16 bits each time.
            let mask := sub(shl(w, 1), 1)
            let n := div(192, w)

            // Checksum: n * mask - (sum of Q's digits). digestQ's low 64 bits are zero, so the
            // SWAR reduction of src/LmsVerifier.sol sums exactly the 192/w digits of Q.
            let x := digestQ
            for { let k := w } lt(k, 256) { k := shl(1, k) } {
                let m := mul(div(not(0), sub(shl(shl(1, k), 1), 1)), sub(shl(k, 1), 1))
                x := add(and(x, m), and(shr(k, x), m))
            }
            let cksm := and(shl(ls, sub(mul(n, mask), x)), 0xffff)

            // chain buffer  [buf, buf+47):  I(16) || u32 q || u16 i || u8 j || tmp[24]
            //   The precompile writes 32 bytes at buf+23, so buf+47..buf+55 is scratch, never
            //   hashed (length 47) and below pub = buf + 64.
            // public buffer [pub, pub+22+24p): I(16) || u32 q || u16 D_PBLC || z[0] || ... || z[p-1]
            //   Each z[i] is stored as 32 bytes; the next z[i+1] covers the 8-byte tail, and the
            //   last tail lies past the hashed length. 64 bytes of slack are reserved.
            let buf := fmp
            let pub := add(buf, 64)
            mstore(0x40, add(pub, add(64, mul(24, p))))
            mstore(buf, id)
            mstore(add(buf, 16), shl(224, q))
            mstore(pub, id)
            mstore(add(pub, 16), shl(224, q))
            mstore(add(pub, 20), shl(240, D_PBLC))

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
                    calldatacopy(add(buf, 23), yPtr, 24)
                    for {} lt(a, mask) { a := add(a, 1) } {
                        mstore8(add(buf, 22), a)
                        // tmp = H(I || q || i || j || tmp[24]), written back in place
                        if iszero(staticcall(gas(), 0x02, buf, 47, add(buf, 23), 32)) { revert(0, 0) }
                    }
                    mstore(zPtr, mload(add(buf, 23)))
                    yPtr := add(yPtr, 24)
                    zPtr := add(zPtr, 24)
                    i := add(i, 1)
                }
                src := shl(240, cksm)
                cnt := sub(p, n)
            }

            if iszero(staticcall(gas(), 0x02, pub, add(22, mul(24, p)), 0x00, 32)) { revert(0, 0) }
            kc := mload(0x00)
        }
    }
}
