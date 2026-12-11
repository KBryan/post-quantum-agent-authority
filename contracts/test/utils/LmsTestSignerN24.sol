// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {LmsVerifierN24} from "./LmsVerifierN24.sol";

/// @notice TEST-ONLY synthetic SHA-256/192 LMS signer (RFC 9858), for gas benchmarks only.
///         Each key is synthetic: only the signing leaf is real, and its h siblings are
///         pseudo-random values nobody knows preimages for. Verification work equals that of a
///         real key with the same parameters. Secrets follow RFC 8554 Appendix A, truncated to 24
///         bytes. Its correctness is not assumed: every signature it makes must pass
///         LmsVerifierN24, which is checked against RFC 9858 Appendix A, frame/lms.py and hbs-lms
///         (LmsN24.t.sol).
library LmsTestSignerN24 {
    uint16 private constant D_PBLC = 0x8080;
    uint16 private constant D_MESG = 0x8181;
    uint16 private constant D_LEAF = 0x8282;
    uint16 private constant D_INTR = 0x8383;

    struct Signed {
        bytes pub; // HSS, L = 1 (52 bytes)
        bytes sig; // HSS, L = 1
        uint256 chainHashes; // the chain hashes a verifier computes: sum of (2^w - 1 - digit)
    }

    function _h(bytes memory b) private pure returns (bytes24) {
        return bytes24(sha256(b));
    }

    /// Apply the chain function for j in [from, to), in scratch memory past the free pointer.
    function _chain(bytes16 id, uint256 q, uint256 i, uint256 from, uint256 to, bytes24 x)
        private
        view
        returns (bytes24 out)
    {
        assembly ("memory-safe") {
            let buf := mload(0x40)
            mstore(buf, id)
            mstore(add(buf, 16), shl(224, q))
            mstore(add(buf, 20), shl(240, i))
            mstore(add(buf, 23), x)
            for { let j := from } lt(j, to) { j := add(j, 1) } {
                mstore8(add(buf, 22), j)
                if iszero(staticcall(gas(), 0x02, buf, 47, add(buf, 23), 32)) { revert(0, 0) }
            }
            out := and(mload(add(buf, 23)), not(0xffffffffffffffff))
        }
    }

    /// Digit i of Q || u16 cksm (RFC 8554 coef), for a 24-byte Q.
    function _digit(bytes24 digestQ, uint256 cksm, uint256 i, uint256 w) private pure returns (uint256) {
        uint256 bit = i * w; // offset from the most significant bit of Q || cksm (208 bits)
        uint256 v = (uint256(uint192(digestQ)) << 16) | cksm;
        return (v >> (208 - bit - w)) & ((1 << w) - 1);
    }

    function _digits(bytes24 digestQ, LmsVerifierN24.OtsParams memory o) private pure returns (uint256[] memory a) {
        uint256 n = 192 / o.w;
        uint256 mask = (1 << o.w) - 1;
        uint256 sum;
        for (uint256 i; i < n; ++i) {
            sum += mask - _digit(digestQ, 0, i, o.w);
        }
        uint256 cksm = (sum << o.ls) & 0xffff;
        a = new uint256[](o.p);
        for (uint256 i; i < o.p; ++i) {
            a[i] = _digit(digestQ, cksm, i, o.w);
        }
    }

    /// The y values of the OTS signature, the OTS public key and the verifier's chain-hash count.
    function _ots(bytes24 seed, bytes16 id, uint256 q, LmsVerifierN24.OtsParams memory o, uint256[] memory a)
        private
        view
        returns (bytes memory ys, bytes24 kc, uint256 hashes)
    {
        uint256 top = (1 << o.w) - 1;
        bytes memory zs;
        for (uint256 i; i < o.p; ++i) {
            bytes24 y = _chain(id, q, i, 0, a[i], _h(abi.encodePacked(id, uint32(q), uint16(i), uint8(0xFF), seed)));
            ys = bytes.concat(ys, y);
            zs = bytes.concat(zs, _chain(id, q, i, a[i], top, y));
            hashes += top - a[i];
        }
        kc = _h(abi.encodePacked(id, uint32(q), D_PBLC, zs));
    }

    /// Sign `message` at leaf q with a synthetic key derived from `seed`.
    function sign(bytes24 seed, bytes16 id, uint32 lmsType, uint32 otsType, uint256 q, bytes memory message)
        internal
        view
        returns (Signed memory s)
    {
        (bool okH, uint256 h) = LmsVerifierN24.lmsHeight(lmsType);
        (bool okO, LmsVerifierN24.OtsParams memory o) = LmsVerifierN24.otsParams(otsType);
        require(okH && okO, "type");
        require(q < (uint256(1) << h), "q");
        bytes24 c = _h(abi.encodePacked(id, uint32(q), uint16(0xFFFD), uint8(0xFF), seed));
        bytes24 digestQ = _h(abi.encodePacked(id, uint32(q), D_MESG, c, message));
        bytes memory ys;
        bytes24 kc;
        (ys, kc, s.chainHashes) = _ots(seed, id, q, o, _digits(digestQ, o));

        uint256 r = (uint256(1) << h) + q;
        bytes24 tmp = _h(abi.encodePacked(id, uint32(r), D_LEAF, kc));
        bytes memory path;
        for (uint256 i; i < h; ++i) {
            bytes24 sib = bytes24(keccak256(abi.encode(seed, "sibling", i)));
            path = bytes.concat(path, sib);
            tmp = (r & 1 == 1)
                ? _h(abi.encodePacked(id, uint32(r >> 1), D_INTR, sib, tmp))
                : _h(abi.encodePacked(id, uint32(r >> 1), D_INTR, tmp, sib));
            r >>= 1;
        }
        s.pub = abi.encodePacked(uint32(1), lmsType, otsType, id, tmp);
        s.sig = abi.encodePacked(uint32(0), uint32(q), otsType, c, ys, lmsType, path);
    }
}
