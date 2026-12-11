// LMS over SHA-256/192 (RFC 9858, M = N = 24) verification over a signature held in memory.
// TEST-ONLY measurement code (specs/lms-sha256-192-measurement.md): the repository has rejected
// these parameter sets for deployment (docs/pq-scheme-evaluation.md).
//
// Included by frame/build.py into LmsProofVerifierN24.yul and LmsMemHarnessN24.yul. It is
// lms_mem.yul adapted as contracts/test/utils/LmsVerifierN24.sol adapts src/LmsVerifier.sol:
// 24-byte nodes in 47/46/70-byte buffers, Q and the root masked to 192 bits, 192/w digits of Q.
// test/LmsMemN24Differential.t.sol fuzzes the harness build against LmsVerifierN24.sol.
//
// Each 32-byte load or store of a 24-byte node carries 8 extra bytes. They are never hashed:
// each hashed length stops before them, or the next store covers them first.
//
// Scratch use: lms24_verify writes only at [scr, scr + 64 + 64 + 24 * p) and at [0x00, 0x20).

// Verify an HSS signature with L = 1 at [sig, sig + len) over the 32-byte message `msg`, under
// the LMS public key (lmsType, otsType, id, root). `id` is I in the high 16 bytes of the word;
// `root` is T1 in the high 24 bytes, the low 8 bytes zero.
// Returns (1, q) if valid and (0, 0) otherwise. Never reverts unless a precompile call fails.
function lms24_verify(lmsType, otsType, id, root, sig, len, msg, scr) -> ok, q {
    if lt(len, 8) { leave }
    if shr(224, mload(sig)) { leave } // Nspk = L - 1 = 0

    let h := 0
    if and(gt(lmsType, 9), lt(lmsType, 15)) { h := mul(5, sub(lmsType, 9)) }
    if iszero(h) { leave }

    let w := 0
    let p := 0
    let ls := 0
    switch otsType
    case 5 { w := 1 p := 200 ls := 8 }
    case 6 { w := 2 p := 101 ls := 6 }
    case 7 { w := 4 p := 51 ls := 4 }
    case 8 { w := 8 p := 26 ls := 0 }
    default { leave }

    // Exact length: 4 + (u32 q + u32 otsType + C[24] + 24p) + u32 lmsType + 24h.
    if iszero(eq(len, add(40, mul(24, add(p, h))))) { leave }

    let lsig := add(sig, 4)
    let qq := shr(224, mload(lsig))
    if iszero(eq(shr(224, mload(add(lsig, 4))), otsType)) { leave }
    let y := add(lsig, 32)
    let typePtr := add(y, mul(24, p))
    if iszero(eq(shr(224, mload(typePtr)), lmsType)) { leave }
    if iszero(lt(qq, shl(h, 1))) { leave }

    let kc := lms24_ots_candidate(id, qq, w, p, ls, mload(add(lsig, 8)), y, msg, scr)

    //   leaf:     I(16) || u32 r || u16 D_LEAF || Kc[24]                (46 bytes)
    //   interior: I(16) || u32 r || u16 D_INTR || left[24] || right[24] (70 bytes)
    let b := scr
    let node := add(shl(h, 1), qq)
    mstore(b, id)
    mstore(add(b, 16), shl(224, node))
    mstore(add(b, 20), shl(240, 0x8282))
    mstore(add(b, 22), kc)
    if iszero(staticcall(gas(), 0x02, b, 46, 0x00, 32)) { revert(0, 0) }
    let tmp := mload(0x00)
    let path := add(typePtr, 4)
    for { let i := 0 } lt(i, h) { i := add(i, 1) } {
        let sibling := mload(add(path, mul(24, i)))
        mstore(add(b, 16), shl(224, shr(1, node)))
        mstore(add(b, 20), shl(240, 0x8383))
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
    let high192 := not(0xffffffffffffffff)
    if eq(and(tmp, high192), root) {
        ok := 1
        q := qq
    }
}

// RFC 8554 Algorithm 4b with n = 24, for a 32-byte message. `c` holds C in its high 24 bytes
// (the low 8 are overwritten by the message below).
function lms24_ots_candidate(id, q, w, p, ls, c, y, msg, buf) -> kc {
    // Q = H(I || u32 q || u16 D_MESG || C[24] || message[32])  (78 bytes)
    mstore(buf, id)
    mstore(add(buf, 16), shl(224, q))
    mstore(add(buf, 20), shl(240, 0x8181))
    mstore(add(buf, 22), c)
    mstore(add(buf, 46), msg)
    if iszero(staticcall(gas(), 0x02, buf, 78, 0x00, 32)) { revert(0, 0) }
    let digestQ := and(mload(0x00), not(0xffffffffffffffff))

    let mask := sub(shl(w, 1), 1)
    let n := div(192, w)

    // Checksum: n * mask - (digit sum of Q). Q's low 64 bits are zero, so the SWAR reduction of
    // lms_mem.yul sums exactly the 192/w digits.
    let x := digestQ
    for { let k := w } lt(k, 256) { k := shl(1, k) } {
        let m := mul(div(not(0), sub(shl(shl(1, k), 1), 1)), sub(shl(k, 1), 1))
        x := add(and(x, m), and(shr(k, x), m))
    }
    let cksm := and(shl(ls, sub(mul(n, mask), x)), 0xffff)

    // chain buffer  [buf, buf+47):  I(16) || u32 q || u16 i || u8 j || tmp[24]
    //   (the precompile writes 32 bytes at buf+23; buf+47..buf+55 is never hashed)
    // public buffer [pub, pub+22+24p): I(16) || u32 q || u16 D_PBLC || z[0] || ... || z[p-1]
    let pub := add(buf, 64)
    mstore(buf, id)
    mstore(add(buf, 16), shl(224, q))
    mstore(pub, id)
    mstore(add(pub, 16), shl(224, q))
    mstore(add(pub, 20), shl(240, 0x8080))

    let yPtr := y
    let zPtr := add(pub, 22)
    let i := 0
    let src := digestQ
    let cnt := n
    for { let seg := 0 } lt(seg, 2) { seg := add(seg, 1) } {
        for {} cnt { cnt := sub(cnt, 1) } {
            let a := shr(sub(256, w), src)
            src := shl(w, src)
            mstore(add(buf, 20), shl(240, i))
            mstore(add(buf, 23), mload(yPtr))
            for {} lt(a, mask) { a := add(a, 1) } {
                mstore8(add(buf, 22), a)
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
