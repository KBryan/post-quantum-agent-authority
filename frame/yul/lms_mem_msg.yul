// LMS (RFC 8554, SHA-256, M = N = 32) verification over a signature held in memory, for a message
// of any length up to 64 bytes held in memory.
//
// A copy of lms_mem.yul for the direct-key claim study (specs/lms-direct-key-claim.md): EIP-8141
// 17e50434 claims carry a 32- to 64-byte message, the 40-byte signature hash among them. Only the
// message hash Q changes: it reads msgLen bytes from msgPtr instead of one word. lms_mem.yul is
// left as it is, so the bytecode built from it does not change. Research artifact, not audited.
//
// Scratch use: lms_verify_m writes only at [scr, scr + 64 + 64 + 32 * p) and at [0x00, 0x20).
// msgPtr must not lie in that range.

// Verify an HSS signature with L = 1 (u32 Nspk = 0 || LMS signature) at [sig, sig + len) over the
// message at [msgPtr, msgPtr + msgLen), msgLen <= 64, under the LMS public key (lmsType, otsType,
// id, root). `id` is I in the high 16 bytes of the word, the low 16 bytes zero.
// Returns (1, q) if valid and (0, 0) otherwise. Never reverts unless a precompile call fails.
function lms_verify_m(lmsType, otsType, id, root, sig, len, msgPtr, msgLen, scr) -> ok, q {
    if lt(len, 8) { leave }
    if shr(224, mload(sig)) { leave } // Nspk = L - 1 = 0

    let h := 0
    if and(gt(lmsType, 4), lt(lmsType, 10)) { h := mul(5, sub(lmsType, 4)) }
    if iszero(h) { leave }

    let w := 0
    let p := 0
    let ls := 0
    switch otsType
    case 1 { w := 1 p := 265 ls := 7 }
    case 2 { w := 2 p := 133 ls := 6 }
    case 3 { w := 4 p := 67 ls := 4 }
    case 4 { w := 8 p := 34 ls := 0 }
    default { leave }

    // Exact length, no trailing bytes: 4 + (u32 q + u32 otsType + C + 32p) + u32 lmsType + 32h.
    if iszero(eq(len, add(48, add(shl(5, p), shl(5, h))))) { leave }

    let lsig := add(sig, 4)
    let qq := shr(224, mload(lsig))
    if iszero(eq(shr(224, mload(add(lsig, 4))), otsType)) { leave }
    let y := add(lsig, 40)
    let typePtr := add(y, shl(5, p))
    if iszero(eq(shr(224, mload(typePtr)), lmsType)) { leave }
    if iszero(lt(qq, shl(h, 1))) { leave }

    let kc := lms_ots_candidate_m(id, qq, w, p, ls, mload(add(lsig, 8)), y, msgPtr, msgLen, scr)

    // Algorithm 6a step 4: climb from leaf node 2^h + q.
    //   leaf:     I(16) || u32 r || u16 D_LEAF || Kc            (54 bytes)
    //   interior: I(16) || u32 r || u16 D_INTR || left || right (86 bytes)
    let b := scr
    let node := add(shl(h, 1), qq)
    mstore(b, id)
    mstore(add(b, 16), shl(224, node))
    mstore(add(b, 20), shl(240, 0x8282))
    mstore(add(b, 22), kc)
    if iszero(staticcall(gas(), 0x02, b, 54, 0x00, 32)) { revert(0, 0) }
    let tmp := mload(0x00)
    let path := add(typePtr, 4)
    for { let i := 0 } lt(i, h) { i := add(i, 1) } {
        let sibling := mload(add(path, shl(5, i)))
        mstore(add(b, 16), shl(224, shr(1, node)))
        mstore(add(b, 20), shl(240, 0x8383))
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
    if eq(tmp, root) {
        ok := 1
        q := qq
    }
}

// RFC 8554 Algorithm 4b: the candidate LM-OTS public key Kc for a message of msgLen bytes.
function lms_ots_candidate_m(id, q, w, p, ls, c, y, msgPtr, msgLen, buf) -> kc {
    // Q = H(I || u32 q || u16 D_MESG || C || message)
    mstore(buf, id)
    mstore(add(buf, 16), shl(224, q))
    mstore(add(buf, 20), shl(240, 0x8181))
    mstore(add(buf, 22), c)
    mcopy(add(buf, 54), msgPtr, msgLen)
    if iszero(staticcall(gas(), 0x02, buf, add(54, msgLen), 0x00, 32)) { revert(0, 0) }
    let digestQ := mload(0x00)

    let mask := sub(shl(w, 1), 1)
    let n := div(256, w)

    // Checksum: n * mask - (digit sum of Q), digit sum by SWAR reduction (see LmsVerifier.sol).
    let x := digestQ
    for { let k := w } lt(k, 256) { k := shl(1, k) } {
        let m := mul(div(not(0), sub(shl(shl(1, k), 1), 1)), sub(shl(k, 1), 1))
        x := add(and(x, m), and(shr(k, x), m))
    }
    let cksm := and(shl(ls, sub(mul(n, mask), x)), 0xffff)

    // chain buffer  [buf, buf+55):  I(16) || u32 q || u16 i || u8 j || tmp(32)
    // public buffer [pub, ...):     I(16) || u32 q || u16 D_PBLC || z[0] || ... || z[p-1]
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

    if iszero(staticcall(gas(), 0x02, pub, add(22, shl(5, p)), 0x00, 32)) { revert(0, 0) }
    kc := mload(0x00)
}
