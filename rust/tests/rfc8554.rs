//! RFC 8554 Appendix F test vectors (HSS, L = 2).

use pqaa_signer::lms::{hss_verify, LmsError, LmsPublicKey, LmsType, OtsType, PrivateKey};

struct Case {
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
}

fn data() -> serde_json::Value {
    serde_json::from_str(include_str!("data/rfc8554_appendix_f.json")).unwrap()
}

fn field(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

fn case(n: u32) -> Case {
    let d = data();
    Case {
        pk: field(&d, &format!("tc{n}_pub")),
        msg: field(&d, &format!("tc{n}_msg")),
        sig: field(&d, &format!("tc{n}_sig")),
    }
}

#[test]
fn test_case_1_verifies() {
    let c = case(1);
    let v = hss_verify(&c.pk, &c.msg, &c.sig).expect("RFC 8554 Test Case 1");
    // Nspk = 1; top-level q = 5 (H5), bottom-level q = 10 (H5).
    assert_eq!(v.levels, vec![(5, 5), (10, 5)]);
    assert_eq!(v.index_decimal(), (5 * 32 + 10).to_string());
}

#[test]
fn test_case_2_verifies() {
    let c = case(2);
    let v = hss_verify(&c.pk, &c.msg, &c.sig).expect("RFC 8554 Test Case 2");
    assert_eq!(v.levels, vec![(3, 10), (4, 5)]);
}

/// Our Appendix A key generation reproduces both Test Case 2 public keys from the
/// published SEED and I values.
#[test]
fn test_case_2_keygen_from_seed() {
    let d = data();
    let seed = |k: &str| -> [u8; 32] { field(&d, k).try_into().unwrap() };
    let id = |k: &str| -> [u8; 16] { field(&d, k).try_into().unwrap() };
    let c = case(2);

    let top = PrivateKey::new(LmsType::H10, OtsType::W4, seed("tc2_top_seed"), id("tc2_top_i"));
    let tree = top.build_tree(4);
    assert_eq!(top.public_key(&tree).to_bytes(), c.pk[4..]);

    // The child public key is embedded in the signature after the top-level LMS signature.
    let off = 4 + pqaa_signer::lms::lms_sig_len(LmsType::H10, OtsType::W4);
    let child_pub = LmsPublicKey::parse(&c.sig[off..off + 56]).unwrap();
    let child =
        PrivateKey::new(LmsType::H5, OtsType::W8, seed("tc2_child_seed"), id("tc2_child_i"));
    assert_eq!(child.public_key(&child.build_tree(4)), child_pub);

    // The authentication path in the RFC signature for q = 3 equals ours.
    let path_off = 4 + 4 + OtsType::W4.sig_len() + 4;
    let rfc_path: Vec<u8> = c.sig[path_off..path_off + 32 * 10].to_vec();
    assert_eq!(rfc_path, tree.path(3).concat());
}

fn assert_all_single_bit_flips_fail(c: &Case) {
    for i in 0..c.sig.len() {
        let mut s = c.sig.clone();
        s[i] ^= 1 << (i % 8);
        assert!(hss_verify(&c.pk, &c.msg, &s).is_err(), "sig flip at byte {i} accepted");
    }
    for i in 0..c.pk.len() {
        let mut p = c.pk.clone();
        p[i] ^= 1 << (i % 8);
        assert!(hss_verify(&p, &c.msg, &c.sig).is_err(), "pk flip at byte {i} accepted");
    }
    for i in 0..c.msg.len() {
        let mut m = c.msg.clone();
        m[i] ^= 1 << (i % 8);
        assert!(hss_verify(&c.pk, &m, &c.sig).is_err(), "msg flip at byte {i} accepted");
    }
}

#[test]
fn mutations_fail_case_1() {
    assert_all_single_bit_flips_fail(&case(1));
}

#[test]
fn mutations_fail_case_2() {
    assert_all_single_bit_flips_fail(&case(2));
}

#[test]
fn structural_rejections() {
    let c = case(1);
    let mut s = c.sig.clone();
    s.push(0);
    assert_eq!(hss_verify(&c.pk, &c.msg, &s), Err(LmsError::Length), "trailing byte");
    assert_eq!(
        hss_verify(&c.pk, &c.msg, &c.sig[..c.sig.len() - 1]),
        Err(LmsError::Length),
        "truncated"
    );
    let mut p = c.pk.clone();
    p.push(0);
    assert_eq!(hss_verify(&p, &c.msg, &c.sig), Err(LmsError::Length), "pk trailing byte");
    // L = 0 and L = 9.
    for l in [0u32, 9] {
        let mut p = c.pk.clone();
        p[..4].copy_from_slice(&l.to_be_bytes());
        assert_eq!(hss_verify(&p, &c.msg, &c.sig), Err(LmsError::Levels));
    }
    // Nspk ≠ L − 1.
    let mut s = c.sig.clone();
    s[..4].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(hss_verify(&c.pk, &c.msg, &s), Err(LmsError::Levels));
    // Unknown LMS type in the public key.
    let mut p = c.pk.clone();
    p[4..8].copy_from_slice(&10u32.to_be_bytes());
    assert_eq!(hss_verify(&p, &c.msg, &c.sig), Err(LmsError::UnknownType));
    // Public key claims W4 while the signature uses W8.
    let mut p = c.pk.clone();
    p[8..12].copy_from_slice(&3u32.to_be_bytes());
    assert_eq!(hss_verify(&p, &c.msg, &c.sig), Err(LmsError::TypeMismatch));
    // Top-level q = 32 ≥ 2^5.
    let mut s = c.sig.clone();
    s[4..8].copy_from_slice(&32u32.to_be_bytes());
    assert_eq!(hss_verify(&c.pk, &c.msg, &s), Err(LmsError::IndexOutOfRange));
}
