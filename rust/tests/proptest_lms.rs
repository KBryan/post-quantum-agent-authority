//! Property tests: random messages and leaves verify; any single bit flip in the
//! signature, public key or message is rejected.

use pqaa_signer::lms::{hss_verify, LmsType, OtsType, PrivateKey, Tree};
use proptest::prelude::*;
use std::sync::OnceLock;

fn keys() -> &'static Vec<(PrivateKey, Tree, Vec<u8>)> {
    static K: OnceLock<Vec<(PrivateKey, Tree, Vec<u8>)>> = OnceLock::new();
    K.get_or_init(|| {
        OtsType::ALL
            .iter()
            .map(|&ots| {
                let sk = PrivateKey::new(LmsType::H5, ots, [ots.code() as u8; 32], [0x5A; 16]);
                let tree = sk.build_tree(4);
                let pk = sk.public_key(&tree).to_hss_bytes();
                (sk, tree, pk)
            })
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn sign_verify_and_bit_flips(
        which in 0usize..4,
        q in 0u32..32,
        msg in proptest::collection::vec(any::<u8>(), 0..96),
        sig_bit in any::<prop::sample::Index>(),
        pk_bit in any::<prop::sample::Index>(),
        msg_bit in any::<prop::sample::Index>(),
    ) {
        let (sk, tree, pk) = &keys()[which];
        let sig = sk.sign_hss(tree, q, &msg).unwrap();
        let v = hss_verify(pk, &msg, &sig).unwrap();
        prop_assert_eq!(v.levels, vec![(q, 5)]);

        let i = sig_bit.index(sig.len() * 8);
        let mut s = sig.clone();
        s[i / 8] ^= 1 << (i % 8);
        prop_assert!(hss_verify(pk, &msg, &s).is_err(), "sig bit {} accepted", i);

        let i = pk_bit.index(pk.len() * 8);
        let mut p = pk.clone();
        p[i / 8] ^= 1 << (i % 8);
        prop_assert!(hss_verify(&p, &msg, &sig).is_err(), "pk bit {} accepted", i);

        if !msg.is_empty() {
            let i = msg_bit.index(msg.len() * 8);
            let mut m = msg.clone();
            m[i / 8] ^= 1 << (i % 8);
            prop_assert!(hss_verify(pk, &m, &sig).is_err(), "msg bit {} accepted", i);
        }
    }
}
