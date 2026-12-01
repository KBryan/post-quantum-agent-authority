//! Differential testing against the independent `hbs-lms` crate (Fraunhofer AISEC).

use hbs_lms::signature::SignerMut;
use hbs_lms::{HssParameter, LmotsAlgorithm, LmsAlgorithm, Seed, Sha256_256};
use pqaa_signer::lms::{hss_verify, LmsType, OtsType, PrivateKey};

type H = Sha256_256;

fn hbs_ots(o: OtsType) -> LmotsAlgorithm {
    match o {
        OtsType::W1 => LmotsAlgorithm::LmotsW1,
        OtsType::W2 => LmotsAlgorithm::LmotsW2,
        OtsType::W4 => LmotsAlgorithm::LmotsW4,
        OtsType::W8 => LmotsAlgorithm::LmotsW8,
    }
}

fn hbs_lms(l: LmsType) -> LmsAlgorithm {
    match l {
        LmsType::H5 => LmsAlgorithm::LmsH5,
        LmsType::H10 => LmsAlgorithm::LmsH10,
        LmsType::H15 => LmsAlgorithm::LmsH15,
        LmsType::H20 => LmsAlgorithm::LmsH20,
        LmsType::H25 => LmsAlgorithm::LmsH25,
    }
}

/// hbs-lms 0.1.1 panics (instead of returning an error) on some malformed inputs, e.g. an
/// unknown LM-OTS type code inside a signature; a panic is counted as a rejection.
fn theirs_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    std::panic::catch_unwind(|| hbs_lms::verify::<H>(msg, sig, pk).is_ok()).unwrap_or(false)
}

/// Our signatures (every W, H5 and H10) verify under hbs-lms; mutated ones do not.
#[test]
fn ours_verify_under_hbs_lms() {
    for (lms, ots) in OtsType::ALL
        .iter()
        .map(|&o| (LmsType::H5, o))
        .chain([(LmsType::H10, OtsType::W4), (LmsType::H10, OtsType::W8)])
    {
        let sk = PrivateKey::new(lms, ots, [0x42; 32], [0x24; 16]);
        let tree = sk.build_tree(4);
        let pk = sk.public_key(&tree).to_hss_bytes();
        for q in [0, 1, lms.leaves() / 2 + 3, lms.leaves() - 1] {
            let msg = format!("pqaa differential {q}");
            let sig = sk.sign_hss(&tree, q, msg.as_bytes()).unwrap();
            assert!(theirs_verify(&pk, msg.as_bytes(), &sig), "{lms:?}/{ots:?} q={q}");
            let mut bad = sig.clone();
            bad[100] ^= 1;
            assert!(!theirs_verify(&pk, msg.as_bytes(), &bad));
            assert!(hss_verify(&pk, msg.as_bytes(), &bad).is_err());
        }
    }
}

/// hbs-lms signatures (L = 1 and L = 2, every W) verify under ours, with the right index.
#[test]
fn hbs_lms_verify_under_ours() {
    for ots in OtsType::ALL {
        for levels in [1usize, 2] {
            let params: Vec<HssParameter<H>> = (0..levels)
                .map(|_| HssParameter::new(hbs_ots(ots), hbs_lms(LmsType::H5)))
                .collect();
            let seed = Seed::<H>::from([ots.code() as u8 + 10 * levels as u8; 32]);
            let (mut sk, vk) = hbs_lms::keygen::<H>(&params, &seed, None).unwrap();
            let pk = vk.as_slice().to_vec();
            // L = 1 has 32 leaves; L = 2 crosses into the second bottom tree.
            for i in 0..(if levels == 1 { 32u64 } else { 40 }) {
                let msg = i.to_be_bytes();
                let sig = sk.try_sign(&msg).unwrap();
                let v = hss_verify(&pk, &msg, sig.as_ref())
                    .unwrap_or_else(|e| panic!("{ots:?} L={levels} i={i}: {e}"));
                assert_eq!(v.levels.len(), levels);
                if levels == 1 || i < 32 {
                    // hbs-lms signs leaves in order.
                    assert_eq!(v.index_decimal(), i.to_string());
                }
                let mut bad = sig.as_ref().to_vec();
                let k = bad.len() - 7;
                bad[k] ^= 0x80;
                assert!(hss_verify(&pk, &msg, &bad).is_err());
                assert!(!theirs_verify(&pk, &msg, &bad));
            }
        }
    }
}

/// Both verifiers agree on the RFC 8554 vectors and on pseudo-random corruptions of them.
#[test]
fn verifiers_agree_on_rfc_vectors_and_corruptions() {
    let d: serde_json::Value =
        serde_json::from_str(include_str!("data/rfc8554_appendix_f.json")).unwrap();
    let f = |k: &str| hex::decode(d[k].as_str().unwrap()).unwrap();
    let mut state = 0x9E3779B97F4A7C15u64;
    for tc in ["tc1", "tc2"] {
        let (pk, msg, sig) =
            (f(&format!("{tc}_pub")), f(&format!("{tc}_msg")), f(&format!("{tc}_sig")));
        assert!(theirs_verify(&pk, &msg, &sig));
        assert!(hss_verify(&pk, &msg, &sig).is_ok());
        for _ in 0..300 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let mut s = sig.clone();
            let pos = (state as usize) % s.len();
            s[pos] ^= 1 << ((state >> 32) % 8);
            assert_eq!(
                theirs_verify(&pk, &msg, &s),
                hss_verify(&pk, &msg, &s).is_ok(),
                "pos {pos}"
            );
        }
    }
}
