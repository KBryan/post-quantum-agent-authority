//! Pseudonym rosters and the isolated authority verifier (CP3, CP4, CP5), and LMS
//! linkability (H3).

use chaum_privacy_research::cascade::{
    self, decode_final, fixture_cascade, route, Behaviour, ADDR_LEN,
};
use chaum_privacy_research::roster::{
    apply, AdmitReject, AuthorityVerifier, Issuer, Pseudonym, Refusal, RosterError, RosterVerifier,
    SignedAction,
};
use chaum_privacy_research::{fixture, sig};

/// Registers principals 0..k (each with a fixture pseudonym) through a 3-mix cascade. Returns
/// the issuer, the verifier with the roster installed, and the pseudonyms.
fn setup(label: &str, k: u32) -> (Issuer, RosterVerifier, Vec<Pseudonym>, Vec<cascade::Mix>) {
    let mut mixes = fixture_cascade(3, label);
    let r = route(&mixes);
    let mut issuer = Issuer::fixture(&format!("{label}/issuer"), 0..k + 2);
    let ps: Vec<_> = (0..k).map(|i| Pseudonym::fixture(&format!("{label}/ps{i}"))).collect();
    let apps = ps
        .iter()
        .enumerate()
        .map(|(i, p)| apply(i as u32, &r, &issuer.addr, &p.public_bytes()).unwrap())
        .collect();
    let (letters, refused) = issuer.admit(apps);
    assert!(refused.is_empty());
    let finals = cascade::run_honest(&mut mixes, letters).unwrap();
    let roster = issuer.publish_roster(&finals).unwrap();
    let mut v = RosterVerifier::new(issuer.public_bytes());
    v.install(&roster).unwrap();
    (issuer, v, ps, mixes)
}

#[test]
fn registered_pseudonym_acts_once_per_leaf() {
    let (issuer, mut v, mut ps, _) = setup("ok", 3);
    let a = ps[1].sign_action(issuer.epoch(), b"accept intent 0xabc").unwrap();
    assert_eq!(v.verify_and_consume(&a), Ok(()));
}

/// S9 (CP3): a key the agent made by itself, or rotated to without the issuer, has no
/// authority, whatever it signs.
#[test]
fn unregistered_pseudonym_is_refused() {
    let (issuer, mut v, _, _) = setup("unreg", 2);
    let mut rogue = Pseudonym::fixture("unreg/self-made");
    let a = rogue.sign_action(issuer.epoch(), b"accept").unwrap();
    assert_eq!(v.verify_and_consume(&a), Err(Refusal::NotInRoster));
}

/// S13 (CP5).
#[test]
fn action_replay_is_refused() {
    let (issuer, mut v, mut ps, _) = setup("rep", 2);
    let a = ps[0].sign_action(issuer.epoch(), b"accept").unwrap();
    assert_eq!(v.verify_and_consume(&a), Ok(()));
    assert_eq!(v.verify_and_consume(&a), Err(Refusal::Replay));
}

#[test]
fn nonce_must_be_the_signing_leaf() {
    let (issuer, mut v, mut ps, _) = setup("nonce", 1);
    let mut a = ps[0].sign_action(issuer.epoch(), b"x").unwrap();
    a.nonce += 1;
    // The digest covers the nonce, so the signature fails first.
    assert_eq!(v.verify_and_consume(&a), Err(Refusal::BadSignature));
}

/// S10 (CP3): a corrupt final mix rewrites an action it carries. The signature no longer
/// verifies, so the mix cannot alter authority.
#[test]
fn mix_cannot_alter_signed_action() {
    let (issuer, mut v, mut ps, mut mixes) = setup("alter", 2);
    let r = route(&mixes);
    let verifier_addr = fixture("alter/verifier", 0);
    let a = ps[0].sign_action(issuer.epoch(), b"pay 1").unwrap();
    let other = ps[1].sign_action(issuer.epoch(), b"pay 2").unwrap();
    let item = cascade::prepare(&r, &verifier_addr, &a.encode()).unwrap();
    let item2 = cascade::prepare(&r, &verifier_addr, &other.encode()).unwrap();
    let mut forged = a.clone();
    forged.body = b"pay 1000".to_vec();
    let forged_final = cascade::encode_final(&verifier_addr, &forged.encode()).unwrap();
    let o0 = mixes[0]
        .process(&[item.layers[0].clone(), item2.layers[0].clone()], Behaviour::Honest)
        .unwrap();
    let o1 = mixes[1].process(&o0.outputs, Behaviour::Honest).unwrap();
    let idx = o1.outputs.iter().position(|x| *x == item.layers[2]).unwrap();
    let o2 = mixes[2]
        .process(&o1.outputs, Behaviour::ReplaceOutput { index: idx, with: forged_final })
        .unwrap();
    let delivered: Vec<SignedAction> = o2
        .outputs
        .iter()
        .map(|f| SignedAction::decode(&decode_final(f).unwrap().1).unwrap())
        .collect();
    let mut results: Vec<_> = delivered.iter().map(|d| v.verify_and_consume(d)).collect();
    results.sort_by_key(|r| format!("{r:?}"));
    assert_eq!(results, vec![Err(Refusal::BadSignature), Ok(())]);
}

#[test]
fn ineligible_and_duplicate_applications_are_refused() {
    let mixes = fixture_cascade(3, "elig");
    let r = route(&mixes);
    let mut issuer = Issuer::fixture("elig/issuer", [1, 2]);
    let p = Pseudonym::fixture("elig/p").public_bytes();
    let q = Pseudonym::fixture("elig/q").public_bytes();
    let apps = vec![
        apply(1, &r, &issuer.addr, &p).unwrap(),
        apply(1, &r, &issuer.addr, &q).unwrap(),
        apply(7, &r, &issuer.addr, &q).unwrap(),
    ];
    let (letters, refused) = issuer.admit(apps);
    assert_eq!(letters.len(), 1);
    assert_eq!(refused, vec![(1, AdmitReject::AlreadyAdmitted), (7, AdmitReject::NotEligible)]);
}

/// The roster is the same set whatever order the issuer received the applications in, and
/// lexicographic batch output makes the final order a function of that set (a demonstration of
/// the order property, not of unlinkability).
#[test]
fn roster_is_independent_of_application_order() {
    let build = |reverse: bool| {
        let mut mixes = fixture_cascade(3, "ord");
        let r = route(&mixes);
        let mut issuer = Issuer::fixture("ord/issuer", 0..4);
        let mut apps: Vec<_> = (0..4)
            .map(|i| {
                let ms: Vec<_> = (0..3u64).map(|j| fixture(&format!("ord/m{i}"), j)).collect();
                let pk = Pseudonym::fixture(&format!("ord/ps{i}")).public_bytes();
                let letter =
                    cascade::prepare_with(&r, &issuer.addr, &pk, &ms).unwrap().layers[0].clone();
                chaum_privacy_research::roster::Application { principal: i, letter }
            })
            .collect();
        if reverse {
            apps.reverse();
        }
        let (letters, _) = issuer.admit(apps);
        cascade::run_honest(&mut mixes, letters).unwrap()
    };
    assert_eq!(build(false), build(true));
}

/// PA-ISSUER: a letter the issuer adds of its own makes the roster longer than the number of
/// accepted applications. The issuer's own publication refuses it, and a verifier refuses a
/// roster whose count does not match.
#[test]
fn added_letter_is_detected_by_count() {
    let mut mixes = fixture_cascade(3, "stuff");
    let r = route(&mixes);
    let mut issuer = Issuer::fixture("stuff/issuer", 0..2);
    let p = Pseudonym::fixture("stuff/p").public_bytes();
    let (mut letters, _) = issuer.admit(vec![apply(0, &r, &issuer.addr, &p).unwrap()]);
    let extra = Pseudonym::fixture("stuff/issuer-own").public_bytes();
    letters.push(cascade::prepare(&r, &issuer.addr, &extra).unwrap().layers[0].clone());
    let finals = cascade::run_honest(&mut mixes, letters).unwrap();
    assert_eq!(issuer.publish_roster(&finals).err(), Some(RosterError::CountMismatch));
}

/// CP4 as specified: revocation takes effect at the next epoch. Within the current epoch the
/// revoked principal's pseudonym still acts. This test pins that documented latency.
#[test]
fn revocation_takes_effect_at_next_epoch() {
    let (mut issuer, mut v, mut ps, mut mixes) = setup("revoke", 2);
    issuer.revoke(0);
    let still = ps[0].sign_action(issuer.epoch(), b"within epoch").unwrap();
    assert_eq!(v.verify_and_consume(&still), Ok(()), "documented one-epoch latency");

    issuer.next_epoch();
    let r = route(&mixes);
    let new0 = Pseudonym::fixture("revoke/ps0-epoch2");
    let new1 = Pseudonym::fixture("revoke/ps1-epoch2");
    let apps = vec![
        apply(0, &r, &issuer.addr, &new0.public_bytes()).unwrap(),
        apply(1, &r, &issuer.addr, &new1.public_bytes()).unwrap(),
    ];
    let (letters, refused) = issuer.admit(apps);
    assert_eq!(refused, vec![(0, AdmitReject::Revoked)]);
    let finals = cascade::run_honest(&mut mixes, letters).unwrap();
    let roster = issuer.publish_roster(&finals).unwrap();
    v.install(&roster).unwrap();

    // The revoked principal's old pseudonym, and any key it rotates to by itself, are refused.
    let old = ps[0].sign_action(issuer.epoch(), b"after").unwrap();
    assert_eq!(v.verify_and_consume(&old), Err(Refusal::NotInRoster));
    let mut rotated = Pseudonym::fixture("revoke/ps0-self-rotated");
    let a = rotated.sign_action(issuer.epoch(), b"after").unwrap();
    assert_eq!(v.verify_and_consume(&a), Err(Refusal::NotInRoster));
    // The other principal's new pseudonym acts.
    let mut new1 = new1;
    assert_eq!(v.verify_and_consume(&new1.sign_action(issuer.epoch(), b"ok").unwrap()), Ok(()));
}

#[test]
fn old_roster_cannot_be_reinstalled() {
    let (mut issuer, mut v, _, mut mixes) = setup("stale", 1);
    let r = route(&mixes);
    issuer.next_epoch();
    let p = Pseudonym::fixture("stale/p2");
    let (letters, _) = issuer.admit(vec![apply(0, &r, &issuer.addr, &p.public_bytes()).unwrap()]);
    let finals = cascade::run_honest(&mut mixes, letters).unwrap();
    let r2 = issuer.publish_roster(&finals).unwrap();
    v.install(&r2).unwrap();
    assert_eq!(v.install(&r2).err(), Some(RosterError::StaleEpoch));
}

#[test]
fn roster_signed_by_another_issuer_is_refused() {
    let (_, _, _, mut mixes) = setup("other-issuer", 1);
    let r = route(&mixes);
    let mut impostor = Issuer::fixture("impostor", 0..1);
    let honest = Issuer::fixture("other-issuer/issuer", 0..3);
    let p = Pseudonym::fixture("imp/p");
    let (letters, _) =
        impostor.admit(vec![apply(0, &r, &impostor.addr, &p.public_bytes()).unwrap()]);
    let finals = cascade::run_honest(&mut mixes, letters).unwrap();
    let forged = impostor.publish_roster(&finals).unwrap();
    let mut v = RosterVerifier::new(honest.public_bytes());
    assert_eq!(v.install(&forged).err(), Some(RosterError::BadSignature));
}

/// H3 / S14: an LMS tree used as a pseudonym links all of its uses. Every action carries the
/// same public key, hence the same `I`, while two separate trees share neither.
#[test]
fn lms_tree_links_uses() {
    let mut p = Pseudonym::fixture("link/p");
    let a1 = p.sign_action(1, b"one").unwrap();
    let a2 = p.sign_action(1, b"two").unwrap();
    assert_eq!(a1.pseudonym, a2.pseudonym);
    assert_eq!(
        sig::key_identifier(&a1.pseudonym).unwrap(),
        sig::key_identifier(&a2.pseudonym).unwrap()
    );
    let q = Pseudonym::fixture("link/q");
    assert_ne!(
        sig::key_identifier(&q.public_bytes()).unwrap(),
        sig::key_identifier(&a1.pseudonym).unwrap()
    );
}

/// H3 / S14: the leaf index travels in the clear and counts the pseudonym's earlier uses.
#[test]
fn lms_leaf_index_leaks_use_count() {
    let mut p = Pseudonym::fixture("count/p");
    for k in 0..5u32 {
        let a = p.sign_action(1, format!("use {k}").as_bytes()).unwrap();
        assert_eq!(sig::leaf_index(&a.sig).unwrap(), k, "an observer reads the use count");
    }
}

#[test]
fn action_encoding_round_trips_and_fits_the_payload() {
    let mut p = Pseudonym::fixture("enc/p");
    let a = p.sign_action(3, &[0x55; 100]).unwrap();
    let e = a.encode();
    assert!(e.len() <= cascade::PAYLOAD_LEN, "{} bytes", e.len());
    assert_eq!(SignedAction::decode(&e).unwrap(), a);
    let _: [u8; ADDR_LEN] = fixture("unused", 0);
}

/// A pseudonym holder signs nonce 5 with leaf 0 (reusing its own leaf). The digest is valid,
/// but the leaf is not the nonce, so the action is refused. Without this check one leaf could
/// authorise any number of nonces, and the per-leaf bound on uses would not hold.
#[test]
fn leaf_reuse_for_another_nonce_is_refused() {
    use chaum_privacy_research::roster::action_digest;
    use pqaa_signer::lms::{LmsType, OtsType, PrivateKey};
    let (issuer, mut v, _, mut mixes) = setup("leafreuse", 1);
    let seed = fixture("leafreuse/rogue", 0);
    let mut id = [0u8; 16];
    id.copy_from_slice(&fixture("leafreuse/rogue", 1)[..16]);
    let key = PrivateKey::new(LmsType::H5, OtsType::W4, seed, id);
    let tree = key.build_tree(1);
    let pk = key.public_key(&tree).to_bytes();
    // Register this key as a pseudonym in the next epoch.
    let mut issuer = issuer;
    issuer.next_epoch();
    let r = route(&mixes);
    let (letters, _) = issuer.admit(vec![apply(0, &r, &issuer.addr, &pk).unwrap()]);
    let finals = cascade::run_honest(&mut mixes, letters).unwrap();
    v.install(&issuer.publish_roster(&finals).unwrap()).unwrap();
    let e = issuer.epoch();
    let d = action_digest(e, &pk, 5, b"x");
    let s = key.sign_lms(&tree, 0, &d).unwrap();
    let a = SignedAction { epoch: e, pseudonym: pk, nonce: 5, body: b"x".to_vec(), sig: s };
    assert_eq!(v.verify_and_consume(&a), Err(Refusal::NonceMismatch));
}
