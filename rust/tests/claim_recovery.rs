//! The recovery signer of `PqaaClaimAccountR` (src/claim_recovery.rs), with a toy scheme. Most tests
//! run once for each leanSPHINCS revision.

use pqaa_signer::claim_recovery::*;
use pqaa_signer::eip712::keccak256;
use pqaa_signer::lean_recovery::{Revision, Role, Scheme, Store, LEAN_VERIFIER};
use pqaa_signer::vfs::{CrashPolicy, RealFs, SimFs, Vfs};
use serde_json::Value;
use std::cell::Cell;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const NOW: u64 = 1_800_000_000;
const DAY: u64 = 86_400;
const CHAIN: u64 = 99;
const ACCOUNT: [u8; 20] = [0xaa; 20];
const LMS_V: [u8; 20] = [0x9b; 20];
const INIT: &str = include_str!("../../frame/out/PqaaClaimAccountR.hex");

/// No security: anyone can sign for any key.
struct Toy {
    rev: Revision,
    key: Vec<u8>,
    signed: Cell<u32>,
    faulty: bool,
    test_only: bool,
}

impl Toy {
    fn new(rev: Revision, n: u8) -> Self {
        Self {
            rev,
            key: vec![n; rev.key_len()],
            signed: Cell::new(0),
            faulty: false,
            test_only: true,
        }
    }
    fn make(rev: Revision, key: &[u8], m: &[u8]) -> Vec<u8> {
        keccak256(&[key, m].concat()).iter().copied().cycle().take(rev.sig_len()).collect()
    }
}

impl Scheme for Toy {
    fn public_key(&self) -> Result<Vec<u8>, String> {
        Ok(self.key.clone())
    }
    fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        if m.len() != self.rev.msg_len() {
            return Err(format!("a message has {} bytes", self.rev.msg_len()));
        }
        self.signed.set(self.signed.get() + 1);
        let mut s = Self::make(self.rev, &self.key, m);
        s[0] ^= self.faulty as u8;
        Ok(s)
    }
    fn verify(&self, key: &[u8], m: &[u8], sig: &[u8]) -> Result<bool, String> {
        Ok(m.len() == self.rev.msg_len() && sig == Self::make(self.rev, key, m))
    }
    fn test_only(&self) -> bool {
        self.test_only
    }
}

fn runtime() -> Vec<u8> {
    let init = hex::decode(INIT.trim()).unwrap();
    init.windows(RUNTIME.0)
        .find(|w| hex::encode(keccak256(w)) == RUNTIME.1)
        .expect("RUNTIME is not the runtime in the account's init code")
        .to_vec()
}

/// An LMS tree: H5 (type 5) to H25 (9), W4, identifier n.
fn tree(lms_type: u32, n: u8) -> Tree {
    let mut key = [0; 32];
    key[..4].copy_from_slice(&lms_type.to_be_bytes());
    key[4..8].copy_from_slice(&3u32.to_be_bytes());
    key[8..24].fill(n);
    Tree { key, root: [n; 32] }
}

fn word(x: u64) -> [u8; 32] {
    let mut w = [0; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

/// The account with tree 1 (H5) from n0 = 0, at nonce 1, recovery key 9, seen at `now`; fetched for
/// the new tree `new`.
fn snapshot(rev: Revision, new: &Tree, now: u64) -> ClaimSnapshot {
    let mut code = runtime();
    code.extend(LMS_V);
    code.extend(LEAN_VERIFIER);
    code.push(rev.key_len() as u8);
    code.extend(vec![9; rev.key_len()]);
    code.extend(vec![0; 64 - rev.key_len()]);
    let t = tree(5, 1);
    let block = |number, timestamp| Block {
        number,
        hash: [number as u8; 32],
        timestamp,
        nonce: 1,
        slot0: t.key,
        slot1: t.root,
        slot2: word(0),
        retired: [0; 32],
    };
    ClaimSnapshot {
        chain_id: CHAIN,
        account: ACCOUNT,
        code,
        retired_slot: new.retired_slot(),
        head: block(1000, now - 12),
        finalized: block(930, now - 900),
    }
}

fn store<'a>(fs: &'a dyn Vfs, t: &Toy) -> Store<'a> {
    Store::create(fs, Path::new("/k"), Role::Recovery, t.rev, t.rev.limit(), t).unwrap()
}

fn request<'a>(state: &'a ClaimSnapshot, new_tree: &'a Tree, now: u64) -> ClaimRequest<'a> {
    ClaimRequest { state, new_tree, valid_seconds: DAY, now }
}

/// Signs as an owner who types the right fingerprint.
fn sign(s: &mut Store, t: &Toy, rq: &ClaimRequest) -> Result<ClaimSigned, String> {
    let f = rq.new_tree.fingerprint().unwrap_or_default();
    sign_claim_rotation(s, t, rq, &mut |_, _| Ok(f.clone()))
}

#[track_caller]
fn refused<T: std::fmt::Debug>(r: Result<T, String>, why: &str) {
    let e = r.expect_err("should be refused");
    assert!(e.contains(why), "{e:?} does not contain {why:?}");
}

#[test]
fn digest_and_calldata_match_the_reference() {
    let f = include_str!("../../frame/results/claim-account-r/drot-vectors.json");
    let v: Vec<Value> = serde_json::from_str(f).unwrap();
    let b = |x: &Value| hex::decode(&x.as_str().unwrap()[2..]).unwrap();
    let mut n = 0;
    for x in &v {
        // The reference covers a deadline of 2^256 - 1, which this signer never makes.
        let Ok(deadline) = u64::from_str_radix(&x["deadline"].as_str().unwrap()[2..], 16) else {
            continue;
        };
        let r = ClaimRotation {
            chain_id: x["chainId"].as_u64().unwrap(),
            account: b(&x["account"]).try_into().unwrap(),
            slot0: b(&x["slot0"]).try_into().unwrap(),
            new_tree: Tree {
                key: b(&x["key"]).try_into().unwrap(),
                root: b(&x["root"]).try_into().unwrap(),
            },
            n0: x["n0"].as_u64().unwrap(),
            deadline,
        };
        assert_eq!(
            hex::encode(r.calldata()),
            x["calldata"].as_str().unwrap()[2..],
            "{}",
            x["name"]
        );
        assert_eq!(r.digest().unwrap().to_vec(), b(&x["digest"]), "{}", x["name"]);
        n += 1;
    }
    assert_eq!(n, 9);
}

#[test]
fn a_tree_from_its_public_key() {
    let t = tree(6, 7);
    let mut lms = t.key[..24].to_vec();
    lms.extend(t.root);
    assert_eq!(Tree::from_public_key(&lms).unwrap(), t);
    let hss = [&1u32.to_be_bytes()[..], &lms].concat();
    assert_eq!(Tree::from_public_key(&hss).unwrap(), t);
    refused(
        Tree::from_public_key(&[&2u32.to_be_bytes()[..], &lms].concat()),
        "more than one level",
    );
    refused(Tree::from_public_key(&lms[1..]), "56 bytes");
    assert_eq!((t.height(), t.windows()), (10, 256));
    assert_eq!(tree(9, 1).windows(), 1 << 23);
    // The account's record, as frame/claim_account_r.py computes it for I = 01..10
    let mut i = tree(5, 0);
    i.key[8..24].copy_from_slice(&(1..=16).collect::<Vec<u8>>());
    assert_eq!(
        hex::encode(i.retired_slot()),
        hex::encode(keccak256(&[[0; 16].to_vec(), (1..=16).collect(), word(6).to_vec()].concat()))
    );
}

#[test]
fn signs_n0_from_the_final_block_and_returns_the_same_signature_again() {
    for rev in Revision::ALL {
        let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
        let mut s = store(&fs, &t);
        let new = tree(5, 2);
        let mut st = snapshot(rev, &new, NOW);
        st.head.nonce = 3; // two transactions since the final block
        let a = sign(&mut s, &t, &request(&st, &new, NOW)).unwrap();
        let r = &a.rotation;
        assert_eq!((r.slot0, r.n0, r.deadline, a.repeated), (tree(5, 1).key, 1, NOW + DAY, false));
        assert_eq!(a.digest, r.digest().unwrap());
        assert!(t.verify(&t.key, &rev.message(&a.digest), &a.signature).unwrap());
        assert_eq!((s.state().used, s.state().claim_rotations.len(), t.signed.get()), (1, 1, 1));
        let b = sign(&mut s, &t, &request(&st, &new, NOW + 60)).unwrap();
        assert_eq!(
            (b.signature, b.repeated, s.state().used, t.signed.get()),
            (a.signature, true, 1, 1)
        );
    }
}

#[test]
fn shows_the_rotation_and_warns() {
    let rev = Revision::E03316df;
    let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
    let mut s = store(&fs, &t);
    let new = tree(6, 2);
    let mut st = snapshot(rev, &new, NOW);
    st.head.nonce = 4;
    let mut seen = vec![];
    sign_claim_rotation(&mut s, &t, &request(&st, &new, NOW), &mut |r, x| {
        seen.push((
            r.n0,
            x.final_block.number,
            x.old_tree.clone(),
            x.lms_verifier,
            x.warnings.join("|"),
        ));
        Ok(new.fingerprint().unwrap())
    })
    .unwrap();
    let (n0, number, old, lms_v, w) = seen.remove(0);
    assert_eq!((n0, number, old, lms_v), (1, 930, tree(5, 1), LMS_V));
    assert!(w.contains(&hex::encode(LMS_V)), "{w}");
    assert!(w.contains("3 transaction(s) since the final block"), "{w}");
    assert!(w.contains("test signing code"), "{w}");
}

#[test]
fn a_wrong_fingerprint_signs_nothing() {
    let rev = Revision::L27c690a;
    let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
    let mut s = store(&fs, &t);
    let new = tree(5, 2);
    let st = snapshot(rev, &new, NOW);
    let other = tree(5, 3).fingerprint().unwrap();
    let r =
        sign_claim_rotation(&mut s, &t, &request(&st, &new, NOW), &mut |_, _| Ok(other.clone()));
    refused(r, "fingerprint does not match");
    assert_eq!((s.state().used, s.state().claim_rotations.len(), t.signed.get()), (0, 0, 0));
}

type Change = Box<dyn Fn(&mut ClaimSnapshot)>;

#[test]
fn refuses_a_state_it_cannot_trust() {
    for rev in Revision::ALL {
        let new = tree(5, 2);
        let cases: Vec<(&str, Change)> = vec![
            ("is not PqaaClaimAccountR", Box::new(|st| st.code[10] ^= 1)),
            ("is not PqaaClaimAccountR", Box::new(|st| st.code.truncate(st.code.len() - 1))),
            ("not the account's recovery key", Box::new(|st| st.code[RUNTIME.0 + 25] ^= 1)),
            ("not the account's recovery key", Box::new(|st| st.code[RUNTIME.0 + 40] ^= 1)),
            ("for another new tree", Box::new(|st| st.retired_slot = tree(5, 3).retired_slot())),
            ("final block is after the head", Box::new(|st| st.finalized.number = 1001)),
            ("final block is after the head", Box::new(|st| st.finalized.timestamp = NOW)),
            ("from the future", Box::new(|st| st.head.timestamp = NOW + 61)),
            (
                "more than an hour old",
                Box::new(|st| {
                    st.head.timestamp = NOW - 3601;
                    st.finalized.timestamp = NOW - 4000;
                }),
            ),
            ("deployment is not final", Box::new(|st| st.finalized.slot0 = [0; 32])),
            ("nonce is lower at the head", Box::new(|st| st.finalized.nonce = 2)),
            ("slot 2 is malformed", Box::new(|st| st.head.slot2[0] = 1)),
            (
                "tree is malformed",
                Box::new(|st| {
                    st.finalized.slot0[3] = 4;
                    st.head.slot0[3] = 4;
                }),
            ),
            ("not final yet", Box::new(|st| st.head.slot2 = word(1))),
            ("not final yet", Box::new(|st| st.head.slot0 = tree(5, 4).key)),
        ];
        for (why, change) in cases {
            let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
            let mut s = store(&fs, &t);
            let mut st = snapshot(rev, &new, NOW);
            change(&mut st);
            refused(sign(&mut s, &t, &request(&st, &new, NOW)), why);
            assert_eq!(t.signed.get(), 0);
        }
        // The other revision's store: its key has another length, so the tail differs.
        let other = Revision::ALL.into_iter().find(|r| *r != rev).unwrap();
        let (fs, t) = (SimFs::new(), Toy::new(other, 9));
        let mut s = store(&fs, &t);
        let st = snapshot(rev, &new, NOW);
        refused(sign(&mut s, &t, &request(&st, &new, NOW)), "not the account's recovery key");
    }
}

#[test]
fn refuses_a_tree_the_account_would_refuse() {
    let rev = Revision::E03316df;
    let mut bad_type = tree(5, 2);
    bad_type.key[3] = 10;
    let (mut ots0, mut ots5) = (tree(5, 2), tree(5, 2));
    ots0.key[7] = 0;
    ots5.key[7] = 5;
    let mut low = tree(5, 2);
    low.key[31] = 1;
    let zero_root = Tree { root: [0; 32], ..tree(5, 2) };
    let same_id = Tree { root: [7; 32], ..tree(5, 1) };
    for (new, why) in [
        (bad_type, "is not H5 to H25"),
        (ots0, "is not W1 to W8"),
        (ots5, "is not W1 to W8"),
        (low, "last 8 bytes"),
        (zero_root, "root is zero"),
        (tree(5, 1), "already uses this tree"),
        (same_id, "identifier of the account's current tree"),
    ] {
        let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
        let mut s = store(&fs, &t);
        let st = snapshot(rev, &new, NOW);
        refused(sign(&mut s, &t, &request(&st, &new, NOW)), why);
    }
    for head in [false, true] {
        let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
        let mut s = store(&fs, &t);
        let new = tree(5, 2);
        let mut st = snapshot(rev, &new, NOW);
        let b = if head { &mut st.head } else { &mut st.finalized };
        b.retired = word(1);
        refused(sign(&mut s, &t, &request(&st, &new, NOW)), "retired this tree");
    }
}

/// 2^h_new / K > n0_old + 2^h_old / K - n0: the account's tree is H5 (8 windows).
#[test]
fn refuses_a_tree_too_small_to_outlast_the_old_one() {
    let rev = Revision::E03316df;
    for (old_n0, nonce, new, ok) in [
        (0, 0, tree(5, 2), false), // 8 windows from 0 end where the old tree's do
        (0, 1, tree(5, 2), true),
        (0, 0, tree(6, 2), true),
        (5, 1, tree(5, 2), false), // locked: n0 above the nonce, the old tree ends at 13
        (5, 1, tree(6, 2), true),
        (100, 1, tree(6, 2), true),
        (300, 1, tree(6, 2), false),
    ] {
        let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
        let mut s = store(&fs, &t);
        let mut st = snapshot(rev, &new, NOW);
        for b in [&mut st.head, &mut st.finalized] {
            (b.slot2, b.nonce) = (word(old_n0), nonce);
        }
        let r = sign(&mut s, &t, &request(&st, &new, NOW));
        match ok {
            true => assert_eq!(r.unwrap().rotation.n0, nonce),
            false => refused(r, "too small"),
        }
    }
}

#[test]
fn one_rotation_at_a_time() {
    for rev in Revision::ALL {
        let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
        let mut s = store(&fs, &t);
        let (k2, k3) = (tree(5, 2), tree(5, 3));
        let (st2, st3) = (snapshot(rev, &k2, NOW), snapshot(rev, &k3, NOW));
        let a = sign(&mut s, &t, &request(&st2, &k2, NOW)).unwrap();
        refused(sign(&mut s, &t, &request(&st3, &k3, NOW)), "can still land");
        // The same tree from a later final block, with a higher nonce: a new n0, so a new signature.
        let mut later = snapshot(rev, &k2, NOW + 600);
        for b in [&mut later.head, &mut later.finalized] {
            (b.number, b.nonce) = (b.number + 50, 2);
        }
        let b = sign(&mut s, &t, &request(&later, &k2, NOW + 600)).unwrap();
        assert_eq!((b.rotation.n0, b.repeated, s.state().used), (2, false, 2));
        // An older final block than one already signed from: refused.
        refused(sign(&mut s, &t, &request(&st2, &k2, NOW + 600)), "later final block");
        // Dead once a final block is past every deadline over this slot 0.
        let mut past = snapshot(rev, &k3, NOW + DAY + 900);
        past.finalized.number += 100;
        past.head.number += 100;
        past.finalized.timestamp = a.rotation.deadline + 1; // b's is 600 s later
        refused(sign(&mut s, &t, &request(&past, &k3, NOW + DAY + 900)), "can still land");
        past.finalized.timestamp = b.rotation.deadline + 1;
        past.head.timestamp = past.finalized.timestamp + 10;
        let c = sign(&mut s, &t, &request(&past, &k3, past.head.timestamp)).unwrap();
        assert_eq!(c.rotation.new_tree, k3);
    }
}

#[test]
fn a_rotation_that_landed_frees_the_next() {
    let rev = Revision::L27c690a;
    let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
    let mut s = store(&fs, &t);
    let (k2, k3) = (tree(5, 2), tree(5, 3));
    sign(&mut s, &t, &request(&snapshot(rev, &k2, NOW), &k2, NOW)).unwrap();
    // k2 landed and is final: slot 0 has moved, so the signature over tree 1 is dead.
    let mut st = snapshot(rev, &k3, NOW + 3600);
    for b in [&mut st.head, &mut st.finalized] {
        (b.slot0, b.slot1, b.slot2, b.number, b.nonce) =
            (k2.key, k2.root, word(1), b.number + 300, 2);
    }
    st.head.timestamp = NOW + 3590;
    st.finalized.timestamp = NOW + 3000;
    let r = sign(&mut s, &t, &request(&st, &k3, NOW + 3600)).unwrap();
    assert_eq!((r.rotation.slot0, r.rotation.n0), (k2.key, 2));
    // Back to tree 1 is refused by the account's record, as the state shows it.
    let mut back = st.clone();
    back.retired_slot = tree(5, 1).retired_slot();
    back.head.retired = word(1);
    back.finalized.retired = word(1);
    let mut s2 = Store::create(&fs, Path::new("/k2"), Role::Recovery, rev, 9, &t).unwrap();
    refused(sign(&mut s2, &t, &request(&back, &tree(5, 1), NOW + 3600)), "retired this tree");
}

#[test]
fn refuses_what_the_store_must_not_sign() {
    let rev = Revision::E03316df;
    let new = tree(5, 2);
    let st = snapshot(rev, &new, NOW);
    // An operational key
    let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
    let mut s = Store::create(&fs, Path::new("/k"), Role::Operational, rev, 5, &t).unwrap();
    refused(sign(&mut s, &t, &request(&st, &new, NOW)), "operational key");
    // Test code on Ethereum mainnet
    let mut main = st.clone();
    main.chain_id = 1;
    let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
    let mut s = store(&fs, &t);
    refused(sign(&mut s, &t, &request(&main, &new, NOW)), "refused on Ethereum mainnet");
    // Another key
    let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
    let mut s = store(&fs, &t);
    refused(
        sign(&mut s, &Toy::new(rev, 8), &request(&st, &new, NOW)),
        "does not hold this store's key",
    );
    // Validity
    for v in [0, 7 * DAY + 1] {
        refused(
            sign(&mut s, &t, &ClaimRequest { valid_seconds: v, ..request(&st, &new, NOW) }),
            "valid for",
        );
    }
    // A signature that does not verify is not released, and the count keeps it.
    let bad = Toy { faulty: true, ..Toy::new(rev, 9) };
    refused(sign(&mut s, &bad, &request(&st, &new, NOW)), "does not verify");
    assert_eq!(s.state().used, 1);
    // The limit
    let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
    let mut s = Store::create(&fs, Path::new("/k"), Role::Recovery, rev, 1, &t).unwrap();
    sign(&mut s, &t, &request(&st, &new, NOW)).unwrap();
    let mut later = snapshot(rev, &new, NOW);
    later.head.nonce = 2;
    later.finalized.nonce = 2;
    later.finalized.number += 1;
    refused(sign(&mut s, &t, &request(&later, &new, NOW)), "used its 1 signatures");
}

#[test]
fn power_loss_never_hides_a_signature() {
    let policies = [
        CrashPolicy::LoseUnsynced,
        CrashPolicy::KeepAll,
        CrashPolicy::Mixed(3),
        CrashPolicy::Mixed(8),
    ];
    for rev in Revision::ALL {
        let (k2, k3) = (tree(5, 2), tree(5, 3));
        let (st2, st3) = (snapshot(rev, &k2, NOW), snapshot(rev, &k3, NOW));
        let mut signed_before_crash = 0;
        for policy in policies {
            for step in 1.. {
                let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
                let mut s = store(&fs, &t);
                fs.fail_at(Some(fs.ops() + step));
                let done = sign(&mut s, &t, &request(&st2, &k2, NOW)).is_ok();
                drop(s);
                let hit = fs.has_crashed();
                fs.crash(policy);
                let mut s = Store::open(&fs, Path::new("/k")).unwrap();
                if t.signed.get() > 0 {
                    signed_before_crash += !done as u32;
                    assert!(s.state().used >= 1);
                    refused(sign(&mut s, &t, &request(&st3, &k3, NOW)), "can still land");
                }
                let r = sign(&mut s, &t, &request(&st2, &k2, NOW)).unwrap();
                assert_eq!((r.rotation.n0, r.rotation.deadline, s.state().used), (1, NOW + DAY, 1));
                if !hit {
                    assert!(done && step > 2);
                    break;
                }
            }
        }
        assert!(signed_before_crash > 0);
    }
}

/// A store that never signed a claim rotation does not write the field, so an older `pqaa-lean`
/// still reads it; one that did writes it, and reads it back.
#[test]
fn the_store_file() {
    let d = tempfile::tempdir().unwrap();
    let rev = Revision::E03316df;
    let t = Toy::new(rev, 9);
    let mut s = Store::create(&RealFs, d.path(), Role::Recovery, rev, 10, &t).unwrap();
    let f = d.path().join("lean-key.json");
    let v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    assert!(v.get("claimRotations").is_none());
    let new = tree(5, 2);
    sign(&mut s, &t, &request(&snapshot(rev, &new, NOW), &new, NOW)).unwrap();
    drop(s);
    let v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    assert_eq!(v["claimRotations"].as_array().unwrap().len(), 1);
    assert_eq!(Store::open(&RealFs, d.path()).unwrap().state().claim_rotations.len(), 1);
}

fn cli(rev: Revision, args: &[&str], stdin: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pqaa-lean"));
    c.args(args).env("TOY_SEED", "recovery").env("TOY_LEAN", rev.name());
    if ["init", "sign-claim-r"].contains(&args[0]) {
        c.args(["--test-signer", concat!(env!("CARGO_MANIFEST_DIR"), "/tests/toy_lean_signer.py")]);
    }
    let mut p =
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let _ = p.stdin.take().unwrap().write_all(stdin.as_bytes());
    p.wait_with_output().unwrap()
}

#[test]
fn the_command_line() {
    for rev in Revision::ALL {
        let d = tempfile::tempdir().unwrap();
        let p = |n: &str| d.path().join(n).to_str().unwrap().to_string();
        let o = cli(
            rev,
            &["init", "--dir", &p("k"), "--role", "recovery", "--lean-sphincs", rev.name()],
            "",
        );
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        let key = hex::decode(&v["publicKey"].as_str().unwrap()[2..]).unwrap();
        let new = tree(6, 2);
        let mut st = snapshot(rev, &new, now());
        st.code.truncate(RUNTIME.0 + 41);
        st.code.extend(&key);
        st.code.resize(RUNTIME.0 + 105, 0);
        std::fs::write(p("state.json"), serde_json::to_vec(&st).unwrap()).unwrap();
        // `pqaa pubkey`'s output, an HSS key
        let mut pk = 1u32.to_be_bytes().to_vec();
        pk.extend(&new.key[..24]);
        pk.extend(new.root);
        let tree_file = |frame: Value| {
            let v =
                serde_json::json!({"publicKey": format!("0x{}", hex::encode(&pk)), "frame": frame});
            std::fs::write(p("tree.json"), v.to_string()).unwrap();
        };
        tree_file(serde_json::json!({"keysPerNonce": 4}));
        let args = [
            "sign-claim-r",
            "--dir",
            &p("k"),
            "--state",
            &p("state.json"),
            "--new-tree",
            &p("tree.json"),
        ];
        let fp = new.fingerprint().unwrap();
        let o = cli(rev, &args, "not it\n");
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("fingerprint does not match"));
        let o = cli(rev, &args, &format!("{}\n", fp.to_uppercase()));
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(err.contains("H10/W4") && err.contains("block 930"), "{err}");
        let v: Value = serde_json::from_slice(&o.stdout).unwrap();
        let digest = hex::decode(&v["digest"].as_str().unwrap()[2..]).unwrap();
        let claim = [
            vec![rev.key_len() as u8, rev.msg_len() as u8],
            key.clone(),
            rev.message(&digest.clone().try_into().unwrap()),
        ]
        .concat();
        assert_eq!(v["claim"].as_str().unwrap(), format!("0x{}", hex::encode(claim)));
        assert_eq!(v["proof"].as_str().unwrap().len(), 2 + 2 * rev.sig_len());
        assert_eq!(&v["calldata"].as_str().unwrap()[..10], "0x62c4ca09");
        assert_eq!((v["rotation"]["n0"].as_u64(), v["used"].as_u64()), (Some(1), Some(1)));
        // Again: the same signature, with no prompt answer needed beyond the fingerprint
        let o2 = cli(rev, &args, &format!("{fp}\n"));
        let v2: Value = serde_json::from_slice(&o2.stdout).unwrap();
        assert_eq!(
            (v2["proof"].clone(), v2["repeated"].as_bool()),
            (v["proof"].clone(), Some(true))
        );
        let o = cli(rev, &["status", "--dir", &p("k")], "");
        let s: Value = serde_json::from_slice(&o.stdout).unwrap();
        assert_eq!(s["claimRotations"].as_array().unwrap().len(), 1);
        // A frame key with another K
        tree_file(serde_json::json!({"keysPerNonce": 2}));
        let o = cli(rev, &args, &format!("{fp}\n"));
        assert!(String::from_utf8_lossy(&o.stderr).contains("PqaaClaimAccountR uses 4"));
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// After its deadline a signature is useless, even while no final block is past it: the same
/// request then gets a new one, with a new deadline.
#[test]
fn an_expired_signature_is_not_returned_again() {
    let rev = Revision::E03316df;
    let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
    let mut s = store(&fs, &t);
    let new = tree(5, 2);
    let a = sign(&mut s, &t, &request(&snapshot(rev, &new, NOW), &new, NOW)).unwrap();
    let later = NOW + DAY + 100;
    let mut st = snapshot(rev, &new, later);
    st.finalized.timestamp = a.rotation.deadline - 10; // the final block lags
    st.finalized.number = 930;
    let b = sign(&mut s, &t, &request(&st, &new, later)).unwrap();
    assert_eq!((b.repeated, b.rotation.deadline, s.state().used), (false, later + DAY, 2));
}

/// A stored signature is checked before it is returned again.
#[test]
fn a_damaged_store_is_noticed() {
    let d = tempfile::tempdir().unwrap();
    let rev = Revision::L27c690a;
    let t = Toy::new(rev, 9);
    let new = tree(5, 2);
    let st = snapshot(rev, &new, NOW);
    let mut s = Store::create(&RealFs, d.path(), Role::Recovery, rev, 10, &t).unwrap();
    sign(&mut s, &t, &request(&st, &new, NOW)).unwrap();
    drop(s);
    let f = d.path().join("lean-key.json");
    let mut v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
    let sig = v["claimRotations"][0]["signature"].as_str().unwrap().to_string();
    let flipped =
        format!("{}{}", &sig[..sig.len() - 1], if sig.ends_with('0') { "1" } else { "0" });
    v["claimRotations"][0]["signature"] = flipped.into();
    std::fs::write(&f, serde_json::to_vec(&v).unwrap()).unwrap();
    let mut s = Store::open(&RealFs, d.path()).unwrap();
    refused(sign(&mut s, &t, &request(&st, &new, NOW)), "the store is damaged");
}

/// A network relaunched under the same chain ID: the store takes its state for an old one until
/// its final block reaches the one last signed from, whatever the time.
#[test]
fn a_relaunch_is_refused_until_it_reaches_the_recorded_final_block() {
    for rev in Revision::ALL {
        let (fs, t) = (SimFs::new(), Toy::new(rev, 9));
        let mut s = store(&fs, &t);
        sign(&mut s, &t, &request(&snapshot(rev, &tree(5, 2), NOW), &tree(5, 2), NOW)).unwrap();
        let (new, later) = (tree(5, 3), NOW + 30 * DAY); // the first rotation has expired
        let mut st = snapshot(rev, &new, later);
        for (number, ok) in [(0, false), (929, false), (930, true)] {
            (st.finalized.number, st.head.number) = (number, number + 70);
            let r = sign(&mut s, &t, &request(&st, &new, later));
            match ok {
                true => assert!(!r.unwrap().repeated),
                false => refused(r, "signed from a later final block"),
            }
        }
        assert_eq!(t.signed.get(), 2);
    }
}
