//! The recovery signer of `PqaaLeanAccount` (src/lean_recovery.rs), with a toy scheme. Every test in
//! `suite!` runs once for each leanSPHINCS revision.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::lean_recovery::*;
use pqaa_signer::vfs::{CrashPolicy, RealFs, SimFs, Vfs};
use serde_json::Value;
use std::cell::Cell;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn cli(rev: Revision, seed: &str, args: &[&str], stdin: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pqaa-lean"));
    c.args(args).env("TOY_SEED", seed).env("TOY_LEAN", rev.name());
    if ["init", "prove-key", "sign"].contains(&args[0]) {
        let toy = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/toy_lean_signer.py");
        c.args(["--test-signer", toy]);
    }
    let mut p =
        c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let _ = p.stdin.take().unwrap().write_all(stdin.as_bytes()); // it may stop before reading
    p.wait_with_output().unwrap()
}

#[track_caller]
fn json(o: &Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn digest_and_calldata_match_the_reference() {
    let f = include_str!("../../frame/results/lean-account/drot-vectors.json");
    let v: Vec<Value> = serde_json::from_str(f).unwrap();
    let b = |x: &Value| hex::decode(&x.as_str().unwrap()[2..]).unwrap();
    let mut n = 0;
    for x in &v {
        // The reference covers deadlines above 2^64, which this signer never makes.
        let Ok(deadline) = u64::from_str_radix(&x["deadline"].as_str().unwrap()[2..], 16) else {
            continue;
        };
        let r = Rotation {
            chain_id: x["chainId"].as_u64().unwrap(),
            account: b(&x["account"]).try_into().unwrap(),
            epoch: x["epoch"].as_u64().unwrap(),
            new_key: Key { verifier: b(&x["verifier"]).try_into().unwrap(), key: b(&x["key"]) },
            deadline,
        };
        assert_eq!(hex::encode(r.calldata()), x["calldata"].as_str().unwrap()[2..]);
        n += 1;
        // Keys the signer refuses, though the account would take them.
        let odd = (r.new_key.verifier == LEAN_VERIFIER && ![36, 40].contains(&r.new_key.key.len()))
            || r.new_key.verifier == SECP_VERIFIER;
        match r.digest() {
            Ok(d) => assert_eq!(d.to_vec(), b(&x["digest"]), "{}", x["name"]),
            Err(_) => assert!(odd, "{}", x["name"]),
        }
    }
    assert_eq!(n, 9);
}

macro_rules! suite {
    ($m:ident, $rev:expr, $init:literal, $other:expr, $other_init:literal) => {
        mod $m {
            use super::*;

            const R: Revision = $rev;
            const INIT: &str = include_str!(concat!("../../frame/out/", $init));
            const OTHER: Revision = $other;
            const OTHER_INIT: &str = include_str!(concat!("../../frame/out/", $other_init));

            /// A store of one revision refuses the account of the other, with the same keys.
            #[test]
            fn refuses_the_other_revisions_account() {
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                let init = hex::decode(OTHER_INIT.trim()).unwrap();
                let (len, hash) = OTHER.runtime();
                let w = init.windows(len).find(|w| hex::encode(keccak256(w)) == hash).unwrap();
                let mut st = snapshot(1, NOW);
                let tail = st.code.split_off(R.runtime().0);
                st.code = [w, &tail].concat();
                let why = format!("not PqaaLeanAccount for leanSPHINCS {}", R.name());
                refused(sign(&mut s, &t, &request(&st, &new_key(2), NOW)), &why);
                assert_eq!(t.signed.get(), 0);
            }

            /// A store written before revisions were recorded is e03316df; a revision that does not
            /// fit the key is refused.
            #[test]
            fn a_store_keeps_its_revision() {
                let d = tempfile::tempdir().unwrap();
                let t = Toy::new(9);
                drop(Store::create(&RealFs, d.path(), Role::Recovery, R, R.limit(), &t).unwrap());
                assert_eq!(Store::open(&RealFs, d.path()).unwrap().state().lean_sphincs, R);
                let f = d.path().join("lean-key.json");
                let mut v: Value = serde_json::from_slice(&std::fs::read(&f).unwrap()).unwrap();
                assert_eq!(v["leanSphincs"], R.name());
                v["leanSphincs"] = OTHER.name().into();
                std::fs::write(&f, serde_json::to_vec(&v).unwrap()).unwrap();
                refused(Store::open(&RealFs, d.path()), "unknown version or key");
                v.as_object_mut().unwrap().remove("leanSphincs");
                std::fs::write(&f, serde_json::to_vec(&v).unwrap()).unwrap();
                match R {
                    Revision::E03316df => {
                        let s = Store::open(&RealFs, d.path()).unwrap();
                        assert_eq!(s.state().lean_sphincs, Revision::E03316df);
                    }
                    Revision::L27c690a => {
                        refused(Store::open(&RealFs, d.path()), "unknown version or key")
                    }
                }
                let wrong = Toy { key: vec![9; OTHER.key_len()], ..Toy::new(9) };
                let fs = SimFs::new();
                let r = Store::create(&fs, Path::new("/k"), Role::Recovery, R, 5, &wrong);
                refused(r, &format!("has {} bytes", R.key_len()));
            }

            const NOW: u64 = 1_800_000_000;
            const DAY: u64 = 86_400;

            /// No security: anyone can sign for any key.
            struct Toy {
                key: Vec<u8>,
                signed: Cell<u32>,
                faulty: bool,
                test_only: bool,
            }

            impl Toy {
                fn new(n: u8) -> Self {
                    Self {
                        key: vec![n; R.key_len()],
                        signed: Cell::new(0),
                        faulty: false,
                        test_only: true,
                    }
                }
                fn make(key: &[u8], m: &[u8]) -> Vec<u8> {
                    keccak256(&[key, m].concat())
                        .iter()
                        .copied()
                        .cycle()
                        .take(R.sig_len())
                        .collect()
                }
                /// What the key signs for a 32-byte message.
                fn make32(key: &[u8], m: &[u8; 32]) -> Vec<u8> {
                    Self::make(key, &R.message(m))
                }
            }

            impl Scheme for Toy {
                fn public_key(&self) -> Result<Vec<u8>, String> {
                    Ok(self.key.clone())
                }
                fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
                    if m.len() != R.msg_len() {
                        return Err(format!("a message has {} bytes", R.msg_len()));
                    }
                    self.signed.set(self.signed.get() + 1);
                    let mut s = Self::make(&self.key, m);
                    s[0] ^= self.faulty as u8;
                    Ok(s)
                }
                fn verify(&self, key: &[u8], m: &[u8], sig: &[u8]) -> Result<bool, String> {
                    Ok(m.len() == R.msg_len() && sig == Self::make(key, m))
                }
                fn test_only(&self) -> bool {
                    self.test_only
                }
            }

            fn runtime() -> Vec<u8> {
                let init = hex::decode(INIT.trim()).unwrap();
                let (len, hash) = R.runtime();
                init.windows(len)
                    .find(|w| hex::encode(keccak256(w)) == hash)
                    .expect("Revision::runtime is not the runtime in the account's init code")
                    .to_vec()
            }

            fn slot2(epoch: u64) -> [u8; 32] {
                let mut s = [0; 32];
                s[3] = R.key_len() as u8;
                s[4..24].copy_from_slice(&LEAN_VERIFIER);
                s[24..].copy_from_slice(&epoch.to_be_bytes());
                s
            }

            /// The account at `epoch`, with operational key 1 and recovery key 9, seen at `now`.
            fn snapshot(epoch: u64, now: u64) -> Snapshot {
                let mut code = runtime();
                code.extend(LEAN_VERIFIER);
                code.push(R.key_len() as u8);
                code.extend(vec![9; R.key_len()]);
                code.extend(vec![0; 64 - R.key_len()]);
                let mut slot1 = [0; 32];
                slot1[..R.key_len() - 32].fill(1);
                Snapshot {
                    chain_id: 99,
                    account: [0xaa; 20],
                    code,
                    slot0: [1; 32],
                    slot1,
                    head: At { number: 1000, timestamp: now - 12, slot2: slot2(epoch) },
                    finalized: At { number: 930, timestamp: now - 900, slot2: slot2(epoch) },
                }
            }

            fn new_key(n: u8) -> NewKeyFile {
                let new_key = Key { verifier: LEAN_VERIFIER, key: vec![n; R.key_len()] };
                let m = new_key.check_message(99, &[0xaa; 20]).unwrap();
                NewKeyFile { check_signature: Toy::make32(&new_key.key, &m), new_key }
            }

            fn request<'a>(state: &'a Snapshot, new_key: &'a NewKeyFile, now: u64) -> Request<'a> {
                Request {
                    state,
                    new_key,
                    unchecked_new_key: false,
                    replace: false,
                    valid_seconds: DAY,
                    now,
                }
            }

            /// Signs as an owner who types the right fingerprint.
            fn sign_all(s: &mut Store, t: &Toy, rq: &Request) -> Result<Outcome, String> {
                let f = rq.new_key.new_key.fingerprint().unwrap_or_default();
                sign_rotation(s, t, rq, &mut |_, _| Ok(f.clone()))
            }

            /// A network relaunched under the same chain ID puts the account back at epoch 1, its first. After a
            /// rotation signed at a later epoch, the store refuses it for good: neither time nor
            /// `replace` helps, and only a rotation this store will not sign raises the epoch.
            #[test]
            fn a_relaunch_is_refused_after_a_rotation_at_a_later_epoch() {
                for (signed_at, ok) in [(1, true), (2, false)] {
                    let (fs, t) = (SimFs::new(), Toy::new(9));
                    let mut s = store(&fs, &t);
                    let (a, b, later) = (new_key(2), new_key(3), NOW + 30 * DAY);
                    sign_all(&mut s, &t, &request(&snapshot(signed_at, NOW), &a, NOW)).unwrap();
                    let st = snapshot(1, later);
                    for replace in [false, true] {
                        let rq = Request { replace, ..request(&st, &b, later) };
                        let r = sign_all(&mut s, &t, &rq);
                        match ok {
                            true => assert_eq!(r.unwrap().signed[0].rotation.epoch, 1),
                            false => refused(r, "signed from a later state"),
                        }
                    }
                }
            }

            /// The same, for a request that needs one rotation.
            fn sign(s: &mut Store, t: &Toy, rq: &Request) -> Result<(Signed, bool), String> {
                let mut o = sign_all(s, t, rq)?;
                assert_eq!((o.signed.len(), o.last_other_epoch), (1, None));
                Ok((o.signed.remove(0), o.repeated))
            }

            fn store<'a>(fs: &'a dyn Vfs, t: &Toy) -> Store<'a> {
                Store::create(fs, Path::new("/k"), Role::Recovery, R, R.limit(), t).unwrap()
            }

            #[track_caller]
            fn refused<T>(r: Result<T, String>, why: &str) {
                let e = r.err().expect("should be refused");
                assert!(e.contains(why), "{e:?} does not contain {why:?}");
            }

            #[test]
            fn signs_once_and_returns_the_same_signature_again() {
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                let (st, k) = (snapshot(1, NOW), new_key(2));
                let (a, repeated) = sign(&mut s, &t, &request(&st, &k, NOW)).unwrap();
                assert_eq!(
                    (a.rotation.epoch, a.rotation.deadline, repeated),
                    (1, NOW + DAY, false)
                );
                assert_eq!(a.signature, Toy::make32(&t.key, &a.digest));
                drop(s);
                let mut s = Store::open(&fs, Path::new("/k")).unwrap();
                let (st, later) = (snapshot(1, NOW + 100), NOW + 100);
                let (b, repeated) = sign(&mut s, &t, &request(&st, &k, later)).unwrap();
                assert!(repeated && b.signature == a.signature && b.rotation == a.rotation);
                assert_eq!((t.signed.get(), s.state().used), (1, 1));
            }

            #[test]
            fn another_rotation_waits_for_a_final_block_past_the_deadline() {
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                sign(&mut s, &t, &request(&snapshot(1, NOW), &new_key(2), NOW)).unwrap();
                let deadline = NOW + DAY;
                let k3 = new_key(3);
                refused(sign(&mut s, &t, &request(&snapshot(1, NOW), &k3, NOW)), "can still land");
                // The head is past the deadline, the final block is not.
                let now = deadline + 500;
                let st = snapshot(1, now);
                assert!(st.head.timestamp > deadline && st.finalized.timestamp < deadline);
                refused(sign(&mut s, &t, &request(&st, &k3, now)), "can still land");
                // The same key may be signed again: either signature installs it.
                let (r, _) = sign(&mut s, &t, &request(&st, &new_key(2), now)).unwrap();
                assert_eq!(r.rotation.deadline, now + DAY);
                let deadline = now + DAY;
                let now = deadline + 500;
                let mut st = snapshot(1, now);
                st.finalized.timestamp = deadline;
                refused(sign(&mut s, &t, &request(&st, &k3, now)), "can still land");
                st.finalized.timestamp = deadline + 1;
                sign(&mut s, &t, &request(&st, &k3, now)).unwrap();
                assert_eq!(t.signed.get(), 3);
            }

            #[test]
            fn a_landed_rotation_frees_the_next_epoch_and_an_old_state_is_refused() {
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                sign(&mut s, &t, &request(&snapshot(1, NOW), &new_key(2), NOW)).unwrap();
                let mut st = snapshot(2, NOW + 50);
                st.finalized.slot2 = slot2(1);
                refused(sign(&mut s, &t, &request(&st, &new_key(3), NOW + 50)), "not final yet");
                let st = snapshot(2, NOW + 50);
                sign(&mut s, &t, &request(&st, &new_key(3), NOW + 50)).unwrap();
                refused(
                    sign(&mut s, &t, &request(&snapshot(1, NOW), &new_key(4), NOW)),
                    "old or wrong",
                );
                // Another account with the same recovery key, and another chain, are independent.
                let mut other = snapshot(1, NOW);
                other.account = [0xbb; 20];
                let mut k = new_key(4);
                refused(
                    sign(&mut s, &t, &request(&other, &k, NOW)),
                    "check signature does not verify",
                );
                let m = k.new_key.check_message(99, &[0xbb; 20]).unwrap();
                k.check_signature = Toy::make32(&vec![4; R.key_len()], &m);
                sign(&mut s, &t, &request(&other, &k, NOW)).unwrap();
            }

            #[test]
            fn refuses_a_state_that_does_not_fit() {
                type Change = fn(&mut Snapshot);
                let cases: [(&str, Change); 13] = [
                    ("not PqaaLeanAccount", |s| s.code[10] ^= 1),
                    ("not PqaaLeanAccount", |s| s.code.push(0)),
                    ("not PqaaLeanAccount", |s| s.code.truncate(5)),
                    ("not the account's recovery key", |s| s.code[R.runtime().0 + 30] ^= 1),
                    ("not the account's recovery key", |s| s.code[R.runtime().0 + 19] ^= 1),
                    ("more than an hour old", |s| s.head.timestamp = NOW - MAX_STATE_AGE - 1),
                    ("from the future", |s| s.head.timestamp = NOW + 61),
                    ("after the head", |s| s.finalized.number = 1001),
                    ("after the head", |s| s.finalized.timestamp = NOW),
                    ("malformed", |s| s.head.slot2 = slot2(0)),
                    ("deployment is not final", |s| s.finalized.slot2 = [0; 32]),
                    ("not final yet", |s| s.head.slot2 = slot2(2)),
                    ("malformed", |s| s.finalized.slot2 = slot2(2)),
                ];
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                for (why, change) in cases {
                    let mut st = snapshot(1, NOW);
                    change(&mut st);
                    if why == "more than an hour old" {
                        st.finalized.timestamp = st.head.timestamp - 900;
                    }
                    refused(sign(&mut s, &t, &request(&st, &new_key(2), NOW)), why);
                }
                assert_eq!((t.signed.get(), s.state().used, s.state().rotations.len()), (0, 0, 0));
            }

            #[test]
            fn refuses_a_bad_new_key() {
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                let st = snapshot(1, NOW);
                let file = |verifier, key| NewKeyFile {
                    new_key: Key { verifier, key },
                    check_signature: vec![],
                };
                let mut corrupt = new_key(2);
                corrupt.check_signature[0] ^= 1;
                let (n, other) = (R.key_len(), 76 - R.key_len()); // the other revision's key length
                for (why, k) in [
                    ("zero address", file([0; 20], vec![2; n])),
                    ("not 32 to 64", file([7; 20], vec![2; 31])),
                    ("not 32 to 64", file([7; 20], vec![2; 65])),
                    ("all zero", file(LEAN_VERIFIER, vec![0; n])),
                    ("36 bytes (e03316df) or 40", file(LEAN_VERIFIER, vec![2; 37])),
                    ("is not a leanSPHINCS", file(LEAN_VERIFIER, vec![2; other])),
                    ("left-padded", file(SECP_VERIFIER, vec![2; 32])),
                    ("is the recovery key", new_key(9)),
                    ("is the recovery key", file([7; 20], vec![9; n])),
                    ("already uses", new_key(1)),
                    ("check signature does not verify", corrupt),
                    ("not shown to work", file(LEAN_VERIFIER, vec![2; n])),
                    ("not shown to work", file([7; 20], vec![2; 40])),
                ] {
                    refused(sign(&mut s, &t, &request(&st, &k, NOW)), why);
                }
                let k2 = new_key(2);
                for (valid_seconds, ok) in
                    [(0, false), (MAX_VALID_SECONDS + 1, false), (MAX_VALID_SECONDS, true)]
                {
                    let rq = Request { valid_seconds, ..request(&st, &k2, NOW) };
                    assert_eq!(sign(&mut s, &t, &rq).is_ok(), ok);
                }
                assert_eq!(t.signed.get(), 1);
            }

            #[test]
            fn the_owner_sees_the_warnings_and_must_type_the_fingerprint() {
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                let st = snapshot(1, NOW);
                let k = NewKeyFile {
                    new_key: Key { verifier: [7; 20], key: vec![2; 64] },
                    check_signature: vec![],
                };
                let rq = Request { unchecked_new_key: true, ..request(&st, &k, NOW) };
                for typed in ["", "0000-0000-0000-0000", &new_key(2).new_key.fingerprint().unwrap()]
                {
                    let r = sign_rotation(&mut s, &t, &rq, &mut |_, _| Ok(typed.into()));
                    refused(r, "nothing was signed");
                }
                assert_eq!((t.signed.get(), s.state().used, s.state().rotations.len()), (0, 0, 0));
                let mut seen = vec![];
                let f = format!(
                    " {}\n",
                    k.new_key.fingerprint().unwrap().replace('-', "").to_uppercase()
                );
                sign_rotation(&mut s, &t, &rq, &mut |r, w| {
                    assert_eq!((r.len(), &r[0].new_key, r[0].account), (1, &k.new_key, st.account));
                    seen = w.to_vec();
                    Ok(f.clone())
                })
                .unwrap();
                for w in ["NOT shown to work", "verifier is not leanSPHINCS", "test signing code"] {
                    assert!(seen.iter().any(|s| s.contains(w)), "{w}: {seen:?}");
                }
            }

            #[test]
            fn roles_keys_and_mainnet() {
                let (fs, t, op) = (SimFs::new(), Toy::new(9), Toy::new(2));
                let mut s = store(&fs, &t);
                let mut o =
                    Store::create(&fs, Path::new("/op"), Role::Operational, R, R.limit(), &op)
                        .unwrap();
                let st = snapshot(1, NOW);
                refused(prove_new_key(&mut s, &t, 99, &[0xaa; 20]), "signs rotations only");
                refused(
                    sign(&mut o, &op, &request(&st, &new_key(3), NOW)),
                    "only the recovery key",
                );
                refused(
                    sign(&mut s, &op, &request(&st, &new_key(3), NOW)),
                    "does not hold this store's key",
                );
                let mut main = st.clone();
                main.chain_id = 1;
                refused(
                    sign(&mut s, &t, &request(&main, &new_key(3), NOW)),
                    "refused on Ethereum mainnet",
                );
                refused(prove_new_key(&mut o, &op, 1, &[0xaa; 20]), "refused on Ethereum mainnet");
                // A store made with test code stays a test store.
                let real = Toy { test_only: false, ..Toy::new(9) };
                refused(
                    sign(&mut s, &real, &request(&main, &new_key(3), NOW)),
                    "refused on Ethereum mainnet",
                );
                refused(
                    sign(&mut s, &real, &request(&st, &new_key(3), NOW)),
                    "does not hold this store's key",
                );
                // What the operational key proves is what the recovery key checks.
                let f = prove_new_key(&mut o, &op, 99, &[0xaa; 20]).unwrap();
                assert_eq!(o.state().used, 1);
                sign(&mut s, &t, &request(&st, &f, NOW)).unwrap();
                let again = Store::create(&fs, Path::new("/op"), Role::Operational, R, 5, &op);
                drop(o);
                refused(again, "already exists");
            }

            #[test]
            fn counts_warns_and_stops_at_the_limit() {
                let (fs, t) = (SimFs::new(), Toy::new(2));
                for bad in [0, R.limit() + 1] {
                    let r = Store::create(&fs, Path::new("/x"), Role::Operational, R, bad, &t);
                    refused(r, "the limit must be");
                }
                let mut s =
                    Store::create(&fs, Path::new("/k"), Role::Operational, R, 10, &t).unwrap();
                for i in 1..=10 {
                    prove_new_key(&mut s, &t, 99, &[0xaa; 20]).unwrap();
                    assert_eq!((s.state().used, s.count_warning().is_some()), (i, i >= 8));
                }
                refused(prove_new_key(&mut s, &t, 99, &[0xaa; 20]), "has used its 10");
                assert_eq!(t.signed.get(), 10);
            }

            #[test]
            fn a_faulty_signature_is_not_released_but_is_counted() {
                let fs = SimFs::new();
                let t = Toy { faulty: true, ..Toy::new(9) };
                let mut s = store(&fs, &t);
                let st = snapshot(1, NOW);
                refused(sign(&mut s, &t, &request(&st, &new_key(2), NOW)), "does not verify");
                drop(s);
                let mut s = Store::open(&fs, Path::new("/k")).unwrap();
                assert_eq!((s.state().used, s.state().rotations.len()), (1, 1));
                // It may have leaked, so only the same rotation can follow.
                let t = Toy::new(9);
                refused(sign(&mut s, &t, &request(&st, &new_key(3), NOW)), "can still land");
                let (r, _) = sign(&mut s, &t, &request(&st, &new_key(2), NOW + 60)).unwrap();
                assert_eq!((r.rotation.deadline, s.state().used), (NOW + DAY, 2));
            }

            /// Power loss at every file operation of a signature: if the key signed, the count and the
            /// rotation survive, another rotation is refused, and the same one can be finished.
            #[test]
            fn power_loss_never_hides_a_signature() {
                let policies = [
                    CrashPolicy::LoseUnsynced,
                    CrashPolicy::KeepAll,
                    CrashPolicy::Mixed(3),
                    CrashPolicy::Mixed(8),
                ];
                let (st, k2, k3) = (snapshot(1, NOW), new_key(2), new_key(3));
                let mut signed_before_crash = 0;
                for policy in policies {
                    for step in 1.. {
                        let (fs, t) = (SimFs::new(), Toy::new(9));
                        let mut s = store(&fs, &t);
                        fs.fail_at(Some(fs.ops() + step));
                        let done = sign(&mut s, &t, &request(&st, &k2, NOW)).is_ok();
                        drop(s);
                        let hit = fs.has_crashed();
                        fs.crash(policy);
                        let mut s = Store::open(&fs, Path::new("/k")).unwrap();
                        if t.signed.get() > 0 {
                            signed_before_crash += !done as u32;
                            assert!(s.state().used >= 1);
                            refused(sign(&mut s, &t, &request(&st, &k3, NOW)), "can still land");
                        }
                        let (r, _) = sign(&mut s, &t, &request(&st, &k2, NOW)).unwrap();
                        assert_eq!((r.rotation.epoch, r.rotation.deadline), (1, NOW + DAY));
                        if !hit {
                            assert!(done && step > 8);
                            break;
                        }
                    }
                }
                assert!(signed_before_crash > 0);
            }

            /// The account's epoch and key, and every signature in the store that can land there.
            fn landable(s: &Store, epoch: u64, now: u64) -> Vec<(u64, u8)> {
                let mut v: Vec<(u64, u8)> = s
                    .state()
                    .rotations
                    .iter()
                    .map(|r| &r.rotation)
                    .filter(|x| x.epoch == epoch && now <= x.deadline)
                    .map(|x| (x.epoch, x.new_key.key[0]))
                    .collect();
                v.dedup();
                v
            }

            /// In every order in which signatures can land from `epoch` on: while another key is installed
            /// or can be, one for `want` is ready. Returns the number of orders.
            fn owner_has_the_last_word(s: &Store, epoch: u64, cur: u8, want: u8, now: u64) -> u32 {
                let next = landable(s, epoch, now);
                let threat = s
                    .state()
                    .rotations
                    .iter()
                    .any(|r| r.rotation.epoch >= epoch && r.rotation.new_key.key[0] != want);
                if threat || cur != want {
                    assert!(
                        next.contains(&(epoch, want)),
                        "stuck at epoch {epoch} with key {cur}: {next:?}"
                    );
                }
                if next.is_empty() {
                    return 1;
                }
                next.iter().map(|&(_, k)| owner_has_the_last_word(s, epoch + 1, k, want, now)).sum()
            }

            #[test]
            fn replace_gives_the_owner_the_last_word() {
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                let st = snapshot(5, NOW);
                let (k2, k3, k4) = (new_key(2), new_key(3), new_key(4));
                let long = Request { valid_seconds: 3 * DAY, ..request(&st, &k2, NOW) };
                sign(&mut s, &t, &long).unwrap();
                refused(sign(&mut s, &t, &request(&st, &k3, NOW)), "or use --replace");

                let epochs =
                    |o: &Outcome| o.signed.iter().map(|x| x.rotation.epoch).collect::<Vec<_>>();
                let o = sign_all(&mut s, &t, &Request { replace: true, ..request(&st, &k3, NOW) })
                    .unwrap();
                assert_eq!(
                    (epochs(&o), o.last_other_epoch, o.repeated),
                    (vec![5, 6], Some(5), false)
                );
                // As long as the signature they replace, though only a day was asked for.
                assert!(o.signed.iter().all(|x| x.rotation.deadline == NOW + 3 * DAY));
                assert_eq!(owner_has_the_last_word(&s, 5, 1, 3, NOW), 2);

                // The first replacement lands and is not final; now its key is bad too.
                let mut st = snapshot(6, NOW + 60);
                st.finalized.slot2 = slot2(5);
                refused(sign(&mut s, &t, &request(&st, &k4, NOW + 60)), "not final yet");
                let rq = Request { replace: true, ..request(&st, &k4, NOW + 60) };
                let o = sign_all(&mut s, &t, &rq).unwrap();
                assert_eq!((epochs(&o), o.last_other_epoch), (vec![5, 6, 7], Some(6)));
                assert!(owner_has_the_last_word(&s, 5, 1, 4, NOW) > 4);
                assert_eq!((t.signed.get(), s.state().used), (6, 6));
                // Again: the same signatures. An older state than this one is refused, replace or not.
                let again = sign_all(&mut s, &t, &rq).unwrap();
                assert!(again.repeated && epochs(&again) == [5, 6, 7] && t.signed.get() == 6);
                let old = snapshot(4, NOW);
                refused(
                    sign_all(&mut s, &t, &Request { replace: true, ..request(&old, &k4, NOW) }),
                    "old or wrong",
                );
            }

            #[test]
            fn replace_warns_and_is_bounded() {
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                let (st, k2, k3) = (snapshot(1, NOW), new_key(2), new_key(3));
                sign(&mut s, &t, &request(&st, &k2, NOW)).unwrap();
                let rq = Request { replace: true, ..request(&st, &k3, NOW) };
                let r = sign_rotation(&mut s, &t, &rq, &mut |r, w| {
                    assert!(
                        r.len() == 2 && w.iter().any(|w| w.contains("at epoch 2 or later")),
                        "{w:?}"
                    );
                    Ok("no".into())
                });
                refused(r, "nothing was signed");
                assert_eq!((t.signed.get(), s.state().used, s.state().rotations.len()), (1, 1, 1));

                // Nothing to replace: one signature, as without the flag.
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = store(&fs, &t);
                sign(&mut s, &t, &rq).unwrap();
                // 16 epochs at most.
                let mut far = snapshot(18, NOW);
                far.finalized.slot2 = slot2(2);
                refused(
                    sign_all(&mut s, &t, &Request { state: &far, ..rq }),
                    "more than 16 signatures",
                );
                let mut far = snapshot(18, NOW);
                far.finalized.slot2 = slot2(3);
                assert_eq!(
                    sign_all(&mut s, &t, &Request { state: &far, ..rq }).unwrap().signed.len(),
                    16
                );

                // All or nothing at the limit of the count.
                let (fs, t) = (SimFs::new(), Toy::new(9));
                let mut s = Store::create(&fs, Path::new("/k"), Role::Recovery, R, 2, &t).unwrap();
                sign(&mut s, &t, &request(&st, &k2, NOW)).unwrap();
                refused(sign_all(&mut s, &t, &rq), "has used its 2");
                assert_eq!((t.signed.get(), s.state().rotations.len()), (1, 1));
            }

            /// As [`power_loss_never_hides_a_signature`], for a set of two.
            #[test]
            fn power_loss_during_a_replacement() {
                let (st, k2, k3) = (snapshot(1, NOW), new_key(2), new_key(3));
                let rq = Request { replace: true, ..request(&st, &k3, NOW) };
                for policy in
                    [CrashPolicy::LoseUnsynced, CrashPolicy::KeepAll, CrashPolicy::Mixed(5)]
                {
                    for step in 1.. {
                        let (fs, t) = (SimFs::new(), Toy::new(9));
                        let mut s = store(&fs, &t);
                        sign(&mut s, &t, &request(&st, &k2, NOW)).unwrap();
                        fs.fail_at(Some(fs.ops() + step));
                        let _ = sign_all(&mut s, &t, &rq);
                        drop(s);
                        let hit = fs.has_crashed();
                        fs.crash(policy);
                        let mut s = Store::open(&fs, Path::new("/k")).unwrap();
                        assert!(s.state().used >= t.signed.get() as u64);
                        if t.signed.get() > 1 {
                            assert_eq!(s.state().rotations.len(), 3);
                        }
                        let later = Request { now: NOW + 30, ..rq };
                        let o = sign_all(&mut s, &t, &later).unwrap();
                        assert_eq!((o.signed.len(), s.state().rotations.len()), (2, 3));
                        owner_has_the_last_word(&s, 1, 1, 3, NOW);
                        if !hit {
                            break;
                        }
                    }
                }
            }

            #[test]
            fn command_line_from_new_key_to_signed_rotation() {
                let d = tempfile::tempdir().unwrap();
                let p = |n: &str| d.path().join(n).to_str().unwrap().to_string();
                let (rec, op, state, new) = (p("rec"), p("op"), p("state.json"), p("new.json"));
                let rev = ["--lean-sphincs", R.name()];
                let r = json(&cli(
                    R,
                    "rec",
                    &[&["init", "--dir", &rec, "--role", "recovery"][..], &rev].concat(),
                    "",
                ));
                assert_eq!((&r["leanSphincs"], &r["limit"]), (&R.name().into(), &R.limit().into()));
                let init_op = ["init", "--dir", &op, "--role", "operational", "--limit", "100"];
                json(&cli(R, "op", &[&init_op[..], &rev].concat(), ""));

                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let mut st = snapshot(4, now);
                let key = hex::decode(&r["publicKey"].as_str().unwrap()[2..]).unwrap();
                let at = R.runtime().0 + 21;
                st.code[at..at + R.key_len()].copy_from_slice(&key);
                std::fs::write(&state, serde_json::to_vec(&st).unwrap()).unwrap();

                let account = format!("0x{}", "aa".repeat(20));
                let o = cli(
                    R,
                    "op",
                    &["prove-key", "--dir", &op, "--chain-id", "99", "--account", &account],
                    "",
                );
                std::fs::write(&new, serde_json::to_vec(&json(&o)).unwrap()).unwrap();
                let shown = String::from_utf8(o.stderr).unwrap();
                let fingerprint = shown.trim().rsplit(' ').next().unwrap().to_string();
                // The file does not carry the fingerprint, so the owner has to read it on the other device.
                assert!(!String::from_utf8_lossy(&o.stdout).contains(&fingerprint));

                let sign = ["sign", "--dir", &rec, "--state", &state, "--new-key", &new];
                let o = cli(R, "rec", &sign, "1234-1234-1234-1234\n");
                assert!(!o.status.success());
                let shown = String::from_utf8(o.stderr).unwrap();
                assert!(shown.contains("nothing was signed") && shown.contains(&account));
                assert!(!shown.contains(&fingerprint), "the prompt gives the answer away");

                let o = json(&cli(R, "rec", &sign, &format!("{fingerprint}\n")));
                assert_eq!(
                    (&o["signed"][0]["rotation"]["epoch"], &o["used"]),
                    (&4.into(), &1.into())
                );
                let claim = hex::decode(&o["signed"][0]["claim"].as_str().unwrap()[2..]).unwrap();
                let digest = hex::decode(&o["signed"][0]["digest"].as_str().unwrap()[2..]).unwrap();
                assert_eq!(claim[..2], [R.key_len() as u8, R.msg_len() as u8]);
                assert_eq!(
                    (&claim[2..2 + R.key_len()], &claim[2 + R.key_len()..]),
                    (&key[..], &R.message(&digest.try_into().unwrap())[..])
                );
                assert_eq!(o["leanSphincs"], R.name());
                let again = json(&cli(R, "rec", &sign, ""));
                assert_eq!((&again["signed"], &again["repeated"]), (&o["signed"], &true.into()));
                let s = json(&cli(R, "rec", &["status", "--dir", &rec], ""));
                assert_eq!((&s["used"], &s["rotations"][0]["signed"]), (&1.into(), &true.into()));
                assert_eq!(s["leanSphincs"], R.name());

                for bad in [&["sign", "--digest", "0x00"][..], &["status"], &["nothing"]] {
                    assert!(!cli(R, "rec", bad, "").status.success());
                }
                drop(Store::open(&RealFs, Path::new(&rec)).unwrap());
            }
        }
    };
}

suite!(
    e03316df,
    Revision::E03316df,
    "PqaaLeanAccount.hex",
    Revision::L27c690a,
    "PqaaLeanAccountWide.hex"
);
suite!(
    lean_27c690a,
    Revision::L27c690a,
    "PqaaLeanAccountWide.hex",
    Revision::E03316df,
    "PqaaLeanAccount.hex"
);
