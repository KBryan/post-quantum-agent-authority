//! Signer measurements: frame-sign cost against the number of leaves already used, against the
//! number of replicas, after a rolled-back replica, and leaves lost to out-of-order nonces.
//! Each subcommand prints CSV on stdout.
//!
//! ```text
//! cargo run --release --example measure -- history  <H> <W> <iters> <bound>...
//! cargo run --release --example measure -- replicas <H> <W> <iters> <max witnesses>
//! cargo run --release --example measure -- rollback <H> <W> <iters> <bound>...
//! cargo run --release --example measure -- order    <H> <K> <requests> <trials>
//! cargo run --release --example measure -- inject   <primary dir> <bound> <witness dir>...
//! ```
//!
//! `history`, `rollback` and `inject` overwrite a test key's state files with a synthetic
//! history: leaves `0..bound` bound to arbitrary digests, `next = bound`. That is the state a
//! key reaches after `bound` signatures, without spending `bound` signatures to get there. The
//! store's own decoder checks the result (checksum, key id, ordering) on every open. Test keys
//! only, in a temporary directory.

use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{LmsType, OtsType};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const MAGIC: &[u8; 8] = b"PQAAST02";

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn state_path(dir: &Path) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            let n = p.file_name().unwrap().to_str().unwrap();
            n.starts_with("state-") && n.ends_with(".bin")
        })
        .unwrap_or_else(|| panic!("no state file in {}", dir.display()))
}

fn u32_at(b: &[u8], off: &mut usize) -> u32 {
    let v = u32::from_be_bytes(b[*off..*off + 4].try_into().unwrap());
    *off += 4;
    v
}

/// Rewrites the state file of `primary` and every replica in `others` with `bound` leaves
/// bound and `next = bound`, keeping the key id and the recorded replica set.
fn inject(primary: &Path, others: &[PathBuf], bound: u32) {
    let b = std::fs::read(state_path(primary)).unwrap();
    assert_eq!(&b[..8], MAGIC, "unexpected state format");
    let key_id = &b[8..40];
    let mut off = 40;
    let _next = u32_at(&b, &mut off);
    let n_res = u32_at(&b, &mut off) as usize;
    off += 4 * n_res;
    let n_bound = u32_at(&b, &mut off) as usize;
    off += 36 * n_bound;
    let replicas = &b[off..b.len() - 32];

    let mut body = Vec::with_capacity(52 + 36 * bound as usize + replicas.len());
    body.extend_from_slice(MAGIC);
    body.extend_from_slice(key_id);
    body.extend_from_slice(&bound.to_be_bytes());
    body.extend_from_slice(&0u32.to_be_bytes());
    body.extend_from_slice(&bound.to_be_bytes());
    for n in 0..bound {
        body.extend_from_slice(&n.to_be_bytes());
        body.extend_from_slice(&sha(&[b"history", &n.to_be_bytes()]));
    }
    body.extend_from_slice(replicas);
    let sum = sha(&[&body]);
    body.extend_from_slice(&sum);
    for d in std::iter::once(primary).chain(others.iter().map(PathBuf::as_path)) {
        let p = state_path(d);
        std::fs::write(&p, &body).unwrap();
        std::fs::File::open(&p).unwrap().sync_all().unwrap();
    }
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

/// `mean,p50,p99,max` in milliseconds.
fn stats(mut v: Vec<Duration>) -> String {
    v.sort();
    let mean = v.iter().map(|d| ms(*d)).sum::<f64>() / v.len() as f64;
    let at = |q: usize| ms(v[(v.len() * q / 100).min(v.len() - 1)]);
    format!("{mean:.3},{:.3},{:.3},{:.3}", at(50), at(99), ms(*v.last().unwrap()))
}

fn digest(tag: &str, i: u64) -> [u8; 32] {
    sha(&[tag.as_bytes(), &i.to_be_bytes()])
}

/// A frame key (`K` = 1, `n0` = 0) with `witnesses` witnesses under `root`.
fn frame_key(root: &Path, lms: LmsType, ots: OtsType, witnesses: usize) -> (PathBuf, Vec<PathBuf>) {
    let mut o = KeygenOptions::frame(lms, ots, 1, 0);
    o.witnesses = (0..witnesses).map(|i| root.join(format!("witness{i}"))).collect();
    o.insecure_no_witness = witnesses == 0;
    let primary = root.join("primary");
    drop(KeyStore::create_dir(&primary, &o).unwrap());
    (primary, o.witnesses)
}

fn open(primary: &Path, insecure: bool) -> KeyStore {
    let opts = OpenOptions { insecure_no_witness: insecure, ..Default::default() };
    KeyStore::open_dir_with(primary, &[], &opts).unwrap()
}

fn sign_n(ks: &KeyStore, from: u64, iters: u64, tag: &str) -> Vec<Duration> {
    (from..from + iters)
        .map(|n| {
            let d = digest(tag, n);
            let t = Instant::now();
            let (leaf, _, reused) = ks.frame_sign(n, &d).unwrap();
            let e = t.elapsed();
            assert_eq!((leaf as u64, reused), (n, false));
            e
        })
        .collect()
}

fn args_u32(a: &[String]) -> Vec<u32> {
    a.iter().map(|s| s.parse().expect("number")).collect()
}

fn history(lms: LmsType, ots: OtsType, iters: u64, counts: &[u32]) {
    let tmp = tempfile::tempdir().unwrap();
    let (primary, w) = frame_key(tmp.path(), lms, ots, 1);
    println!("lms,ots,bound,state_bytes,open_ms,frame_sign_mean_ms,p50_ms,p99_ms,max_ms");
    for &c in counts {
        inject(&primary, &w, c);
        let size = std::fs::metadata(state_path(&primary)).unwrap().len();
        let t = Instant::now();
        let ks = open(&primary, false);
        let open_ms = ms(t.elapsed());
        let v = sign_n(&ks, c as u64, iters, "history");
        println!("{},{},{c},{size},{open_ms:.3},{}", lms.name(), ots.name(), stats(v));
    }
}

fn replicas(lms: LmsType, ots: OtsType, iters: u64, max_w: usize) {
    println!("lms,ots,witnesses,replicas,frame_sign_mean_ms,p50_ms,p99_ms,max_ms");
    for w in 0..=max_w {
        let tmp = tempfile::tempdir().unwrap();
        let (primary, _) = frame_key(tmp.path(), lms, ots, w);
        let ks = open(&primary, w == 0);
        let v = sign_n(&ks, 0, iters, "replicas");
        println!("{},{},{w},{},{}", lms.name(), ots.name(), w + 1, stats(v));
    }
}

/// The primary is put back one signature behind the witness (restored from a backup), then
/// opened and used: the open and first signature repair it from the witness.
fn rollback(lms: LmsType, ots: OtsType, iters: u64, counts: &[u32]) {
    let tmp = tempfile::tempdir().unwrap();
    let (primary, w) = frame_key(tmp.path(), lms, ots, 1);
    println!("lms,ots,bound,case,open_ms,first_sign_ms,warnings");
    for &c in counts {
        for case in ["in-step", "primary-behind"] {
            for _ in 0..iters {
                inject(&primary, &w, c);
                if case == "primary-behind" {
                    inject(&primary, &[], c - 1);
                }
                let t = Instant::now();
                let ks = open(&primary, false);
                let open_ms = ms(t.elapsed());
                let d = digest("rollback", c as u64);
                let t = Instant::now();
                let (leaf, _, _) = ks.frame_sign(c as u64, &d).unwrap();
                let sign_ms = ms(t.elapsed());
                assert_eq!(leaf, c);
                let warnings = ks.take_warnings().len();
                println!(
                    "{},{},{c},{case},{open_ms:.3},{sign_ms:.3},{warnings}",
                    lms.name(),
                    ots.name()
                );
            }
        }
    }
}

/// `requests` signing requests for nonces `0..requests`, in a random order, each on a fresh
/// store. A request is refused once a later nonce has signed (its window is below `next`).
fn order(lms: LmsType, k: u32, requests: u64, trials: u64) {
    println!("lms,k,requests,trial,signed,refused,leaves_used,burnt");
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15; // xorshift64 state, fixed for reproducibility
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for trial in 0..trials {
        let tmp = tempfile::tempdir().unwrap();
        let mut o = KeygenOptions::frame(lms, OtsType::W4, k, 0);
        o.witnesses = vec![tmp.path().join("witness")];
        let ks = KeyStore::create_dir(&tmp.path().join("primary"), &o).unwrap();
        let mut nonces: Vec<u64> = (0..requests).collect();
        for i in (1..nonces.len()).rev() {
            nonces.swap(i, (rnd() % (i as u64 + 1)) as usize);
        }
        let (mut signed, mut refused) = (0, 0);
        for n in nonces {
            let d = digest("order", n);
            let r = match ks.frame_sign(n, &d) {
                Err(Error::WindowsSkipped { windows, .. }) => {
                    ks.frame_sign_with_n0(n, None, windows, &d)
                }
                r => r,
            };
            match r {
                Ok(_) => signed += 1,
                Err(Error::NonceWindowExhausted { .. }) => refused += 1,
                Err(e) => panic!("{e:?}"),
            }
        }
        let st = ks.status().unwrap();
        println!(
            "{},{k},{requests},{trial},{signed},{refused},{},{}",
            lms.name(),
            st.next,
            st.burnt
        );
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let lms = || LmsType::parse(&a[1]).expect("H");
    let ots = || OtsType::parse(&a[2]).expect("W");
    let num = |i: usize| -> u64 { a[i].parse().expect("number") };
    match a.first().map(String::as_str) {
        Some("history") => history(lms(), ots(), num(3), &args_u32(&a[4..])),
        Some("replicas") => replicas(lms(), ots(), num(3), num(4) as usize),
        Some("rollback") => rollback(lms(), ots(), num(3), &args_u32(&a[4..])),
        Some("order") => order(lms(), num(2) as u32, num(3), num(4)),
        Some("inject") => {
            let others: Vec<PathBuf> = a[3..].iter().map(PathBuf::from).collect();
            inject(Path::new(&a[1]), &others, a[2].parse().expect("bound"));
        }
        _ => {
            eprintln!("usage: see the header of rust/examples/measure.rs");
            std::process::exit(2);
        }
    }
}
