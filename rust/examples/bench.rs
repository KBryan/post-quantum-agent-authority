//! Measures keygen, open, and durable reserve/bind/sign latency on the real file system.
//!
//! `cargo run --release --example bench -- H10 W4 [iterations] [dir]`
//! (`dir` defaults to a temporary directory; primary and witness live under it.)

use pqaa_signer::keystore::{KeyStore, KeygenOptions};
use pqaa_signer::lms::{hss_verify, LmsType, OtsType};
use std::time::{Duration, Instant};

fn stats(name: &str, mut v: Vec<Duration>) {
    v.sort();
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    let mean = v.iter().map(|d| ms(*d)).sum::<f64>() / v.len() as f64;
    println!(
        "{name:<28} n={:<4} mean={mean:8.3} ms  p50={:8.3} ms  p99={:8.3} ms",
        v.len(),
        ms(v[v.len() / 2]),
        ms(v[(v.len() * 99 / 100).min(v.len() - 1)])
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let lms = LmsType::parse(args.first().map_or("H10", |s| s)).expect("lms");
    let ots = OtsType::parse(args.get(1).map_or("W4", |s| s)).expect("ots");
    let iters: usize = args.get(2).map_or(100, |s| s.parse().expect("iterations"));
    let tmp = tempfile::tempdir_in(args.get(3).map_or("/tmp", |s| s)).unwrap();
    let mut o = KeygenOptions::new(lms, ots);
    o.witnesses = vec![tmp.path().join("witness")];

    println!(
        "{} / {}  threads={}",
        lms.name(),
        ots.name(),
        std::thread::available_parallelism().unwrap()
    );
    let t = Instant::now();
    let ks = KeyStore::create_dir(&tmp.path().join("primary"), &o).unwrap();
    println!("keygen (tree + durable files) {:.2} s", t.elapsed().as_secs_f64());
    drop(ks);
    let t = Instant::now();
    let ks = KeyStore::open_dir(&tmp.path().join("primary"), &[]).unwrap();
    println!("open (load + check tree cache) {:.3} s", t.elapsed().as_secs_f64());

    let (mut res, mut bind, mut sign, mut total, mut verify) =
        (vec![], vec![], vec![], vec![], vec![]);
    for i in 0..iters.min(ks.capacity() as usize - 1) {
        let digest = [i as u8; 32];
        let t0 = Instant::now();
        let n = ks.reserve().unwrap();
        let t1 = Instant::now();
        ks.bind(n, &digest).unwrap();
        let t2 = Instant::now();
        let sig = ks.sign(n, &digest).unwrap();
        let t3 = Instant::now();
        hss_verify(ks.public_key(), &digest, &sig).unwrap();
        let t4 = Instant::now();
        res.push(t1 - t0);
        bind.push(t2 - t1);
        sign.push(t3 - t2);
        total.push(t3 - t0);
        verify.push(t4 - t3);
    }
    stats("reserve (2 replicas, fsync)", res);
    stats("bind (2 replicas, fsync)", bind);
    stats("sign (reload + LMS sign)", sign);
    stats("reserve+bind+sign", total);
    stats("verify", verify);
}
