//! Review findings R13 and R18 (Phase 8 stage 2, second independent review;
//! `docs/phase8-r13-r18-design.md`). Both reproductions assert today's unsafe behaviour: two
//! stores of one key each hand out the same leaf. The fix flips them.
//!
//! As in `phase8_r2_mount_point.rs`, an "unmounted disk" is a directory moved away with a
//! directory left at its path, and mounting it again moves the original back and discards what
//! was at the path (a mount hides it).
//!
//! * R13: R2's evidence rule accepts any state file of this key. A stale copy of the replica's
//!   directory beneath its mount point (a copy left by moving the replica to the disk, or a
//!   repair made while the disk was unmounted) passes it: the copy of the store retires `p` and
//!   `w` through the stale copies, and the originals, mounted again, are unmarked.
//! * R18: the retire checks the directory, then writes the tombstone by path. A forced or lazy
//!   unmount in between (here a file-system wrapper that unmounts the disk just before the
//!   tombstone is written) puts the tombstone into the mount point. Every check passed against
//!   the original.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{self, LmsType, OtsType};
use pqaa_signer::vfs::{LockGuard, RealFs, Vfs};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}
fn leaf(ks: &KeyStore, d: &[u8; 32], s: &[u8]) -> u32 {
    lms::hss_verify(ks.public_key(), d, s).unwrap().levels[0].0
}
fn rec(w: &Path) -> KeygenOptions {
    let mut o = KeygenOptions::recovery(LmsType::H5, OtsType::W2);
    o.witnesses = vec![w.to_path_buf()];
    o
}
fn copy_dir(a: &Path, b: &Path) {
    std::fs::create_dir_all(b).unwrap();
    for e in std::fs::read_dir(a).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), b.join(e.file_name())).unwrap();
        }
    }
}
fn retire(v: &[&PathBuf]) -> OpenOptions {
    OpenOptions {
        retire_replicas: v.iter().map(|p| p.to_path_buf()).collect(),
        ..Default::default()
    }
}
/// Unmounts `d`: the disk moves to `away`, and what was beneath the mount shows at `d`.
fn unmount(d: &Path, away: &Path, beneath: &Path) {
    std::fs::rename(d, away.join(d.file_name().unwrap())).unwrap();
    std::fs::rename(beneath, d).unwrap();
}
/// Mounts `d` again: what was at the path is hidden (discarded here), the disk comes back.
fn mount(d: &Path, away: &Path) {
    std::fs::remove_dir_all(d).unwrap();
    std::fs::rename(away.join(d.file_name().unwrap()), d).unwrap();
}
/// Points the copy's `key.json` at witness `to` instead of `from` (as the copy's operator).
fn rename_witness(p2: &Path, from: &Path, to: &Path) {
    let kj = p2.join("key.json");
    let (f, t) = (std::fs::canonicalize(from).unwrap(), std::fs::canonicalize(to).unwrap());
    let s = std::fs::read_to_string(&kj).unwrap();
    std::fs::write(&kj, s.replace(f.to_str().unwrap(), t.to_str().unwrap())).unwrap();
}
fn tomb(d: &Path) -> bool {
    std::fs::read_dir(d).unwrap().any(|e| {
        let e = e.unwrap();
        e.file_name().to_string_lossy().starts_with("state-")
            && std::fs::read(e.path()).unwrap().starts_with(b"PQAARTRD")
    })
}

/// R13 (asserts the fork; flipped by the fix).
#[test]
fn r13_a_stale_copy_beneath_a_mount_point_forks_the_store() {
    let tt = tempfile::tempdir().unwrap();
    let t = std::fs::canonicalize(tt.path()).unwrap();
    let away = t.join("away");
    std::fs::create_dir(&away).unwrap();
    let (p, w) = (t.join("p"), t.join("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    // The disks' first contents, left beneath their mount points as stale copies.
    let (sp, sw) = (t.join("stale-p"), t.join("stale-w"));
    copy_dir(&p, &sp);
    copy_dir(&w, &sw);
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(ks);
    // The key and its witness are copied (store B: p2, w2).
    let (p2, w2) = (t.join("p2"), t.join("w2"));
    copy_dir(&p, &p2);
    copy_dir(&w, &w2);
    // Both disks are unmounted; each path shows its stale copy. B retires p (w2 added, and w,
    // its stale copy, still its witness) ...
    unmount(&p, &away, &sp);
    unmount(&w, &away, &sw);
    drop(
        KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p])).expect("retire p"),
    );
    assert!(tomb(&p), "the stale copy is marked");
    // ... then w, with w2 as its only witness.
    rename_witness(&p2, &w, &w2);
    drop(KeyStore::open_dir_with(&p2, &[], &retire(&[&w])).expect("retire w"));
    assert!(tomb(&w), "the stale copy is marked");
    // Mounted again, the originals are unmarked, and both stores sign.
    mount(&p, &away);
    mount(&w, &away);
    assert!(!tomb(&p) && !tomb(&w), "the originals carry no tombstone");
    let b = KeyStore::open_dir(&p2, &[]).unwrap();
    let (_, sb, _) = b.recovery_sign(0, &dg(200)).unwrap();
    let a = KeyStore::open_dir(&p, &[]).expect("the original opens");
    let (_, sa, _) = a.recovery_sign(0, &dg(100)).unwrap();
    let (lb, la) = (leaf(&b, &dg(200), &sb), leaf(&a, &dg(100), &sa));
    assert_eq!((la, lb), (1, 1), "R13: one leaf, two digests");
}

/// The real file system, except that just before the first write of a tombstone into each of
/// `targets`, that directory is unmounted (moved to `away`) and an empty directory is left at
/// its path, as a forced or lazy unmount between the retire's check and its writes would.
struct UnmountBeforeTombstone {
    targets: Vec<PathBuf>,
    away: PathBuf,
    done: Mutex<Vec<PathBuf>>,
}
impl Vfs for UnmountBeforeTombstone {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        RealFs.read(path)
    }
    fn write_file(&self, path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        let mut done = self.done.lock().unwrap();
        if let Some(d) = path.parent().filter(|d| self.targets.iter().any(|t| t == d)) {
            if data.starts_with(b"PQAARTRD") && !done.iter().any(|x| x == d) {
                done.push(d.to_path_buf());
                std::fs::rename(d, self.away.join(d.file_name().unwrap()))?;
                std::fs::create_dir(d)?;
            }
        }
        RealFs.write_file(path, data, mode)
    }
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        RealFs.sync_file(path)
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        RealFs.rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        RealFs.sync_dir(dir)
    }
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        RealFs.create_dir_all(dir)
    }
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        RealFs.canonicalize(path)
    }
    fn lock(&self, path: &Path) -> io::Result<LockGuard> {
        RealFs.lock(path)
    }
}
fn unmount_before_tombstone(targets: &[&PathBuf], away: &Path) -> Arc<dyn Vfs> {
    Arc::new(UnmountBeforeTombstone {
        targets: targets.iter().map(|t| t.to_path_buf()).collect(),
        away: away.to_path_buf(),
        done: Mutex::new(Vec::new()),
    })
}

/// R18 (asserts the fork; flipped by the fix). No stale copies: every retired directory is
/// the original when it is checked. The steps are `tla/SFIRaceTrace.tla`'s.
#[test]
fn r18_the_tombstone_follows_the_path_not_the_checked_directory() {
    let tt = tempfile::tempdir().unwrap();
    let t = std::fs::canonicalize(tt.path()).unwrap();
    let away = t.join("away");
    std::fs::create_dir(&away).unwrap();
    let (p, w) = (t.join("p"), t.join("w"));
    drop(KeyStore::create_dir(&p, &rec(&w)).unwrap());
    // The key and its witness are copied (store B: p2, w2).
    let (p2, w2) = (t.join("p2"), t.join("w2"));
    copy_dir(&p, &p2);
    copy_dir(&w, &w2);
    // A names w2 as a witness for one open and signs: w2 is recorded.
    let a = KeyStore::open_dir(&p, std::slice::from_ref(&w2)).unwrap();
    assert_eq!(a.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(a);
    // A retires w2; w2 is unmounted just before its tombstone, which goes into the mount point.
    let fs = unmount_before_tombstone(&[&w2], &away);
    drop(KeyStore::open_with(fs, &p, &[], &retire(&[&w2])).expect("A retires w2"));
    mount(&w2, &away);
    assert!(!tomb(&w2), "w2 carries no tombstone");
    // B, with w2 (recorded) as its witness, retires p and w the same way.
    rename_witness(&p2, &w, &w2);
    let fs = unmount_before_tombstone(&[&p, &w], &away);
    drop(KeyStore::open_with(fs, &p2, &[], &retire(&[&p, &w])).expect("B retires p and w"));
    mount(&p, &away);
    mount(&w, &away);
    assert!(!tomb(&p) && !tomb(&w), "the originals carry no tombstone");
    // Both stores sign.
    let b = KeyStore::open_dir(&p2, &[]).unwrap();
    let (_, sb, _) = b.recovery_sign(0, &dg(200)).unwrap();
    let a = KeyStore::open_dir(&p, &[]).expect("the original opens");
    let (_, sa, _) = a.recovery_sign(0, &dg(100)).unwrap();
    let (lb, la) = (leaf(&b, &dg(200), &sb), leaf(&a, &dg(100), &sa));
    assert_eq!(la, lb, "R18: one leaf, two digests");
}
