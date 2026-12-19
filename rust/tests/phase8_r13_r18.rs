//! Review findings R13 and R18 (Phase 8 stage 2, second independent review;
//! `docs/phase8-r13-r18-design.md`): a retire must mark the replica's own directory. Each test
//! was first committed asserting the fork (two stores of one key each hand out the same leaf).
//!
//! As in `phase8_r2_mount_point.rs`, an "unmounted disk" is a directory moved away with a
//! directory left at its path, and mounting it again moves the original back and discards what
//! was at the path (a mount hides it).
//!
//! * R13: R2's evidence rule accepts any state file of this key, so a stale copy of the replica's
//!   directory beneath its mount point passed it. Fixed (option I): the state files record each
//!   replica directory's inode when the store first writes it, and a plain retire needs that one.
//! * R18: the retire checked the directory, then wrote the tombstone by path, so an unmount in
//!   between put it in the mount point. Fixed (option H): one handle to the directory is checked,
//!   read and marked.

use pqaa_signer::eip712::keccak256;
use pqaa_signer::keystore::{Error, KeyStore, KeygenOptions, OpenOptions};
use pqaa_signer::lms::{LmsType, OtsType};
use pqaa_signer::vfs::{Dir, LockGuard, RealFs, Vfs};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

fn dg(i: u32) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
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

/// Store A (`p`, witness `w`) and its copy B (`p2`, `w2`), with a stale copy of each of A's
/// directories to leave beneath their mount points.
struct Copied {
    _tt: tempfile::TempDir,
    away: PathBuf,
    p: PathBuf,
    w: PathBuf,
    p2: PathBuf,
    w2: PathBuf,
    stale: [PathBuf; 2],
}
fn copied() -> Copied {
    let tt = tempfile::tempdir().unwrap();
    let t = std::fs::canonicalize(tt.path()).unwrap();
    let d = |n: &str| t.join(n);
    std::fs::create_dir(d("away")).unwrap();
    let (p, w) = (d("p"), d("w"));
    let ks = KeyStore::create_dir(&p, &rec(&w)).unwrap();
    copy_dir(&p, &d("stale-p"));
    copy_dir(&w, &d("stale-w"));
    assert_eq!(ks.recovery_sign(0, &dg(1)).unwrap().0, 0);
    drop(ks);
    copy_dir(&p, &d("p2"));
    copy_dir(&w, &d("w2"));
    let stale = [d("stale-p"), d("stale-w")];
    Copied { away: d("away"), p, w, p2: d("p2"), w2: d("w2"), stale, _tt: tt }
}
fn wrong_directory(r: Result<KeyStore, Error>, d: &Path, has_record: bool) {
    match r.err() {
        Some(Error::RetireWrongDirectory { replica, recorded, found }) => {
            assert_eq!((replica.as_path(), recorded.len()), (d, has_record as usize));
            assert!(!recorded.contains(&found));
        }
        e => panic!("{e:?}"),
    }
}
fn state_bytes(d: &Path) -> Vec<u8> {
    let f = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path());
    let mut f = f.filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("state-"));
    std::fs::read(f.next().unwrap()).unwrap()
}

/// R13: the reviewers' steps. The retire through a stale copy is refused and writes nothing; with
/// the disks mounted the same retires mark the originals, and the original store is refused.
#[test]
fn r13_a_stale_copy_beneath_a_mount_point_is_not_the_replica() {
    let Copied { _tt, away, p, w, p2, w2, stale: [sp, sw] } = copied();
    unmount(&p, &away, &sp);
    unmount(&w, &away, &sw);
    let before: Vec<_> = [&p, &w, &p2, &w2].iter().map(|d| state_bytes(d)).collect();
    let open = || KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p]));
    wrong_directory(open(), &p, true);
    let after: Vec<_> = [&p, &w, &p2, &w2].iter().map(|d| state_bytes(d)).collect();
    assert_eq!(before, after, "nothing was written");
    mount(&p, &away);
    mount(&w, &away);
    drop(open().expect("retire p"));
    rename_witness(&p2, &w, &w2);
    drop(KeyStore::open_dir_with(&p2, &[], &retire(&[&w])).expect("retire w"));
    assert!(tomb(&p) && tomb(&w), "the originals are marked");
    let r = KeyStore::open_dir(&p, &[]);
    assert!(matches!(r, Err(Error::ReplicaRetired { .. })), "{:?}", r.err());
    let b = KeyStore::open_dir(&p2, &[]).unwrap();
    assert_eq!(b.recovery_sign(0, &dg(200)).unwrap().0, 1);
}

/// R13: the record is made once. A repair made while the disk is unmounted writes the key's state
/// into the mount point, which then passes R2's rule; it does not become the replica.
#[test]
fn r13_a_repair_does_not_change_the_recorded_directory() {
    let Copied { _tt, away, p, w, w2, .. } = copied();
    drop(KeyStore::open_dir(&p, std::slice::from_ref(&w2)).unwrap()); // w2 recorded
    std::fs::rename(&w, away.join("w")).unwrap();
    std::fs::create_dir(&w).unwrap();
    let repair = OpenOptions { repair_missing_replicas: vec![w.clone()], ..Default::default() };
    drop(KeyStore::open_dir_with(&p, std::slice::from_ref(&w2), &repair).expect("repair w"));
    rename_witness(&p, &w, &w2);
    let retire_w = || KeyStore::open_dir_with(&p, &[], &retire(&[&w]));
    wrong_directory(retire_w(), &w, true);
    // If w's disk is destroyed, emptying the directory and saying so is the way out.
    std::fs::remove_dir_all(&w).unwrap();
    std::fs::create_dir(&w).unwrap();
    let destroyed =
        OpenOptions { retire_destroyed_replicas: vec![w.clone()], ..Default::default() };
    drop(KeyStore::open_dir_with(&p, &[], &destroyed).expect("retire w as destroyed"));
    // w named again as a witness is a new replica, with its own record.
    std::fs::remove_dir_all(&w).unwrap();
    std::fs::create_dir(&w).unwrap();
    drop(KeyStore::open_dir_with(&p, std::slice::from_ref(&w), &repair).expect("w again"));
    drop(retire_w().expect("retire the new w"));
    assert!(tomb(&w));
}

/// Rewrites the state file in `d` (written by a store with these replicas, in sorted order): `f`
/// gets the body and the offset of the identity records. The checksum is redone.
fn edit_state(d: &Path, replicas: &[&Path], f: impl FnOnce(&mut Vec<u8>, usize)) {
    use sha2::{Digest, Sha256};
    let p = std::fs::read_dir(d).unwrap().map(|e| e.unwrap().path());
    let mut p = p.filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("state-"));
    let p = p.next().unwrap();
    let mut b = std::fs::read(&p).unwrap();
    assert_eq!(&b[..8], b"PQAAST06");
    b.truncate(b.len() - 32);
    let ids = 4 + replicas.iter().map(|r| 4 + r.to_str().unwrap().len() + 12).sum::<usize>();
    let at = b.len() - ids;
    f(&mut b, at);
    let sum: [u8; 32] = Sha256::digest(&b).into();
    b.extend_from_slice(&sum);
    std::fs::write(p, b).unwrap();
}
/// The v5 form of a state file: without the identity records.
fn to_v5(d: &Path, replicas: &[&Path]) {
    edit_state(d, replicas, |b, at| {
        b.truncate(at);
        b[..8].copy_from_slice(b"PQAAST05");
    });
}

/// R13: files that record two directories for one path refuse its plain retire, though one of them
/// is the directory there.
#[test]
fn r13_a_disagreement_about_the_directory_refuses_the_retire() {
    let Copied { _tt, p, w, p2, w2, .. } = copied();
    edit_state(&w2, &[&p, &w], |b, at| b[at + 4 + 4 + p.to_str().unwrap().len() + 4] ^= 1);
    let r = KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p]));
    match r.err() {
        Some(Error::RetireWrongDirectory { recorded, found, .. }) => {
            assert!(recorded.len() == 2 && recorded.contains(&found), "{recorded:?} {found}")
        }
        e => panic!("{e:?}"),
    }
    assert!(!tomb(&p));
}

/// R13: a key written by an earlier version has no records. A retire is refused until an open
/// with that replica configured has made one.
#[test]
fn r13_a_key_of_an_earlier_version_is_recorded_at_its_next_open() {
    let Copied { _tt, p, w, p2, w2, .. } = copied();
    for d in [&p, &w, &p2, &w2] {
        to_v5(d, &[&p, &w]);
    }
    let retire_p = || KeyStore::open_dir_with(&p2, std::slice::from_ref(&w2), &retire(&[&p]));
    wrong_directory(retire_p(), &p, false);
    assert!(!tomb(&p));
    drop(KeyStore::open_dir(&p, &[]).expect("an ordinary open of the original"));
    assert_eq!(&state_bytes(&w)[..8], b"PQAAST06");
    drop(retire_p().expect("w carries the record"));
    assert!(tomb(&p));
}

/// The real file system, except that just before the first write of a tombstone into each of
/// `targets`, that directory is unmounted (moved to `away`) and an empty directory is left at
/// its path, as a forced or lazy unmount between the retire's check and its writes would.
struct UnmountBeforeTombstone {
    targets: Vec<PathBuf>,
    away: PathBuf,
    done: Mutex<Vec<PathBuf>>,
    /// Unmount as soon as the directory has been checked, not just before the write.
    at_check: bool,
}
impl UnmountBeforeTombstone {
    fn before_write(&self, d: &Path, data: &[u8]) -> io::Result<()> {
        if data.starts_with(b"PQAARTRD") {
            self.unmount(d)?;
        }
        Ok(())
    }
    fn unmount(&self, d: &Path) -> io::Result<()> {
        let mut done = self.done.lock().unwrap();
        if self.targets.iter().any(|t| t == d) && !done.iter().any(|x| x == d) {
            done.push(d.to_path_buf());
            std::fs::rename(d, self.away.join(d.file_name().unwrap()))?;
            std::fs::create_dir(d)?;
        }
        Ok(())
    }
}
impl Vfs for UnmountBeforeTombstone {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        RealFs.read(path)
    }
    fn write_file(&self, path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        self.before_write(path.parent().unwrap(), data)?;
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
    fn open_dir(&self, dir: &Path) -> io::Result<Box<dyn Dir + '_>> {
        Ok(Box::new(Handle { fs: self, path: dir.to_path_buf(), dir: RealFs.open_dir(dir)? }))
    }
}
struct Handle<'a> {
    fs: &'a UnmountBeforeTombstone,
    path: PathBuf,
    dir: Box<dyn Dir + 'a>,
}
impl Dir for Handle<'_> {
    fn identity(&self) -> io::Result<u64> {
        let id = self.dir.identity();
        if self.fs.at_check {
            self.fs.unmount(&self.path)?;
        }
        id
    }
    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        self.dir.read(name)
    }
    fn write_file(&self, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
        self.fs.before_write(&self.path, data)?;
        self.dir.write_file(name, data, mode)
    }
    fn sync_file(&self, name: &str) -> io::Result<()> {
        self.dir.sync_file(name)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.dir.rename(from, to)
    }
    fn sync(&self) -> io::Result<()> {
        self.dir.sync()
    }
}
fn unmount_before_tombstone(targets: &[&PathBuf], away: &Path, at_check: bool) -> Arc<dyn Vfs> {
    Arc::new(UnmountBeforeTombstone {
        targets: targets.iter().map(|t| t.to_path_buf()).collect(),
        away: away.to_path_buf(),
        done: Mutex::new(Vec::new()),
        at_check,
    })
}

/// R18: p and w are each unmounted between the check and their tombstones, at either end of that
/// window. The tombstones go into the originals all the same, so the original store is refused
/// when they are mounted again.
#[test]
fn r18_the_tombstone_goes_into_the_checked_directory() {
    for at_check in [false, true] {
        let Copied { _tt, away, p, w, p2, w2, .. } = copied();
        // The original names w2 as a witness for one open, so w2 is recorded and can vouch for B.
        drop(KeyStore::open_dir(&p, std::slice::from_ref(&w2)).unwrap());
        rename_witness(&p2, &w, &w2);
        let fs = unmount_before_tombstone(&[&p, &w], &away, at_check);
        drop(KeyStore::open_with(fs, &p2, &[], &retire(&[&p, &w])).expect("B retires p and w"));
        for d in [&p, &w] {
            assert_eq!(std::fs::read_dir(d).unwrap().count(), 0, "nothing in the mount point");
            mount(d, &away);
            assert!(tomb(d), "the original is marked");
        }
        let r = KeyStore::open_dir(&p, &[]);
        assert!(matches!(r, Err(Error::ReplicaRetired { .. })), "{:?}", r.err());
        let b = KeyStore::open_dir(&p2, &[]).unwrap();
        assert_eq!(b.recovery_sign(0, &dg(200)).unwrap().0, 1);
    }
}
