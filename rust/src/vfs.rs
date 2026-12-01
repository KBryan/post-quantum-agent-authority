//! The file operations the key store needs, behind a trait so that tests can inject crashes.
//!
//! [`durable_write`] is the only way the key store persists data (spec §7.2):
//! write a temporary file → fsync it → rename over the target → fsync the directory.
//!
//! [`SimFs`] is an in-memory model of a POSIX file system with a volatile cache. It counts
//! mutating operations, can "crash" at any chosen operation, and then discards some or all
//! data that was not yet made durable, according to a [`CrashPolicy`].

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// A held lock; dropping it releases the lock.
pub type LockGuard = Box<dyn Any + Send>;

pub trait Vfs: Send + Sync {
    /// Whole-file read; `Ok(None)` if the file does not exist.
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>>;
    /// Create or truncate `path` and write `data` (not yet durable). `mode` is the Unix
    /// permission set the file must end up with.
    fn write_file(&self, path: &Path, data: &[u8], mode: u32) -> io::Result<()>;
    /// `fsync` the file's data and metadata.
    fn sync_file(&self, path: &Path) -> io::Result<()>;
    /// Atomic rename within one directory.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// `fsync` a directory, making renames inside it durable.
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
    fn create_dir_all(&self, dir: &Path) -> io::Result<()>;
    /// Canonical absolute form of an existing directory.
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;
    /// Blocking exclusive inter-process lock on `path` (created if missing).
    fn lock(&self, path: &Path) -> io::Result<LockGuard>;
}

/// Spec §7.2 durable write: temp file, fsync, rename, fsync parent directory.
pub fn durable_write(fs: &dyn Vfs, path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let dir = path.parent().ok_or_else(|| io::Error::other("path has no parent directory"))?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    fs.write_file(&tmp, data, mode)?;
    fs.sync_file(&tmp)?;
    fs.rename(&tmp, path)?;
    fs.sync_dir(dir)
}

/// The real file system. Locks use `std::fs::File::lock` (`flock(2)` on Linux), which also
/// excludes other threads of the same process because each call opens a new descriptor.
#[derive(Clone, Copy, Debug, Default)]
pub struct RealFs;

impl Vfs for RealFs {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        match fs::read(path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn write_file(&self, path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        let mut f =
            OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(path)?;
        // `mode` only applies on creation and is masked by the umask; enforce it.
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(data)
    }
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        File::open(path)?.sync_all()
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        File::open(dir)?.sync_all()
    }
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)
    }
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        fs::canonicalize(path)
    }
    fn lock(&self, path: &Path) -> io::Result<LockGuard> {
        let f =
            OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        f.lock()?;
        Ok(Box::new(f))
    }
}

/// What survives a simulated crash.
#[derive(Clone, Copy, Debug)]
pub enum CrashPolicy {
    /// Only fsynced file data and fsynced directory entries survive.
    LoseUnsynced,
    /// Everything written survives (as if the OS flushed its cache before power loss).
    KeepAll,
    /// Each directory's un-synced entries, and each file's un-synced data, independently
    /// survive or not, chosen by a deterministic PRNG with this seed.
    Mixed(u64),
}

#[derive(Clone, Debug)]
struct Inode {
    data: Vec<u8>,
    synced: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
struct SimState {
    inodes: Vec<Inode>,
    /// Current namespace: path → inode.
    entries: BTreeMap<PathBuf, usize>,
    /// Namespace as of the last `sync_dir` of each parent directory.
    durable: BTreeMap<PathBuf, usize>,
    dirs: BTreeSet<PathBuf>,
    ops: u64,
    fail_at: Option<u64>,
    crashed: bool,
}

/// In-memory crash-simulating file system (testing aid).
#[derive(Debug, Default)]
pub struct SimFs {
    st: Mutex<SimState>,
}

impl Clone for SimFs {
    fn clone(&self) -> Self {
        Self { st: Mutex::new(self.st.lock().unwrap().clone()) }
    }
}

fn crashed_err() -> io::Error {
    io::Error::other("simulated crash")
}

impl SimFs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of mutating operations performed so far (the fault-point counter).
    pub fn ops(&self) -> u64 {
        self.st.lock().unwrap().ops
    }

    /// Crash when the mutating operation with counter value `op` (1-based, absolute) is
    /// attempted: that operation does not happen and every later operation fails until
    /// [`SimFs::crash`] is called.
    pub fn fail_at(&self, op: Option<u64>) {
        self.st.lock().unwrap().fail_at = op;
    }

    pub fn has_crashed(&self) -> bool {
        self.st.lock().unwrap().crashed
    }

    /// Simulates power loss + reboot: un-synced state is discarded according to `policy`.
    pub fn crash(&self, policy: CrashPolicy) {
        let mut st = self.st.lock().unwrap();
        let mut rng = match policy {
            CrashPolicy::Mixed(s) => s | 1,
            _ => 1,
        };
        let mut coin = |p: CrashPolicy| -> bool {
            match p {
                CrashPolicy::LoseUnsynced => false,
                CrashPolicy::KeepAll => true,
                CrashPolicy::Mixed(_) => {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    rng & 1 == 1
                }
            }
        };
        let dirs: Vec<PathBuf> = st.dirs.iter().cloned().collect();
        for d in dirs {
            if !coin(policy) {
                let in_dir = |p: &PathBuf| p.parent() == Some(d.as_path());
                let durable: Vec<(PathBuf, usize)> = st
                    .durable
                    .iter()
                    .filter(|(p, _)| in_dir(p))
                    .map(|(p, i)| (p.clone(), *i))
                    .collect();
                st.entries.retain(|p, _| !in_dir(p));
                st.entries.extend(durable);
            }
        }
        for k in 0..st.inodes.len() {
            if !coin(policy) {
                st.inodes[k].data = st.inodes[k].synced.clone();
            }
        }
        // What is visible now is what a subsequent crash would start from.
        for k in 0..st.inodes.len() {
            st.inodes[k].synced = st.inodes[k].data.clone();
        }
        st.durable = st.entries.clone();
        st.crashed = false;
        st.fail_at = None;
    }

    /// Overwrites a file durably and directly, bypassing fault injection (for tests that
    /// model an operator restoring a backup).
    pub fn restore(&self, path: &Path, data: Option<Vec<u8>>) {
        let mut st = self.st.lock().unwrap();
        match data {
            None => {
                st.entries.remove(path);
                st.durable.remove(path);
            }
            Some(d) => {
                st.inodes.push(Inode { data: d.clone(), synced: d });
                let ino = st.inodes.len() - 1;
                st.entries.insert(path.to_path_buf(), ino);
                st.durable.insert(path.to_path_buf(), ino);
            }
        }
    }

    fn mutate<R>(&self, f: impl FnOnce(&mut SimState) -> io::Result<R>) -> io::Result<R> {
        let mut st = self.st.lock().unwrap();
        if st.crashed {
            return Err(crashed_err());
        }
        st.ops += 1;
        if st.fail_at == Some(st.ops) {
            st.crashed = true;
            return Err(crashed_err());
        }
        f(&mut st)
    }

    fn check_dir(st: &SimState, path: &Path) -> io::Result<()> {
        match path.parent() {
            Some(d) if st.dirs.contains(d) => Ok(()),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "parent directory missing")),
        }
    }
}

impl Vfs for SimFs {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        let st = self.st.lock().unwrap();
        if st.crashed {
            return Err(crashed_err());
        }
        Ok(st.entries.get(path).map(|&i| st.inodes[i].data.clone()))
    }
    fn write_file(&self, path: &Path, data: &[u8], _mode: u32) -> io::Result<()> {
        self.mutate(|st| {
            Self::check_dir(st, path)?;
            st.inodes.push(Inode { data: data.to_vec(), synced: Vec::new() });
            let ino = st.inodes.len() - 1;
            st.entries.insert(path.to_path_buf(), ino);
            Ok(())
        })
    }
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        self.mutate(|st| {
            let &i =
                st.entries.get(path).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            st.inodes[i].synced = st.inodes[i].data.clone();
            Ok(())
        })
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.mutate(|st| {
            Self::check_dir(st, to)?;
            let i =
                st.entries.remove(from).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            st.entries.insert(to.to_path_buf(), i);
            Ok(())
        })
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.mutate(|st| {
            let d = dir.to_path_buf();
            let in_dir = |p: &PathBuf| p.parent() == Some(d.as_path());
            let now: Vec<(PathBuf, usize)> = st
                .entries
                .iter()
                .filter(|(p, _)| in_dir(p))
                .map(|(p, i)| (p.clone(), *i))
                .collect();
            st.durable.retain(|p, _| !in_dir(p));
            st.durable.extend(now);
            Ok(())
        })
    }
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        // Directory creation is modelled as immediately durable.
        let mut st = self.st.lock().unwrap();
        if st.crashed {
            return Err(crashed_err());
        }
        let mut p = Some(dir);
        while let Some(d) = p {
            if d.as_os_str().is_empty() {
                break;
            }
            st.dirs.insert(d.to_path_buf());
            p = d.parent();
        }
        Ok(())
    }
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        let st = self.st.lock().unwrap();
        if st.dirs.contains(path) {
            Ok(path.to_path_buf())
        } else {
            Err(io::Error::new(io::ErrorKind::NotFound, format!("{} not found", path.display())))
        }
    }
    fn lock(&self, _path: &Path) -> io::Result<LockGuard> {
        Ok(Box::new(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_durable_write_survives_and_partial_write_does_not() {
        let fs = SimFs::new();
        let d = Path::new("/r");
        fs.create_dir_all(d).unwrap();
        let p = d.join("f");
        durable_write(&fs, &p, b"one", 0o600).unwrap();
        fs.crash(CrashPolicy::LoseUnsynced);
        assert_eq!(fs.read(&p).unwrap().unwrap(), b"one");

        // Crash before the directory fsync: old content under LoseUnsynced.
        let base = fs.ops();
        fs.fail_at(Some(base + 4));
        assert!(durable_write(&fs, &p, b"two", 0o600).is_err());
        fs.crash(CrashPolicy::LoseUnsynced);
        assert_eq!(fs.read(&p).unwrap().unwrap(), b"one");

        // Same, but the rename reached the disk.
        let base = fs.ops();
        fs.fail_at(Some(base + 4));
        assert!(durable_write(&fs, &p, b"two", 0o600).is_err());
        fs.crash(CrashPolicy::KeepAll);
        assert_eq!(fs.read(&p).unwrap().unwrap(), b"two");

        // Plain write without fsync is lost.
        fs.write_file(&p, b"three", 0o600).unwrap();
        fs.crash(CrashPolicy::LoseUnsynced);
        assert_eq!(fs.read(&p).unwrap().unwrap(), b"two");
    }
}
