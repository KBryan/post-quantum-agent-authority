//! The file operations the key store needs, behind a trait so that tests can inject crashes.
//!
//! [`durable_write`] is the only way the key store persists data (spec §7.2):
//! write a temporary file → fsync it → rename over the target → fsync the directory.
//! [`create_dir_durable`] creates a directory and fsyncs the parent of every directory it
//! created, so the new directory entries survive power loss too.
//!
//! [`SimFs`] is an in-memory model of a POSIX file system with a volatile cache. It counts
//! mutating operations, can "crash" at any chosen operation, and then discards some or all
//! data that was not yet made durable, according to a [`CrashPolicy`].

use rustix::fs::{Mode, OFlags};
use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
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
    /// A handle to the directory now at `dir`. It stays on that directory whatever the path
    /// shows later (an unmount, a rename).
    fn open_dir(&self, dir: &Path) -> io::Result<Box<dyn Dir + '_>>;
}

/// An open directory ([`Vfs::open_dir`]); `name` is a file name in it.
pub trait Dir {
    /// What tells this directory from any other on its file system: its inode number.
    fn identity(&self) -> io::Result<u64>;
    /// As [`Vfs::read`].
    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>>;
    /// As [`Vfs::write_file`].
    fn write_file(&self, name: &str, data: &[u8], mode: u32) -> io::Result<()>;
    /// As [`Vfs::sync_file`].
    fn sync_file(&self, name: &str) -> io::Result<()>;
    /// As [`Vfs::rename`].
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;
    /// As [`Vfs::sync_dir`].
    fn sync(&self) -> io::Result<()>;
}

/// [`durable_write`] through a directory handle.
pub fn durable_write_at(dir: &dyn Dir, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
    let tmp = format!("{name}.tmp");
    dir.write_file(&tmp, data, mode)?;
    dir.sync_file(&tmp)?;
    dir.rename(&tmp, name)?;
    dir.sync()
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

/// Creates `dir` and any missing ancestors, then fsyncs the parent of each directory it
/// created (outermost first), so the new entries are durable before anything is written
/// inside them. Without this, power loss can drop a new directory, and every file in it,
/// even though each file was written durably.
pub fn create_dir_durable(fs: &dyn Vfs, dir: &Path) -> io::Result<()> {
    let mut created = Vec::new();
    for a in dir.ancestors() {
        if a.as_os_str().is_empty() {
            break;
        }
        match fs.canonicalize(a) {
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::NotFound => created.push(a),
            Err(e) => return Err(e),
        }
    }
    fs.create_dir_all(dir)?;
    for a in created.iter().rev() {
        let parent = match a.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        fs.sync_dir(parent)?;
    }
    Ok(())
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
    fn open_dir(&self, dir: &Path) -> io::Result<Box<dyn Dir + '_>> {
        let f = File::open(dir)?;
        if !f.metadata()?.is_dir() {
            return Err(io::ErrorKind::NotADirectory.into());
        }
        Ok(Box::new(RealDir(f)))
    }
}

/// A directory's descriptor; every operation is relative to it (`openat`, `renameat`).
struct RealDir(File);

impl RealDir {
    fn open(&self, name: &str, flags: OFlags, mode: u32) -> io::Result<File> {
        let mode = Mode::from_raw_mode(mode as _);
        Ok(rustix::fs::openat(&self.0, name, flags | OFlags::CLOEXEC, mode)?.into())
    }
}

impl Dir for RealDir {
    fn identity(&self) -> io::Result<u64> {
        Ok(self.0.metadata()?.ino())
    }
    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        let mut f = match self.open(name, OFlags::RDONLY, 0) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut b = Vec::new();
        f.read_to_end(&mut b)?;
        Ok(Some(b))
    }
    fn write_file(&self, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
        let mut f = self.open(name, OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC, mode)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(data)
    }
    fn sync_file(&self, name: &str) -> io::Result<()> {
        self.open(name, OFlags::RDONLY, 0)?.sync_all()
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        Ok(rustix::fs::renameat(&self.0, from, &self.0, to)?)
    }
    fn sync(&self) -> io::Result<()> {
        self.0.sync_all()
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
    /// Each directory's identity ([`Dir::identity`]): a directory created again is another one.
    dir_ids: BTreeMap<PathBuf, u64>,
    last_dir_id: u64,
    /// Directories whose entry in their parent is durable (the parent was synced after
    /// they were created). A root has no parent and is always durable.
    durable_dirs: BTreeSet<PathBuf>,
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
        let mut lost_dirs = Vec::new();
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
                lost_dirs.extend(
                    st.dirs.iter().filter(|c| in_dir(c) && !st.durable_dirs.contains(*c)).cloned(),
                );
            }
        }
        // A lost directory takes its whole subtree with it.
        for l in lost_dirs {
            st.dirs.retain(|d| !d.starts_with(&l));
            st.dir_ids.retain(|d, _| !d.starts_with(&l));
            st.entries.retain(|p, _| !p.starts_with(&l));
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
        st.durable_dirs = st.dirs.clone();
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
            let children: Vec<PathBuf> = st.dirs.iter().filter(|c| in_dir(c)).cloned().collect();
            st.durable_dirs.extend(children);
            Ok(())
        })
    }
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        // A new directory's entry in its parent is durable only once the parent is synced
        // (`durable_dirs`); a root is durable at once.
        self.mutate(|st| {
            let mut p = Some(dir);
            while let Some(d) = p {
                if d.as_os_str().is_empty() {
                    break;
                }
                if st.dirs.insert(d.to_path_buf()) {
                    st.last_dir_id += 1;
                    let id = st.last_dir_id;
                    st.dir_ids.insert(d.to_path_buf(), id);
                    if d.parent().is_none() {
                        st.durable_dirs.insert(d.to_path_buf());
                    }
                }
                p = d.parent();
            }
            Ok(())
        })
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
    fn open_dir(&self, dir: &Path) -> io::Result<Box<dyn Dir + '_>> {
        let id = self.st.lock().unwrap().dir_ids.get(dir).copied();
        let id = id.ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
        Ok(Box::new(SimDir { fs: self, path: dir.to_path_buf(), id }))
    }
}

/// A [`SimFs`] directory never moves, so its path is its handle.
struct SimDir<'a> {
    fs: &'a SimFs,
    path: PathBuf,
    id: u64,
}

impl Dir for SimDir<'_> {
    fn identity(&self) -> io::Result<u64> {
        Ok(self.id)
    }
    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        self.fs.read(&self.path.join(name))
    }
    fn write_file(&self, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
        self.fs.write_file(&self.path.join(name), data, mode)
    }
    fn sync_file(&self, name: &str) -> io::Result<()> {
        self.fs.sync_file(&self.path.join(name))
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.fs.rename(&self.path.join(from), &self.path.join(to))
    }
    fn sync(&self) -> io::Result<()> {
        self.fs.sync_dir(&self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sim_durable_write_survives_and_partial_write_does_not() {
        let fs = SimFs::new();
        let d = Path::new("/r");
        create_dir_durable(&fs, d).unwrap();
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

    /// A new directory whose parent was never synced is lost on power loss, with the
    /// files in it, even if they were written durably. `create_dir_durable` keeps it.
    #[test]
    fn sim_new_directory_needs_a_parent_sync() {
        let fs = SimFs::new();
        fs.create_dir_all(Path::new("/disk")).unwrap();
        fs.crash(CrashPolicy::LoseUnsynced); // `/disk` is now durable

        let lost = Path::new("/disk/a/b");
        fs.create_dir_all(lost).unwrap();
        durable_write(&fs, &lost.join("f"), b"x", 0o600).unwrap();
        fs.crash(CrashPolicy::KeepAll);
        assert!(fs.canonicalize(lost).is_ok(), "KeepAll keeps everything");
        fs.create_dir_all(Path::new("/disk/c/d")).unwrap();
        durable_write(&fs, Path::new("/disk/c/d/f"), b"x", 0o600).unwrap();
        fs.crash(CrashPolicy::LoseUnsynced);
        assert!(fs.canonicalize(Path::new("/disk/c")).is_err(), "unsynced dir lost");
        assert_eq!(fs.read(Path::new("/disk/c/d/f")).unwrap(), None, "with its files");

        let kept = Path::new("/disk/e/f");
        create_dir_durable(&fs, kept).unwrap();
        durable_write(&fs, &kept.join("f"), b"y", 0o600).unwrap();
        fs.crash(CrashPolicy::LoseUnsynced);
        assert_eq!(fs.read(&kept.join("f")).unwrap().unwrap(), b"y");
    }
}
