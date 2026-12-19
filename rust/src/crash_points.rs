//! Test-only pause points (cargo feature `crash-points`; `tests/kill_boundaries.rs`).
//!
//! * `PQAA_PAUSE_AFTER_OP=k`: stop after the k-th mutating file operation of the store
//!   (write, fsync, rename, directory fsync, mkdir); `k = 0` stops before the first one.
//! * `PQAA_PAUSE_AT=generating`: stop at the start of `lms::PrivateKey::sign_lms`, just before
//!   a signature value for the leaf is computed (every signing path goes through it).
//! * `PQAA_PAUSE_AT=generated`: stop after the signature is computed, before it is printed.
//! * `PQAA_PAUSE_AT=released`: stop after it is printed.
//!
//! Stopping prints `PQAA_PAUSED <where>` on stderr and waits forever, so the test can
//! SIGKILL the process exactly there.

use crate::vfs::{Dir, LockGuard, RealFs, Vfs};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn pause(at: &str) -> ! {
    eprintln!("PQAA_PAUSED {at}");
    let _ = io::stderr().flush();
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}

pub fn point(name: &str) {
    if std::env::var("PQAA_PAUSE_AT").as_deref() == Ok(name) {
        pause(name);
    }
}

pub struct PauseFs {
    after: Option<u64>,
    done: AtomicU64,
}

impl PauseFs {
    pub fn from_env() -> Self {
        let after = std::env::var("PQAA_PAUSE_AFTER_OP").ok().map(|v| {
            v.parse().unwrap_or_else(|_| panic!("PQAA_PAUSE_AFTER_OP={v:?} is not a number"))
        });
        Self { after, done: AtomicU64::new(0) }
    }
    fn op<T>(&self, f: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        if self.after == Some(0) && self.done.load(Ordering::SeqCst) == 0 {
            pause("before op 1");
        }
        let r = f()?;
        let k = self.done.fetch_add(1, Ordering::SeqCst) + 1;
        if self.after == Some(k) {
            pause(&format!("after op {k}"));
        }
        Ok(r)
    }
}

impl Vfs for PauseFs {
    fn read(&self, path: &Path) -> io::Result<Option<Vec<u8>>> {
        RealFs.read(path)
    }
    fn write_file(&self, path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
        self.op(|| RealFs.write_file(path, data, mode))
    }
    fn sync_file(&self, path: &Path) -> io::Result<()> {
        self.op(|| RealFs.sync_file(path))
    }
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.op(|| RealFs.rename(from, to))
    }
    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        self.op(|| RealFs.sync_dir(dir))
    }
    fn create_dir_all(&self, dir: &Path) -> io::Result<()> {
        self.op(|| RealFs.create_dir_all(dir))
    }
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        RealFs.canonicalize(path)
    }
    fn lock(&self, path: &Path) -> io::Result<LockGuard> {
        RealFs.lock(path)
    }
    fn open_dir(&self, dir: &Path) -> io::Result<Box<dyn Dir + '_>> {
        Ok(Box::new(PauseDir { fs: self, dir: RealFs.open_dir(dir)? }))
    }
}

struct PauseDir<'a> {
    fs: &'a PauseFs,
    dir: Box<dyn Dir + 'a>,
}

impl Dir for PauseDir<'_> {
    fn identity(&self) -> io::Result<u64> {
        self.dir.identity()
    }
    fn read(&self, name: &str) -> io::Result<Option<Vec<u8>>> {
        self.dir.read(name)
    }
    fn write_file(&self, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
        self.fs.op(|| self.dir.write_file(name, data, mode))
    }
    fn sync_file(&self, name: &str) -> io::Result<()> {
        self.fs.op(|| self.dir.sync_file(name))
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.fs.op(|| self.dir.rename(from, to))
    }
    fn sync(&self) -> io::Result<()> {
        self.fs.op(|| self.dir.sync())
    }
}
