//! Safe RAII wrappers around Linux `pidfd_open(2)` and `pidfd_getfd(2)`.

use anyhow::{Result, bail};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

pub const SYS_PIDFD_OPEN: libc::c_long = 434;
pub const SYS_PIDFD_GETFD: libc::c_long = 438;

/// Wrapper holding an open pidfd for a target process.
#[derive(Debug)]
pub struct PidFd(OwnedFd);

impl PidFd {
    /// Opens a pidfd for `pid` via `SYS_pidfd_open` (434).
    pub fn open(pid: i32, flags: u32) -> Result<Self> {
        let rc = unsafe { libc::syscall(SYS_PIDFD_OPEN, pid, flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!("pidfd_open({pid}, {flags:#x}) failed: {err}");
        }
        // Safety: syscall succeeded and returned a newly created owned fd.
        let fd = unsafe { OwnedFd::from_raw_fd(rc as i32) };
        Ok(Self(fd))
    }

    /// Duplicates `target_fd` from the process referred to by this pidfd via
    /// `SYS_pidfd_getfd` (438).
    pub fn getfd(&self, target_fd: i32, flags: u32) -> Result<OwnedFd> {
        let rc = unsafe { libc::syscall(SYS_PIDFD_GETFD, self.0.as_raw_fd(), target_fd, flags) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            bail!(
                "pidfd_getfd({}, {target_fd}, {flags:#x}) failed: {err}",
                self.0.as_raw_fd()
            );
        }
        // Safety: syscall succeeded and returned a newly duplicated owned fd.
        Ok(unsafe { OwnedFd::from_raw_fd(rc as i32) })
    }

    pub fn into_owned_fd(self) -> OwnedFd {
        self.0
    }
}

impl AsRawFd for PidFd {
    fn as_raw_fd(&self) -> i32 {
        self.0.as_raw_fd()
    }
}

/// Convenience helper: open a pidfd for `pid` and duplicate `target_fd`.
pub fn steal_fd(pid: i32, target_fd: i32) -> Result<OwnedFd> {
    let pidfd = PidFd::open(pid, 0)?;
    pidfd.getfd(target_fd, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};

    #[test]
    fn pidfd_open_and_getfd_self_tempfile() {
        let path = format!("/tmp/checkpoint_rs_fd_steal_{}", std::process::id());
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        let _ = std::fs::remove_file(&path);
        f.write_all(b"phantom-fragment-fd-steal").unwrap();

        let stolen = steal_fd(std::process::id() as i32, f.as_raw_fd()).unwrap();
        let mut stolen_file = std::fs::File::from(stolen);
        stolen_file.seek(SeekFrom::Start(0)).unwrap();
        let mut data = String::new();
        stolen_file.read_to_string(&mut data).unwrap();
        assert_eq!(data, "phantom-fragment-fd-steal");
    }

    #[test]
    fn pidfd_getfd_invalid_fd_errors() {
        let pidfd = PidFd::open(std::process::id() as i32, 0).unwrap();
        assert!(pidfd.getfd(99999, 0).is_err());
    }
}
