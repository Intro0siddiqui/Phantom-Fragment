use landlock::{
    ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
    RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus,
};
use parking_lot::Mutex;
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Target Landlock ABI supported by this crate.
///
/// Combined with [`CompatLevel::BestEffort`], the kernel automatically
/// downgrades unsupported access rights on older kernels (ABI v1–v4) while
/// enforcing the full v1–v5 feature set on newer kernels.
pub const TARGET_ABI: ABI = ABI::V5;

/// Probe whether the running kernel actually supports Landlock LSM
/// (by attempting to create an ABI v1 ruleset without restricting self).
pub fn is_supported() -> bool {
    Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V1))
        .and_then(|r| r.create())
        .is_ok()
}

#[derive(Error, Debug)]
pub enum LandlockError {
    #[error("Landlock not supported by kernel")]
    NotSupported,
    #[error("Failed to create ruleset: {0}")]
    RulesetCreation(#[from] RulesetError),
    #[error("Failed to add rule: {0}")]
    AddRule(String),
    #[error("Failed to restrict self: {0}")]
    Restriction(String),
}

const ACCESS_READ: u64 = 0x0001;
const ACCESS_WRITE: u64 = 0x0002;
const ACCESS_EXECUTE: u64 = 0x0004;
const ACCESS_READ_DIR: u64 = 0x0008;
const ACCESS_REMOVE: u64 = 0x0010;
const ACCESS_MAKE_CHAR: u64 = 0x0020;
const ACCESS_MAKE_BLOCK: u64 = 0x0040;
const ACCESS_MAKE_REG: u64 = 0x0080;
const ACCESS_MAKE_SOCK: u64 = 0x0100;
const ACCESS_MAKE_FIFO: u64 = 0x0200;
const ACCESS_MAKE_DIR: u64 = 0x0400;
const ACCESS_MAKE_SYM: u64 = 0x0800;
/// ABI v2: Link or rename a file from or to a different directory (directory-only).
pub const ACCESS_REFER: u64 = 0x1000;
/// ABI v3: Truncate a file with `truncate(2)`, `ftruncate(2)`, `creat(2)`, or `O_TRUNC`.
pub const ACCESS_TRUNCATE: u64 = 0x2000;
/// ABI v5: Send `ioctl(2)` commands to a device file.
pub const ACCESS_IOCTL_DEV: u64 = 0x4000;

fn access_rights_to_flags(access_rights: u64, is_dir: bool) -> BitFlags<AccessFs> {
    let mut access: BitFlags<AccessFs> = BitFlags::empty();

    if access_rights & ACCESS_READ != 0 {
        access |= AccessFs::ReadFile;
        if is_dir {
            access |= AccessFs::ReadDir;
        }
    }
    if access_rights & ACCESS_EXECUTE != 0 {
        access |= AccessFs::Execute;
    }
    if access_rights & ACCESS_WRITE != 0 {
        // "Write" has to include creation, removal, cross-dir rename (ABI v2
        // Refer), and truncation (ABI v3 Truncate): the ruleset handles every
        // ABI v1-v5 access type, so a rule that only grants WriteFile would
        // still deny open(O_CREAT), open(O_TRUNC), unlink(2), and rename(2).
        access |= AccessFs::WriteFile | AccessFs::Truncate;
        if is_dir {
            access |= AccessFs::RemoveDir
                | AccessFs::RemoveFile
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::MakeSock
                | AccessFs::MakeFifo
                | AccessFs::MakeSym
                | AccessFs::Refer;
        }
    }

    if access_rights & ACCESS_TRUNCATE != 0 {
        access |= AccessFs::Truncate;
    }
    if access_rights & ACCESS_IOCTL_DEV != 0 {
        access |= AccessFs::IoctlDev;
    }

    if is_dir {
        if access_rights & ACCESS_READ_DIR != 0 {
            access |= AccessFs::ReadDir;
        }
        if access_rights & ACCESS_REMOVE != 0 {
            access |= AccessFs::RemoveDir | AccessFs::RemoveFile;
        }
        if access_rights & ACCESS_MAKE_CHAR != 0 {
            access |= AccessFs::MakeChar;
        }
        if access_rights & ACCESS_MAKE_BLOCK != 0 {
            access |= AccessFs::MakeBlock;
        }
        if access_rights & ACCESS_MAKE_REG != 0 {
            access |= AccessFs::MakeReg;
        }
        if access_rights & ACCESS_MAKE_SOCK != 0 {
            access |= AccessFs::MakeSock;
        }
        if access_rights & ACCESS_MAKE_FIFO != 0 {
            access |= AccessFs::MakeFifo;
        }
        if access_rights & ACCESS_MAKE_DIR != 0 {
            access |= AccessFs::MakeDir;
        }
        if access_rights & ACCESS_MAKE_SYM != 0 {
            access |= AccessFs::MakeSym;
        }
        if access_rights & ACCESS_REFER != 0 {
            access |= AccessFs::Refer;
        }
    }

    access
}

fn open_path_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    // Linux open(2) flags (avoiding a new libc dependency).
    // O_PATH avoids opening/reading the target; O_NOFOLLOW blocks symlink
    // swaps; O_CLOEXEC prevents FD leaks across exec.
    const O_PATH: i32 = 0o1000_0000;
    const O_CLOEXEC: i32 = 0o200_0000;
    #[cfg(any(target_arch = "arm", target_arch = "aarch64"))]
    const O_NOFOLLOW: i32 = 0o0010_0000;
    #[cfg(not(any(target_arch = "arm", target_arch = "aarch64")))]
    const O_NOFOLLOW: i32 = 0o0040_0000;

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(O_PATH | O_CLOEXEC | O_NOFOLLOW)
        .open(path)?;

    // On Linux, open(O_PATH | O_NOFOLLOW) returns an FD referring to the symlink
    // itself rather than failing with ELOOP. Reject it via fstat on the open FD.
    if file.metadata()?.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to follow symlink",
        ));
    }

    Ok(file)
}

struct LandlockState {
    pending_rules: Vec<(std::fs::File, PathBuf, u64)>,
    pending_net_rules: Vec<(u16, BitFlags<AccessNet>)>,
    applied: bool,
}

pub struct LandlockContext {
    // landlock 0.4's RulesetCreated::add_rule consumes `self` by value and does
    // not return it on Err. Store pending rules here and build the Ruleset only
    // in `apply()` so multiple `add_rule` calls can never lose or overwrite
    // earlier rules.
    state: Mutex<LandlockState>,
}

impl LandlockContext {
    pub fn new() -> Option<Self> {
        let access_fs = AccessFs::from_all(TARGET_ABI);

        // Probe kernel support using BestEffort compatibility for ABI v1-v5.
        let attr = match Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(access_fs)
        {
            Ok(a) => a,
            Err(e) => {
                log::warn!("Failed to configure Landlock ruleset: {}", e);
                return None;
            }
        };

        if let Err(e) = attr.create() {
            log::warn!("Failed to create Landlock ruleset: {}", e);
            return None;
        }

        Some(Self {
            state: Mutex::new(LandlockState {
                pending_rules: Vec::new(),
                pending_net_rules: Vec::new(),
                applied: false,
            }),
        })
    }

    /// Queue a filesystem rule for `path`.
    ///
    /// Rules are accumulated in memory and installed together when [`apply`] is
    /// called, preventing `landlock 0.4`'s by-value `add_rule` API from losing
    /// previously added rules on error.
    pub fn add_rule(&self, path: &str, access_rights: u64) -> Result<(), String> {
        let mut state = self.state.lock();
        if state.applied {
            return Err("Ruleset already applied or invalid".to_string());
        }

        let path_obj = Path::new(path);
        // Open once with O_PATH | O_CLOEXEC | O_NOFOLLOW and retain the FD so
        // apply() binds the exact inode validated here without re-opening.
        let file = open_path_nofollow(path_obj)
            .map_err(|e| format!("Failed to open path {}: {}", path, e))?;

        state
            .pending_rules
            .push((file, path_obj.to_path_buf(), access_rights));
        Ok(())
    }

    /// Queue a Landlock ABI v4 TCP port rule (`BindTcp` / `ConnectTcp`).
    ///
    /// Network access restriction (`AccessNet::from_all(TARGET_ABI)`) is enabled
    /// on the ruleset in [`apply`] only when at least one network rule is queued,
    /// keeping existing filesystem-only callers unaffected.
    pub fn add_net_rule(
        &self,
        port: u16,
        allow_bind: bool,
        allow_connect: bool,
    ) -> Result<(), String> {
        let mut state = self.state.lock();
        if state.applied {
            return Err("Ruleset already applied or invalid".to_string());
        }

        let mut net_access: BitFlags<AccessNet> = BitFlags::empty();
        if allow_bind {
            net_access |= AccessNet::BindTcp;
        }
        if allow_connect {
            net_access |= AccessNet::ConnectTcp;
        }
        if net_access.is_empty() {
            return Err(format!(
                "No network access rights specified for TCP port {}",
                port
            ));
        }

        state.pending_net_rules.push((port, net_access));
        Ok(())
    }

    /// Return the number of queued filesystem rules (excluding network rules).
    pub fn pending_rule_count(&self) -> usize {
        self.state.lock().pending_rules.len()
    }

    pub fn apply(&self) -> Result<(), String> {
        let (pending_rules, pending_net_rules) = {
            let mut state = self.state.lock();
            if state.applied {
                return Err("Ruleset already applied or invalid".to_string());
            }
            state.applied = true;
            (
                std::mem::take(&mut state.pending_rules),
                std::mem::take(&mut state.pending_net_rules),
            )
        };

        let access_fs = AccessFs::from_all(TARGET_ABI);
        let mut attr = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(access_fs)
            .map_err(|e| format!("Failed to configure Landlock fs access: {}", e))?;

        let has_net_rules = !pending_net_rules.is_empty();
        if has_net_rules {
            let access_net = AccessNet::from_all(TARGET_ABI);
            attr = attr
                .handle_access(access_net)
                .map_err(|e| format!("Failed to configure Landlock net access: {}", e))?;
        }

        let mut ruleset = attr
            .create()
            .map_err(|e| format!("Failed to create Landlock ruleset: {}", e))?;

        for (file, path_buf, access_rights) in pending_rules {
            let is_dir = file.metadata().map(|m| m.is_dir()).unwrap_or(false);
            let access = access_rights_to_flags(access_rights, is_dir);
            let rule = PathBeneath::new(file, access);
            ruleset = ruleset
                .add_rule(rule)
                .map_err(|e| format!("Failed to add rule for {}: {}", path_buf.display(), e))?;
        }

        for (port, net_access) in pending_net_rules {
            let rule = NetPort::new(port, net_access);
            ruleset = ruleset
                .add_rule(rule)
                .map_err(|e| format!("Failed to add net rule for port {}: {}", port, e))?;
        }

        // Request process-wide enforcement (LANDLOCK_RESTRICT_SELF_TSYNC,
        // available since ABI v8). CompatLevel::BestEffort drops the flag on
        // older kernels instead of failing.
        let ruleset = ruleset
            .all_threads(true)
            .map_err(|e| format!("Failed to request all-thread Landlock restriction: {}", e))?;

        // restrict_self consumes RulesetCreated. Fail closed on NotEnforced,
        // and warn clearly on BestEffort ABI downgrades without breaking older kernels.
        match ruleset.restrict_self() {
            Ok(status) => {
                match status.ruleset {
                    RulesetStatus::NotEnforced => {
                        log::warn!("Landlock ruleset was not enforced by the kernel");
                        return Err("Landlock ruleset was not enforced by the kernel".to_string());
                    }
                    RulesetStatus::PartiallyEnforced => {
                        if has_net_rules {
                            log::warn!(
                                "Landlock ruleset was only partially enforced (target ABI: {:?}); \
                                 kernel ABI downgrade may have dropped ABI v2-v5 AccessFs rights \
                                 and/or ABI v4 AccessNet TCP port restrictions",
                                TARGET_ABI
                            );
                        } else {
                            log::warn!(
                                "Landlock ruleset was only partially enforced (target ABI: {:?}); \
                                 kernel ABI downgrade may have dropped ABI v2-v5 AccessFs rights",
                                TARGET_ABI
                            );
                        }
                    }
                    RulesetStatus::FullyEnforced => {}
                }
                if !status.all_threads {
                    log::warn!(
                        "Landlock TSYNC unavailable (kernel ABI < 8); \
                         only the calling thread is restricted"
                    );
                }
                Ok(())
            }
            Err(e) => Err(format!("Failed to apply Landlock restriction: {}", e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Temporary directory that removes itself when dropped.
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("landlock-rs-{}-{}", label, std::process::id()));
            fs::create_dir_all(&path).expect("failed to create temporary directory");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn all_threads_flag_is_accepted() {
        let dir = TempDir::new("all-threads");
        let file = fs::File::open(&dir.0).expect("failed to open temporary directory");

        // Never call restrict_self() in a test: applying a ruleset would
        // restrict the test process (and, with TSYNC, every test thread).
        //
        // RulesetCreated does not expose requested_restrict_self_flags /
        // actual_restrict_self_flags, so the strongest available assertion is
        // that the builder accepts the request. On this kernel (ABI >= 8) the
        // TSYNC bit is recorded as applicable; on older kernels BestEffort
        // drops it instead of failing.
        let ruleset = Ruleset::default()
            .handle_access(AccessFs::Execute | AccessFs::ReadFile)
            .expect("failed to configure handled accesses")
            .create()
            .expect("failed to create ruleset")
            .add_rule(landlock::PathBeneath::new(file, AccessFs::ReadFile))
            .expect("failed to add rule")
            .all_threads(true)
            .expect("all_threads(true) should be accepted with BestEffort");

        drop(ruleset);
    }

    #[test]
    fn context_add_rule_succeeds() {
        let dir = TempDir::new("context-add-rule");
        let context = LandlockContext::new().expect("Landlock should be available on this kernel");

        context
            .add_rule(
                dir.0.to_str().expect("temporary directory is not UTF-8"),
                ACCESS_EXECUTE,
            )
            .expect("failed to add rule");
    }

    #[test]
    fn context_add_rule_rejects_symlink() {
        let dir = TempDir::new("context-add-rule-symlink");
        let target = dir.0.join("target");
        let link = dir.0.join("link");
        fs::write(&target, b"ok").expect("failed to create target file");
        std::os::unix::fs::symlink(&target, &link).expect("failed to create symlink");

        let context = LandlockContext::new().expect("Landlock should be available on this kernel");
        let err = context
            .add_rule(
                link.to_str().expect("symlink path is not UTF-8"),
                ACCESS_READ,
            )
            .expect_err("add_rule must reject symlinks via O_NOFOLLOW");
        assert!(err.contains("Failed to open path"), "unexpected error: {err}");
    }

    #[test]
    fn access_rights_map_to_flags() {
        assert!(access_rights_to_flags(0, false).is_empty());
        assert!(access_rights_to_flags(ACCESS_READ, false).contains(AccessFs::ReadFile));
        assert!(!access_rights_to_flags(ACCESS_READ, false).contains(AccessFs::ReadDir));
        assert!(access_rights_to_flags(ACCESS_READ, true).contains(AccessFs::ReadDir));
        assert!(access_rights_to_flags(ACCESS_EXECUTE, false).contains(AccessFs::Execute));
        assert!(access_rights_to_flags(ACCESS_WRITE, false).contains(AccessFs::WriteFile));
        assert!(access_rights_to_flags(ACCESS_WRITE, false).contains(AccessFs::Truncate));
        assert!(!access_rights_to_flags(ACCESS_WRITE, false).contains(AccessFs::MakeDir));
        assert!(!access_rights_to_flags(ACCESS_WRITE, false).contains(AccessFs::Refer));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeDir));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::RemoveDir));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::RemoveFile));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeReg));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeSock));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeFifo));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeSym));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::Refer));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::Truncate));
    }

    #[test]
    fn policy_dsl_extended_bits_map_to_flags_on_dirs() {
        assert_eq!(
            access_rights_to_flags(ACCESS_READ_DIR, true),
            AccessFs::ReadDir
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_REMOVE, true),
            AccessFs::RemoveDir | AccessFs::RemoveFile
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_MAKE_CHAR, true),
            AccessFs::MakeChar
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_MAKE_BLOCK, true),
            AccessFs::MakeBlock
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_MAKE_REG, true),
            AccessFs::MakeReg
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_MAKE_SOCK, true),
            AccessFs::MakeSock
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_MAKE_FIFO, true),
            AccessFs::MakeFifo
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_MAKE_DIR, true),
            AccessFs::MakeDir
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_MAKE_SYM, true),
            AccessFs::MakeSym
        );
        assert_eq!(access_rights_to_flags(ACCESS_REFER, true), AccessFs::Refer);
        assert_eq!(
            access_rights_to_flags(ACCESS_TRUNCATE, true),
            AccessFs::Truncate
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_IOCTL_DEV, true),
            AccessFs::IoctlDev
        );
    }

    #[test]
    fn abi_v2_to_v5_flags_map_correctly() {
        // ABI v2: Refer is directory-only.
        assert_eq!(access_rights_to_flags(ACCESS_REFER, true), AccessFs::Refer);
        assert!(!access_rights_to_flags(ACCESS_REFER, false).contains(AccessFs::Refer));

        // ABI v3: Truncate applies to both files and directories.
        assert_eq!(
            access_rights_to_flags(ACCESS_TRUNCATE, false),
            AccessFs::Truncate
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_TRUNCATE, true),
            AccessFs::Truncate
        );

        // ABI v5: IoctlDev applies to both files and directories.
        assert_eq!(
            access_rights_to_flags(ACCESS_IOCTL_DEV, false),
            AccessFs::IoctlDev
        );
        assert_eq!(
            access_rights_to_flags(ACCESS_IOCTL_DEV, true),
            AccessFs::IoctlDev
        );

        assert_eq!(TARGET_ABI, ABI::V5);
    }

    #[test]
    fn pending_rules_accumulate_and_survive_errors() {
        let dir1 = TempDir::new("pending-1");
        let dir2 = TempDir::new("pending-2");
        let context = LandlockContext::new().expect("Landlock should be available on this kernel");

        assert_eq!(context.pending_rule_count(), 0);

        context
            .add_rule(dir1.0.to_str().expect("not UTF-8"), ACCESS_READ)
            .expect("first rule should queue");
        assert_eq!(context.pending_rule_count(), 1);

        // Failing add_rule must not lose previously queued rules.
        let missing = context.add_rule("/nonexistent/phantom-landlock-path", ACCESS_READ);
        assert!(missing.is_err());
        assert_eq!(context.pending_rule_count(), 1);

        context
            .add_rule(
                dir2.0.to_str().expect("not UTF-8"),
                ACCESS_READ | ACCESS_WRITE | ACCESS_REFER | ACCESS_TRUNCATE | ACCESS_IOCTL_DEV,
            )
            .expect("second rule should queue");
        assert_eq!(context.pending_rule_count(), 2);

        // ABI v4 TCP network rules queue without affecting pending_rule_count().
        assert!(context.add_net_rule(443, false, false).is_err());
        context
            .add_net_rule(443, false, true)
            .expect("connect TCP rule should queue");
        assert_eq!(context.pending_rule_count(), 2);
    }

    #[test]
    fn abi_v5_ruleset_accepts_fs_and_net_rules_best_effort() {
        let dir = TempDir::new("abi-v5-net");
        let file = fs::File::open(&dir.0).expect("failed to open temporary directory");

        // Never call restrict_self() in a unit test.
        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::BestEffort)
            .handle_access(AccessFs::from_all(TARGET_ABI))
            .expect("failed to handle ABI v5 fs accesses")
            .handle_access(AccessNet::from_all(TARGET_ABI))
            .expect("failed to handle ABI v4/v5 net accesses")
            .create()
            .expect("failed to create ruleset")
            .add_rule(PathBeneath::new(
                file,
                AccessFs::ReadFile
                    | AccessFs::ReadDir
                    | AccessFs::Refer
                    | AccessFs::Truncate
                    | AccessFs::IoctlDev,
            ))
            .expect("failed to add ABI v5 fs rule")
            .add_rule(NetPort::new(
                8080,
                AccessNet::BindTcp | AccessNet::ConnectTcp,
            ))
            .expect("failed to add ABI v4 net rule");

        drop(ruleset);
    }

    #[test]
    fn policy_dsl_dir_only_bits_gated_on_is_dir() {
        let dir_only_cases = [
            (ACCESS_READ_DIR, AccessFs::ReadDir),
            (ACCESS_REMOVE, AccessFs::RemoveDir),
            (ACCESS_REMOVE, AccessFs::RemoveFile),
            (ACCESS_MAKE_CHAR, AccessFs::MakeChar),
            (ACCESS_MAKE_BLOCK, AccessFs::MakeBlock),
            (ACCESS_MAKE_REG, AccessFs::MakeReg),
            (ACCESS_MAKE_SOCK, AccessFs::MakeSock),
            (ACCESS_MAKE_FIFO, AccessFs::MakeFifo),
            (ACCESS_MAKE_DIR, AccessFs::MakeDir),
            (ACCESS_MAKE_SYM, AccessFs::MakeSym),
            (ACCESS_REFER, AccessFs::Refer),
        ];

        for (mask, flag) in dir_only_cases {
            let file_flags = access_rights_to_flags(mask, false);
            assert!(!file_flags.contains(flag));
            assert!(file_flags.is_empty());
        }

        let all_bits = ACCESS_READ
            | ACCESS_WRITE
            | ACCESS_EXECUTE
            | ACCESS_READ_DIR
            | ACCESS_REMOVE
            | ACCESS_MAKE_CHAR
            | ACCESS_MAKE_BLOCK
            | ACCESS_MAKE_REG
            | ACCESS_MAKE_SOCK
            | ACCESS_MAKE_FIFO
            | ACCESS_MAKE_DIR
            | ACCESS_MAKE_SYM
            | ACCESS_REFER
            | ACCESS_TRUNCATE
            | ACCESS_IOCTL_DEV;
        let combined_dir = access_rights_to_flags(all_bits, true);
        assert!(combined_dir.contains(AccessFs::ReadFile));
        assert!(combined_dir.contains(AccessFs::WriteFile));
        assert!(combined_dir.contains(AccessFs::Execute));
        assert!(combined_dir.contains(AccessFs::ReadDir));
        assert!(combined_dir.contains(AccessFs::RemoveDir));
        assert!(combined_dir.contains(AccessFs::RemoveFile));
        assert!(combined_dir.contains(AccessFs::MakeChar));
        assert!(combined_dir.contains(AccessFs::MakeBlock));
        assert!(combined_dir.contains(AccessFs::MakeReg));
        assert!(combined_dir.contains(AccessFs::MakeSock));
        assert!(combined_dir.contains(AccessFs::MakeFifo));
        assert!(combined_dir.contains(AccessFs::MakeDir));
        assert!(combined_dir.contains(AccessFs::MakeSym));
        assert!(combined_dir.contains(AccessFs::Refer));
        assert!(combined_dir.contains(AccessFs::Truncate));
        assert!(combined_dir.contains(AccessFs::IoctlDev));
    }
}
