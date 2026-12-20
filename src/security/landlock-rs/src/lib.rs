use landlock::{
    Access, AccessFs, BitFlags, RestrictSelfAttr, Ruleset, RulesetAttr, RulesetCreatedAttr,
    RulesetError, RulesetStatus, ABI,
};
use parking_lot::Mutex;
use std::path::Path;
use thiserror::Error;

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
        // "Write" has to include the creation and removal rights: the ruleset
        // handles every ABI v1 access type, so a rule that only grants
        // WriteFile would still deny open(O_CREAT) and unlink(2).
        access |= AccessFs::WriteFile;
        if is_dir {
            access |= AccessFs::RemoveDir
                | AccessFs::RemoveFile
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::MakeSock
                | AccessFs::MakeFifo
                | AccessFs::MakeSym;
        }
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
    }

    if access.is_empty() {
        access = AccessFs::ReadFile | AccessFs::Execute;
    }

    access
}

pub struct LandlockContext {
    // Ruleset in landlock crate is a builder that consumes itself on add_rule.
    // We need to store it in a way we can update it.
    // Since add_rule returns a new Ruleset (or Result<Ruleset>), we need to swap it.
    ruleset: Mutex<Option<landlock::RulesetCreated>>,
}

impl LandlockContext {
    pub fn new() -> Option<Self> {
        let abi = ABI::V1;
        let access_fs = AccessFs::from_all(abi);

        // handle_access returns Result<RulesetAttr, RulesetError>
        let attr = match Ruleset::default().handle_access(access_fs) {
            Ok(a) => a,
            Err(e) => {
                log::warn!("Failed to configure Landlock ruleset: {}", e);
                return None;
            }
        };

        // create returns Result<RulesetCreated, RulesetError>
        let ruleset = match attr.create() {
            Ok(r) => r,
            Err(e) => {
                log::warn!("Failed to create Landlock ruleset: {}", e);
                return None;
            }
        };

        Some(Self {
            ruleset: Mutex::new(Some(ruleset)),
        })
    }

    pub fn add_rule(&self, path: &str, access_rights: u64) -> Result<(), String> {
        let mut ruleset_guard = self.ruleset.lock();

        if let Some(ruleset) = ruleset_guard.take() {
            let path_obj = Path::new(path);

            // We need to open the path to get a file descriptor.
            // Landlock requires an open file descriptor to identify the object.
            let file = match std::fs::File::open(path_obj) {
                Ok(f) => f,
                Err(e) => {
                    // Put the ruleset back before returning error
                    *ruleset_guard = Some(ruleset);
                    return Err(format!("Failed to open path {}: {}", path, e));
                }
            };

            let is_dir = file.metadata().map(|m| m.is_dir()).unwrap_or(false);
            let access = access_rights_to_flags(access_rights, is_dir);

            // PathBeneath::new takes (fd, access_mask)
            let rule = landlock::PathBeneath::new(file, access);
            match ruleset.add_rule(rule) {
                Ok(new_ruleset) => {
                    *ruleset_guard = Some(new_ruleset);
                    Ok(())
                }
                Err(e) => {
                    // Note: landlock 0.4's RulesetCreated::add_rule consumes `self`
                    // by value and does not return it in Err, so it cannot be restored here.
                    log::error!(
                        "CRITICAL: Ruleset lost due to add_rule failure for {}",
                        path
                    );
                    Err(format!("Failed to add rule for {}: {}", path, e))
                }
            }
        } else {
            Err("Ruleset already applied or invalid".to_string())
        }
    }

    pub fn apply(&self) -> Result<(), String> {
        let mut ruleset_guard = self.ruleset.lock();

        if let Some(ruleset) = ruleset_guard.take() {
            // Request process-wide enforcement (LANDLOCK_RESTRICT_SELF_TSYNC,
            // available since ABI v8). The crate's default CompatLevel is
            // BestEffort, so older kernels drop the flag instead of failing,
            // which preserves the previous thread-scoped behaviour.
            let ruleset = match ruleset.all_threads(true) {
                Ok(ruleset) => ruleset,
                Err(e) => {
                    return Err(format!(
                        "Failed to request all-thread Landlock restriction: {}",
                        e
                    ))
                }
            };

            // restrict_self consumes RulesetCreated
            match ruleset.restrict_self() {
                Ok(status) => {
                    if status.ruleset == RulesetStatus::NotEnforced {
                        log::warn!("Landlock ruleset was not enforced by the kernel");
                        return Err("Landlock ruleset was not enforced by the kernel".to_string());
                    } else if !status.all_threads {
                        log::warn!(
                            "Landlock TSYNC unavailable (kernel ABI < 8); \
                             only the calling thread is restricted"
                        );
                    }
                    Ok(())
                }
                Err(e) => Err(format!("Failed to apply Landlock restriction: {}", e)),
            }
        } else {
            Err("Ruleset already applied or invalid".to_string())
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
    fn access_rights_map_to_flags() {
        assert!(access_rights_to_flags(0, false).contains(AccessFs::ReadFile));
        assert!(access_rights_to_flags(ACCESS_READ, false).contains(AccessFs::ReadFile));
        assert!(!access_rights_to_flags(ACCESS_READ, false).contains(AccessFs::ReadDir));
        assert!(access_rights_to_flags(ACCESS_READ, true).contains(AccessFs::ReadDir));
        assert!(access_rights_to_flags(ACCESS_EXECUTE, false).contains(AccessFs::Execute));
        assert!(access_rights_to_flags(ACCESS_WRITE, false).contains(AccessFs::WriteFile));
        assert!(!access_rights_to_flags(ACCESS_WRITE, false).contains(AccessFs::MakeDir));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeDir));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::RemoveDir));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::RemoveFile));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeReg));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeSock));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeFifo));
        assert!(access_rights_to_flags(ACCESS_WRITE, true).contains(AccessFs::MakeSym));
    }

    #[test]
    fn policy_dsl_extended_bits_map_to_flags_on_dirs() {
        assert_eq!(access_rights_to_flags(ACCESS_READ_DIR, true), AccessFs::ReadDir);
        assert_eq!(
            access_rights_to_flags(ACCESS_REMOVE, true),
            AccessFs::RemoveDir | AccessFs::RemoveFile
        );
        assert_eq!(access_rights_to_flags(ACCESS_MAKE_CHAR, true), AccessFs::MakeChar);
        assert_eq!(access_rights_to_flags(ACCESS_MAKE_BLOCK, true), AccessFs::MakeBlock);
        assert_eq!(access_rights_to_flags(ACCESS_MAKE_REG, true), AccessFs::MakeReg);
        assert_eq!(access_rights_to_flags(ACCESS_MAKE_SOCK, true), AccessFs::MakeSock);
        assert_eq!(access_rights_to_flags(ACCESS_MAKE_FIFO, true), AccessFs::MakeFifo);
        assert_eq!(access_rights_to_flags(ACCESS_MAKE_DIR, true), AccessFs::MakeDir);
        assert_eq!(access_rights_to_flags(ACCESS_MAKE_SYM, true), AccessFs::MakeSym);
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
        ];

        for (mask, flag) in dir_only_cases {
            let file_flags = access_rights_to_flags(mask, false);
            assert!(!file_flags.contains(flag));
            assert_eq!(file_flags, AccessFs::ReadFile | AccessFs::Execute);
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
            | ACCESS_MAKE_SYM;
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
    }
}
