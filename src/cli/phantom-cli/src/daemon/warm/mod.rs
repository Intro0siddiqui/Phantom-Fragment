//! Socket-based Warm Fragment Daemon
//!
//! This module implements a secure, socket-based daemon for warm fragment execution.
//! It replaces the insecure shell-script based daemon with proper:
//! - Unix socket IPC (no polling, event-driven)
//! - Safe command execution (no eval/command injection)
//! - Proper cgroup integration (applied before exec)
//! - Resource cleanup (cgroups removed on exit)
//!
//! Architecture:
//! ```text
//! ┌─────────────────┐     Unix Socket      ┌──────────────────┐
//! │  Client        │ ◄──────────────────► │  Warm Daemon     │
//! │  (phantom run) │  [length:4][type:1]  │  (this module)   │
//! └─────────────────┘  [payload...]        └──────────────────┘
//!                                              │
//!                                              ▼
//!                                   ┌──────────────────┐
//!                                   │  Child Process   │
//!                                   │  (with cgroups)  │
//!                                   └──────────────────┘
//! ```

use anyhow::{Context, Result};
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cgroups_rs::CgroupManager;
use execution_rs::HardwareProfile;
use nix::sys::signal::{Signal, kill};
use nix::unistd::{ForkResult, Pid, execvp, fork};
use std::ffi::CString;

use crate::engine::sandbox::{
    ChildPolicy, apply_child_landlock, drop_child_capabilities_except, resolve_child_policy,
    write_proc_file,
};
use crate::layer::{ChildLayer, LayerKind};
use crate::session::{SessionMeta, SessionState, FragmentStore};

// SAFETY: libc is required for signal masking before fork to prevent race conditions
// where signals are delivered to the child before it can set up signal handlers.
use libc;

mod client;
mod handlers;
mod mother;
#[deny(unsafe_code)]
mod protocol;
mod reactor;
mod relay_loop;
mod state;

pub use client::*;
pub use handlers::*;
pub use mother::run_warm_mother_from_args;
pub use protocol::*;
pub use reactor::{ReactorCmd, ReactorHandle};
pub use state::*;

use client::{ctrlc_handler, detach_daemon_session, is_client_gone};
use mother::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_serialize_deserialize() {
        let msg = Message::new(MessageType::Exec, vec![1, 2, 3, 4]);
        let serialized = msg.serialize().unwrap();
        let deserialized = Message::deserialize(&serialized).unwrap();

        assert_eq!(msg.msg_type, deserialized.msg_type);
        assert_eq!(msg.payload, deserialized.payload);
    }

    #[test]
    fn test_is_safe_command() {
        assert!(is_safe_command("/bin/echo"));
        assert!(is_safe_command("ls -la"));
        assert!(is_safe_command("cat /etc/passwd"));
        assert!(!is_safe_command("ls; rm -rf /"));
        assert!(!is_safe_command("echo `whoami`"));
        assert!(!is_safe_command("cat $(cat /etc/shadow)"));
    }

    #[test]
    fn test_exec_request_parse() {
        let request = ExecRequest {
            command: "/bin/echo".to_string(),
            args: vec!["hello".to_string(), "world".to_string()],
            env: HashMap::new(),
            cwd: Some("/tmp".to_string()),
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };

        assert_eq!(request.command, "/bin/echo");
        assert_eq!(request.args.len(), 2);
    }

    #[test]
    fn test_ring_buffer_bounds_and_order() {
        let mut rb = RingBuffer::new(5);
        rb.push(b"hello");
        assert_eq!(rb.to_vec(), b"hello");

        rb.push(b"world");
        assert_eq!(rb.to_vec(), b"world");

        rb.push(b"!");
        assert_eq!(rb.to_vec(), b"orld!");
    }

    #[test]
    fn test_exec_request_session_serialization_roundtrip() {
        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo test".to_string()],
            env: HashMap::from([("FOO".to_string(), "BAR".to_string())]),
            cwd: Some("/root".to_string()),
            hardware_profile: None,
            session: Some("test-session-123".to_string()),
            freeze_after: Some(120),
            detach: true,
        };

        let serialized = serialize_exec_request(&request).expect("serialize failed");
        let parsed = parse_exec_request(&serialized).expect("parse failed");

        assert_eq!(parsed.command, request.command);
        assert_eq!(parsed.args, request.args);
        assert_eq!(parsed.env, request.env);
        assert_eq!(parsed.cwd, request.cwd);
        assert_eq!(parsed.session, Some("test-session-123".to_string()));
        assert_eq!(parsed.freeze_after, Some(120));
        assert!(parsed.detach);
    }
    fn test_pool_config(layers_path: PathBuf, pool_size: usize) -> DaemonConfig {
        DaemonConfig {
            socket_path: layers_path.join("test.sock"),
            rootfs_path: PathBuf::from("/"),
            hardware_profile: None,
            metrics_port: 0,
            security_profile: "sandbox".to_string(),
            mother_name: "sandbox".to_string(),
            image: "alpine".to_string(),
            max_sessions: 4,
            layers_path,
            pool_size,
        }
    }

    fn fake_mother_handle(seq: u64, layer_dir: PathBuf) -> MotherHandle {
        std::fs::create_dir_all(&layer_dir).expect("create fake layer dir");
        MotherHandle {
            seq,
            pid: None,
            stream: None,
            cgroup: None,
            layer_dir: Some(layer_dir),
            torn_down: false,
        }
    }

    #[test]
    fn mother_pool_exclusive_checkout_never_shares_layer_and_empty_returns_none() {
        let tmp = tempfile::TempDir::new().unwrap();
        let spawner: MotherSpawner = Arc::new(|cfg, d_id, seq| {
            let dir = crate::layer::warm_mother_layer_dir(&cfg.layers_path, &cfg.image, d_id, seq);
            Ok(fake_mother_handle(seq, dir))
        });
        let pool = Arc::new(MotherPool::new(2, spawner));
        pool.push_ready(fake_mother_handle(1, tmp.path().join("warm-alpine-1-1")));
        pool.push_ready(fake_mother_handle(2, tmp.path().join("warm-alpine-1-2")));

        let m1 = pool.checkout().expect("first checkout");
        let m2 = pool.checkout().expect("second checkout");
        assert_ne!(m1.seq, m2.seq);
        assert_ne!(m1.layer_dir, m2.layer_dir);
        assert!(pool.checkout().is_none());
        assert_eq!(pool.stats(), (0, 0, 2, 2));

        let dir1 = m1.layer_dir.clone().unwrap();
        let dir2 = m2.layer_dir.clone().unwrap();
        pool.release_used(m1);
        pool.release_used(m2);
        assert!(!dir1.exists(), "released mother layer must be deleted");
        assert!(!dir2.exists(), "released mother layer must be deleted");
        assert_eq!(pool.stats(), (0, 0, 0, 2));
    }

    #[test]
    fn mother_pool_replenish_caps_at_target_and_cleans_on_shutdown() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cfg = test_pool_config(tmp.path().to_path_buf(), 3);
        let spawns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let spawns_clone = Arc::clone(&spawns);
        let spawner: MotherSpawner = Arc::new(move |cfg, d_id, seq| {
            spawns_clone.fetch_add(1, Ordering::SeqCst);
            let dir = crate::layer::warm_mother_layer_dir(&cfg.layers_path, &cfg.image, d_id, seq);
            Ok(fake_mother_handle(seq, dir))
        });
        let pool = Arc::new(MotherPool::new(3, spawner));

        assert_eq!(pool.schedule_replenish(&cfg, 42), 3);
        assert_eq!(pool.schedule_replenish(&cfg, 42), 0);

        for _ in 0..100 {
            if pool.stats().0 == 3 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(pool.stats(), (3, 0, 0, 3));
        assert_eq!(spawns.load(Ordering::SeqCst), 3);

        let drained = pool.shutdown();
        assert_eq!(drained.len(), 3);
        let dirs: Vec<PathBuf> = drained.iter().filter_map(|m| m.layer_dir.clone()).collect();
        drop(drained);
        for d in dirs {
            assert!(!d.exists(), "shutdown must delete ready layer {:?}", d);
        }
        assert!(pool.checkout().is_none());
        assert_eq!(pool.schedule_replenish(&cfg, 42), 0);
    }

    #[test]
    fn mother_pool_failure_sets_backoff() {
        let tmp = tempfile::TempDir::new().unwrap();
        let cfg = test_pool_config(tmp.path().to_path_buf(), 1);
        let spawner: MotherSpawner = Arc::new(|_, _, _| Err(anyhow::anyhow!("boom")));
        let pool = Arc::new(MotherPool::new(1, spawner));

        assert_eq!(pool.schedule_replenish(&cfg, 7), 1);
        for _ in 0..50 {
            if pool.stats().1 == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(pool.schedule_replenish(&cfg, 7), 0);
    }

    #[test]
    fn test_pool_rpc_message_types_roundtrip() {
        for mt in [
            MessageType::PoolEnsure,
            MessageType::PoolRemove,
            MessageType::PoolList,
            MessageType::PoolListResponse,
        ] {
            let msg = Message::new(mt, b"{}".to_vec());
            let bytes = msg.serialize().unwrap();
            let decoded = Message::deserialize(&bytes).unwrap();
            assert_eq!(decoded.msg_type, mt);
            assert_eq!(decoded.payload, b"{}");
        }
    }

    #[test]
    fn test_unified_supervisor_pool_zero_and_idle_exit() {
        let temp = tempfile::TempDir::new().unwrap();
        let sock = temp.path().join("supervisor.sock");
        let layers = temp.path().join("layers");
        let cfg = DaemonConfig {
            socket_path: sock.clone(),
            rootfs_path: PathBuf::new(),
            hardware_profile: None,
            metrics_port: 0,
            mother_name: "sandbox".to_string(),
            security_profile: "sandbox".to_string(),
            image: String::new(),
            max_sessions: 16,
            layers_path: layers,
            pool_size: 0,
        };

        let mut daemon = WarmDaemon::new_unified(cfg, Duration::from_millis(250)).unwrap();
        let handle = std::thread::spawn(move || daemon.run_test_loop());

        // Wait until responsive
        let mut ready = false;
        for _ in 0..30 {
            if ping_daemon(&sock).unwrap_or(false) {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(ready, "unified supervisor failed to respond to ping");

        // Pool list should be empty
        let pools = pool_list(&sock).unwrap();
        assert!(pools.is_empty());

        // Without active sessions or warm pools, supervisor must auto-exit after idle_grace
        handle.join().unwrap().unwrap();
        assert!(!sock.exists(), "supervisor socket should be cleaned up on idle exit");
    }
}
