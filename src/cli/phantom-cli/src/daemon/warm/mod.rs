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
    ChildPolicy, apply_child_landlock, drop_child_capabilities, resolve_child_policy,
    write_proc_file,
};
use crate::layer::{ChildLayer, LayerKind};
use crate::session::{SessionMeta, SessionState, SessionStore};

// SAFETY: libc is required for signal masking before fork to prevent race conditions
// where signals are delivered to the child before it can set up signal handlers.
use libc;

mod client;
mod handlers;
mod mother;
#[deny(unsafe_code)]
mod protocol;
mod relay_loop;
mod state;

pub use client::*;
pub use handlers::*;
pub use protocol::*;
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
}
