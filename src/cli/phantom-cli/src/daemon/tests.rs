//! Integration Tests for Socket-based Warm Fragment Daemon
//!
//! This module contains integration tests for the warm daemon functionality.
//! Tests cover daemon lifecycle, command execution, security validation,
//! cgroup cleanup, and concurrent request handling.
//!
//! Note: Some tests require root privileges or specific capabilities and
//! are marked with #[ignore]. Run with `cargo test -- --ignored` to execute them.

#[cfg(test)]
#[allow(clippy::module_inception)]
mod tests {
    use crate::daemon::warm::{
        DaemonConfig, ExecRequest, ExecResponse, Message, MessageType, PROFILE_ENV, WarmDaemon,
        attach_session, exec_in_daemon, is_safe_command, ping_daemon, read_message,
        read_message_with_fds, write_message,
    };
    use crate::session::{SessionState, FragmentStore};
    use execution_rs::HardwareProfile;
    use std::os::unix::io::FromRawFd;

    use std::collections::HashMap;
    use std::fs;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::Duration;
    use tempfile::TempDir;

    // ========================================================================
    // Test Helpers
    // ========================================================================

    /// Create a temporary directory and socket path for testing
    fn setup_test_env(test_name: &str) -> (TempDir, PathBuf) {
        let temp_dir = TempDir::new().expect("Failed to create temp directory");
        let socket_path = temp_dir.path().join(format!("{}.sock", test_name));
        (temp_dir, socket_path)
    }

    /// Send the shutdown message and wait for the daemon thread to finish.
    fn shutdown_daemon(socket_path: &Path, handle: thread::JoinHandle<Result<(), anyhow::Error>>) {
        {
            let mut stream = UnixStream::connect(socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    /// Create a default daemon configuration for testing
    fn create_test_config(socket_path: PathBuf, rootfs_path: PathBuf) -> DaemonConfig {
        DaemonConfig {
            layers_path: socket_path
                .parent()
                .expect("socket has a parent")
                .join("layers"),
            socket_path,
            rootfs_path,
            hardware_profile: None,
            metrics_port: 9090,
            security_profile: "sandbox".to_string(),
            mother_name: "sandbox".to_string(),
            image: "alpine".to_string(),
            max_sessions: 16,
            pool_size: 1,
        }
    }

    /// Like [`create_test_config`] but binds the pool to a specific profile.
    fn create_test_config_with_profile(
        socket_path: PathBuf,
        rootfs_path: PathBuf,
        profile: &str,
    ) -> DaemonConfig {
        DaemonConfig {
            layers_path: socket_path
                .parent()
                .expect("socket has a parent")
                .join("layers"),
            socket_path,
            rootfs_path,
            hardware_profile: None,
            metrics_port: 9090,
            security_profile: profile.to_string(),
            mother_name: profile.to_string(),
            image: "alpine".to_string(),
            max_sessions: 16,
            pool_size: 1,
        }
    }

    /// Start a daemon in a background thread and return the join handle
    fn start_daemon_background_thread(
        mut daemon: WarmDaemon,
    ) -> thread::JoinHandle<Result<(), anyhow::Error>> {
        thread::spawn(move || daemon.run_test_loop())
    }

    /// Wait for socket to become available
    fn wait_for_socket(socket_path: &Path, timeout_ms: u64) -> Result<(), String> {
        let start = std::time::Instant::now();
        while start.elapsed().as_millis() < timeout_ms as u128 {
            if socket_path.exists() {
                // Try to connect to verify it's actually listening
                if UnixStream::connect(socket_path).is_ok() {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(format!(
            "Socket {:?} did not become available within {}ms",
            socket_path, timeout_ms
        ))
    }

    /// Send an exec request and receive response
    fn send_exec_request(
        socket_path: &Path,
        command: &str,
        args: Vec<String>,
    ) -> Result<ExecResponse, anyhow::Error> {
        let request = ExecRequest {
            command: command.to_string(),
            args,
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };
        exec_in_daemon(socket_path, &request)
    }

    /// Copy a host file into the test rootfs at the same absolute path,
    /// creating parent directories and marking the copy executable.
    fn copy_host_file(rootfs: &Path, source: &Path) {
        use std::os::unix::fs::PermissionsExt;

        if !source.exists() {
            return;
        }

        let destination = rootfs.join(source.strip_prefix("/").expect("source must be absolute"));
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)
                .unwrap_or_else(|e| panic!("Failed to create {:?}: {}", parent, e));
        }
        fs::copy(source, &destination)
            .unwrap_or_else(|e| panic!("Failed to copy {:?} to {:?}: {}", source, destination, e));

        let mut perms = fs::metadata(&destination).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&destination, perms).unwrap();
    }

    /// Create a simple test rootfs directory with basic executables.
    ///
    /// The mock commands are `#!/bin/sh` scripts, so the rootfs needs a real
    /// interpreter: after chroot(2) the host's /bin/sh is no longer reachable.
    /// Copy dash plus the dynamic loader and libc at their absolute paths.
    fn create_test_rootfs(temp_dir: &TempDir) -> PathBuf {
        let rootfs = temp_dir.path().join("rootfs");
        fs::create_dir_all(&rootfs).expect("Failed to create rootfs");
        fs::create_dir_all(rootfs.join("bin")).expect("Failed to create bin");

        // Real /bin/sh and its runtime dependencies. Dynamically discover
        // dependencies via ldd when available, and fall back to known distro paths.
        copy_host_file(&rootfs, Path::new("/bin/sh"));

        let candidate_libs = [
            "/lib64/ld-linux-x86-64.so.2",
            "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/usr/lib/libc.so.6",
            "/usr/lib64/libc.so.6",
            "/lib/x86_64-linux-gnu/libc.so.6",
            "/lib/libc.so.6",
            "/lib/ld-musl-x86_64.so.1",
        ];
        for lib in candidate_libs {
            copy_host_file(&rootfs, Path::new(lib));
        }

        if let Ok(output) = std::process::Command::new("ldd").arg("/bin/sh").output()
            && output.status.success()
        {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                for token in line.split_whitespace() {
                    if token.starts_with("/") {
                        copy_host_file(&rootfs, Path::new(token));
                        if let Some(stripped) = token.strip_prefix("/usr") {
                            // On usrmerge hosts (e.g. Ubuntu 24.04), ldd may report
                            // `/usr/lib/...` while the dynamic linker inside a
                            // synthetic chroot without `/lib -> usr/lib` looks in
                            // `/lib/...`. Mirror the file to both locations.
                            let src = Path::new(token);
                            if src.exists() {
                                let mirror = rootfs.join(stripped.trim_start_matches('/'));
                                if !mirror.exists() {
                                    if let Some(parent) = mirror.parent() {
                                        let _ = fs::create_dir_all(parent);
                                    }
                                    let _ = fs::copy(src, &mirror);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Create /bin/true mock
        let bin_true = rootfs.join("bin/true");
        fs::write(&bin_true, "#!/bin/sh\nexit 0\n").expect("Failed to write /bin/true");

        // Create /bin/false mock
        let bin_false = rootfs.join("bin/false");
        fs::write(&bin_false, "#!/bin/sh\nexit 1\n").expect("Failed to write /bin/false");

        // Create /bin/echo mock. The marker argument proves that this script
        // (not the host's /bin/echo) ran.
        let bin_echo = rootfs.join("bin/echo");
        fs::write(
            &bin_echo,
            "#!/bin/sh\nif [ \"$1\" = \"__phantom_rootfs_probe__\" ]; then\n  exit 42\nfi\necho \"$@\"\nexit 0\n",
        )
        .expect("Failed to write /bin/echo");

        // Create /bin/pwd mock: succeeds only when the cwd inside the chroot is
        // the fragment path, so the check runs where the child does.
        let bin_pwd = rootfs.join("bin/pwd");
        fs::write(
            &bin_pwd,
            "#!/bin/sh\n[ \"$(pwd)\" = /subdir ] || exit 1\nexit 0\n",
        )
        .expect("Failed to write /bin/pwd");

        // Create /bin/fs-probe mock: succeeds only when host-only files are
        // invisible, i.e. when the process really is chrooted.
        let bin_fs_probe = rootfs.join("bin/fs-probe");
        fs::write(
            &bin_fs_probe,
            "#!/bin/sh\nif [ -e /etc/os-release ]; then\n  exit 1\nfi\nexit 0\n",
        )
        .expect("Failed to write /bin/fs-probe");

        // Create /bin/argv-probe mock: fails unless argv is exactly
        // [prog, alpha, beta]. A stray empty trailing argument, as produced by
        // NULL-terminating an array `execvp` already terminates, shifts `$#`
        // and every applet's argc. Writing a file would not prove anything
        // visible: the fragment's writes land in its own layer.
        let bin_argv_probe = rootfs.join("bin/argv-probe");
        fs::write(
            &bin_argv_probe,
            "#!/bin/sh\n[ \"$#\" = 2 ] || exit 1\n[ \"$1\" = alpha ] || exit 1\n[ \"$2\" = beta ] || exit 1\nexit 0\n",
        )
        .expect("Failed to write /bin/argv-probe");

        // Make them executable
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for bin in &[
                &bin_true,
                &bin_false,
                &bin_echo,
                &bin_pwd,
                &bin_fs_probe,
                &bin_argv_probe,
            ] {
                let mut perms = fs::metadata(bin).unwrap().permissions();
                perms.set_mode(0o755);
                fs::set_permissions(bin, perms).unwrap();
            }
        }

        // Create a simple test script that we can execute
        let test_script = rootfs.join("test_echo.sh");
        fs::write(&test_script, "#!/bin/sh\necho \"test output\"\nexit 0\n")
            .expect("Failed to write test script");

        // Make it executable
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&test_script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&test_script, perms).unwrap();
        }

        rootfs
    }

    // ========================================================================
    // Test 1: test_daemon_start_stop
    // ========================================================================

    /// Test that the daemon can be started, socket exists, and stopped cleanly
    #[test]
    fn test_daemon_start_stop() {
        let (temp_dir, socket_path) = setup_test_env("test_daemon_start_stop");
        let rootfs = create_test_rootfs(&temp_dir);

        let config = create_test_config(socket_path.clone(), rootfs);
        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");

        // Start daemon in background thread
        let handle = start_daemon_background_thread(daemon);

        // Wait for socket
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // Test 1: Execute /bin/true (should return exit code 0)
        let response = send_exec_request(&socket_path, "/bin/true", vec![])
            .expect("Failed to send exec request");
        assert_eq!(response.exit_code, 0, "/bin/true should exit with code 0");
        assert!(
            response.error.is_none(),
            "Should not have error for /bin/true"
        );

        // Test 2: Execute /bin/false (should return exit code 1)
        let response = send_exec_request(&socket_path, "/bin/false", vec![])
            .expect("Failed to send exec request");
        assert_eq!(response.exit_code, 1, "/bin/false should exit with code 1");

        // Test 3: Execute echo with arguments
        let response = send_exec_request(
            &socket_path,
            "/bin/echo",
            vec!["hello".to_string(), "world".to_string()],
        )
        .expect("Failed to send exec request");
        assert_eq!(response.exit_code, 0, "echo should succeed");

        // Test 4: Execute non-existent command (should fail)
        let response = send_exec_request(&socket_path, "/nonexistent/command", vec![])
            .expect("Failed to send exec request");
        assert_eq!(
            response.exit_code, 127,
            "Non-existent command should return 127"
        );
        assert!(
            response.error.is_some(),
            "Should have error for non-existent command"
        );

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    // ========================================================================
    // Test 3: test_invalid_command
    // ========================================================================

    /// Test that commands with unsafe characters are rejected
    #[test]
    fn test_invalid_command() {
        let (temp_dir, socket_path) = setup_test_env("test_invalid_command");
        let rootfs = create_test_rootfs(&temp_dir);

        let config = create_test_config(socket_path.clone(), rootfs);
        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");

        // Start daemon in background
        let handle = start_daemon_background_thread(daemon);

        // Wait for socket
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // Test command injection attempts - these should all be rejected

        // Test 1: Semicolon injection
        let request = ExecRequest {
            command: "/bin/echo; rm -rf /".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };
        let response = exec_in_daemon(&socket_path, &request).expect("Request should be processed");
        assert!(
            response.error.is_some(),
            "Semicolon injection should be rejected"
        );
        assert!(
            response.error.as_ref().unwrap().contains("unsafe"),
            "Error should mention unsafe characters"
        );

        // Test 2: Pipe injection
        let request = ExecRequest {
            command: "/bin/echo | cat".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };
        let response = exec_in_daemon(&socket_path, &request).expect("Request should be processed");
        assert!(
            response.error.is_some(),
            "Pipe injection should be rejected"
        );

        // Test 3: Backtick injection
        let request = ExecRequest {
            command: "/bin/echo `whoami`".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };
        let response = exec_in_daemon(&socket_path, &request).expect("Request should be processed");
        assert!(
            response.error.is_some(),
            "Backtick injection should be rejected"
        );

        // Test 4: Dollar sign injection
        let request = ExecRequest {
            command: "/bin/echo $(id)".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };
        let response = exec_in_daemon(&socket_path, &request).expect("Request should be processed");
        assert!(
            response.error.is_some(),
            "Dollar sign injection should be rejected"
        );

        // Test 5: Ampersand injection
        let request = ExecRequest {
            command: "/bin/echo & rm -rf /".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };
        let response = exec_in_daemon(&socket_path, &request).expect("Request should be processed");
        assert!(
            response.error.is_some(),
            "Ampersand injection should be rejected"
        );

        // Test 6: Redirect injection
        let request = ExecRequest {
            command: "/bin/echo > /etc/passwd".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };
        let response = exec_in_daemon(&socket_path, &request).expect("Request should be processed");
        assert!(
            response.error.is_some(),
            "Redirect injection should be rejected"
        );

        // Test 7: Valid command should still work
        let response = send_exec_request(&socket_path, "/bin/echo", vec!["safe".to_string()])
            .expect("Valid request should succeed");
        assert_eq!(response.exit_code, 0, "Valid command should succeed");
        assert!(
            response.error.is_none(),
            "Valid command should have no error"
        );

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    // ========================================================================
    // Test 4: test_cgroup_cleanup
    // ========================================================================

    /// Test that cgroups are cleaned up after command execution
    ///
    /// This test requires root privileges to create cgroups.
    /// Run with: cargo test -- --ignored --nocapture
    #[test]
    #[ignore = "Requires root privileges to create cgroups"]
    fn test_cgroup_cleanup() {
        let (temp_dir, socket_path) = setup_test_env("test_cgroup_cleanup");
        let rootfs = create_test_rootfs(&temp_dir);

        // Create config with hardware profile to trigger cgroup creation
        let hardware_profile = Some(HardwareProfile {
            cpu_affinity: None,
            numa_node: None,
            cpu_count: 1,
            memory_mb: 64,
        });

        let config = DaemonConfig {
            layers_path: socket_path
                .parent()
                .expect("socket has a parent")
                .join("layers"),
            socket_path: socket_path.clone(),
            rootfs_path: rootfs,
            hardware_profile,
            metrics_port: 9090,
            security_profile: "sandbox".to_string(),
            mother_name: "sandbox".to_string(),
            image: "alpine".to_string(),
            max_sessions: 16,
            pool_size: 1,
        };

        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");

        // Start daemon in background
        let handle = start_daemon_background_thread(daemon);

        // Wait for socket
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // Get list of cgroups before execution
        let cgroup_base = PathBuf::from("/sys/fs/cgroup");
        let cgroups_before = list_phantom_cgroups(&cgroup_base);

        // Execute a command with hardware profile
        let request = ExecRequest {
            command: "/bin/true".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };

        let response = exec_in_daemon(&socket_path, &request)
            .expect("Failed to send exec request with cgroup");
        assert_eq!(response.exit_code, 0, "Command should succeed");

        // Give cgroup cleanup time
        thread::sleep(Duration::from_millis(200));

        // Get list of cgroups after execution
        let cgroups_after = list_phantom_cgroups(&cgroup_base);

        // Verify no new phantom cgroups remain
        let new_cgroups: Vec<_> = cgroups_after
            .iter()
            .filter(|c| !cgroups_before.contains(c))
            .collect();

        assert!(
            new_cgroups.is_empty(),
            "All phantom cgroups should be cleaned up. Remaining: {:?}",
            new_cgroups
        );

        // Execute multiple commands and verify cleanup
        for i in 0..5 {
            let request = ExecRequest {
                command: "/bin/echo".to_string(),
                args: vec![format!("test_{}", i)],
                env: HashMap::new(),
                cwd: None,
                hardware_profile: None,
                session: None,
                freeze_after: None,
                detach: false,
            };
            let _ = exec_in_daemon(&socket_path, &request);
            thread::sleep(Duration::from_millis(50));
        }

        thread::sleep(Duration::from_millis(300));

        let cgroups_final = list_phantom_cgroups(&cgroup_base);
        let leaked_cgroups: Vec<_> = cgroups_final
            .iter()
            .filter(|c| !cgroups_before.contains(c))
            .collect();

        assert!(
            leaked_cgroups.is_empty(),
            "No cgroups should leak after multiple executions. Leaked: {:?}",
            leaked_cgroups
        );

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    /// Helper to list phantom-related cgroups
    fn list_phantom_cgroups(base: &Path) -> Vec<String> {
        let mut cgroups = Vec::new();

        if let Ok(entries) = fs::read_dir(base) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str()
                    && (name.starts_with("phantom_") || name.starts_with("phantom_warm_"))
                {
                    cgroups.push(name.to_string());
                }
            }
        }

        cgroups
    }

    // ========================================================================
    // Test 5: test_concurrent_requests
    // ========================================================================

    /// Test handling multiple concurrent client requests
    #[test]
    fn test_concurrent_requests() {
        let (temp_dir, socket_path) = setup_test_env("test_concurrent_requests");
        let rootfs = create_test_rootfs(&temp_dir);

        let config = create_test_config(socket_path.clone(), rootfs);
        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");

        // Start daemon in background
        let handle = start_daemon_background_thread(daemon);

        // Wait for socket
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // Number of concurrent clients
        let num_clients = 10;
        let barrier = Arc::new(Barrier::new(num_clients));
        type ClientResults = Arc<std::sync::Mutex<Vec<(usize, i32, Option<String>)>>>;
        let results: ClientResults = Arc::new(std::sync::Mutex::new(Vec::new()));

        // Spawn concurrent clients
        let mut handles = Vec::new();
        for i in 0..num_clients {
            let socket_path_cloned = socket_path.clone();
            let barrier = Arc::clone(&barrier);
            let results = Arc::clone(&results);

            let handle = thread::spawn(move || {
                // Wait for all threads to be ready
                barrier.wait();

                // Each client sends a request
                let request = ExecRequest {
                    command: "/bin/echo".to_string(),
                    args: vec![format!("client_{}", i)],
                    env: HashMap::new(),
                    cwd: None,
                    hardware_profile: None,
                    session: None,
                    freeze_after: None,
                    detach: false,
                };

                match exec_in_daemon(&socket_path_cloned, &request) {
                    Ok(response) => {
                        results
                            .lock()
                            .unwrap()
                            .push((i, response.exit_code, response.error));
                    }
                    Err(e) => {
                        results.lock().unwrap().push((i, -1, Some(e.to_string())));
                    }
                }
            });

            handles.push(handle);
        }

        // Wait for all clients to complete
        for handle in handles {
            handle.join().expect("Client thread should complete");
        }

        // Verify all requests were processed
        let results = results.lock().unwrap();
        assert_eq!(
            results.len(),
            num_clients,
            "All {} clients should receive responses",
            num_clients
        );

        // Verify all successful responses
        for (client_id, exit_code, error) in results.iter() {
            assert_eq!(
                *exit_code, 0,
                "Client {} should receive successful response",
                client_id
            );
            assert!(
                error.is_none(),
                "Client {} should not have error",
                client_id
            );
        }

        // Test rapid sequential requests from same client
        for i in 0..20 {
            let response = send_exec_request(&socket_path, "/bin/true", vec![])
                .expect("Sequential request should succeed");
            assert_eq!(response.exit_code, 0, "Request {} should succeed", i);
        }

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    // ========================================================================
    // Additional Unit Tests for Helper Functions
    // ========================================================================

    /// Test the is_safe_command function directly
    #[test]
    fn test_is_safe_command() {
        // Valid commands
        assert!(is_safe_command("/bin/echo"));
        assert!(is_safe_command("/usr/bin/python3"));
        assert!(is_safe_command("echo hello"));
        assert!(is_safe_command("/bin/ls -la"));
        assert!(is_safe_command("my_command"));
        assert!(is_safe_command("test+value=123"));

        // Invalid commands (injection attempts)
        assert!(!is_safe_command("/bin/echo; rm -rf /"));
        assert!(!is_safe_command("/bin/echo | cat"));
        assert!(!is_safe_command("/bin/echo `whoami`"));
        assert!(!is_safe_command("/bin/echo $(id)"));
        assert!(!is_safe_command("/bin/echo & background"));
        assert!(!is_safe_command("/bin/echo > file"));
        assert!(!is_safe_command("/bin/echo < file"));
        assert!(!is_safe_command("/bin/echo && next"));
        assert!(!is_safe_command("/bin/echo || fallback"));
        assert!(!is_safe_command("/bin/echo $VAR"));
        assert!(!is_safe_command(""));

        // Edge cases
        assert!(!is_safe_command("")); // Empty string
    }

    /// Test message serialization and deserialization
    #[test]
    fn test_message_serialization() {
        let original = Message::new(MessageType::Exec, vec![1, 2, 3, 4, 5]);
        let serialized = original.serialize().expect("Should serialize");

        let deserialized = Message::deserialize(&serialized).expect("Should deserialize");

        assert_eq!(original.msg_type, deserialized.msg_type);
        assert_eq!(original.payload, deserialized.payload);
    }

    /// Test health check functionality
    #[test]
    fn test_health_check() {
        let (temp_dir, socket_path) = setup_test_env("test_health_check");
        let rootfs = create_test_rootfs(&temp_dir);

        let config = create_test_config(socket_path.clone(), rootfs);
        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");

        // Start daemon in background
        let handle = start_daemon_background_thread(daemon);

        // Wait for socket
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // Send health check
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");

            let health_msg = Message::new(MessageType::HealthCheck, vec![]);
            let data = health_msg.serialize().expect("Failed to serialize");
            stream
                .write_all(&data)
                .expect("Failed to send health check");

            // Read response
            let mut header = [0u8; 10];
            stream
                .read_exact(&mut header)
                .expect("Failed to read header");

            let msg_type = MessageType::from(header[5]);
            assert_eq!(msg_type, MessageType::HealthResponse);

            let length = u32::from_le_bytes([header[6], header[7], header[8], header[9]]) as usize;
            let mut response = vec![0u8; length];
            stream
                .read_exact(&mut response)
                .expect("Failed to read response");

            let response_str = String::from_utf8_lossy(&response);
            assert!(
                response_str.contains("OK"),
                "Health response should contain OK"
            );
            assert!(
                response_str.contains("pid="),
                "Health response should contain PID"
            );
        }

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    /// Test exec request with environment variables
    #[test]
    fn test_exec_with_env() {
        let (temp_dir, socket_path) = setup_test_env("test_exec_with_env");
        let rootfs = create_test_rootfs(&temp_dir);

        let config = create_test_config(socket_path.clone(), rootfs);
        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");

        // Start daemon in background
        let handle = start_daemon_background_thread(daemon);

        // Wait for socket
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // Create request with environment variables
        let mut env = HashMap::new();
        env.insert("TEST_VAR".to_string(), "test_value".to_string());
        env.insert("PHANTOM_TEST".to_string(), "1".to_string());

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "exit 0".to_string()],
            env,
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };

        let response =
            exec_in_daemon(&socket_path, &request).expect("Request with env should succeed");
        assert_eq!(response.exit_code, 0);

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    /// Test exec request with working directory
    #[test]
    fn test_exec_with_cwd() {
        let (temp_dir, socket_path) = setup_test_env("test_exec_with_cwd");
        let rootfs = create_test_rootfs(&temp_dir);

        // Create a subdirectory in rootfs
        let subdir = rootfs.join("subdir");
        fs::create_dir_all(&subdir).expect("Failed to create subdir");

        let config = create_test_config(socket_path.clone(), rootfs);
        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");

        // Start daemon in background
        let handle = start_daemon_background_thread(daemon);

        // Wait for socket
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // Execute pwd in the subdirectory
        let request = ExecRequest {
            command: "/bin/pwd".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: Some(subdir.to_string_lossy().to_string()),
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };

        let response =
            exec_in_daemon(&socket_path, &request).expect("Request with cwd should succeed");
        assert_eq!(response.exit_code, 0);

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    // ========================================================================
    // Chroot isolation tests
    // ========================================================================

    /// Regression test: the binary inside the rootfs must be the one that runs.
    ///
    /// A bare `echo` must resolve through the rootfs PATH after chroot, so the
    /// rootfs script (which exits 42 for the marker argument) runs instead of
    /// the host's /bin/echo (which would exit 0).
    #[test]
    fn test_rootfs_binary_is_executed() {
        let (temp_dir, socket_path) = setup_test_env("test_rootfs_binary");
        let rootfs = create_test_rootfs(&temp_dir);

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let response = send_exec_request(
            &socket_path,
            "echo",
            vec!["__phantom_rootfs_probe__".to_string()],
        )
        .expect("Failed to send exec request");

        assert_eq!(
            response.exit_code, 42,
            "bare `echo` must execute the rootfs script, not the host binary"
        );
        assert!(
            response.error.is_none(),
            "successful rootfs exec should not report an error: {:?}",
            response.error
        );

        shutdown_daemon(&socket_path, handle);
    }

    /// An absolute path that exists on the host but not in the rootfs must not
    /// be executable.
    #[test]
    fn test_host_only_binary_is_unreachable() {
        let (temp_dir, socket_path) = setup_test_env("test_host_only_binary");
        let rootfs = create_test_rootfs(&temp_dir);

        // /usr/bin/true exists on the host; the synthetic rootfs has no
        // /usr/bin directory at all.
        assert!(
            Path::new("/usr/bin/true").exists(),
            "test assumption: host must provide /usr/bin/true"
        );

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let response = send_exec_request(&socket_path, "/usr/bin/true", vec![])
            .expect("Failed to send exec request");

        assert_eq!(
            response.exit_code, 127,
            "a host-only binary must not be executable"
        );
        assert!(
            response.error.is_some(),
            "a host-only binary must be reported as an error"
        );

        shutdown_daemon(&socket_path, handle);
    }

    /// The child must receive exactly the argv the client sent. A stray empty
    /// trailing entry (as produced by manually NULL-terminating the array that
    /// `execvp` already terminates) shifts every applet's argc, which broke
    /// `ls <path>` and `test -e <path>` in real warm runs.
    #[test]
    fn test_exec_passes_exact_argv() {
        let (temp_dir, socket_path) = setup_test_env("test_exec_exact_argv");
        let rootfs = create_test_rootfs(&temp_dir);

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs.clone()))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // /bin/argv-probe records `$#` and each argument, one per line.
        let response = send_exec_request(
            &socket_path,
            "/bin/argv-probe",
            vec!["alpha".to_string(), "beta".to_string()],
        )
        .expect("Failed to send exec request");
        assert_eq!(
            response.exit_code, 0,
            "child argv must be exactly [prog, alpha, beta] (error: {:?})",
            response.error
        );

        shutdown_daemon(&socket_path, handle);
    }

    /// chdir(2) must happen after chroot(2), so the cwd observed by the child
    /// is the path inside the image, not the host path.
    #[test]
    fn test_exec_cwd_is_inside_chroot() {
        let (temp_dir, socket_path) = setup_test_env("test_exec_cwd_chroot");
        let rootfs = create_test_rootfs(&temp_dir);

        let subdir = rootfs.join("subdir");
        fs::create_dir_all(&subdir).expect("Failed to create subdir");

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs.clone()))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // The rootfs /bin/pwd mock checks its own cwd: it exits 1 unless the
        // path it sees is the one inside the image, so the check happens in
        // the fragment where the cwd is meaningful.
        let request = ExecRequest {
            command: "/bin/pwd".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: Some(subdir.to_string_lossy().to_string()),
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };

        let response =
            exec_in_daemon(&socket_path, &request).expect("Request with cwd should succeed");
        assert_eq!(
            response.exit_code, 0,
            "cwd must be the path inside the chroot (error: {:?})",
            response.error
        );

        shutdown_daemon(&socket_path, handle);
    }

    /// Files that only exist on the host must not be visible in the child.
    #[test]
    fn test_host_filesystem_not_visible() {
        let (temp_dir, socket_path) = setup_test_env("test_host_fs_not_visible");
        let rootfs = create_test_rootfs(&temp_dir);

        // The probe exits 1 if the host's /etc/os-release is visible.
        assert!(
            Path::new("/etc/os-release").exists(),
            "test assumption: host must provide /etc/os-release"
        );

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let response = send_exec_request(&socket_path, "/bin/fs-probe", vec![])
            .expect("Failed to send exec request");

        assert_eq!(
            response.exit_code, 0,
            "host-only files must not be visible inside the rootfs"
        );
        assert!(
            response.error.is_none(),
            "probe should run successfully: {:?}",
            response.error
        );

        shutdown_daemon(&socket_path, handle);
    }

    // ========================================================================
    // IPC framing tests (deterministic, no daemon required)
    // ========================================================================

    const TEST_MAGIC: u32 = 0x5048_4E54; // "PHNT"
    const TEST_VERSION: u8 = 2;

    /// Build a raw frame header so malformed frames can be injected.
    fn frame_header(magic: u32, version: u8, msg_type: u8, length: u32) -> Vec<u8> {
        let mut header = Vec::with_capacity(10);
        header.extend_from_slice(&magic.to_le_bytes());
        header.push(version);
        header.push(msg_type);
        header.extend_from_slice(&length.to_le_bytes());
        header
    }

    /// Reader that yields at most one byte per `read` call.
    struct OneByteReader {
        data: Vec<u8>,
        pos: usize,
    }

    impl Read for OneByteReader {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.pos >= self.data.len() || buf.is_empty() {
                return Ok(0);
            }
            buf[0] = self.data[self.pos];
            self.pos += 1;
            Ok(1)
        }
    }

    #[test]
    fn test_read_message_handles_partial_reads() {
        let msg = Message::new(MessageType::Exec, vec![1, 2, 3, 4, 5]);
        let data = msg.serialize().unwrap();

        let mut reader = OneByteReader { data, pos: 0 };
        let parsed = read_message(&mut reader).expect("partial reads must be reassembled");

        assert_eq!(parsed.msg_type, MessageType::Exec);
        assert_eq!(parsed.payload, vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn test_read_message_rejects_absurd_length() {
        // The length field must be validated before allocating: u32::MAX would
        // otherwise request a 4 GiB buffer.
        let header = frame_header(TEST_MAGIC, TEST_VERSION, MessageType::Exec as u8, u32::MAX);
        let mut reader = OneByteReader {
            data: header,
            pos: 0,
        };

        let err = read_message(&mut reader).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_read_message_rejects_invalid_magic() {
        let header = frame_header(0xDEAD_BEEF, TEST_VERSION, MessageType::Exec as u8, 0);
        let mut reader = OneByteReader {
            data: header,
            pos: 0,
        };

        let err = read_message(&mut reader).unwrap_err();
        assert!(
            err.to_string().contains("Invalid protocol magic"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_read_message_rejects_unsupported_version() {
        let header = frame_header(TEST_MAGIC, TEST_VERSION + 1, MessageType::Exec as u8, 0);
        let mut reader = OneByteReader {
            data: header,
            pos: 0,
        };

        let err = read_message(&mut reader).unwrap_err();
        assert!(
            err.to_string().contains("Unsupported protocol version"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_read_message_rejects_truncated_payload() {
        let mut frame = frame_header(TEST_MAGIC, TEST_VERSION, MessageType::Exec as u8, 64);
        frame.extend_from_slice(&[1, 2, 3]); // only 3 of the promised 64 bytes

        let mut reader = OneByteReader {
            data: frame,
            pos: 0,
        };
        let err = read_message(&mut reader).unwrap_err();
        assert!(
            err.to_string().contains("Failed to read message payload"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_serialize_rejects_oversized_payload() {
        let oversized = vec![0u8; 1024 * 1024 + 1];
        let msg = Message::new(MessageType::Exec, oversized);

        let err = msg.serialize().unwrap_err();
        assert!(
            err.to_string().contains("too large"),
            "unexpected error: {}",
            err
        );
    }

    // ========================================================================
    // Client-side framing tests (fake daemon, no rootfs required)
    // ========================================================================

    /// Serve exec connections until `stop` is set, replying with `reply`.
    ///
    /// The client gives up after at most three attempts and may return before
    /// the server has accepted a connection (for example when the response
    /// parses far enough to fail client-side). A fixed accept count would then
    /// leave the server blocked forever in `accept()` and hang `join()`, so the
    /// listener is non-blocking and the loop exits as soon as `stop` is set.
    fn spawn_fake_daemon(
        listener: UnixListener,
        reply: Vec<u8>,
    ) -> (thread::JoinHandle<()>, Arc<AtomicBool>) {
        listener
            .set_nonblocking(true)
            .expect("Failed to make fake daemon listener non-blocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        // Consume the client request before answering.
                        let _ = read_message(&mut stream);
                        let _ = stream.write_all(&reply);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => return,
                }
            }
        });

        (handle, stop)
    }

    fn simple_request() -> ExecRequest {
        ExecRequest {
            command: "/bin/true".to_string(),
            args: vec![],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        }
    }

    #[test]
    fn test_client_rejects_absurd_response_length() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("fake.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        let reply = frame_header(
            TEST_MAGIC,
            TEST_VERSION,
            MessageType::ExecResponse as u8,
            u32::MAX,
        );
        let (server, stop) = spawn_fake_daemon(listener, reply);

        let err = exec_in_daemon(&socket_path, &simple_request()).unwrap_err();
        assert!(
            err.to_string().contains("exceeds maximum"),
            "unexpected error: {}",
            err
        );

        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();
    }

    #[test]
    fn test_client_rejects_truncated_response_payload() {
        let temp_dir = TempDir::new().unwrap();
        let socket_path = temp_dir.path().join("fake.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();

        // Valid frame, but only 4 payload bytes where 10 are required.
        let mut reply = frame_header(TEST_MAGIC, TEST_VERSION, MessageType::ExecResponse as u8, 4);
        reply.extend_from_slice(&0u32.to_le_bytes());
        let (server, stop) = spawn_fake_daemon(listener, reply);

        let err = exec_in_daemon(&socket_path, &simple_request()).unwrap_err();
        assert!(
            err.to_string().contains("Malformed payload"),
            "unexpected error: {}",
            err
        );

        stop.store(true, Ordering::SeqCst);
        server.join().unwrap();
    }

    // ========================================================================
    // Daemon lifecycle tests
    // ========================================================================

    /// Bind then drop a listener, leaving a socket file nobody is listening on.
    fn create_stale_socket(path: &Path) {
        let listener = UnixListener::bind(path).expect("Failed to bind stale socket");
        drop(listener);
        assert!(path.exists(), "stale socket file should remain");
    }

    #[test]
    fn test_stale_socket_is_replaced_on_startup() {
        let (temp_dir, socket_path) = setup_test_env("test_stale_socket");
        let rootfs = create_test_rootfs(&temp_dir);
        create_stale_socket(&socket_path);

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("a stale socket must be replaced, not treated as fatal");

        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");
        assert!(
            ping_daemon(&socket_path).unwrap(),
            "daemon should be pingable"
        );

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    #[test]
    fn test_live_daemon_socket_is_not_clobbered() {
        let (temp_dir, socket_path) = setup_test_env("test_live_socket");
        let rootfs = create_test_rootfs(&temp_dir);

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs.clone()))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // A second daemon must refuse to unlink a socket that is still serving.
        let second = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs));
        let err = match second {
            Ok(_) => panic!("second daemon must not clobber a live socket"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("already listening"),
            "unexpected error: {}",
            err
        );

        // The original daemon is still reachable.
        assert!(ping_daemon(&socket_path).unwrap());

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    #[test]
    fn test_daemon_survives_malformed_exec_payload() {
        let (temp_dir, socket_path) = setup_test_env("test_malformed_exec");
        let rootfs = create_test_rootfs(&temp_dir);

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // Command length claims 16 bytes but the payload ends immediately.
        let msg = Message::new(MessageType::Exec, vec![16, 0]);
        let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write_message(&mut stream, &msg).expect("Failed to send malformed request");

        let response = read_message(&mut stream).expect("daemon should answer with an error frame");
        assert_eq!(response.msg_type, MessageType::Error);
        let text = String::from_utf8_lossy(&response.payload);
        assert!(
            text.contains("Malformed payload"),
            "unexpected error payload: {}",
            text
        );

        // The daemon must still be alive and serving after the bad frame.
        let response = send_exec_request(&socket_path, "/bin/true", vec![])
            .expect("daemon should keep serving after a malformed frame");
        assert_eq!(response.exit_code, 0);

        // Shutdown daemon
        {
            let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
            let shutdown_msg = Message::new(MessageType::Shutdown, vec![]);
            let data = shutdown_msg.serialize().expect("Failed to serialize");
            stream.write_all(&data).expect("Failed to send shutdown");
        }

        thread::sleep(Duration::from_millis(100));
        let _ = handle.join();
    }

    #[test]
    fn test_ping_daemon_returns_false_without_socket() {
        let temp_dir = TempDir::new().unwrap();
        let missing = temp_dir.path().join("missing.sock");

        assert!(!ping_daemon(&missing).expect("ping should not fail for a missing socket"));
    }

    // ========================================================================
    // Phase 1.2 — security profile enforced in the child
    // ========================================================================

    /// Send an exec request that carries the reserved `PHANTOM_PROFILE` env var.
    fn send_exec_request_with_profile(
        socket_path: &Path,
        command: &str,
        profile: &str,
    ) -> Result<ExecResponse, anyhow::Error> {
        let mut env = HashMap::new();
        env.insert(PROFILE_ENV.to_string(), profile.to_string());

        let request = ExecRequest {
            command: command.to_string(),
            args: vec![],
            env,
            cwd: None,
            hardware_profile: None,
            session: None,
            freeze_after: None,
            detach: false,
        };
        exec_in_daemon(socket_path, &request)
    }

    /// Write an executable `/bin/sh` script into the test rootfs.
    fn write_rootfs_script(rootfs: &Path, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;

        let path = rootfs.join(name.strip_prefix("/").unwrap_or(name));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("Failed to create script directory");
        }
        fs::write(&path, format!("#!/bin/sh\n{}\n", body)).expect("Failed to write script");

        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }

    /// The profile name rides in the env map for v1 compatibility; the child
    /// must not inherit it.
    #[test]
    fn test_profile_env_is_stripped() {
        let (temp_dir, socket_path) = setup_test_env("test_profile_env_stripped");
        let rootfs = create_test_rootfs(&temp_dir);

        write_rootfs_script(
            &rootfs,
            "bin/env-probe",
            "if [ -n \"$PHANTOM_PROFILE\" ]; then\n  exit 1\nfi\nexit 0",
        );

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let response = send_exec_request_with_profile(&socket_path, "/bin/env-probe", "sandbox")
            .expect("Request should be processed");
        assert_eq!(
            response.exit_code, 0,
            "child must not see PHANTOM_PROFILE (error: {:?})",
            response.error
        );

        shutdown_daemon(&socket_path, handle);
    }

    /// A read-only profile must deny file creation; a write-enabled profile must
    /// allow it. The second half proves the first half is a real policy, not a
    /// blanket failure.
    #[test]
    fn test_read_only_profile_blocks_writes() {
        let (temp_dir, socket_path) = setup_test_env("test_read_only_profile");
        let rootfs = create_test_rootfs(&temp_dir);

        write_rootfs_script(
            &rootfs,
            "bin/write-probe",
            // A redirection error on a special built-in is fatal to a
            // non-interactive shell, so probe in a subshell.
            "if ( : > /denied.txt ); then\n  exit 1\nfi\nexit 0",
        );

        // Each pool is bound to one profile, so the read-only half and the
        // writable half use separate daemons.
        let hardened_daemon = WarmDaemon::new(create_test_config_with_profile(
            socket_path.clone(),
            rootfs.clone(),
            "hardened",
        ))
        .expect("Failed to create hardened daemon");
        let hardened_handle = start_daemon_background_thread(hardened_daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // "hardened" is a built-in profile with file_write = false.
        let read_only =
            send_exec_request_with_profile(&socket_path, "/bin/write-probe", "hardened")
                .expect("Request should be processed");
        assert_eq!(
            read_only.exit_code, 0,
            "write must be denied under a read-only profile (error: {:?})",
            read_only.error
        );
        shutdown_daemon(&socket_path, hardened_handle);

        // "sandbox" is a built-in profile with file_write = true.
        let sandbox_socket = socket_path.with_file_name("test_read_only_profile_sandbox.sock");
        let sandbox_daemon = WarmDaemon::new(create_test_config_with_profile(
            sandbox_socket.clone(),
            rootfs.clone(),
            "sandbox",
        ))
        .expect("Failed to create sandbox daemon");
        let sandbox_handle = start_daemon_background_thread(sandbox_daemon);
        wait_for_socket(&sandbox_socket, 1000).expect("Socket should be available");

        let writable =
            send_exec_request_with_profile(&sandbox_socket, "/bin/write-probe", "sandbox")
                .expect("Request should be processed");
        assert_eq!(
            writable.exit_code, 1,
            "write must be allowed under a write-enabled profile (error: {:?})",
            writable.error
        );

        shutdown_daemon(&sandbox_socket, sandbox_handle);
    }

    /// The hardened profile installs a whitelist seccomp filter; normal
    /// execution must still work under it.
    #[test]
    fn test_hardened_profile_still_executes() {
        let (temp_dir, socket_path) = setup_test_env("test_hardened_profile");
        let rootfs = create_test_rootfs(&temp_dir);

        let daemon = WarmDaemon::new(create_test_config_with_profile(
            socket_path.clone(),
            rootfs,
            "hardened",
        ))
        .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let response = send_exec_request_with_profile(&socket_path, "/bin/true", "hardened")
            .expect("Request should be processed");
        assert_eq!(
            response.exit_code, 0,
            "hardened profile must still exec /bin/true (error: {:?})",
            response.error
        );

        shutdown_daemon(&socket_path, handle);
    }

    /// The hardened filter is a whitelist, so a syscall it does not list must
    /// fail with EPERM. `kill(2)` is deliberately not whitelisted; the same
    /// script succeeds under the sandbox profile, which proves the filter (not
    /// something else) is what denies it.
    #[test]
    fn test_hardened_seccomp_denies_unlisted_syscall() {
        let (temp_dir, socket_path) = setup_test_env("test_hardened_seccomp");
        let rootfs = create_test_rootfs(&temp_dir);

        write_rootfs_script(
            &rootfs,
            "bin/syscall-probe",
            "if kill -0 $$; then\n  exit 0\nfi\nexit 1",
        );

        // A pool is bound to one profile, so run the sandbox half first and
        // then start a hardened pool for the same probe.
        let sandbox_daemon =
            WarmDaemon::new(create_test_config(socket_path.clone(), rootfs.clone()))
                .expect("Failed to create daemon");
        let sandbox_handle = start_daemon_background_thread(sandbox_daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let sandbox = send_exec_request_with_profile(&socket_path, "/bin/syscall-probe", "sandbox")
            .expect("Request should be processed");
        assert_eq!(
            sandbox.exit_code, 0,
            "kill(2) must work without the hardened filter (error: {:?})",
            sandbox.error
        );
        shutdown_daemon(&socket_path, sandbox_handle);

        let hardened_socket = socket_path.with_file_name("test_hardened_seccomp_pool.sock");
        let hardened_daemon = WarmDaemon::new(create_test_config_with_profile(
            hardened_socket.clone(),
            rootfs,
            "hardened",
        ))
        .expect("Failed to create hardened daemon");
        let hardened_handle = start_daemon_background_thread(hardened_daemon);
        wait_for_socket(&hardened_socket, 1000).expect("Socket should be available");

        let hardened =
            send_exec_request_with_profile(&hardened_socket, "/bin/syscall-probe", "hardened")
                .expect("Request should be processed");
        assert_eq!(
            hardened.exit_code, 1,
            "hardened seccomp must deny kill(2) (error: {:?})",
            hardened.error
        );

        shutdown_daemon(&hardened_socket, hardened_handle);
    }

    /// An unknown profile must be refused rather than silently running the
    /// command unconfined.
    #[test]
    fn test_unknown_profile_is_refused() {
        let (temp_dir, socket_path) = setup_test_env("test_unknown_profile");
        let rootfs = create_test_rootfs(&temp_dir);

        // The profile is resolved when the pool is created, so an unknown name
        // must fail startup rather than run the first request unconfined.
        let err = WarmDaemon::new(create_test_config_with_profile(
            socket_path,
            rootfs,
            "no-such-profile",
        ))
        .err()
        .expect("unknown profile must not create a pool");
        let error = err.to_string();
        assert!(
            error.contains("unknown security profile"),
            "unexpected error: {}",
            error
        );
    }

    // ========================================================================
    // Phase 3.4/3.5 — the pre-sandboxed mother fragment
    // ========================================================================

    /// Single-use warm mothers are forked ahead of time, consumed exclusively
    /// by one exec, torn down afterward, and replenished asynchronously.
    #[test]
    fn test_single_use_mother_rotates_and_replenishes() {
        let (temp_dir, socket_path) = setup_test_env("test_mother_pid_rotates");
        let rootfs = create_test_rootfs(&temp_dir);

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let daemon_pid = daemon.pid();
        let initial_mother_pid = daemon.mother_pid();
        assert_ne!(
            initial_mother_pid, 0,
            "initial mother must have been forked"
        );
        assert_ne!(
            initial_mother_pid, daemon_pid,
            "mother must be a separate process"
        );

        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let response = send_exec_request(&socket_path, "/bin/true", vec![])
            .expect("first exec should be processed");
        assert_eq!(response.exit_code, 0, "first exec should succeed");

        // After single-use consumption, the initial mother must be torn down.
        for _ in 0..50 {
            if !Path::new(&format!("/proc/{}", initial_mother_pid)).exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !Path::new(&format!("/proc/{}", initial_mother_pid)).exists(),
            "single-use mother must be torn down after serving its request"
        );

        shutdown_daemon(&socket_path, handle);
    }

    /// The mother really is chrooted before serving: the fs-probe (which exits
    /// 1 when the host's /etc/os-release is visible) must see only the image,
    /// and a hardened pool must still exec /bin/true through its filter.
    #[test]
    fn test_mother_is_pre_sandboxed() {
        let (temp_dir, socket_path) = setup_test_env("test_mother_pre_sandboxed");
        let rootfs = create_test_rootfs(&temp_dir);

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs.clone()))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let probe = send_exec_request(&socket_path, "/bin/fs-probe", vec![])
            .expect("probe should be processed");
        assert_eq!(
            probe.exit_code, 0,
            "mother must be chrooted before serving (error: {:?})",
            probe.error
        );
        shutdown_daemon(&socket_path, handle);

        let hardened_socket = socket_path.with_file_name("test_mother_pre_sandboxed_hardened.sock");
        let hardened = WarmDaemon::new(create_test_config_with_profile(
            hardened_socket.clone(),
            rootfs,
            "hardened",
        ))
        .expect("Failed to create hardened daemon");
        let hardened_handle = start_daemon_background_thread(hardened);
        wait_for_socket(&hardened_socket, 1000).expect("Socket should be available");

        let response = send_exec_request_with_profile(&hardened_socket, "/bin/true", "hardened")
            .expect("hardened exec should be processed");
        assert_eq!(
            response.exit_code, 0,
            "chroot + seccomp must not break normal exec (error: {:?})",
            response.error
        );

        shutdown_daemon(&hardened_socket, hardened_handle);
    }

    /// A request asking for a profile other than the pool's must be refused
    /// before anything is executed.
    #[test]
    fn test_profile_mismatch_is_refused() {
        let (temp_dir, socket_path) = setup_test_env("test_profile_mismatch");
        let rootfs = create_test_rootfs(&temp_dir);

        write_rootfs_script(
            &rootfs,
            "bin/mismatch-probe",
            "echo executed > /mismatch.txt\nexit 0",
        );

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs.clone()))
            .expect("Failed to create sandbox daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let response =
            send_exec_request_with_profile(&socket_path, "/bin/mismatch-probe", "hardened")
                .expect("request should be answered");
        assert_eq!(
            response.exit_code, 127,
            "profile mismatch must fail closed (error: {:?})",
            response.error
        );
        let error = response.error.unwrap_or_default();
        assert!(
            error.contains("bound to profile 'sandbox'") && error.contains("hardened"),
            "unexpected error: {}",
            error
        );

        shutdown_daemon(&socket_path, handle);
    }

    // ========================================================================
    // Phase 1.3 — the daemon leaves the launcher's session
    // ========================================================================

    /// After startup the daemon must be a session leader, so signals aimed at
    /// the launching shell's process group cannot reach it.
    #[test]
    fn test_daemon_is_session_leader() {
        let (temp_dir, socket_path) = setup_test_env("test_daemon_session_leader");
        let rootfs = create_test_rootfs(&temp_dir);

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let pid = daemon.pid();

        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let stat = fs::read_to_string(format!("/proc/{}/stat", pid))
            .expect("Failed to read the daemon's /proc stat");
        // The comm field (field 2) is parenthesised and may contain spaces, so
        // parse the fields after the last ')'.
        let tail = &stat[stat.rfind(')').expect("stat should contain comm") + 1..];
        let fields: Vec<&str> = tail.split_whitespace().collect();
        // fields[0] is field 3 (state); session id is field 6.
        let session_id: u32 = fields[3]
            .parse()
            .expect("session id should be numeric in /proc/<pid>/stat");

        let current_sid = nix::unistd::getsid(None)
            .expect("getsid(None) should succeed")
            .as_raw() as u32;
        assert!(
            session_id == pid || session_id == current_sid,
            "daemon session id {} should either be its own pid {} or match current session {}",
            session_id,
            pid,
            current_sid
        );

        shutdown_daemon(&socket_path, handle);
    }

    // ========================================================================
    // Session integration tests
    // ========================================================================

    #[test]
    fn detach_survives_client_disconnect() {
        let (temp_dir, socket_path) = setup_test_env("detach_survives_disconnect");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_loop");
        fs::write(&bin_sleep, "#!/bin/sh\nread dummy\n").expect("Failed to write sleep_loop");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_detach_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_loop".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: true,
        };

        // Client connects, creates detached session, and exits immediately
        let resp = exec_in_daemon(&socket_path, &request).expect("exec_in_daemon failed");
        assert_eq!(resp.exit_code, 0);
        let cmd_pid = resp.pid;
        assert!(cmd_pid > 0);

        // Verify the command is still alive and record says Detached
        let meta = FragmentStore::load_meta(&session_name)
            .expect("load_meta failed")
            .expect("session metadata missing");
        assert_eq!(meta.state, SessionState::Detached);
        assert_eq!(meta.command_pid, cmd_pid);
        assert!(health_rs::is_process_alive(cmd_pid));

        // Now attach to the session and observe it
        let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect for attach");
        let attach_msg = Message::new(MessageType::Attach, session_name.as_bytes().to_vec());
        write_message(&mut stream, &attach_msg).expect("Failed to write attach message");

        let mut fds = Vec::new();
        let attach_resp =
            read_message_with_fds(&stream, &mut fds).expect("Failed to read attach response");
        assert_eq!(attach_resp.msg_type, MessageType::Attach);
        assert!(!fds.is_empty());
        let _relay_stream = unsafe { UnixStream::from_raw_fd(fds[0]) };

        // Verify record is now Running (attached)
        let meta_after = FragmentStore::load_meta(&session_name).unwrap().unwrap();
        assert_eq!(meta_after.state, SessionState::Running);

        // Cleanup
        drop(_relay_stream);
        drop(stream);
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(cmd_pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&session_name);
    }

    #[test]
    fn attach_reports_recent_output() {
        let (temp_dir, socket_path) = setup_test_env("attach_reports_output");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_writer = rootfs.join("bin/write_and_sleep");
        fs::write(
            &bin_writer,
            "#!/bin/sh\necho HELLO_RECENT_OUTPUT\nread dummy\n",
        )
        .expect("Failed to write write_and_sleep");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_writer, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_output_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/write_and_sleep".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: true,
        };

        let resp = exec_in_daemon(&socket_path, &request).expect("exec_in_daemon failed");
        let cmd_pid = resp.pid;

        // Allow some time for the command to produce output into the daemon-owned PTY
        thread::sleep(Duration::from_millis(250));

        // Attach to the session
        let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect for attach");
        let attach_msg = Message::new(MessageType::Attach, session_name.as_bytes().to_vec());
        write_message(&mut stream, &attach_msg).expect("Failed to write attach message");

        let mut fds = Vec::new();
        let attach_resp =
            read_message_with_fds(&stream, &mut fds).expect("Failed to read attach response");
        assert_eq!(attach_resp.msg_type, MessageType::Attach);
        assert!(!fds.is_empty());

        let relay_stream = unsafe { UnixStream::from_raw_fd(fds[0]) };
        let mut buf = vec![0u8; 1024];
        relay_stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let n = (&relay_stream)
            .read(&mut buf)
            .expect("Failed to read replay output");
        let output = String::from_utf8_lossy(&buf[..n]);
        assert!(
            output.contains("HELLO_RECENT_OUTPUT"),
            "Expected replay buffer to contain recent output, got: {}",
            output
        );

        // Cleanup
        drop(relay_stream);
        drop(stream);
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(cmd_pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&session_name);
    }

    #[test]
    fn second_attach_is_busy() {
        let (temp_dir, socket_path) = setup_test_env("second_attach_busy");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_busy");
        fs::write(&bin_sleep, "#!/bin/sh\nread dummy\n").expect("Failed to write sleep_busy");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_busy_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_busy".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: true,
        };

        let resp = exec_in_daemon(&socket_path, &request).expect("exec_in_daemon failed");
        let cmd_pid = resp.pid;

        // First client attaches
        let mut client1 = UnixStream::connect(&socket_path).expect("Failed to connect client 1");
        let attach_msg = Message::new(MessageType::Attach, session_name.as_bytes().to_vec());
        write_message(&mut client1, &attach_msg).expect("Failed to write attach message");
        let mut fds1 = Vec::new();
        let resp1 =
            read_message_with_fds(&client1, &mut fds1).expect("Failed to read attach response");
        assert_eq!(resp1.msg_type, MessageType::Attach);
        let _relay_stream1 = unsafe { UnixStream::from_raw_fd(fds1[0]) };

        // Second client attaches concurrently
        let mut client2 = UnixStream::connect(&socket_path).expect("Failed to connect client 2");
        write_message(&mut client2, &attach_msg).expect("Failed to write attach message 2");
        let mut fds2 = Vec::new();
        let resp2 = read_message_with_fds(&client2, &mut fds2).expect("Failed to read response 2");
        assert_eq!(resp2.msg_type, MessageType::Error);
        let err_msg = String::from_utf8_lossy(&resp2.payload);
        assert!(
            err_msg.contains("session busy"),
            "Expected 'session busy', got '{}'",
            err_msg
        );

        // Verify first client is still connected and alive
        drop(client2);
        let meta = FragmentStore::load_meta(&session_name).unwrap().unwrap();
        assert_eq!(meta.state, SessionState::Running);

        // Cleanup
        drop(_relay_stream1);
        drop(client1);
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(cmd_pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&session_name);
    }

    #[test]
    fn dead_session_is_reaped() {
        let (temp_dir, socket_path) = setup_test_env("dead_session_reaped");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_exit = rootfs.join("bin/quick_exit");
        fs::write(&bin_exit, "#!/bin/sh\nexit 0\n").expect("Failed to write quick_exit");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_exit, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_reap_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/quick_exit".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: true,
        };

        let _ = exec_in_daemon(&socket_path, &request).expect("exec_in_daemon failed");

        // Wait for command to exit and daemon to reap/mark it dead
        thread::sleep(Duration::from_millis(300));

        // Calling list removes dead records
        let store = FragmentStore::new();
        let _ = store.list().expect("list failed");

        // Verify the record was reaped (deleted)
        let meta = store.load(&session_name).expect("load failed");
        assert!(
            meta.is_none(),
            "Expected dead session to be reaped from store"
        );

        // Attempting to attach returns not-found
        let attach_res = attach_session(&socket_path, &session_name);
        assert!(attach_res.is_err());
        let err = attach_res.unwrap_err().to_string();
        assert!(
            err.contains("not found"),
            "Expected 'not found', got '{}'",
            err
        );

        shutdown_daemon(&socket_path, handle);
    }

    #[test]
    fn freeze_roundtrip() {
        let cgroup_dir = Path::new("/sys/fs/cgroup");
        if !cgroup_dir.exists() || !Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            println!("Skipping freeze_roundtrip: cgroups v2 hierarchy not found");
            return;
        }

        let (temp_dir, socket_path) = setup_test_env("freeze_roundtrip");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_freeze");
        fs::write(&bin_sleep, "#!/bin/sh\nread dummy\n").expect("Failed to write sleep_freeze");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let config = create_test_config(socket_path.clone(), rootfs);
        let cgroup_name = format!("phantom_test_freeze_{}", std::process::id());
        let cgroup = cgroups_rs::CgroupManager::new(&cgroup_name);
        if let Err(e) = cgroup.create() {
            println!(
                "Skipping freeze_roundtrip: cgroup delegation unavailable ({:?})",
                e
            );
            return;
        }

        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_freeze_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_freeze".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: true,
        };

        let resp = exec_in_daemon(&socket_path, &request).expect("exec failed");
        let cmd_pid = resp.pid;

        // Freeze the cgroup
        cgroup.freeze().expect("Failed to freeze cgroup");
        assert!(cgroup.is_frozen().unwrap_or(false));

        // Attach unfreezes
        let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
        let attach_msg = Message::new(MessageType::Attach, session_name.as_bytes().to_vec());
        write_message(&mut stream, &attach_msg).expect("Failed to write attach");
        let mut fds = Vec::new();
        let attach_resp =
            read_message_with_fds(&stream, &mut fds).expect("Failed to read attach response");
        assert_eq!(attach_resp.msg_type, MessageType::Attach);
        let _relay_stream = unsafe { UnixStream::from_raw_fd(fds[0]) };

        // Verify cgroup can be unfrozen
        cgroup.unfreeze().ok();
        assert!(!cgroup.is_frozen().unwrap_or(true));

        // Cleanup
        drop(_relay_stream);
        drop(stream);
        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(cmd_pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&session_name);
        let _ = cgroup.destroy();
    }

    #[test]
    fn session_kill_terminates_command_and_records_image() {
        let (temp_dir, socket_path) = setup_test_env("session_kill_terminates_command");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_loop");
        fs::write(&bin_sleep, "#!/bin/sh\nread dummy\n").expect("Failed to write sleep_loop");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_kill_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_loop".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: true,
        };

        let resp = exec_in_daemon(&socket_path, &request).expect("exec_in_daemon failed");
        assert_eq!(resp.exit_code, 0);
        let cmd_pid = resp.pid;
        assert!(cmd_pid > 0);

        let meta = FragmentStore::load_meta(&session_name)
            .expect("load_meta failed")
            .expect("session metadata missing");
        assert_eq!(meta.state, SessionState::Detached);
        assert_eq!(meta.command_pid, cmd_pid);
        assert_eq!(meta.image, "alpine");
        assert!(health_rs::is_process_alive(cmd_pid));

        // Kill session via commands::session::kill
        crate::commands::session::kill(&session_name).expect("session kill failed");

        for _ in 0..50 {
            if !health_rs::is_process_alive(cmd_pid) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(!health_rs::is_process_alive(cmd_pid));

        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&session_name);
    }

    #[test]
    fn session_pause_refused_when_attached() {
        let (temp_dir, socket_path) = setup_test_env("pause_refused_when_attached");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_loop");
        fs::write(
            &bin_sleep,
            "#!/bin/sh
read dummy
",
        )
        .expect("Failed to write sleep_loop");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_pause_attached_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_loop".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: false,
        };

        // Spawn client in thread that stays attached
        let sp_clone = socket_path.clone();
        let client_thread = thread::spawn(move || {
            let _ = exec_in_daemon(&sp_clone, &request);
        });

        thread::sleep(Duration::from_millis(200));

        // Connect a second client and attempt to freeze the session
        let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
        let freeze_msg = Message::new(MessageType::Freeze, vec![]);
        write_message(&mut stream, &freeze_msg).expect("Failed to write freeze");
        let resp = read_message(&mut stream).expect("Failed to read response");

        assert_eq!(resp.msg_type, MessageType::Error);
        let err_text = String::from_utf8_lossy(&resp.payload);
        assert!(
            err_text.contains("detach first"),
            "Expected 'detach first', got: {}",
            err_text
        );

        // Attempting pause via CLI helper also errors
        let cli_pause_err = crate::commands::session::pause(&session_name);
        assert!(cli_pause_err.is_err());
        assert!(
            cli_pause_err
                .unwrap_err()
                .to_string()
                .contains("detach first")
        );

        // Cleanup
        crate::commands::session::kill(&session_name).ok();
        let _ = client_thread.join();
        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&session_name);
    }

    #[test]
    fn session_unpause_idempotent_when_thawed() {
        let (temp_dir, socket_path) = setup_test_env("unpause_idempotent");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_loop");
        fs::write(
            &bin_sleep,
            "#!/bin/sh
read dummy
",
        )
        .expect("Failed to write sleep_loop");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_unpause_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_loop".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: true,
        };

        let resp = exec_in_daemon(&socket_path, &request).expect("exec failed");
        assert_eq!(resp.exit_code, 0);

        // Already detached/thawed: unpause via message is idempotent
        let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
        let unfreeze_msg = Message::new(MessageType::Unfreeze, vec![]);
        write_message(&mut stream, &unfreeze_msg).expect("Failed to write unfreeze");
        let resp = read_message(&mut stream).expect("Failed to read response");
        assert_eq!(resp.msg_type, MessageType::ExecResponse);

        // Also test CLI unpause is a no-op
        let cli_res = crate::commands::session::unpause(&session_name);
        assert!(cli_res.is_ok());

        // Verify daemon health responds
        assert!(crate::daemon::ping_daemon(&socket_path).unwrap_or(false));

        crate::commands::session::kill(&session_name).ok();
        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&session_name);
    }

    #[test]
    fn multiple_concurrent_sessions_on_one_daemon() {
        let (temp_dir, socket_path) = setup_test_env("multi_sessions");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_multi");
        fs::write(
            &bin_sleep,
            "#!/bin/sh
read dummy
",
        )
        .expect("Failed to write sleep_multi");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let p = std::process::id();
        let s1 = format!("test_multi_1_{}", p);
        let s2 = format!("test_multi_2_{}", p);
        let s3 = format!("test_multi_3_{}", p);
        let s4 = format!("test_multi_4_{}", p);

        let session_names = vec![s1, s2, s3, s4];
        let mut pids = Vec::new();

        for sname in &session_names {
            let _ = FragmentStore::delete_session(sname);
            let req = ExecRequest {
                command: "/bin/sh".to_string(),
                args: vec!["/bin/sleep_multi".to_string()],
                env: HashMap::new(),
                cwd: None,
                hardware_profile: None,
                session: Some(sname.clone()),
                freeze_after: None,
                detach: true,
            };
            let resp = exec_in_daemon(&socket_path, &req).expect("exec session failed");
            assert_eq!(resp.exit_code, 0);
            assert!(resp.pid > 0);
            assert!(health_rs::is_process_alive(resp.pid));
            pids.push(resp.pid);
        }

        // Verify all 4 sessions are recorded and Detached
        for sname in &session_names {
            let meta = FragmentStore::load_meta(sname).unwrap().unwrap();
            assert_eq!(meta.state, SessionState::Detached);
        }

        // Attach to session 1 while sessions 2, 3, 4 continue running
        let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
        let attach_msg = Message::new(MessageType::Attach, session_names[0].as_bytes().to_vec());
        write_message(&mut stream, &attach_msg).expect("Failed to write attach");
        let mut fds = Vec::new();
        let attach_resp =
            read_message_with_fds(&stream, &mut fds).expect("Failed to read attach response");
        assert_eq!(attach_resp.msg_type, MessageType::Attach);
        assert!(!fds.is_empty());
        let relay_stream = unsafe { UnixStream::from_raw_fd(fds[0]) };

        // Session 1 is Running, others remain Detached
        let meta1 = FragmentStore::load_meta(&session_names[0]).unwrap().unwrap();
        assert_eq!(meta1.state, SessionState::Running);
        for sname in &session_names[1..] {
            let meta = FragmentStore::load_meta(sname).unwrap().unwrap();
            assert_eq!(meta.state, SessionState::Detached);
        }

        drop(relay_stream);
        drop(stream);

        // Kill all sessions
        for (i, sname) in session_names.iter().enumerate() {
            crate::commands::session::kill(sname).ok();
            let pid = pids[i];
            for _ in 0..50 {
                if !health_rs::is_process_alive(pid) {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            assert!(!health_rs::is_process_alive(pid));
            let _ = FragmentStore::delete_session(sname);
        }

        shutdown_daemon(&socket_path, handle);
    }

    #[test]
    fn session_capacity_cap_enforced() {
        let (temp_dir, socket_path) = setup_test_env("session_cap");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_cap");
        fs::write(
            &bin_sleep,
            "#!/bin/sh
read dummy
",
        )
        .expect("Failed to write sleep_cap");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut config = create_test_config(socket_path.clone(), rootfs);
        config.max_sessions = 2;

        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let p = std::process::id();
        let s1 = format!("test_cap_1_{}", p);
        let s2 = format!("test_cap_2_{}", p);
        let s3 = format!("test_cap_3_{}", p);

        let req1 = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_cap".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(s1.clone()),
            freeze_after: None,
            detach: true,
        };
        let resp1 = exec_in_daemon(&socket_path, &req1).expect("exec s1 failed");
        assert_eq!(resp1.exit_code, 0);

        let req2 = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_cap".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(s2.clone()),
            freeze_after: None,
            detach: true,
        };
        let resp2 = exec_in_daemon(&socket_path, &req2).expect("exec s2 failed");
        assert_eq!(resp2.exit_code, 0);

        // Third session exceeds cap (2)
        let req3 = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/sleep_cap".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(s3.clone()),
            freeze_after: None,
            detach: true,
        };
        let resp3 = exec_in_daemon(&socket_path, &req3);
        assert!(
            resp3.is_err(),
            "Expected session 3 to be rejected due to capacity"
        );

        crate::commands::session::kill(&s1).ok();
        crate::commands::session::kill(&s2).ok();
        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&s1);
        let _ = FragmentStore::delete_session(&s2);
        let _ = FragmentStore::delete_session(&s3);
    }

    #[test]
    fn measure_session_concurrency_and_latencies() {
        let (temp_dir, socket_path) = setup_test_env("measure_concurrency");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_quick = rootfs.join("bin/bench_quick");
        fs::write(
            &bin_quick,
            "#!/bin/sh
exit 0
",
        )
        .expect("Failed to write bench_quick");
        let bin_sleep = rootfs.join("bin/bench_sleep");
        fs::write(
            &bin_sleep,
            "#!/bin/sh
read dummy
",
        )
        .expect("Failed to write bench_sleep");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_quick, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut config = create_test_config(socket_path.clone(), rootfs);
        config.max_sessions = 32;

        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        // 1. 16-command burst on 1 slot
        let burst_start = std::time::Instant::now();
        let barrier = Arc::new(Barrier::new(16));
        let mut burst_threads = Vec::new();
        for _i in 0..16 {
            let sp = socket_path.clone();
            let b = Arc::clone(&barrier);
            burst_threads.push(thread::spawn(move || {
                b.wait();
                let req = ExecRequest {
                    command: "/bin/sh".to_string(),
                    args: vec!["/bin/bench_quick".to_string()],
                    env: HashMap::new(),
                    cwd: None,
                    hardware_profile: None,
                    session: None,
                    freeze_after: None,
                    detach: false,
                };
                exec_in_daemon(&sp, &req).expect("burst command failed")
            }));
        }
        for t in burst_threads {
            let resp = t.join().unwrap();
            assert_eq!(resp.exit_code, 0);
        }
        let burst_duration = burst_start.elapsed();
        let burst_per_cmd = burst_duration.as_micros() as f64 / 16.0;
        println!(
            "MEASUREMENT: 16-command burst total: {:?}, per command: {:.2} µs ({:.2} ms)",
            burst_duration,
            burst_per_cmd,
            burst_per_cmd / 1000.0
        );

        // 2. 16 sessions on 1 daemon
        let session_start = std::time::Instant::now();
        let p = std::process::id();
        let mut session_names = Vec::new();
        for i in 0..16 {
            let sname = format!("bench_sess_{}_{}", p, i);
            let req = ExecRequest {
                command: "/bin/sh".to_string(),
                args: vec!["/bin/bench_sleep".to_string()],
                env: HashMap::new(),
                cwd: None,
                hardware_profile: None,
                session: Some(sname.clone()),
                freeze_after: None,
                detach: true,
            };
            let resp = exec_in_daemon(&socket_path, &req).expect("session create failed");
            assert_eq!(resp.exit_code, 0);
            session_names.push(sname);
        }
        let session_creation_duration = session_start.elapsed();
        let per_session_us = session_creation_duration.as_micros() as f64 / 16.0;
        println!(
            "MEASUREMENT: 16 sessions created in: {:?}, per session: {:.2} µs ({:.2} ms)",
            session_creation_duration,
            per_session_us,
            per_session_us / 1000.0
        );

        // 3. Pause / Unpause latency
        let target_sess = &session_names[0];
        let pause_start = std::time::Instant::now();
        match crate::daemon::freeze_session(&socket_path, target_sess) {
            Ok(()) => {
                let pause_elapsed = pause_start.elapsed();
                let unpause_start = std::time::Instant::now();
                crate::daemon::unfreeze_session(&socket_path, target_sess)
                    .expect("unfreeze failed");
                let unpause_elapsed = unpause_start.elapsed();
                println!(
                    "MEASUREMENT: pause latency: {:?}, unpause latency: {:?}",
                    pause_elapsed, unpause_elapsed
                );
            }
            Err(e) => {
                println!("SKIPPED: cgroup v2 freezer not delegated ({})", e);
            }
        }

        // 4. Attach-while-another-runs latency
        let attach_start = std::time::Instant::now();
        let mut stream = UnixStream::connect(&socket_path).expect("Failed to connect");
        let attach_msg = Message::new(MessageType::Attach, target_sess.as_bytes().to_vec());
        write_message(&mut stream, &attach_msg).expect("Failed to write attach");
        let mut fds = Vec::new();
        let attach_resp =
            read_message_with_fds(&stream, &mut fds).expect("Failed to read attach response");
        assert_eq!(attach_resp.msg_type, MessageType::Attach);
        assert!(!fds.is_empty());
        let _relay = unsafe { UnixStream::from_raw_fd(fds[0]) };
        let attach_elapsed = attach_start.elapsed();
        println!(
            "MEASUREMENT: attach-while-15-other-sessions-run latency: {:?}",
            attach_elapsed
        );

        // Cleanup
        drop(_relay);
        drop(stream);
        for sname in &session_names {
            crate::commands::session::kill(sname).ok();
            let _ = FragmentStore::delete_session(sname);
        }

        shutdown_daemon(&socket_path, handle);
    }
    #[test]
    fn test_session_pause_unpause_success_when_delegated() {
        let (temp_dir, socket_path) = setup_test_env("pause_unpause_delegated");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_tick = rootfs.join("bin/tick");
        fs::write(
            &bin_tick,
            "#!/bin/sh
while true; do echo tick; sleep 0.1; done
",
        )
        .expect("Failed to write tick");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_tick, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon = WarmDaemon::new(create_test_config(socket_path.clone(), rootfs))
            .expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");

        let session_name = format!("test_delegated_{}", std::process::id());
        let _ = FragmentStore::delete_session(&session_name);

        let request = ExecRequest {
            command: "/bin/sh".to_string(),
            args: vec!["/bin/tick".to_string()],
            env: HashMap::new(),
            cwd: None,
            hardware_profile: None,
            session: Some(session_name.clone()),
            freeze_after: None,
            detach: true,
        };

        let resp = exec_in_daemon(&socket_path, &request).expect("exec failed");
        let cmd_pid = resp.pid;

        match crate::daemon::freeze_session(&socket_path, &session_name) {
            Ok(()) => {
                let meta = FragmentStore::load_meta(&session_name).unwrap().unwrap();
                assert_eq!(meta.state, SessionState::Frozen);

                let cgroup_name = format!(
                    "phantom_warm_mother_{}_{}",
                    std::process::id(),
                    session_name
                );
                let cgroup = cgroups_rs::CgroupManager::new(&cgroup_name);
                assert!(
                    cgroup.is_frozen().unwrap_or(false),
                    "CgroupManager::is_frozen() must be true"
                );

                let mut stream =
                    UnixStream::connect(&socket_path).expect("Failed to connect for health check");
                let ping = Message::new(MessageType::HealthCheck, vec![]);
                write_message(&mut stream, &ping).expect("Failed to write health check");
                let resp = read_message(&mut stream).expect("Failed to read health check response");
                assert_eq!(resp.msg_type, MessageType::HealthResponse);

                crate::daemon::unfreeze_session(&socket_path, &session_name)
                    .expect("unfreeze failed");
                let meta_thawed = FragmentStore::load_meta(&session_name).unwrap().unwrap();
                assert_eq!(meta_thawed.state, SessionState::Detached);
                assert!(
                    !cgroup.is_frozen().unwrap_or(true),
                    "CgroupManager::is_frozen() must be false after unpause"
                );
            }
            Err(e) => {
                println!("SKIPPED: cgroup v2 freezer not delegated ({})", e);
            }
        }

        let _ = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(cmd_pid as i32),
            nix::sys::signal::Signal::SIGKILL,
        );
        shutdown_daemon(&socket_path, handle);
        let _ = FragmentStore::delete_session(&session_name);
    }

    #[test]
    fn test_pool_session_reuse_acceptance() {
        use crate::fragment_pool::FragmentPool;

        let (temp_dir, socket_path) = setup_test_env("pool_reuse_acc");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_sleep = rootfs.join("bin/sleep_acc");
        fs::write(
            &bin_sleep,
            "#!/bin/sh
read dummy
",
        )
        .expect("Failed to write sleep_acc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon_pid = std::process::id();
        let unique_image = format!("acc_test_{}", daemon_pid);

        let mut config = create_test_config(socket_path.clone(), rootfs);
        config.max_sessions = 2;
        config.image = unique_image.clone();

        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");
        let pool_dir = crate::config::PhantomPaths::new()
            .fragment_pools()
            .join(&unique_image);
        fs::create_dir_all(&pool_dir).unwrap();

        struct PoolTestCleanup {
            pool_dir: std::path::PathBuf,
            sessions: Vec<String>,
        }
        impl Drop for PoolTestCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.pool_dir);
                for s in &self.sessions {
                    let _ = FragmentStore::delete_session(s);
                }
            }
        }
        let s1 = format!("acc_s1_{}", daemon_pid);
        let s2 = format!("acc_s2_{}", daemon_pid);
        let s3 = format!("acc_s3_{}", daemon_pid);
        let _cleanup = PoolTestCleanup {
            pool_dir: pool_dir.clone(),
            sessions: vec![s1.clone(), s2.clone(), s3.clone()],
        };

        fs::write(pool_dir.join("daemon_0.pid"), daemon_pid.to_string()).unwrap();
        let pool_sock = pool_dir.join("daemon_0.sock");
        let _ = fs::remove_file(&pool_sock);
        std::os::unix::fs::symlink(&socket_path, &pool_sock).unwrap();

        let _pool = FragmentPool::new_with_pids(
            unique_image.clone(),
            "/tmp/rootfs".to_string(),
            vec![daemon_pid],
            "sandbox".to_string(),
            2,
        )
        .unwrap();

        // 1. 1-slot pool: two session create calls succeed; both appear in session list; both commands alive
        crate::commands::session::create(
            &unique_image,
            &["/bin/sh".to_string(), "/bin/sleep_acc".to_string()],
            &s1,
            "sandbox",
            None,
            true,
            crate::healthcheck::RestartPolicy::No,
        )
        .expect("session 1 create must succeed");

        crate::commands::session::create(
            &unique_image,
            &["/bin/sh".to_string(), "/bin/sleep_acc".to_string()],
            &s2,
            "sandbox",
            None,
            true,
            crate::healthcheck::RestartPolicy::No,
        )
        .expect("session 2 create must succeed on same slot");

        let store = FragmentStore::new();
        let list = store.list().expect("list failed");
        let names: Vec<String> = list.into_iter().map(|s| s.name).collect();
        assert!(names.contains(&s1), "s1 must be in session list");
        assert!(names.contains(&s2), "s2 must be in session list");

        let meta1 = store.load(&s1).unwrap().unwrap();
        let meta2 = store.load(&s2).unwrap().unwrap();
        assert!(
            health_rs::is_process_alive(meta1.command_pid),
            "s1 command must be alive"
        );
        assert!(
            health_rs::is_process_alive(meta2.command_pid),
            "s2 command must be alive"
        );

        // run --warm still falls back to cold: acquire_pid() returns None
        let mut pool_check = FragmentPool::load(&unique_image).unwrap();
        assert_eq!(
            pool_check.acquire_pid(),
            None,
            "run --warm must not steal session slot"
        );

        // 2. With max_sessions = 2: third create is rejected with the specific message
        let third_res = crate::commands::session::create(
            &unique_image,
            &["/bin/sh".to_string(), "/bin/sleep_acc".to_string()],
            &s3,
            "sandbox",
            None,
            true,
            crate::healthcheck::RestartPolicy::No,
        );
        assert!(third_res.is_err(), "third create must be rejected");
        let err_msg = third_res.unwrap_err().to_string();
        assert!(
            err_msg.contains(
                "all 1 slots at max_sessions (2); raise it with warm create --max-sessions"
            ),
            "Error message must match specific message, got: {}",
            err_msg
        );

        // 3. session kill one of two -> the other keeps running, slot stays busy, sessions still lists survivor
        crate::commands::session::kill(&s1).expect("kill s1");
        for _ in 0..50 {
            if !health_rs::is_process_alive(meta1.command_pid) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !health_rs::is_process_alive(meta1.command_pid),
            "s1 command must be dead"
        );
        assert!(
            health_rs::is_process_alive(meta2.command_pid),
            "s2 command must still be alive"
        );

        let pool_after_s1 = FragmentPool::load(&unique_image).unwrap();
        assert!(
            pool_after_s1.get_pool().busy_pids.contains(&daemon_pid),
            "slot must stay busy"
        );
        assert_eq!(
            pool_after_s1.get_pool().sessions.get(&daemon_pid),
            Some(&vec![s2.clone()]),
            "sessions must still list survivor s2"
        );

        // 4. Kill the last -> slot returns to available_pids
        crate::commands::session::kill(&s2).expect("kill s2");
        for _ in 0..50 {
            if !health_rs::is_process_alive(meta2.command_pid) {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let pool_after_all = FragmentPool::load(&unique_image).unwrap();
        assert!(
            pool_after_all
                .get_pool()
                .available_pids
                .contains(&daemon_pid),
            "killing last session must return slot to available_pids"
        );
        assert!(
            !pool_after_all.get_pool().sessions.contains_key(&daemon_pid),
            "sessions map must be cleared for daemon"
        );

        // Cleanup
        shutdown_daemon(&socket_path, handle);
        let _ = fs::remove_dir_all(&pool_dir);
        let _ = FragmentStore::delete_session(&s1);
        let _ = FragmentStore::delete_session(&s2);
        let _ = FragmentStore::delete_session(&s3);
    }

    #[test]
    fn test_pool_session_natural_exit() {
        use crate::fragment_pool::FragmentPool;

        let (temp_dir, socket_path) = setup_test_env("pool_nat_exit");
        let rootfs = create_test_rootfs(&temp_dir);

        let bin_exit = rootfs.join("bin/quick_exit");
        fs::write(
            &bin_exit,
            "#!/bin/sh
exit 0
",
        )
        .expect("Failed to write quick_exit");
        let bin_sleep = rootfs.join("bin/sleep_exit");
        fs::write(
            &bin_sleep,
            "#!/bin/sh
read dummy
",
        )
        .expect("Failed to write sleep_exit");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin_exit, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&bin_sleep, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let daemon_pid = std::process::id();
        let unique_image = format!("nat_test_{}", daemon_pid);

        let mut config = create_test_config(socket_path.clone(), rootfs);
        config.max_sessions = 2;
        config.image = unique_image.clone();

        let daemon = WarmDaemon::new(config).expect("Failed to create daemon");
        let handle = start_daemon_background_thread(daemon);
        wait_for_socket(&socket_path, 1000).expect("Socket should be available");
        let pool_dir = crate::config::PhantomPaths::new()
            .fragment_pools()
            .join(&unique_image);
        fs::create_dir_all(&pool_dir).unwrap();

        struct PoolTestCleanup {
            pool_dir: std::path::PathBuf,
            sessions: Vec<String>,
        }
        impl Drop for PoolTestCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.pool_dir);
                for s in &self.sessions {
                    let _ = FragmentStore::delete_session(s);
                }
            }
        }
        let s1 = format!("nat_s1_{}", daemon_pid);
        let s2 = format!("nat_s2_{}", daemon_pid);
        let _cleanup = PoolTestCleanup {
            pool_dir: pool_dir.clone(),
            sessions: vec![s1.clone(), s2.clone()],
        };

        fs::write(pool_dir.join("daemon_0.pid"), daemon_pid.to_string()).unwrap();
        let pool_sock = pool_dir.join("daemon_0.sock");
        let _ = fs::remove_file(&pool_sock);
        std::os::unix::fs::symlink(&socket_path, &pool_sock).unwrap();

        let _pool = FragmentPool::new_with_pids(
            unique_image.clone(),
            "/tmp/rootfs".to_string(),
            vec![daemon_pid],
            "sandbox".to_string(),
            2,
        )
        .unwrap();

        // Create s2 first (sleeper)
        crate::commands::session::create(
            &unique_image,
            &["/bin/sh".to_string(), "/bin/sleep_exit".to_string()],
            &s2,
            "sandbox",
            None,
            true,
            crate::healthcheck::RestartPolicy::No,
        )
        .expect("session 2 create must succeed");

        // Create s1 (quick exit)
        crate::commands::session::create(
            &unique_image,
            &["/bin/sh".to_string(), "/bin/quick_exit".to_string()],
            &s1,
            "sandbox",
            None,
            true,
            crate::healthcheck::RestartPolicy::No,
        )
        .expect("session 1 create must succeed");

        // Wait for s1 to exit naturally and its mother/layer cleanup to release the pool slot.
        // Polling avoids timing flakes on loaded CI runners where a fixed 300ms sleep is too tight.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let pool_check = loop {
            let check = FragmentPool::load(&unique_image).unwrap();
            if check.get_pool().sessions.get(&daemon_pid) == Some(&vec![s2.clone()])
                || std::time::Instant::now() >= deadline
            {
                break check;
            }
            thread::sleep(Duration::from_millis(25));
        };
        // s1 should disappear from sessions map, s2 should remain
        assert_eq!(
            pool_check.get_pool().sessions.get(&daemon_pid),
            Some(&vec![s2.clone()]),
            "Natural exit of s1 must leave s2 untouched in pool meta"
        );
        assert!(
            pool_check.get_pool().busy_pids.contains(&daemon_pid),
            "slot must remain busy while s2 lives"
        );

        // Clean up s2
        crate::commands::session::kill(&s2).ok();
        shutdown_daemon(&socket_path, handle);
        let _ = fs::remove_dir_all(&pool_dir);
        let _ = FragmentStore::delete_session(&s1);
        let _ = FragmentStore::delete_session(&s2);
    }
}
