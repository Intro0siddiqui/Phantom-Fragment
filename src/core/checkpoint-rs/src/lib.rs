pub mod abi;
pub mod bundle;
pub mod dump;
pub mod fd_steal;
pub mod ns;
pub mod procfs;
pub mod ptrace;
pub mod restore;

/// Freestanding x86_64 PIC parasite blob compiled from `zig/parasite.zig`.
pub const PARASITE_BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/parasite.bin"));

/// Freestanding x86_64 PIC restorer blob compiled from `zig/restorer.zig`.
pub const RESTORER_BLOB: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/restorer.bin"));

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::PARASITE_MAGIC;
    use std::fs;
    use std::process::Command;
    use std::time::{Duration, Instant};

    #[test]
    fn blobs_are_non_empty_and_compact() {
        assert!(!PARASITE_BLOB.is_empty());
        assert!(
            PARASITE_BLOB.len() <= 4096,
            "parasite blob must fit in 1 page"
        );
        assert!(!RESTORER_BLOB.is_empty());
        assert!(
            RESTORER_BLOB.len() <= 8192,
            "restorer blob should stay compact"
        );
    }

    #[test]
    fn live_real_zig_parasite_captures_sigaction_tls_and_brk() {
        let mut fds = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);

        extern "C" fn dummy_sigusr1(_: libc::c_int) {}

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                libc::close(fds[0]);
                libc::prctl(libc::PR_SET_PTRACER, libc::PR_SET_PTRACER_ANY, 0, 0, 0);
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = dummy_sigusr1 as *const () as usize;
                sa.sa_flags = libc::SA_RESTART;
                libc::sigaction(libc::SIGUSR1, &sa, std::ptr::null_mut());

                let b = 1u8;
                libc::write(fds[1], (&b as *const u8).cast(), 1);
                libc::close(fds[1]);
                loop {
                    libc::pause();
                }
            }
        }

        unsafe { libc::close(fds[1]) };
        let mut ready = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(fds[0], ready.as_mut_ptr().cast(), 1) },
            1
        );
        unsafe { libc::close(fds[0]) };

        let mut seized = ptrace::SeizedProcess::seize(pid).expect("seize child");
        let out = seized
            .run_parasite(PARASITE_BLOB)
            .expect("run real Zig parasite");
        assert_eq!(out.magic, PARASITE_MAGIC);
        assert_eq!(out.status, 0);
        assert_eq!(out.sig_count, 64);
        assert_eq!(
            out.sigactions[(libc::SIGUSR1 - 1) as usize].sa_handler,
            dummy_sigusr1 as *const () as u64,
            "Zig parasite must capture the exact SIGUSR1 handler address"
        );
        assert_ne!(out.fs_base, 0, "fs_base must be captured");
        assert_ne!(out.brk_addr, 0, "brk_addr must be captured");

        seized.detach().expect("detach");
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            let mut st = 0i32;
            libc::waitpid(pid, &mut st, 0);
        }
    }

    #[test]
    fn live_end_to_end_checkpoint_kill_and_restore() {
        let tmp = std::env::temp_dir().join(format!("pf_cr_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src_path = tmp.join("target.c");
        let bin_path = tmp.join("target");
        let out_path = tmp.join("out.txt");
        let ready_path = tmp.join("ready");
        let bundle_dir = tmp.join("bundle");

        // Standalone single-threaded C target with heap state, custom SIGUSR1 handler,
        // and an open file at a non-zero seek offset.
        let c_src = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t got_usr1 = 0;

static void on_usr1(int sig) {
    (void)sig;
    got_usr1 = 1;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);

    int fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 3;

    uint64_t *counter = malloc(sizeof(uint64_t));
    if (!counter) return 4;
    *counter = 0;

    for (int i = 1; i <= 3; i++) {
        *counter += 10;
        char line[64];
        int n = snprintf(line, sizeof(line), "tick %d counter=%llu\n", i, (unsigned long long)*counter);
        if (write(fd, line, (size_t)n) != n) return 5;
    }

    int rfd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (rfd >= 0) {
        (void)write(rfd, "1", 1);
        close(rfd);
    }

    struct timespec ts = {0, 5000000}; // 5ms
    while (!got_usr1) {
        *counter += 1;
        nanosleep(&ts, NULL);
    }

    char done[128];
    int n = snprintf(done, sizeof(done), "resumed counter=%llu usr1=%d\n",
                     (unsigned long long)*counter, (int)got_usr1);
    if (write(fd, done, (size_t)n) != n) return 6;
    close(fd);
    free(counter);
    return 0;
}
"#;
        fs::write(&src_path, c_src).unwrap();

        let status = Command::new("gcc")
            .args([
                "-O1",
                src_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .status()
            .expect("invoke gcc");
        assert!(status.success(), "gcc failed to compile target.c");

        let mut child = Command::new(&bin_path)
            .args([out_path.to_str().unwrap(), ready_path.to_str().unwrap()])
            .spawn()
            .expect("spawn target");
        let orig_pid = child.id() as i32;

        // Wait until target has written the 3 ticks and created `ready`.
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready_path.exists() {
            assert!(Instant::now() < deadline, "target never signaled ready");
            std::thread::sleep(Duration::from_millis(10));
        }
        // Let it tick a couple of times in the loop.
        std::thread::sleep(Duration::from_millis(30));

        // 1. Checkpoint and kill original process!
        let manifest =
            dump::checkpoint_pid(orig_pid, &bundle_dir, false).expect("checkpoint_pid failed");
        assert!(manifest.vma_count > 0);
        assert!(manifest.pages_len > 0);

        let orig_exit = child.wait().expect("reap killed original target");
        assert!(
            !orig_exit.success(),
            "original process should have been killed"
        );

        // 2. Restore from disk into a brand-new process!
        let restored_pid = restore::restore_bundle(&bundle_dir).expect("restore_bundle failed");
        // Give the restored process a moment to run its loop and be ready for SIGUSR1.
        std::thread::sleep(Duration::from_millis(40));

        // 3. Deliver SIGUSR1 to verify the restored signal handler fires!
        assert_eq!(unsafe { libc::kill(restored_pid, libc::SIGUSR1) }, 0);

        // 4. Wait for restored child to exit cleanly with status 0.
        let mut wstatus = 0i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let r = unsafe { libc::waitpid(restored_pid, &mut wstatus, libc::WNOHANG) };
            if r == restored_pid {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "restored pid {restored_pid} did not exit after SIGUSR1"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(
            libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0,
            "restored process did not exit cleanly: wstatus={wstatus:#x} (exit={:?}, sig={:?})",
            libc::WIFEXITED(wstatus).then(|| libc::WEXITSTATUS(wstatus)),
            libc::WIFSIGNALED(wstatus).then(|| libc::WTERMSIG(wstatus)),
        );

        let out_text = fs::read_to_string(&out_path).expect("read out.txt");
        eprintln!("=== RESTORED PROCESS OUTPUT ===\n{out_text}");
        assert!(out_text.contains("tick 1 counter=10\n"));
        assert!(out_text.contains("tick 2 counter=20\n"));
        assert!(out_text.contains("tick 3 counter=30\n"));
        assert!(
            out_text.contains("resumed counter=") && out_text.contains("usr1=1\n"),
            "missing resumed line in out.txt: {out_text}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_end_to_end_special_fds_and_leave_running() {
        let tmp = std::env::temp_dir().join(format!("pf_cr_special_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src_path = tmp.join("special.c");
        let bin_path = tmp.join("special");
        let out_path = tmp.join("special_out.txt");
        let ready_path = tmp.join("ready");
        let del_path = tmp.join("unlinked.tmp");
        let bundle_dir = tmp.join("bundle");

        let c_src = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t go = 0;
static void on_usr1(int sig) { (void)sig; go = 1; }

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_usr1;
    sigaction(SIGUSR1, &sa, NULL);

    // 1. Self-paired pipe with unread bytes buffered before checkpoint.
    int pfds[2];
    if (pipe(pfds) != 0) return 10;
    const char *pmsg = "pipe-payload-42";
    if (write(pfds[1], pmsg, strlen(pmsg)) != (ssize_t)strlen(pmsg)) return 11;

    // 2. Unlinked (deleted) file with non-zero seek offset.
    int dfd = open(argv[3], O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (dfd < 0) return 12;
    if (unlink(argv[3]) != 0) return 13;
    const char *dmsg = "PREFIX::deleted-ok";
    if (write(dfd, dmsg, strlen(dmsg)) != (ssize_t)strlen(dmsg)) return 14;
    if (lseek(dfd, 8, SEEK_SET) != 8) return 15;

    // 3. memfd with content at offset 0.
    int mfd = memfd_create("pf_test_memfd", 0);
    if (mfd < 0) return 16;
    const char *mmsg = "memfd-ok";
    if (write(mfd, mmsg, strlen(mmsg)) != (ssize_t)strlen(mmsg)) return 17;
    if (lseek(mfd, 0, SEEK_SET) != 0) return 18;

    int rfd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (rfd >= 0) { (void)write(rfd, "1", 1); close(rfd); }

    struct timespec ts = {0, 5000000};
    while (!go) nanosleep(&ts, NULL);

    char pbuf[64] = {0}, dbuf[64] = {0}, mbuf[64] = {0};
    ssize_t pn = read(pfds[0], pbuf, sizeof(pbuf) - 1);
    ssize_t dn = read(dfd, dbuf, sizeof(dbuf) - 1);
    ssize_t mn = read(mfd, mbuf, sizeof(mbuf) - 1);
    if (pn <= 0 || dn <= 0 || mn <= 0) return 20;

    int ofd = open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (ofd < 0) return 21;
    char line[256];
    int n = snprintf(line, sizeof(line), "pid=%d pipe=%s del=%s memfd=%s\n",
                     (int)getpid(), pbuf, dbuf, mbuf);
    if (write(ofd, line, (size_t)n) != n) return 22;
    close(ofd);
    return 0;
}
"#;
        fs::write(&src_path, c_src).unwrap();
        let st = Command::new("gcc")
            .args([
                "-O1",
                src_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .status()
            .expect("gcc");
        assert!(st.success());

        let mut child = Command::new(&bin_path)
            .args([
                out_path.to_str().unwrap(),
                ready_path.to_str().unwrap(),
                del_path.to_str().unwrap(),
            ])
            .spawn()
            .expect("spawn special");
        let orig_pid = child.id() as i32;

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready_path.exists() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(20));

        // Checkpoint with leave_running = true!
        let manifest = dump::checkpoint_pid(orig_pid, &bundle_dir, true)
            .expect("checkpoint_pid(leave_running=true)");
        assert!(manifest.pages_len > 0);

        // Wake the ORIGINAL process first and confirm it still has its pipe/deleted/memfd data!
        assert_eq!(unsafe { libc::kill(orig_pid, libc::SIGUSR1) }, 0);
        let orig_exit = child.wait().expect("wait orig");
        assert!(
            orig_exit.success(),
            "original process failed after cure: {orig_exit}"
        );

        // Now restore from the bundle into a brand-new process and wake it too!
        let restored_pid = restore::restore_bundle(&bundle_dir).expect("restore_bundle");
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(unsafe { libc::kill(restored_pid, libc::SIGUSR1) }, 0);

        let mut wstatus = 0i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let r = unsafe { libc::waitpid(restored_pid, &mut wstatus, libc::WNOHANG) };
            if r == restored_pid {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "restored special pid did not exit"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            libc::WIFEXITED(wstatus) && libc::WEXITSTATUS(wstatus) == 0,
            "restored special pid failed: wstatus={wstatus:#x}"
        );

        let out_text = fs::read_to_string(&out_path).expect("read special_out.txt");
        eprintln!("=== SPECIAL FDS + LEAVE_RUNNING OUTPUT ===\n{out_text}");
        let lines: Vec<&str> = out_text.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "expected both original and restored output lines"
        );
        for line in &lines {
            assert!(line.contains("pipe=pipe-payload-42"), "bad pipe in: {line}");
            assert!(
                line.contains("del=deleted-ok"),
                "bad deleted file in: {line}"
            );
            assert!(line.contains("memfd=memfd-ok"), "bad memfd in: {line}");
        }
        assert!(lines[0].contains(&format!("pid={orig_pid}")));
        assert!(lines[1].contains(&format!("pid={restored_pid}")));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_end_to_end_eventfd_timerfd_and_epoll() {
        let mut ready_pipe = [0i32; 2];
        assert_eq!(unsafe { libc::pipe(ready_pipe.as_mut_ptr()) }, 0);

        let bundle_dir = std::env::temp_dir().join(format!("pf_cr_efd_{}", std::process::id()));
        let _ = fs::remove_dir_all(&bundle_dir);
        let result_path = bundle_dir.join("result.txt");

        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            unsafe {
                libc::close(ready_pipe[0]);

                let efd = libc::eventfd(7, libc::EFD_NONBLOCK);
                assert!(efd >= 3);

                let tfd = libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_NONBLOCK);
                assert!(tfd >= 3);
                let spec = libc::itimerspec {
                    it_interval: libc::timespec {
                        tv_sec: 5,
                        tv_nsec: 0,
                    },
                    it_value: libc::timespec {
                        tv_sec: 5,
                        tv_nsec: 0,
                    },
                };
                assert_eq!(
                    libc::timerfd_settime(tfd, 0, &spec, std::ptr::null_mut()),
                    0
                );

                let epfd = libc::epoll_create1(0);
                assert!(epfd >= 3);
                let mut ev = libc::epoll_event {
                    events: libc::EPOLLIN as u32,
                    u64: 0x1234_5678_9abc_def0,
                };
                assert_eq!(libc::epoll_ctl(epfd, libc::EPOLL_CTL_ADD, efd, &mut ev), 0);

                // Signal parent that FDs are armed.
                let b = [1u8; 1];
                assert_eq!(libc::write(ready_pipe[1], b.as_ptr().cast(), 1), 1);
                libc::close(ready_pipe[1]);

                // Wait until parent checkpoints + kills (or resumes restored clone).
                for _ in 0..20 {
                    libc::usleep(20_000);
                }

                // After restore, epoll_wait must still report eventfd ready with exact u64 data.
                let mut out_ev = libc::epoll_event { events: 0, u64: 0 };
                let nfds = libc::epoll_wait(epfd, &mut out_ev, 1, 100);
                let mut cnt = 0u64;
                let n = libc::read(efd, (&mut cnt as *mut u64).cast(), 8);
                let mut tspec = libc::itimerspec {
                    it_interval: libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                    it_value: libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 0,
                    },
                };
                let trc = libc::timerfd_gettime(tfd, &mut tspec);

                let out_data = out_ev.u64;
                let msg = format!(
                    "nfds={nfds} data={out_data:#x} n={n} cnt={cnt} trc={trc} armed={}\n",
                    tspec.it_value.tv_sec > 0 || tspec.it_value.tv_nsec > 0
                );
                let _ = fs::write(&result_path, msg);
                libc::_exit(0);
            }
        }

        unsafe { libc::close(ready_pipe[1]) };
        let mut b = [0u8; 1];
        assert_eq!(
            unsafe { libc::read(ready_pipe[0], b.as_mut_ptr().cast(), 1) },
            1
        );
        unsafe { libc::close(ready_pipe[0]) };

        let manifest = dump::checkpoint_pid(pid, &bundle_dir, false).expect("checkpoint_pid");
        assert!(manifest.fd_count >= 3);

        // Wait for killed original to be reaped.
        let mut st = 0i32;
        unsafe { libc::waitpid(pid, &mut st, 0) };

        let restored_pid = restore::restore_bundle(&bundle_dir).expect("restore_bundle");
        let start = Instant::now();
        loop {
            let r = unsafe { libc::waitpid(restored_pid, &mut st, libc::WNOHANG) };
            if r == restored_pid {
                assert!(
                    libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
                    "status={st}"
                );
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "restored process timed out"
            );
            std::thread::sleep(Duration::from_millis(20));
        }

        let got = fs::read_to_string(&result_path).expect("read result.txt");
        assert_eq!(
            got.trim(),
            "nfds=1 data=0x123456789abcdef0 n=8 cnt=7 trc=0 armed=true",
            "unexpected result: {got:?}"
        );

        let _ = fs::remove_dir_all(&bundle_dir);
    }
}
