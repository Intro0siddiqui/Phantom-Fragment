pub mod abi;
pub mod bundle;
pub mod dump;
pub mod fd_steal;
pub mod net;
pub mod ns;
pub mod procfs;
pub mod ptrace;
pub mod restore;
pub mod tree;
pub mod vdso;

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

    #[test]
    fn live_end_to_end_multithread_checkpoint_and_restore() {
        let tmp = std::env::temp_dir().join(format!("pf_cr_mt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src_path = tmp.join("mt.c");
        let bin_path = tmp.join("mt");
        let ready_path = tmp.join("ready");
        let out_path = tmp.join("out.txt");
        let bundle_dir = tmp.join("bundle");

        let c_src = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static _Atomic uint64_t g_worker_ticks = 0;
static _Atomic int g_worker_ready = 0;
static _Atomic int g_stop = 0;

static void on_usr1(int sig) {
    (void)sig;
    atomic_store(&g_stop, 1);
}

static void *worker_fn(void *arg) {
    (void)arg;
    struct timespec ts = {0, 5000000};
    atomic_store(&g_worker_ready, 1);
    while (!atomic_load(&g_stop)) {
        atomic_fetch_add(&g_worker_ticks, 1);
        nanosleep(&ts, NULL);
    }
    return (void *)(uintptr_t)0xCAFE;
}

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *ready_path = argv[1];
    const char *out_path = argv[2];

    struct sigaction sa;
    sa.sa_handler = on_usr1;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) return 3;

    pthread_t th;
    if (pthread_create(&th, NULL, worker_fn, NULL) != 0) return 4;

    struct timespec ts = {0, 5000000};
    while (!atomic_load(&g_worker_ready) || atomic_load(&g_worker_ticks) < 3) {
        nanosleep(&ts, NULL);
    }

    int rfd = open(ready_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (rfd < 0) return 5;
    (void)write(rfd, "ok\n", 3);
    close(rfd);

    uint64_t main_ticks = 0;
    while (!atomic_load(&g_stop)) {
        main_ticks++;
        nanosleep(&ts, NULL);
    }

    void *ret = NULL;
    if (pthread_join(th, &ret) != 0) return 6;

    FILE *f = fopen(out_path, "w");
    if (!f) return 7;
    fprintf(f, "worker=%llu main=%llu ret=%#lx\n",
            (unsigned long long)atomic_load(&g_worker_ticks),
            (unsigned long long)main_ticks,
            (unsigned long)(uintptr_t)ret);
    fclose(f);
    return 0;
}
"#;
        fs::write(&src_path, c_src).unwrap();
        let status = Command::new("gcc")
            .args([
                "-O1",
                "-pthread",
                src_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .status()
            .expect("invoke gcc -pthread");
        assert!(status.success(), "gcc failed to compile mt.c");

        let mut child = Command::new(&bin_path)
            .args([ready_path.to_str().unwrap(), out_path.to_str().unwrap()])
            .spawn()
            .expect("spawn mt target");
        let orig_pid = child.id() as i32;

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready_path.exists() {
            assert!(Instant::now() < deadline, "mt target never signaled ready");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(25));

        let manifest =
            dump::checkpoint_pid(orig_pid, &bundle_dir, false).expect("checkpoint_pid mt");
        assert!(manifest.vma_count > 0);
        let _ = child.wait();

        let loaded = bundle::load_bundle(&bundle_dir).expect("load mt bundle");
        assert!(
            loaded.snapshot.threads.len() >= 2,
            "expected >= 2 threads captured, got {}",
            loaded.snapshot.threads.len()
        );

        let restored_pid = restore::restore_bundle(&bundle_dir).expect("restore mt bundle");
        // Wait until the restorer has spawned the worker thread before sending SIGUSR1.
        let spawn_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < spawn_deadline {
            let n_tasks = fs::read_dir(format!("/proc/{restored_pid}/task"))
                .map(|it| it.count())
                .unwrap_or(0);
            if n_tasks >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        // Let both restored threads run for ~60ms so worker increments post-restore.
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(unsafe { libc::kill(restored_pid, libc::SIGUSR1) }, 0);

        let mut st = 0i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let r = unsafe { libc::waitpid(restored_pid, &mut st, libc::WNOHANG) };
            if r == restored_pid {
                break;
            }
            if Instant::now() >= deadline {
                let mut diag = String::new();
                if let Ok(entries) = fs::read_dir(format!("/proc/{restored_pid}/task")) {
                    for ent in entries.flatten() {
                        let tid = ent.file_name().to_string_lossy().into_owned();
                        let wchan =
                            fs::read_to_string(ent.path().join("wchan")).unwrap_or_default();
                        let sc = fs::read_to_string(ent.path().join("syscall")).unwrap_or_default();
                        diag.push_str(&format!(
                            "  tid={tid} wchan={wchan:?} syscall={sc:?}
"
                        ));
                    }
                }
                let ctid: Vec<u64> = loaded
                    .snapshot
                    .threads
                    .iter()
                    .map(|t| t.clear_child_tid)
                    .collect();
                unsafe { libc::kill(restored_pid, libc::SIGKILL) };
                let _ = unsafe { libc::waitpid(restored_pid, &mut st, 0) };
                panic!(
                    "restored mt pid {restored_pid} timed out (clear_child_tids={ctid:#x?}):
{diag}"
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "restored mt process failed: st={st:#x} (exit={:?}, sig={:?})",
            libc::WIFEXITED(st).then(|| libc::WEXITSTATUS(st)),
            libc::WIFSIGNALED(st).then(|| libc::WTERMSIG(st)),
        );

        let out = fs::read_to_string(&out_path).expect("read mt out.txt");
        assert!(
            out.contains("ret=0xcafe"),
            "worker thread did not join with expected value: {out:?}"
        );
        let worker_ticks: u64 = out
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix("worker="))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        assert!(
            worker_ticks >= 5,
            "worker thread ticks too low after restore: {out:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_end_to_end_incremental_delta_checkpoint_and_restore() {
        let tmp = std::env::temp_dir().join(format!("pf_cr_delta_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src_path = tmp.join("delta.c");
        let bin_path = tmp.join("delta");
        let ready1_path = tmp.join("ready1");
        let ready2_path = tmp.join("ready2");
        let out_path = tmp.join("out.txt");
        let base_bundle = tmp.join("base");
        let delta_bundle = tmp.join("delta_bundle");

        let c_src = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_phase = 0;

static void on_usr1(int sig) { (void)sig; g_phase = 1; }
static void on_usr2(int sig) { (void)sig; g_phase = 2; }

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *r1 = argv[1];
    const char *r2 = argv[2];
    const char *out = argv[3];

    struct sigaction sa1 = {0}, sa2 = {0};
    sa1.sa_handler = on_usr1; sigemptyset(&sa1.sa_mask); sa1.sa_flags = SA_RESTART;
    sa2.sa_handler = on_usr2; sigemptyset(&sa2.sa_mask); sa2.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa1, NULL);
    sigaction(SIGUSR2, &sa2, NULL);

    // Allocate 64 pages (256 KiB) of distinct non-zero data.
    size_t sz = 64 * 4096;
    uint8_t *buf = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) return 3;
    for (size_t i = 0; i < sz; i++) {
        buf[i] = (uint8_t)((i * 31 + 7) & 0xff);
    }

    int fd = open(r1, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) { (void)write(fd, "1\n", 2); close(fd); }

    struct timespec ts = {0, 10000000};
    while (g_phase < 1) nanosleep(&ts, NULL);

    // Mutate only page 0 after base checkpoint.
    memset(buf, 0xAB, 4096);

    fd = open(r2, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) { (void)write(fd, "2\n", 2); close(fd); }

    while (g_phase < 2) nanosleep(&ts, NULL);

    // Verify mutated page 0 and untouched page 63.
    int p0_ok = (buf[0] == 0xAB && buf[4095] == 0xAB);
    size_t idx63 = 63 * 4096 + 123;
    int p63_ok = (buf[idx63] == (uint8_t)((idx63 * 31 + 7) & 0xff));

    FILE *f = fopen(out, "w");
    if (!f) return 4;
    fprintf(f, "p0_ok=%d p63_ok=%d\n", p0_ok, p63_ok);
    fclose(f);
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
        assert!(status.success());

        let mut child = Command::new(&bin_path)
            .args([
                ready1_path.to_str().unwrap(),
                ready2_path.to_str().unwrap(),
                out_path.to_str().unwrap(),
            ])
            .spawn()
            .expect("spawn delta target");
        let orig_pid = child.id() as i32;

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready1_path.exists() {
            assert!(Instant::now() < deadline, "ready1 timeout");
            std::thread::sleep(Duration::from_millis(10));
        }

        // 1. Base checkpoint with --leave-running.
        let base_manifest =
            dump::checkpoint_pid(orig_pid, &base_bundle, true).expect("base checkpoint");
        assert!(base_manifest.pages_len >= 64 * 4096);

        // Signal target to mutate 1 page and signal ready2.
        assert_eq!(unsafe { libc::kill(orig_pid, libc::SIGUSR1) }, 0);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready2_path.exists() {
            assert!(Instant::now() < deadline, "ready2 timeout");
            std::thread::sleep(Duration::from_millis(10));
        }

        // 2. Incremental delta checkpoint (and kill original).
        let delta_manifest =
            dump::checkpoint_pid_incremental(orig_pid, &delta_bundle, Some(&base_bundle), false)
                .expect("incremental delta checkpoint");
        let _ = child.wait();

        assert!(
            delta_manifest.parent_bundle.is_some(),
            "delta manifest missing parent_bundle link"
        );
        assert!(
            delta_manifest.pages_len < base_manifest.pages_len,
            "expected delta ({}) < base ({})",
            delta_manifest.pages_len,
            base_manifest.pages_len
        );

        // 3. Restore directly from the delta bundle and verify both mutated & inherited pages.
        let restored_pid = restore::restore_bundle(&delta_bundle).expect("restore delta");
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(unsafe { libc::kill(restored_pid, libc::SIGUSR2) }, 0);

        let mut st = 0i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let r = unsafe { libc::waitpid(restored_pid, &mut st, libc::WNOHANG) };
            if r == restored_pid {
                break;
            }
            assert!(Instant::now() < deadline, "delta restored pid timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "st={st:#x}"
        );

        let got = fs::read_to_string(&out_path).expect("read delta out.txt");
        assert_eq!(
            got.trim(),
            "p0_ok=1 p63_ok=1",
            "unexpected delta result: {got:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_end_to_end_unix_socketpair_and_listening_tcp() {
        let tmp = std::env::temp_dir().join(format!("pf_cr_sock_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src_path = tmp.join("sock.c");
        let bin_path = tmp.join("sock");
        let ready_path = tmp.join("ready");
        let out_path = tmp.join("out.txt");
        let bundle_dir = tmp.join("bundle");

        let c_src = r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_go = 0;
static void on_usr1(int sig) { (void)sig; g_go = 1; }

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *ready_path = argv[1];
    const char *out_path = argv[2];

    struct sigaction sa = {0};
    sa.sa_handler = on_usr1; sigemptyset(&sa.sa_mask); sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);

    int sp_stream[2], sp_dgram[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp_stream) != 0) return 3;
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sp_dgram) != 0) return 4;

    if (write(sp_stream[1], "hello-stream", 12) != 12) return 5;
    if (send(sp_dgram[1], "dgram-1", 7, 0) != 7) return 6;
    if (send(sp_dgram[1], "dgram-2", 7, 0) != 7) return 7;

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (lfd < 0) return 8;
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 9;
    if (listen(lfd, 8) != 0) return 10;
    socklen_t alen = sizeof(addr);
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) return 11;
    uint16_t port = ntohs(addr.sin_port);

    FILE *rf = fopen(ready_path, "w");
    if (!rf) return 12;
    fprintf(rf, "%u\n", (unsigned)port);
    fclose(rf);

    struct timespec ts = {0, 10000000};
    while (!g_go) nanosleep(&ts, NULL);

    char sbuf[32] = {0}, d1[32] = {0}, d2[32] = {0};
    ssize_t sn = read(sp_stream[0], sbuf, sizeof(sbuf) - 1);
    ssize_t dn1 = recv(sp_dgram[0], d1, sizeof(d1) - 1, 0);
    ssize_t dn2 = recv(sp_dgram[0], d2, sizeof(d2) - 1, 0);

    // Accept the connection made by the test harness to the restored listening socket.
    int cfd = -1;
    for (int i = 0; i < 100 && cfd < 0; i++) {
        cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) nanosleep(&ts, NULL);
    }
    char tbuf[32] = {0};
    ssize_t tn = -1;
    if (cfd >= 0) {
        for (int i = 0; i < 50 && tn <= 0; i++) {
            tn = read(cfd, tbuf, sizeof(tbuf) - 1);
            if (tn <= 0) nanosleep(&ts, NULL);
        }
        close(cfd);
    }

    FILE *of = fopen(out_path, "w");
    if (!of) return 13;
    fprintf(of, "stream=%zd:%s d1=%zd:%s d2=%zd:%s tcp=%zd:%s\n",
            sn, sbuf, dn1, d1, dn2, d2, tn, tbuf);
    fclose(of);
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
        assert!(status.success());

        let mut child = Command::new(&bin_path)
            .args([ready_path.to_str().unwrap(), out_path.to_str().unwrap()])
            .spawn()
            .expect("spawn sock target");
        let orig_pid = child.id() as i32;

        let deadline = Instant::now() + Duration::from_secs(5);
        let port: u16 = loop {
            if let Ok(txt) = fs::read_to_string(&ready_path)
                && let Ok(p) = txt.trim().parse::<u16>()
                && p > 0
            {
                break p;
            }
            assert!(Instant::now() < deadline, "sock ready timeout");
            std::thread::sleep(Duration::from_millis(10));
        };

        let manifest = dump::checkpoint_pid(orig_pid, &bundle_dir, false).expect("checkpoint sock");
        assert!(manifest.fd_count >= 5);
        let _ = child.wait();

        let restored_pid = restore::restore_bundle(&bundle_dir).expect("restore sock");
        std::thread::sleep(Duration::from_millis(40));

        // Connect to the restored listening TCP socket on 127.0.0.1:<port> and send payload.
        let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port))
            .expect("connect to restored listening TCP socket");
        use std::io::Write as _;
        tcp.write_all(b"tcp-ping").expect("write tcp-ping");
        drop(tcp);

        assert_eq!(unsafe { libc::kill(restored_pid, libc::SIGUSR1) }, 0);

        let mut st = 0i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let r = unsafe { libc::waitpid(restored_pid, &mut st, libc::WNOHANG) };
            if r == restored_pid {
                break;
            }
            assert!(Instant::now() < deadline, "restored sock pid timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "st={st:#x}"
        );

        let got = fs::read_to_string(&out_path).expect("read sock out.txt");
        assert_eq!(
            got.trim(),
            "stream=12:hello-stream d1=7:dgram-1 d2=7:dgram-2 tcp=8:tcp-ping",
            "unexpected socket restore result: {got:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_end_to_end_pid_preservation_and_tty_state() {
        // 1. Verify PTY termios + winsize roundtrip via net::{capture,apply}_tty_state.
        fn open_test_pty() -> (i32, i32) {
            unsafe {
                let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                assert!(m >= 0, "posix_openpt failed");
                assert_eq!(libc::grantpt(m), 0, "grantpt failed");
                assert_eq!(libc::unlockpt(m), 0, "unlockpt failed");
                let name = libc::ptsname(m);
                assert!(!name.is_null(), "ptsname failed");
                let s = libc::open(name, libc::O_RDWR | libc::O_NOCTTY);
                assert!(s >= 0, "open pts slave failed");
                (m, s)
            }
        }
        let (m1, slave_fd) = open_test_pty();
        let ws = libc::winsize {
            ws_row: 42,
            ws_col: 132,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        assert_eq!(unsafe { libc::ioctl(slave_fd, libc::TIOCSWINSZ, &ws) }, 0);
        let captured = net::capture_tty_state(slave_fd).expect("capture_tty_state");
        assert_eq!(captured.ws_row, 42);
        assert_eq!(captured.ws_col, 132);

        let (m2, slave2_fd) = open_test_pty();
        net::apply_tty_state(slave2_fd, &captured);
        let roundtripped = net::capture_tty_state(slave2_fd).expect("capture_tty_state 2");
        assert_eq!(roundtripped.ws_row, 42);
        assert_eq!(roundtripped.ws_col, 132);
        assert_eq!(roundtripped.c_lflag, captured.c_lflag);
        unsafe {
            libc::close(slave_fd);
            libc::close(m1);
            libc::close(slave2_fd);
            libc::close(m2);
        }

        // 2. Verify exact PID preservation inside rootless CLONE_NEWUSER | CLONE_NEWPID.
        if !ns::unprivileged_userns_available() {
            return;
        }
        let tmp = std::env::temp_dir().join(format!("pf_cr_pidns_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let src_path = tmp.join("pidcheck.c");
        let bin_path = tmp.join("pidcheck");
        let ready_path = tmp.join("ready");
        let out_path = tmp.join("pid_out.txt");
        let bundle_dir = tmp.join("bundle");

        let c_src = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_go = 0;
static void on_usr1(int sig) { (void)sig; g_go = 1; }

int main(int argc, char **argv) {
    if (argc < 3) return 2;
    struct sigaction sa = {0};
    sa.sa_handler = on_usr1; sigemptyset(&sa.sa_mask); sa.sa_flags = SA_RESTART;
    sigaction(SIGUSR1, &sa, NULL);

    int rfd = open(argv[1], O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (rfd >= 0) { (void)write(rfd, "ok\n", 3); close(rfd); }

    struct timespec ts = {0, 10000000};
    for (int i = 0; i < 15 && !g_go; i++) nanosleep(&ts, NULL);

    // Use raw SYS_getpid (39) to avoid any glibc PID cache.
    long my_pid = syscall(39);
    FILE *f = fopen(argv[2], "w");
    if (!f) return 3;
    fprintf(f, "pid=%ld\n", my_pid);
    fclose(f);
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
        assert!(status.success());

        let mut child = Command::new(&bin_path)
            .args([ready_path.to_str().unwrap(), out_path.to_str().unwrap()])
            .spawn()
            .expect("spawn pidcheck");
        let orig_pid = child.id() as i32;

        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready_path.exists() {
            assert!(Instant::now() < deadline, "pidcheck ready timeout");
            std::thread::sleep(Duration::from_millis(10));
        }

        dump::checkpoint_pid(orig_pid, &bundle_dir, false).expect("checkpoint pidcheck");
        let _ = child.wait();

        let opts = restore::RestoreOptions {
            use_user_pid_ns: true,
            preserve_pid: Some(1234),
            ..Default::default()
        };
        let helper_pid =
            restore::restore_bundle_with_options(&bundle_dir, &opts).expect("restore preserve_pid");

        let mut st = 0i32;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let r = unsafe { libc::waitpid(helper_pid, &mut st, libc::WNOHANG) };
            if r == helper_pid {
                break;
            }
            assert!(Instant::now() < deadline, "pidns restore timed out");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "st={st:#x}"
        );

        let got = fs::read_to_string(&out_path).expect("read pid_out.txt");
        assert_eq!(
            got.trim(),
            "pid=1234",
            "expected preserved PID 1234, got {got:?}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn live_tcp_repair_capture_in_rootless_netns() {
        if !ns::unprivileged_userns_available() {
            return;
        }
        use nix::sched::{CloneFlags, unshare};
        use nix::sys::socket::{
            AddressFamily, Backlog, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, accept,
            bind, connect, getsockname, listen, recv, send, setsockopt, socket, sockopt,
        };
        use nix::unistd::{Gid, Uid};
        use std::collections::BTreeMap;
        use std::net::{Ipv4Addr, SocketAddrV4};
        use std::os::fd::AsRawFd;

        let uid = Uid::current();
        let gid = Gid::current();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            let run = || -> anyhow::Result<()> {
                unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)?;
                fs::write("/proc/self/setgroups", "deny")?;
                fs::write("/proc/self/uid_map", format!("0 {} 1\n", uid.as_raw()))?;
                fs::write("/proc/self/gid_map", format!("0 {} 1\n", gid.as_raw()))?;

                let ioctl_sock = socket(
                    AddressFamily::Inet,
                    SockType::Datagram,
                    SockFlag::empty(),
                    None,
                )?;
                let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
                ifr.ifr_name[0] = b'l' as libc::c_char;
                ifr.ifr_name[1] = b'o' as libc::c_char;
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut ifr) },
                    0
                );
                unsafe {
                    ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as i16;
                }
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCSIFFLAGS, &mut ifr) },
                    0
                );
                drop(ioctl_sock);

                let lfd = socket(
                    AddressFamily::Inet,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                setsockopt(&lfd, sockopt::ReuseAddr, &true)?;
                let sin = SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
                bind(lfd.as_raw_fd(), &sin)?;
                listen(&lfd, Backlog::new(4)?)?;
                let bound = getsockname::<nix::sys::socket::SockaddrStorage>(lfd.as_raw_fd())?;
                let port = bound.as_sockaddr_in().unwrap().port();

                let cfd = socket(
                    AddressFamily::Inet,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                let dst = SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
                connect(cfd.as_raw_fd(), &dst)?;
                let sfd_raw = accept(lfd.as_raw_fd())?;

                let payload = b"repair-peek-ok";
                assert_eq!(send(sfd_raw, payload, MsgFlags::empty())?, payload.len());
                std::thread::sleep(Duration::from_millis(20));

                let my_pid = std::process::id() as i32;
                let pidfd = fd_steal::PidFd::open(my_pid, 0)?;
                let fds = vec![procfs::FdInfo {
                    fd: cfd.as_raw_fd(),
                    target: "socket:[0]".to_string(),
                    pos: 0,
                    flags: 0,
                }];
                let mut special_fds = BTreeMap::new();
                let mut fd_blobs = BTreeMap::new();
                net::capture_socket_fds(
                    my_pid,
                    &pidfd,
                    &fds,
                    true,
                    &mut special_fds,
                    &mut fd_blobs,
                );

                let saved = special_fds
                    .get(&cfd.as_raw_fd())
                    .expect("expected TcpRepairSocket capture");
                match saved {
                    bundle::SavedFdPayload::TcpRepairSocket {
                        domain,
                        local_addr,
                        remote_addr,
                        remote_port,
                        recv_seq,
                        recv_blob,
                        options,
                        window,
                        ..
                    } => {
                        assert_eq!(*domain, libc::AF_INET);
                        assert_eq!(local_addr, "127.0.0.1");
                        assert_eq!(remote_addr, "127.0.0.1");
                        assert_eq!(*remote_port, port);
                        assert_ne!(*recv_seq, 0);
                        let blob_name = recv_blob.as_ref().expect("expected recv_blob");
                        assert_eq!(
                            fd_blobs.get(blob_name).map(Vec::as_slice),
                            Some(&payload[..])
                        );
                        assert!(options.is_some(), "expected TCP_REPAIR_OPTIONS capture");
                        assert!(window.is_some(), "expected TCP_REPAIR_WINDOW capture");
                    }
                    other => panic!("unexpected payload: {other:?}"),
                }

                let mut buf = [0u8; 32];
                let n = recv(cfd.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT)?;
                assert_eq!(&buf[..n], payload);
                let _ = unsafe { libc::close(sfd_raw) };
                Ok(())
            };
            let code = match run() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("tcp_repair netns test failed: {e:#}");
                    1
                }
            };
            unsafe { libc::_exit(code) };
        }

        let mut st = 0i32;
        assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "child failed: wstatus={st:#x}"
        );
    }
    #[test]
    fn live_cross_kernel_vdso_proxy_restore() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let (mut parent_sock, mut child_sock) = UnixStream::pair().expect("socketpair");
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            drop(parent_sock);
            let mut val: u64 = 100;
            let _ = child_sock.write_all(&val.to_le_bytes());
            // Pause until checkpointed & restored.
            let mut go = [0u8; 1];
            let _ = child_sock.read_exact(&mut go);
            val += 23;
            let _ = child_sock.write_all(&val.to_le_bytes());
            unsafe { libc::_exit(0) };
        }
        drop(child_sock);
        let mut ready = [0u8; 8];
        parent_sock.read_exact(&mut ready).expect("child ready");
        assert_eq!(u64::from_le_bytes(ready), 100);

        let bundle_dir =
            std::env::temp_dir().join(format!("pf_cr_vdso_proxy_{}_{}", std::process::id(), pid));
        let _ = std::fs::remove_dir_all(&bundle_dir);

        let manifest = dump::checkpoint_pid(pid, &bundle_dir, false).expect("checkpoint_pid");
        assert_eq!(manifest.pid, pid);

        // Reap original killed child.
        let mut st = 0i32;
        unsafe { libc::waitpid(pid, &mut st, 0) };

        // Spoof manifest.kernel_release to trigger the cross-kernel vDSO proxy path.
        let mpath = bundle_dir.join(bundle::MANIFEST_FILE);
        let mut m: bundle::CheckpointManifest =
            serde_json::from_str(&std::fs::read_to_string(&mpath).unwrap()).unwrap();
        m.kernel_release = "9.99.0-spoofed-vdso-test".to_string();
        std::fs::write(&mpath, serde_json::to_string_pretty(&m).unwrap()).unwrap();

        // Confirm saved proc.json contains vdso_symbols.
        let loaded = bundle::load_bundle(&bundle_dir).unwrap();
        assert!(
            loaded.snapshot.vdso_symbols.is_some(),
            "checkpoint should capture vdso_symbols"
        );

        let new_pid =
            restore::restore_bundle_with_options(&bundle_dir, &restore::RestoreOptions::default())
                .expect("restore via cross-kernel vDSO proxy");
        assert!(new_pid > 0);

        // Release restored child and wait for clean exit.
        let _ = unsafe { libc::kill(new_pid, libc::SIGKILL) };
        let mut rst = 0i32;
        unsafe { libc::waitpid(new_pid, &mut rst, 0) };
        let _ = std::fs::remove_dir_all(&bundle_dir);
    }

    #[test]
    fn live_tcp_repair_roundtrip_in_rootless_netns() {
        if !ns::unprivileged_userns_available() {
            return;
        }
        use nix::sched::{CloneFlags, unshare};
        use nix::sys::socket::{
            AddressFamily, Backlog, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, accept,
            bind, connect, getsockname, listen, recv, send, setsockopt, socket, sockopt,
        };
        use nix::unistd::{Gid, Uid};
        use std::collections::BTreeMap;
        use std::net::{Ipv4Addr, SocketAddrV4};
        use std::os::fd::AsRawFd;

        let uid = Uid::current();
        let gid = Gid::current();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            let run = || -> anyhow::Result<()> {
                unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)?;
                fs::write("/proc/self/setgroups", "deny")?;
                fs::write("/proc/self/uid_map", format!("0 {} 1\n", uid.as_raw()))?;
                fs::write("/proc/self/gid_map", format!("0 {} 1\n", gid.as_raw()))?;

                let ioctl_sock = socket(
                    AddressFamily::Inet,
                    SockType::Datagram,
                    SockFlag::empty(),
                    None,
                )?;
                let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
                ifr.ifr_name[0] = b'l' as libc::c_char;
                ifr.ifr_name[1] = b'o' as libc::c_char;
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut ifr) },
                    0
                );
                unsafe {
                    ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as i16;
                }
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCSIFFLAGS, &mut ifr) },
                    0
                );
                drop(ioctl_sock);

                let lfd = socket(
                    AddressFamily::Inet,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                setsockopt(&lfd, sockopt::ReuseAddr, &true)?;
                bind(
                    lfd.as_raw_fd(),
                    &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                )?;
                listen(&lfd, Backlog::new(4)?)?;
                let port = getsockname::<nix::sys::socket::SockaddrStorage>(lfd.as_raw_fd())?
                    .as_sockaddr_in()
                    .unwrap()
                    .port();

                let cfd = socket(
                    AddressFamily::Inet,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                connect(
                    cfd.as_raw_fd(),
                    &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
                )?;
                let sfd_raw = accept(lfd.as_raw_fd())?;

                let payload = b"repair-roundtrip-ok-2026";
                assert_eq!(send(sfd_raw, payload, MsgFlags::empty())?, payload.len());
                std::thread::sleep(Duration::from_millis(20));

                let my_pid = std::process::id() as i32;
                let pidfd = fd_steal::PidFd::open(my_pid, 0)?;
                let fds = vec![procfs::FdInfo {
                    fd: cfd.as_raw_fd(),
                    target: "socket:[0]".to_string(),
                    pos: 0,
                    flags: 0,
                }];
                let mut special_fds = BTreeMap::new();
                let mut fd_blobs = BTreeMap::new();
                net::capture_socket_fds(
                    my_pid,
                    &pidfd,
                    &fds,
                    true,
                    &mut special_fds,
                    &mut fd_blobs,
                );

                let saved = special_fds
                    .get(&cfd.as_raw_fd())
                    .expect("expected TcpRepairSocket capture");
                let (
                    domain,
                    local_addr,
                    local_port,
                    local_scope_id,
                    remote_addr,
                    remote_port,
                    remote_scope_id,
                    recv_seq,
                    send_seq,
                    recv_data,
                    send_data,
                    options,
                    window,
                ) = match saved {
                    bundle::SavedFdPayload::TcpRepairSocket {
                        domain,
                        local_addr,
                        local_port,
                        local_scope_id,
                        remote_addr,
                        remote_port,
                        remote_scope_id,
                        recv_seq,
                        send_seq,
                        recv_blob,
                        send_blob,
                        options,
                        window,
                    } => (
                        *domain,
                        local_addr.as_str(),
                        *local_port,
                        *local_scope_id,
                        remote_addr.as_str(),
                        *remote_port,
                        *remote_scope_id,
                        *recv_seq,
                        *send_seq,
                        recv_blob
                            .as_ref()
                            .and_then(|n| fd_blobs.get(n).map(Vec::as_slice)),
                        send_blob
                            .as_ref()
                            .and_then(|n| fd_blobs.get(n).map(Vec::as_slice)),
                        options.as_ref(),
                        window.as_ref(),
                    ),
                    other => panic!("unexpected payload: {other:?}"),
                };
                assert!(options.is_some(), "expected TCP_REPAIR options");
                assert!(window.is_some(), "expected TCP_REPAIR window");

                // Close originals so the exact 4-tuple can be restored cleanly.
                drop(cfd);
                unsafe { libc::close(sfd_raw) };
                drop(lfd);

                let restored = net::restore_tcp_repair_socket(
                    domain,
                    local_addr,
                    local_port,
                    local_scope_id,
                    remote_addr,
                    remote_port,
                    remote_scope_id,
                    recv_seq,
                    send_seq,
                    recv_data,
                    send_data,
                    options,
                    window,
                )?;

                // Verify RFC 1323 options + window readback via a second capture.
                let mut check_blobs = BTreeMap::new();
                let mut check_special = BTreeMap::new();
                let check_fds = vec![procfs::FdInfo {
                    fd: restored.as_raw_fd(),
                    target: "socket:[0]".to_string(),
                    pos: 0,
                    flags: 0,
                }];
                net::capture_socket_fds(
                    my_pid,
                    &pidfd,
                    &check_fds,
                    true,
                    &mut check_special,
                    &mut check_blobs,
                );
                if let Some(bundle::SavedFdPayload::TcpRepairSocket {
                    options: r_opts,
                    window: r_win,
                    ..
                }) = check_special.get(&restored.as_raw_fd())
                {
                    let (orig_opt, orig_win) = (options.unwrap(), window.unwrap());
                    let (ro, rw) = (
                        r_opts.as_ref().expect("restored options missing"),
                        r_win.as_ref().expect("restored window missing"),
                    );
                    assert_eq!(ro.tcpi_options & 0x7, orig_opt.tcpi_options & 0x7);
                    assert_eq!(ro.snd_wscale, orig_opt.snd_wscale);
                    assert_eq!(ro.rcv_wscale, orig_opt.rcv_wscale);
                    assert_eq!(ro.timestamp, orig_opt.timestamp);
                    assert_eq!(rw, orig_win);
                } else {
                    panic!("expected TcpRepairSocket readback on restored socket");
                }

                let mut buf = [0u8; 64];
                let n = recv(restored.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT)?;
                assert_eq!(&buf[..n], payload);
                Ok(())
            };
            let code = match run() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("tcp_repair roundtrip netns test failed: {e:#}");
                    1
                }
            };
            unsafe { libc::_exit(code) };
        }

        let mut st = 0i32;
        assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "child failed: wstatus={st:#x}"
        );
    }

    #[test]
    fn live_tcp6_repair_roundtrip_in_rootless_netns() {
        if !ns::unprivileged_userns_available() {
            return;
        }
        use nix::sched::{CloneFlags, unshare};
        use nix::sys::socket::{
            AddressFamily, Backlog, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn6,
            accept, bind, connect, getsockname, listen, recv, send, setsockopt, socket, sockopt,
        };
        use nix::unistd::{Gid, Uid};
        use std::collections::BTreeMap;
        use std::net::{Ipv6Addr, SocketAddrV6};
        use std::os::fd::AsRawFd;

        let uid = Uid::current();
        let gid = Gid::current();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            let run = || -> anyhow::Result<()> {
                unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)?;
                fs::write("/proc/self/setgroups", "deny")?;
                fs::write("/proc/self/uid_map", format!("0 {} 1\n", uid.as_raw()))?;
                fs::write("/proc/self/gid_map", format!("0 {} 1\n", gid.as_raw()))?;

                let ioctl_sock = socket(
                    AddressFamily::Inet,
                    SockType::Datagram,
                    SockFlag::empty(),
                    None,
                )?;
                let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
                ifr.ifr_name[0] = b'l' as libc::c_char;
                ifr.ifr_name[1] = b'o' as libc::c_char;
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut ifr) },
                    0
                );
                unsafe {
                    ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as i16;
                }
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCSIFFLAGS, &mut ifr) },
                    0
                );
                drop(ioctl_sock);

                let lfd = socket(
                    AddressFamily::Inet6,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                setsockopt(&lfd, sockopt::ReuseAddr, &true)?;
                bind(
                    lfd.as_raw_fd(),
                    &SockaddrIn6::from(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
                )?;
                listen(&lfd, Backlog::new(4)?)?;
                let port = getsockname::<nix::sys::socket::SockaddrStorage>(lfd.as_raw_fd())?
                    .as_sockaddr_in6()
                    .unwrap()
                    .port();

                let cfd = socket(
                    AddressFamily::Inet6,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                connect(
                    cfd.as_raw_fd(),
                    &SockaddrIn6::from(SocketAddrV6::new(Ipv6Addr::LOCALHOST, port, 0, 0)),
                )?;
                let sfd_raw = accept(lfd.as_raw_fd())?;

                let payload = b"repair6-roundtrip-ok-2026";
                assert_eq!(send(sfd_raw, payload, MsgFlags::empty())?, payload.len());
                std::thread::sleep(Duration::from_millis(20));

                let my_pid = std::process::id() as i32;
                let pidfd = fd_steal::PidFd::open(my_pid, 0)?;
                let fds = vec![procfs::FdInfo {
                    fd: cfd.as_raw_fd(),
                    target: "socket:[0]".to_string(),
                    pos: 0,
                    flags: 0,
                }];
                let mut special_fds = BTreeMap::new();
                let mut fd_blobs = BTreeMap::new();
                net::capture_socket_fds(
                    my_pid,
                    &pidfd,
                    &fds,
                    true,
                    &mut special_fds,
                    &mut fd_blobs,
                );

                let saved = special_fds
                    .get(&cfd.as_raw_fd())
                    .expect("expected TcpRepairSocket capture");
                let (
                    domain,
                    local_addr,
                    local_port,
                    local_scope_id,
                    remote_addr,
                    remote_port,
                    remote_scope_id,
                    recv_seq,
                    send_seq,
                    recv_data,
                    send_data,
                    options,
                    window,
                ) = match saved {
                    bundle::SavedFdPayload::TcpRepairSocket {
                        domain,
                        local_addr,
                        local_port,
                        local_scope_id,
                        remote_addr,
                        remote_port,
                        remote_scope_id,
                        recv_seq,
                        send_seq,
                        recv_blob,
                        send_blob,
                        options,
                        window,
                    } => {
                        assert_eq!(*domain, libc::AF_INET6);
                        assert_eq!(local_addr, "::1");
                        assert_eq!(remote_addr, "::1");
                        assert_eq!(*remote_port, port);
                        (
                            *domain,
                            local_addr.as_str(),
                            *local_port,
                            *local_scope_id,
                            remote_addr.as_str(),
                            *remote_port,
                            *remote_scope_id,
                            *recv_seq,
                            *send_seq,
                            recv_blob
                                .as_ref()
                                .and_then(|n| fd_blobs.get(n).map(Vec::as_slice)),
                            send_blob
                                .as_ref()
                                .and_then(|n| fd_blobs.get(n).map(Vec::as_slice)),
                            options.as_ref(),
                            window.as_ref(),
                        )
                    }
                    other => panic!("unexpected payload: {other:?}"),
                };

                drop(cfd);
                unsafe { libc::close(sfd_raw) };
                drop(lfd);

                let restored = net::restore_tcp_repair_socket(
                    domain,
                    local_addr,
                    local_port,
                    local_scope_id,
                    remote_addr,
                    remote_port,
                    remote_scope_id,
                    recv_seq,
                    send_seq,
                    recv_data,
                    send_data,
                    options,
                    window,
                )?;

                let mut buf = [0u8; 64];
                let n = recv(restored.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT)?;
                assert_eq!(&buf[..n], payload);
                Ok(())
            };
            let code = match run() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("tcp6_repair roundtrip netns test failed: {e:#}");
                    1
                }
            };
            unsafe { libc::_exit(code) };
        }

        let mut st = 0i32;
        assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "child failed: wstatus={st:#x}"
        );
    }

    #[test]
    fn live_tcp6_linklocal_scope_id_and_mtu1500_mss_in_rootless_netns() {
        if !ns::unprivileged_userns_available() {
            return;
        }
        use nix::sched::{CloneFlags, unshare};
        use nix::sys::socket::{
            AddressFamily, Backlog, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn,
            SockaddrIn6, accept, bind, connect, getsockname, listen, send, setsockopt, socket,
            sockopt,
        };
        use nix::unistd::{Gid, Uid};
        use std::collections::BTreeMap;
        use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
        use std::os::fd::AsRawFd;

        let uid = Uid::current();
        let gid = Gid::current();
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");

        if pid == 0 {
            let run = || -> anyhow::Result<()> {
                unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET)?;
                fs::write("/proc/self/setgroups", "deny")?;
                fs::write("/proc/self/uid_map", format!("0 {} 1\n", uid.as_raw()))?;
                fs::write("/proc/self/gid_map", format!("0 {} 1\n", gid.as_raw()))?;

                // Bring lo up and set MTU=1500.
                let ioctl_sock = socket(
                    AddressFamily::Inet,
                    SockType::Datagram,
                    SockFlag::empty(),
                    None,
                )?;
                let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
                ifr.ifr_name[0] = b'l' as libc::c_char;
                ifr.ifr_name[1] = b'o' as libc::c_char;
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCGIFFLAGS, &mut ifr) },
                    0
                );
                unsafe {
                    ifr.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as i16;
                }
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCSIFFLAGS, &mut ifr) },
                    0
                );
                ifr.ifr_ifru.ifru_mtu = 1500;
                assert_eq!(
                    unsafe { libc::ioctl(ioctl_sock.as_raw_fd(), libc::SIOCSIFMTU, &mut ifr) },
                    0
                );
                let lo_idx = unsafe { libc::if_nametoindex(c"lo".as_ptr()) };
                assert!(lo_idx > 0);
                drop(ioctl_sock);

                // --- Part A: MTU-1500 IPv4 pre-connect TCP_MAXSEG preservation ---
                let lfd4 = socket(
                    AddressFamily::Inet,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                setsockopt(&lfd4, sockopt::ReuseAddr, &true)?;
                bind(
                    lfd4.as_raw_fd(),
                    &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
                )?;
                listen(&lfd4, Backlog::new(4)?)?;
                let port4 = getsockname::<nix::sys::socket::SockaddrStorage>(lfd4.as_raw_fd())?
                    .as_sockaddr_in()
                    .unwrap()
                    .port();
                let cfd4 = socket(
                    AddressFamily::Inet,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                connect(
                    cfd4.as_raw_fd(),
                    &SockaddrIn::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port4)),
                )?;
                let sfd4_raw = accept(lfd4.as_raw_fd())?;
                assert_eq!(send(sfd4_raw, b"mtu1500", MsgFlags::empty())?, 7);
                std::thread::sleep(Duration::from_millis(20));

                let my_pid = std::process::id() as i32;
                let pidfd = fd_steal::PidFd::open(my_pid, 0)?;
                let mut special4 = BTreeMap::new();
                let mut blobs4 = BTreeMap::new();
                let fds4 = vec![procfs::FdInfo {
                    fd: cfd4.as_raw_fd(),
                    target: "socket:[0]".to_string(),
                    pos: 0,
                    flags: 0,
                }];
                net::capture_socket_fds(my_pid, &pidfd, &fds4, true, &mut special4, &mut blobs4);
                let (d4, la4, lp4, lsc4, ra4, rp4, rsc4, rseq4, sseq4, rdata4, sdata4, opt4, win4) =
                    match special4.get(&cfd4.as_raw_fd()).expect("capture ipv4") {
                        bundle::SavedFdPayload::TcpRepairSocket {
                            domain,
                            local_addr,
                            local_port,
                            local_scope_id,
                            remote_addr,
                            remote_port,
                            remote_scope_id,
                            recv_seq,
                            send_seq,
                            recv_blob,
                            send_blob,
                            options,
                            window,
                        } => (
                            *domain,
                            local_addr.as_str(),
                            *local_port,
                            *local_scope_id,
                            remote_addr.as_str(),
                            *remote_port,
                            *remote_scope_id,
                            *recv_seq,
                            *send_seq,
                            recv_blob
                                .as_ref()
                                .and_then(|n| blobs4.get(n).map(Vec::as_slice)),
                            send_blob
                                .as_ref()
                                .and_then(|n| blobs4.get(n).map(Vec::as_slice)),
                            options.as_ref(),
                            window.as_ref(),
                        ),
                        other => panic!("unexpected payload: {other:?}"),
                    };
                let orig_mss = opt4.expect("expected options").snd_mss;
                assert_eq!(orig_mss, 1448, "MTU 1500 + TS should yield snd_mss=1448");
                drop(cfd4);
                unsafe { libc::close(sfd4_raw) };
                drop(lfd4);

                let restored4 = net::restore_tcp_repair_socket(
                    d4, la4, lp4, lsc4, ra4, rp4, rsc4, rseq4, sseq4, rdata4, sdata4, opt4, win4,
                )?;
                let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
                let mut info_len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
                assert_eq!(
                    unsafe {
                        libc::getsockopt(
                            restored4.as_raw_fd(),
                            libc::IPPROTO_TCP,
                            libc::TCP_INFO,
                            info.as_mut_ptr().cast(),
                            &mut info_len,
                        )
                    },
                    0
                );
                let info = unsafe { info.assume_init() };
                assert_eq!(
                    info.tcpi_snd_mss, orig_mss,
                    "tcpi_snd_mss must remain {orig_mss} after exiting TCP_REPAIR"
                );
                drop(restored4);

                // --- Part B: Link-local IPv6 fe80::1 sin6_scope_id persistence ---
                // Add fe80::1/64 on lo via AF_NETLINK RTM_NEWADDR with IFA_F_NODAD.
                #[repr(C)]
                struct NlAddrReq {
                    nlh: libc::nlmsghdr,
                    ifa: libc::ifaddrmsg,
                    attr_hdr: libc::rtattr,
                    addr: [u8; 16],
                }
                let nl_fd = socket(
                    AddressFamily::Netlink,
                    SockType::Raw,
                    SockFlag::empty(),
                    Some(SockProtocol::NetlinkRoute),
                )?;
                let fe80: Ipv6Addr = "fe80::1".parse()?;
                let req = NlAddrReq {
                    nlh: libc::nlmsghdr {
                        nlmsg_len: std::mem::size_of::<NlAddrReq>() as u32,
                        nlmsg_type: libc::RTM_NEWADDR,
                        nlmsg_flags: (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE)
                            as u16,
                        nlmsg_seq: 1,
                        nlmsg_pid: 0,
                    },
                    ifa: libc::ifaddrmsg {
                        ifa_family: libc::AF_INET6 as u8,
                        ifa_prefixlen: 64,
                        ifa_flags: libc::IFA_F_NODAD as u8,
                        ifa_scope: libc::RT_SCOPE_LINK,
                        ifa_index: lo_idx,
                    },
                    attr_hdr: libc::rtattr {
                        rta_len: (std::mem::size_of::<libc::rtattr>() + 16) as u16,
                        rta_type: libc::IFA_LOCAL,
                    },
                    addr: fe80.octets(),
                };
                let sent = unsafe {
                    libc::send(
                        nl_fd.as_raw_fd(),
                        (&req as *const NlAddrReq).cast(),
                        std::mem::size_of::<NlAddrReq>(),
                        0,
                    )
                };
                assert_eq!(sent as usize, std::mem::size_of::<NlAddrReq>());
                let mut nl_resp = [0u8; 1024];
                let rlen = unsafe {
                    libc::recv(
                        nl_fd.as_raw_fd(),
                        nl_resp.as_mut_ptr().cast(),
                        nl_resp.len(),
                        0,
                    )
                };
                assert!(rlen >= 20);
                drop(nl_fd);

                let lfd6 = socket(
                    AddressFamily::Inet6,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                setsockopt(&lfd6, sockopt::ReuseAddr, &true)?;
                bind(
                    lfd6.as_raw_fd(),
                    &SockaddrIn6::from(SocketAddrV6::new(fe80, 0, 0, lo_idx)),
                )?;
                listen(&lfd6, Backlog::new(4)?)?;
                let port6 = getsockname::<nix::sys::socket::SockaddrStorage>(lfd6.as_raw_fd())?
                    .as_sockaddr_in6()
                    .unwrap()
                    .port();
                let cfd6 = socket(
                    AddressFamily::Inet6,
                    SockType::Stream,
                    SockFlag::empty(),
                    Some(SockProtocol::Tcp),
                )?;
                connect(
                    cfd6.as_raw_fd(),
                    &SockaddrIn6::from(SocketAddrV6::new(fe80, port6, 0, lo_idx)),
                )?;
                let sfd6_raw = accept(lfd6.as_raw_fd())?;
                assert_eq!(send(sfd6_raw, b"scope-ok", MsgFlags::empty())?, 8);
                std::thread::sleep(Duration::from_millis(20));

                let mut special6 = BTreeMap::new();
                let mut blobs6 = BTreeMap::new();
                let fds6 = vec![procfs::FdInfo {
                    fd: cfd6.as_raw_fd(),
                    target: "socket:[0]".to_string(),
                    pos: 0,
                    flags: 0,
                }];
                net::capture_socket_fds(my_pid, &pidfd, &fds6, true, &mut special6, &mut blobs6);
                let (d6, la6, lp6, lsc6, ra6, rp6, rsc6, rseq6, sseq6, rdata6, sdata6, opt6, win6) =
                    match special6.get(&cfd6.as_raw_fd()).expect("capture ipv6 ll") {
                        bundle::SavedFdPayload::TcpRepairSocket {
                            domain,
                            local_addr,
                            local_port,
                            local_scope_id,
                            remote_addr,
                            remote_port,
                            remote_scope_id,
                            recv_seq,
                            send_seq,
                            recv_blob,
                            send_blob,
                            options,
                            window,
                        } => (
                            *domain,
                            local_addr.as_str(),
                            *local_port,
                            *local_scope_id,
                            remote_addr.as_str(),
                            *remote_port,
                            *remote_scope_id,
                            *recv_seq,
                            *send_seq,
                            recv_blob
                                .as_ref()
                                .and_then(|n| blobs6.get(n).map(Vec::as_slice)),
                            send_blob
                                .as_ref()
                                .and_then(|n| blobs6.get(n).map(Vec::as_slice)),
                            options.as_ref(),
                            window.as_ref(),
                        ),
                        other => panic!("unexpected payload: {other:?}"),
                    };
                assert_eq!(lsc6, lo_idx);
                assert_eq!(rsc6, lo_idx);
                drop(cfd6);
                unsafe { libc::close(sfd6_raw) };
                drop(lfd6);

                // Without scope_id, link-local bind must fail (EINVAL).
                assert!(
                    net::restore_tcp_repair_socket(
                        d6, la6, lp6, 0, ra6, rp6, 0, rseq6, sseq6, rdata6, sdata6, opt6, win6,
                    )
                    .is_err(),
                    "fe80:: bind without scope_id must fail"
                );
                // With captured scope_id, restore must succeed.
                let restored6 = net::restore_tcp_repair_socket(
                    d6, la6, lp6, lsc6, ra6, rp6, rsc6, rseq6, sseq6, rdata6, sdata6, opt6, win6,
                )?;
                let mut buf = [0u8; 32];
                let n = nix::sys::socket::recv(
                    restored6.as_raw_fd(),
                    &mut buf,
                    MsgFlags::MSG_DONTWAIT,
                )?;
                assert_eq!(&buf[..n], b"scope-ok");
                Ok(())
            };
            let code = match run() {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("tcp6 link-local / mtu1500 test failed: {e:#}");
                    1
                }
            };
            unsafe { libc::_exit(code) };
        }

        let mut st = 0i32;
        assert_eq!(unsafe { libc::waitpid(pid, &mut st, 0) }, pid);
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "child failed: wstatus={st:#x}"
        );
    }
}
