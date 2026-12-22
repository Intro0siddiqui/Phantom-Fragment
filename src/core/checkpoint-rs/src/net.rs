//! Socket (`AF_UNIX` socketpairs, listening TCP/Unix, `TCP_REPAIR`) and TTY
//! (`termios` + `winsize`) capture/restore helpers for rootless checkpointing.

use crate::bundle::{SavedFdPayload, TtyState};
use crate::fd_steal::PidFd;
use crate::procfs::FdInfo;
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;

// Linux TCP_REPAIR socket options (uapi/linux/tcp.h)
const TCP_REPAIR: libc::c_int = 19;
const TCP_REPAIR_QUEUE: libc::c_int = 20;
const TCP_QUEUE_SEQ: libc::c_int = 21;
const TCP_RECV_QUEUE: libc::c_int = 1;
const TCP_SEND_QUEUE: libc::c_int = 2;

/// Captures `termios` and `winsize` for a TTY file descriptor (`isatty(fd) == 1`).
pub fn capture_tty_state(fd: i32) -> Option<TtyState> {
    if unsafe { libc::isatty(fd) } != 1 {
        return None;
    }
    let mut tio = std::mem::MaybeUninit::<libc::termios>::zeroed();
    if unsafe { libc::tcgetattr(fd, tio.as_mut_ptr()) } != 0 {
        return None;
    }
    let tio = unsafe { tio.assume_init() };
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    let _ = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    Some(TtyState {
        c_iflag: tio.c_iflag,
        c_oflag: tio.c_oflag,
        c_cflag: tio.c_cflag,
        c_lflag: tio.c_lflag,
        c_cc: tio.c_cc.to_vec(),
        c_ispeed: unsafe { libc::cfgetispeed(&tio) },
        c_ospeed: unsafe { libc::cfgetospeed(&tio) },
        ws_row: ws.ws_row,
        ws_col: ws.ws_col,
        ws_xpixel: ws.ws_xpixel,
        ws_ypixel: ws.ws_ypixel,
    })
}

/// Applies saved `termios` and `winsize` to `fd` if it is a TTY (no-op otherwise).
pub fn apply_tty_state(fd: i32, st: &TtyState) {
    if unsafe { libc::isatty(fd) } != 1 {
        return;
    }
    let mut tio = std::mem::MaybeUninit::<libc::termios>::zeroed();
    if unsafe { libc::tcgetattr(fd, tio.as_mut_ptr()) } != 0 {
        return;
    }
    let mut tio = unsafe { tio.assume_init() };
    tio.c_iflag = st.c_iflag;
    tio.c_oflag = st.c_oflag;
    tio.c_cflag = st.c_cflag;
    tio.c_lflag = st.c_lflag;
    for (dst, &src) in tio.c_cc.iter_mut().zip(st.c_cc.iter()) {
        *dst = src;
    }
    unsafe {
        libc::cfsetispeed(&mut tio, st.c_ispeed);
        libc::cfsetospeed(&mut tio, st.c_ospeed);
        let _ = libc::tcsetattr(fd, libc::TCSANOW, &tio);
        let ws = libc::winsize {
            ws_row: st.ws_row,
            ws_col: st.ws_col,
            ws_xpixel: st.ws_xpixel,
            ws_ypixel: st.ws_ypixel,
        };
        let _ = libc::ioctl(fd, libc::TIOCSWINSZ, &ws);
    }
}

fn getsockopt_i32(fd: i32, level: i32, opt: i32) -> Option<i32> {
    let mut val: libc::c_int = 0;
    let mut len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            (&mut val as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc == 0 { Some(val) } else { None }
}

/// Extracts `(addr_string, port)` from `getsockname` on `AF_INET` / `AF_INET6`.
fn getsockname_ip(fd: i32, domain: i32) -> Option<(String, u16)> {
    let mut storage = std::mem::MaybeUninit::<libc::sockaddr_storage>::zeroed();
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let rc = unsafe { libc::getsockname(fd, storage.as_mut_ptr().cast(), &mut len) };
    if rc != 0 {
        return None;
    }
    let storage = unsafe { storage.assume_init() };
    if domain == libc::AF_INET {
        let sin: &libc::sockaddr_in =
            unsafe { &*(&storage as *const _ as *const libc::sockaddr_in) };
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Some((ip.to_string(), port))
    } else if domain == libc::AF_INET6 {
        let sin6: &libc::sockaddr_in6 =
            unsafe { &*(&storage as *const _ as *const libc::sockaddr_in6) };
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Some((ip.to_string(), port))
    } else {
        None
    }
}

/// Drains unread bytes from an `AF_UNIX` socket end.
/// - For `SOCK_STREAM`, uses `FIONREAD` + `recv(MSG_PEEK | MSG_DONTWAIT)` (non-destructive!).
/// - For `SOCK_DGRAM` / `SOCK_SEQPACKET`, loops `FIONREAD` + `recv(MSG_DONTWAIT)` and encodes
///   frames as `[u32_le len][payload]...`, returning the drained frames so `--leave-running`
///   can re-inject them into the peer end.
fn capture_unix_recv_queue(fd: i32, sock_type: i32) -> (Option<Vec<u8>>, Vec<Vec<u8>>) {
    if sock_type == libc::SOCK_STREAM {
        let mut avail: libc::c_int = 0;
        if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut avail) } != 0 || avail <= 0 {
            return (None, Vec::new());
        }
        let mut buf = vec![0u8; avail as usize];
        let n = unsafe {
            libc::recv(
                fd,
                buf.as_mut_ptr().cast(),
                buf.len(),
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n > 0 {
            buf.truncate(n as usize);
            return (Some(buf), Vec::new());
        }
        return (None, Vec::new());
    }

    // SOCK_DGRAM / SOCK_SEQPACKET: FIONREAD returns only head datagram length.
    let mut frames = Vec::<Vec<u8>>::new();
    let mut encoded = Vec::<u8>::new();
    loop {
        let mut avail: libc::c_int = 0;
        if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut avail) } != 0 || avail <= 0 {
            break;
        }
        let mut buf = vec![0u8; avail as usize];
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n <= 0 {
            break;
        }
        buf.truncate(n as usize);
        encoded.extend_from_slice(&(buf.len() as u32).to_le_bytes());
        encoded.extend_from_slice(&buf);
        frames.push(buf);
    }
    if encoded.is_empty() {
        (None, Vec::new())
    } else {
        (Some(encoded), frames)
    }
}

/// Captures socket descriptors (self-paired `AF_UNIX` socketpairs and listening
/// `AF_INET`/`AF_INET6` sockets) via `pidfd_getfd`.
pub fn capture_socket_fds(
    pid: i32,
    pidfd: &PidFd,
    fds: &[FdInfo],
    leave_running: bool,
    special_fds: &mut BTreeMap<i32, SavedFdPayload>,
    fd_blobs: &mut BTreeMap<String, Vec<u8>>,
) {
    struct AnonUnixCand {
        fd: i32,
        sock_type: i32,
        inode: u64,
    }
    let mut anon_unix: Vec<AnonUnixCand> = Vec::new();

    for info in fds {
        if info.fd <= 2 {
            continue;
        }
        let Some(rest) = info.target.strip_prefix("socket:[") else {
            continue;
        };
        let Some(ino_str) = rest.strip_suffix(']') else {
            continue;
        };
        let Ok(inode) = ino_str.parse::<u64>() else {
            continue;
        };
        let Ok(stolen) = pidfd.getfd(info.fd, 0) else {
            continue;
        };
        let sfd = stolen.as_raw_fd();

        let Some(domain) = getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_DOMAIN) else {
            continue;
        };
        let Some(sock_type) = getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_TYPE) else {
            continue;
        };
        let protocol = getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_PROTOCOL).unwrap_or(0);
        let acceptconn = getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_ACCEPTCONN).unwrap_or(0);

        // 1. Listening IPv4/IPv6 socket
        if acceptconn != 0 && (domain == libc::AF_INET || domain == libc::AF_INET6) {
            if let Some((addr, port)) = getsockname_ip(sfd, domain) {
                let reuse_addr =
                    getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_REUSEADDR).unwrap_or(0) != 0;
                special_fds.insert(
                    info.fd,
                    SavedFdPayload::ListeningSocket {
                        domain,
                        sock_type,
                        protocol,
                        addr,
                        port,
                        backlog: 128,
                        reuse_addr,
                    },
                );
            }
            continue;
        }

        // 2. Anonymous connected AF_UNIX socketpair candidate owned by this process
        if domain == libc::AF_UNIX && acceptconn == 0 {
            let mut cred = libc::ucred {
                pid: 0,
                uid: 0,
                gid: 0,
            };
            let mut clen = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    sfd,
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast(),
                    &mut clen,
                )
            };
            if rc == 0 && cred.pid == pid {
                anon_unix.push(AnonUnixCand {
                    fd: info.fd,
                    sock_type,
                    inode,
                });
            }
        }
    }

    // Pair anonymous AF_UNIX socketpair ends with matching sock_type and adjacent/grouped inodes.
    anon_unix.sort_by_key(|c| (c.sock_type, c.inode, c.fd));
    let mut used = vec![false; anon_unix.len()];
    let mut pair_id = 1u64;
    for i in 0..anon_unix.len() {
        if used[i] {
            continue;
        }
        // Find nearest unused partner of same sock_type.
        let Some(j) = ((i + 1)..anon_unix.len())
            .find(|&k| !used[k] && anon_unix[k].sock_type == anon_unix[i].sock_type)
        else {
            continue;
        };
        used[i] = true;
        used[j] = true;

        let a = &anon_unix[i];
        let b = &anon_unix[j];
        let stype = a.sock_type;

        let (a_blob, a_frames) = pidfd
            .getfd(a.fd, 0)
            .map(|s| capture_unix_recv_queue(s.as_raw_fd(), stype))
            .unwrap_or((None, Vec::new()));
        let (b_blob, b_frames) = pidfd
            .getfd(b.fd, 0)
            .map(|s| capture_unix_recv_queue(s.as_raw_fd(), stype))
            .unwrap_or((None, Vec::new()));

        // Re-inject drained DGRAM frames into the peer end if leaving the original alive.
        if leave_running && stype != libc::SOCK_STREAM {
            if !a_frames.is_empty()
                && let Ok(peer_b) = pidfd.getfd(b.fd, 0)
            {
                for f in &a_frames {
                    unsafe {
                        let _ = libc::send(
                            peer_b.as_raw_fd(),
                            f.as_ptr().cast(),
                            f.len(),
                            libc::MSG_DONTWAIT,
                        );
                    }
                }
            }
            if !b_frames.is_empty()
                && let Ok(peer_a) = pidfd.getfd(a.fd, 0)
            {
                for f in &b_frames {
                    unsafe {
                        let _ = libc::send(
                            peer_a.as_raw_fd(),
                            f.as_ptr().cast(),
                            f.len(),
                            libc::MSG_DONTWAIT,
                        );
                    }
                }
            }
        }

        let a_fname = a_blob.map(|bytes| {
            let name = format!("unix_pair_{pair_id}_end0.bin");
            fd_blobs.insert(name.clone(), bytes);
            name
        });
        let b_fname = b_blob.map(|bytes| {
            let name = format!("unix_pair_{pair_id}_end1.bin");
            fd_blobs.insert(name.clone(), bytes);
            name
        });

        special_fds.insert(
            a.fd,
            SavedFdPayload::UnixSocketPair {
                pair_id,
                sock_type: stype,
                end_index: 0,
                recv_blob: a_fname,
            },
        );
        special_fds.insert(
            b.fd,
            SavedFdPayload::UnixSocketPair {
                pair_id,
                sock_type: stype,
                end_index: 1,
                recv_blob: b_fname,
            },
        );
        pair_id += 1;
    }
}

/// Writes queued stream bytes or length-prefixed datagram frames into `peer_fd`.
pub fn inject_unix_queue(peer_fd: i32, sock_type: i32, data: &[u8]) -> Result<()> {
    if sock_type == libc::SOCK_STREAM {
        let mut off = 0usize;
        while off < data.len() {
            let n = unsafe {
                libc::send(
                    peer_fd,
                    data[off..].as_ptr().cast(),
                    data.len() - off,
                    libc::MSG_NOSIGNAL,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                bail!("send to unix stream peer fd {peer_fd} failed: {err}");
            }
            off += n as usize;
        }
        return Ok(());
    }

    // Framed [u32_le len][payload]...
    let mut off = 0usize;
    while off + 4 <= data.len() {
        let len = u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if off + len > data.len() {
            break;
        }
        let frame = &data[off..off + len];
        let n = unsafe {
            libc::send(
                peer_fd,
                frame.as_ptr().cast(),
                frame.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            bail!(
                "send dgram frame to unix peer fd {peer_fd} failed: {}",
                std::io::Error::last_os_error()
            );
        }
        off += len;
    }
    Ok(())
}

/// Restores a listening `AF_INET` or `AF_INET6` socket and returns its raw FD.
pub fn restore_listening_socket(
    domain: i32,
    sock_type: i32,
    protocol: i32,
    addr: &str,
    port: u16,
    backlog: i32,
    reuse_addr: bool,
) -> Result<i32> {
    let raw_fd = unsafe { libc::socket(domain, sock_type, protocol) };
    if raw_fd < 0 {
        bail!(
            "socket({domain}, {sock_type}, {protocol}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    if reuse_addr {
        let one: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                raw_fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }

    let bind_rc = if domain == libc::AF_INET {
        let ip: Ipv4Addr = addr.parse().with_context(|| format!("parse IPv4 {addr}"))?;
        let sin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(ip).to_be(),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            libc::bind(
                raw_fd,
                (&sin as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
    } else if domain == libc::AF_INET6 {
        let ip: Ipv6Addr = addr.parse().with_context(|| format!("parse IPv6 {addr}"))?;
        let sin6 = libc::sockaddr_in6 {
            sin6_family: libc::AF_INET6 as libc::sa_family_t,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: libc::in6_addr {
                s6_addr: ip.octets(),
            },
            sin6_scope_id: 0,
        };
        unsafe {
            libc::bind(
                raw_fd,
                (&sin6 as *const libc::sockaddr_in6).cast(),
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    } else {
        unsafe { libc::close(raw_fd) };
        bail!("unsupported listening socket domain {domain}");
    };

    if bind_rc != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(raw_fd) };
        bail!("bind({addr}:{port}) failed: {err}");
    }

    if unsafe { libc::listen(raw_fd, backlog.max(1)) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(raw_fd) };
        bail!("listen({addr}:{port}) failed: {err}");
    }
    Ok(raw_fd)
}

/// Restores an established TCP socket via `TCP_REPAIR` (requires `CAP_NET_ADMIN`,
/// e.g., inside `CLONE_NEWUSER | CLONE_NEWNET`).
#[allow(clippy::too_many_arguments)]
pub fn restore_tcp_repair_socket(
    domain: i32,
    local_addr: &str,
    local_port: u16,
    remote_addr: &str,
    remote_port: u16,
    recv_seq: u32,
    send_seq: u32,
    recv_data: Option<&[u8]>,
    send_data: Option<&[u8]>,
) -> Result<i32> {
    let raw_fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, libc::IPPROTO_TCP) };
    if raw_fd < 0 {
        bail!(
            "socket(TCP_REPAIR) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let set_int = |opt: i32, val: i32| -> Result<()> {
        let rc = unsafe {
            libc::setsockopt(
                raw_fd,
                libc::IPPROTO_TCP,
                opt,
                (&val as *const i32).cast(),
                std::mem::size_of::<i32>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            bail!(
                "setsockopt(IPPROTO_TCP, {opt}, {val}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    };

    if let Err(e) = set_int(TCP_REPAIR, 1) {
        unsafe { libc::close(raw_fd) };
        return Err(e);
    }

    // Restore receive & send queue sequence numbers + buffered bytes.
    let _ = set_int(TCP_REPAIR_QUEUE, TCP_RECV_QUEUE);
    let _ = set_int(TCP_QUEUE_SEQ, recv_seq as i32);
    if let Some(buf) = recv_data
        && !buf.is_empty()
    {
        let _ = inject_unix_queue(raw_fd, libc::SOCK_STREAM, buf);
    }
    let _ = set_int(TCP_REPAIR_QUEUE, TCP_SEND_QUEUE);
    let _ = set_int(TCP_QUEUE_SEQ, send_seq as i32);
    if let Some(buf) = send_data
        && !buf.is_empty()
    {
        let _ = inject_unix_queue(raw_fd, libc::SOCK_STREAM, buf);
    }

    if domain == libc::AF_INET {
        let lip: Ipv4Addr = local_addr.parse().context("parse local IPv4")?;
        let rip: Ipv4Addr = remote_addr.parse().context("parse remote IPv4")?;
        let lsin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: local_port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(lip).to_be(),
            },
            sin_zero: [0; 8],
        };
        let rsin = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: remote_port.to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(rip).to_be(),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            let _ = libc::bind(
                raw_fd,
                (&lsin as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
            let _ = libc::connect(
                raw_fd,
                (&rsin as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
        }
    }

    let _ = set_int(TCP_REPAIR, 0);
    Ok(raw_fd)
}
