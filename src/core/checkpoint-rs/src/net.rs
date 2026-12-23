//! Socket (`AF_UNIX` socketpairs, listening TCP/Unix, `TCP_REPAIR`) and TTY
//! (`termios` + `winsize`) capture/restore helpers for rootless checkpointing.

use crate::bundle::{SavedFdPayload, TcpRepairOptions, TcpRepairWindow, TtyState};
use crate::fd_steal::PidFd;
use crate::procfs::FdInfo;
use anyhow::{Context, Result, bail};
use nix::sys::socket::{
    AddressFamily, Backlog, MsgFlags, SockFlag, SockProtocol, SockType, SockaddrIn, SockaddrIn6,
    SockaddrStorage, bind, connect, getpeername, getsockname, getsockopt, listen, recv, send,
    setsockopt, socket, sockopt,
};
use nix::sys::termios::{self, ControlFlags, InputFlags, LocalFlags, OutputFlags, SetArg};
use nix::unistd::isatty;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};

// Linux TCP_REPAIR socket options (uapi/linux/tcp.h)
const TCP_REPAIR: libc::c_int = 19;
const TCP_REPAIR_QUEUE: libc::c_int = 20;
const TCP_QUEUE_SEQ: libc::c_int = 21;
const TCP_REPAIR_OPTIONS: libc::c_int = 22;
const TCP_TIMESTAMP: libc::c_int = 24;
const TCP_REPAIR_WINDOW: libc::c_int = 29;
const TCP_RECV_QUEUE: libc::c_int = 1;
const TCP_SEND_QUEUE: libc::c_int = 2;
const TCP_NO_QUEUE: libc::c_int = 0;

// RFC 1323 / TCP option codes (netinet/tcp.h)
const TCPOPT_MAXSEG: u32 = 2;
const TCPOPT_WINDOW: u32 = 3;
const TCPOPT_SACK_PERMITTED: u32 = 4;
const TCPOPT_TIMESTAMP: u32 = 8;

// tcp_info.tcpi_options bitmask
const TCPI_OPT_TIMESTAMPS: u8 = 1;
const TCPI_OPT_SACK: u8 = 2;
const TCPI_OPT_WSCALE: u8 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxTcpRepairOpt {
    opt_code: u32,
    opt_val: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LinuxTcpRepairWindow {
    snd_wl1: u32,
    snd_wnd: u32,
    max_window: u32,
    rcv_wnd: u32,
    rcv_wup: u32,
}

/// Queries `FIONREAD` (pending readable bytes / head datagram length) on `fd`.
fn fionread(fd: BorrowedFd<'_>) -> Option<usize> {
    let mut avail: libc::c_int = 0;
    // Safety: FIONREAD writes a single c_int into `avail`.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::FIONREAD, &mut avail) };
    if rc == 0 && avail > 0 {
        Some(avail as usize)
    } else {
        None
    }
}

/// Captures `termios` and `winsize` for a TTY file descriptor (`isatty(fd) == true`).
pub fn capture_tty_state(fd: i32) -> Option<TtyState> {
    // Safety: caller passes a valid open FD for the duration of this call.
    let bfd = unsafe { BorrowedFd::borrow_raw(fd) };
    if !isatty(bfd).unwrap_or(false) {
        return None;
    }
    let tio = termios::tcgetattr(bfd).ok()?;
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // Safety: TIOCGWINSZ writes a libc::winsize struct into `ws`.
    let _ = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) };
    let raw_tio: libc::termios = tio.into();
    Some(TtyState {
        c_iflag: raw_tio.c_iflag,
        c_oflag: raw_tio.c_oflag,
        c_cflag: raw_tio.c_cflag,
        c_lflag: raw_tio.c_lflag,
        c_cc: raw_tio.c_cc.to_vec(),
        c_ispeed: raw_tio.c_ispeed,
        c_ospeed: raw_tio.c_ospeed,
        ws_row: ws.ws_row,
        ws_col: ws.ws_col,
        ws_xpixel: ws.ws_xpixel,
        ws_ypixel: ws.ws_ypixel,
    })
}

/// Applies saved `termios` and `winsize` to `fd` if it is a TTY (no-op otherwise).
pub fn apply_tty_state(fd: i32, st: &TtyState) {
    // Safety: caller passes a valid open FD for the duration of this call.
    let bfd = unsafe { BorrowedFd::borrow_raw(fd) };
    if !isatty(bfd).unwrap_or(false) {
        return;
    }
    let Ok(mut tio) = termios::tcgetattr(bfd) else {
        return;
    };
    tio.input_flags = InputFlags::from_bits_retain(st.c_iflag);
    tio.output_flags = OutputFlags::from_bits_retain(st.c_oflag);
    tio.control_flags = ControlFlags::from_bits_retain(st.c_cflag);
    tio.local_flags = LocalFlags::from_bits_retain(st.c_lflag);
    for (dst, &src) in tio.control_chars.iter_mut().zip(st.c_cc.iter()) {
        *dst = src;
    }
    let _ = termios::tcsetattr(bfd, SetArg::TCSANOW, &tio);
    let ws = libc::winsize {
        ws_row: st.ws_row,
        ws_col: st.ws_col,
        ws_xpixel: st.ws_xpixel,
        ws_ypixel: st.ws_ypixel,
    };
    // Safety: TIOCSWINSZ reads a libc::winsize struct from `ws`.
    let _ = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
}

fn getsockopt_i32(fd: BorrowedFd<'_>, level: i32, opt: i32) -> Option<i32> {
    let mut val: libc::c_int = 0;
    let mut len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // Safety: getsockopt writes at most `len` bytes into `val`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            opt,
            (&mut val as *mut libc::c_int).cast(),
            &mut len,
        )
    };
    if rc == 0 { Some(val) } else { None }
}

/// Extracts `(addr_string, port, scope_id)` from `getsockname` on `AF_INET` / `AF_INET6`.
fn getsockname_ip(fd: BorrowedFd<'_>) -> Option<(String, u16, u32)> {
    let ss: SockaddrStorage = getsockname(fd.as_raw_fd()).ok()?;
    if let Some(sin) = ss.as_sockaddr_in() {
        Some((sin.ip().to_string(), sin.port(), 0))
    } else {
        ss.as_sockaddr_in6()
            .map(|sin6| (sin6.ip().to_string(), sin6.port(), sin6.scope_id()))
    }
}

/// Sets an `IPPROTO_TCP` integer socket option.
fn setsockopt_tcp_i32(fd: BorrowedFd<'_>, opt: i32, val: i32) -> std::io::Result<()> {
    // Safety: caller passes a valid open socket FD and a single c_int value.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            opt,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Queries `TIOCOUTQ` / `SIOCOUTQ` (unsent/unacked bytes in the TCP send queue).
fn tiocoutq(fd: BorrowedFd<'_>) -> Option<usize> {
    let mut avail: libc::c_int = 0;
    // Safety: TIOCOUTQ writes a single c_int into `avail`.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), libc::TIOCOUTQ, &mut avail) };
    if rc == 0 && avail > 0 {
        Some(avail as usize)
    } else {
        None
    }
}

/// Extracts `(addr_string, port, scope_id)` from `getpeername` on `AF_INET` / `AF_INET6`.
fn getpeername_ip(fd: BorrowedFd<'_>) -> Option<(String, u16, u32)> {
    let ss: SockaddrStorage = getpeername(fd.as_raw_fd()).ok()?;
    if let Some(sin) = ss.as_sockaddr_in() {
        Some((sin.ip().to_string(), sin.port(), 0))
    } else {
        ss.as_sockaddr_in6()
            .map(|sin6| (sin6.ip().to_string(), sin6.port(), sin6.scope_id()))
    }
}

/// Queries `TCP_INFO` on a TCP socket.
fn get_tcp_info(fd: BorrowedFd<'_>) -> Option<libc::tcp_info> {
    let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // Safety: getsockopt writes at most `len` bytes into `info`.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 || len == 0 {
        return None;
    }
    // Safety: zero-initialized buffer; kernel populated the first `len` bytes.
    Some(unsafe { info.assume_init() })
}

/// Returns `true` if the TCP socket is in `TCP_ESTABLISHED`.
fn is_tcp_established(fd: BorrowedFd<'_>) -> bool {
    const TCP_ESTABLISHED: u8 = 1;
    get_tcp_info(fd).is_some_and(|info| info.tcpi_state == TCP_ESTABLISHED)
}

/// Extracts `(snd_wscale, rcv_wscale)` from Linux `tcp_info` packed byte at offset 6.
fn tcp_info_wscale(info: &libc::tcp_info) -> (u8, u8) {
    // In Linux uapi/linux/tcp.h on x86_64 little-endian:
    // byte 6 holds `tcpi_snd_wscale:4` (low nibble) and `tcpi_rcv_wscale:4` (high nibble).
    let raw = unsafe { *((info as *const libc::tcp_info).cast::<u8>().add(6)) };
    (raw & 0x0f, (raw >> 4) & 0x0f)
}

/// Captures an established `AF_INET`/`AF_INET6` TCP socket using `TCP_REPAIR`.
///
/// Always resets `TCP_REPAIR_QUEUE = TCP_NO_QUEUE` and `TCP_REPAIR = 0` before
/// returning so `--leave-running` never leaves the tracee's socket in repair mode.
fn capture_established_tcp(
    fd: BorrowedFd<'_>,
    orig_fd: i32,
    domain: i32,
    fd_blobs: &mut BTreeMap<String, Vec<u8>>,
) -> Option<SavedFdPayload> {
    if !is_tcp_established(fd) {
        return None;
    }
    let (local_addr, local_port, local_scope_id) = getsockname_ip(fd)?;
    let (remote_addr, remote_port, remote_scope_id) = getpeername_ip(fd)?;

    // Requires CAP_NET_ADMIN in the socket's owning user+net namespace.
    setsockopt_tcp_i32(fd, TCP_REPAIR, 1).ok()?;

    let peek_queue = |queue: i32, use_outq: bool| -> (u32, Option<Vec<u8>>) {
        if setsockopt_tcp_i32(fd, TCP_REPAIR_QUEUE, queue).is_err() {
            return (0, None);
        }
        let seq = getsockopt_i32(fd, libc::IPPROTO_TCP, TCP_QUEUE_SEQ).unwrap_or(0) as u32;
        let avail = if use_outq { tiocoutq(fd) } else { fionread(fd) };
        let data = avail.and_then(|sz| {
            let mut buf = vec![0u8; sz];
            let n = recv(
                fd.as_raw_fd(),
                &mut buf,
                MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
            )
            .ok()?;
            if n == 0 {
                return None;
            }
            buf.truncate(n);
            Some(buf)
        });
        (seq, data)
    };

    let (recv_seq, recv_bytes) = peek_queue(TCP_RECV_QUEUE, false);
    let (send_seq, send_bytes) = peek_queue(TCP_SEND_QUEUE, true);

    let options = get_tcp_info(fd).map(|ti| {
        let (snd_wscale, rcv_wscale) = tcp_info_wscale(&ti);
        TcpRepairOptions {
            tcpi_options: ti.tcpi_options,
            snd_wscale,
            rcv_wscale,
            snd_mss: ti.tcpi_snd_mss,
            timestamp: getsockopt_i32(fd, libc::IPPROTO_TCP, TCP_TIMESTAMP).map(|v| v as u32),
        }
    });
    let window = {
        let mut win = LinuxTcpRepairWindow::default();
        let mut len = std::mem::size_of::<LinuxTcpRepairWindow>() as libc::socklen_t;
        // Safety: getsockopt writes at most `len` bytes into `win`.
        let rc = unsafe {
            libc::getsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_TCP,
                TCP_REPAIR_WINDOW,
                (&mut win as *mut LinuxTcpRepairWindow).cast(),
                &mut len,
            )
        };
        if rc == 0 {
            Some(TcpRepairWindow {
                snd_wl1: win.snd_wl1,
                snd_wnd: win.snd_wnd,
                max_window: win.max_window,
                rcv_wnd: win.rcv_wnd,
                rcv_wup: win.rcv_wup,
            })
        } else {
            None
        }
    };

    // Restore normal socket mode because pidfd_getfd shares the kernel file description.
    let _ = setsockopt_tcp_i32(fd, TCP_REPAIR_QUEUE, TCP_NO_QUEUE);
    let _ = setsockopt_tcp_i32(fd, TCP_REPAIR, 0);

    let recv_blob = recv_bytes.map(|bytes| {
        let name = format!("tcp_{orig_fd}_recv.bin");
        fd_blobs.insert(name.clone(), bytes);
        name
    });
    let send_blob = send_bytes.map(|bytes| {
        let name = format!("tcp_{orig_fd}_send.bin");
        fd_blobs.insert(name.clone(), bytes);
        name
    });

    Some(SavedFdPayload::TcpRepairSocket {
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
    })
}

/// Drains unread bytes from an `AF_UNIX` socket end.
/// - For `SOCK_STREAM`, uses `FIONREAD` + `recv(MSG_PEEK | MSG_DONTWAIT)` (non-destructive!).
/// - For `SOCK_DGRAM` / `SOCK_SEQPACKET`, loops `FIONREAD` + `recv(MSG_DONTWAIT)` and encodes
///   frames as `[u32_le len][payload]...`, returning the drained frames so `--leave-running`
///   can re-inject them into the peer end.
fn capture_unix_recv_queue(fd: BorrowedFd<'_>, sock_type: i32) -> (Option<Vec<u8>>, Vec<Vec<u8>>) {
    if sock_type == libc::SOCK_STREAM {
        let Some(avail) = fionread(fd) else {
            return (None, Vec::new());
        };
        let mut buf = vec![0u8; avail];
        if let Ok(n) = recv(
            fd.as_raw_fd(),
            &mut buf,
            MsgFlags::MSG_PEEK | MsgFlags::MSG_DONTWAIT,
        ) && n > 0
        {
            buf.truncate(n);
            return (Some(buf), Vec::new());
        }
        return (None, Vec::new());
    }

    // SOCK_DGRAM / SOCK_SEQPACKET: FIONREAD returns only head datagram length.
    let mut frames = Vec::<Vec<u8>>::new();
    let mut encoded = Vec::<u8>::new();
    while let Some(avail) = fionread(fd) {
        let mut buf = vec![0u8; avail];
        let Ok(n) = recv(fd.as_raw_fd(), &mut buf, MsgFlags::MSG_DONTWAIT) else {
            break;
        };
        if n == 0 {
            break;
        }
        buf.truncate(n);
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
        let sfd = stolen.as_fd();

        let Some(domain) = getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_DOMAIN) else {
            continue;
        };
        let Some(sock_type) = getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_TYPE) else {
            continue;
        };
        let protocol = getsockopt_i32(sfd, libc::SOL_SOCKET, libc::SO_PROTOCOL).unwrap_or(0);
        let acceptconn = getsockopt(&stolen, sockopt::AcceptConn).unwrap_or(false);

        // 1. Listening IPv4/IPv6 socket
        if acceptconn && (domain == libc::AF_INET || domain == libc::AF_INET6) {
            if let Some((addr, port, _scope_id)) = getsockname_ip(sfd) {
                let reuse_addr = getsockopt(&stolen, sockopt::ReuseAddr).unwrap_or(false);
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

        // 1b. Established IPv4/IPv6 TCP socket (requires CAP_NET_ADMIN in owning user+net ns)
        if !acceptconn
            && (domain == libc::AF_INET || domain == libc::AF_INET6)
            && sock_type == libc::SOCK_STREAM
            && (protocol == 0 || protocol == libc::IPPROTO_TCP)
        {
            if let Some(payload) = capture_established_tcp(sfd, info.fd, domain, fd_blobs) {
                special_fds.insert(info.fd, payload);
            }
            continue;
        }

        // 2. Anonymous connected AF_UNIX socketpair candidate owned by this process
        if domain == libc::AF_UNIX
            && !acceptconn
            && let Ok(cred) = getsockopt(&stolen, sockopt::PeerCredentials)
            && cred.pid() == pid
        {
            anon_unix.push(AnonUnixCand {
                fd: info.fd,
                sock_type,
                inode,
            });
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
            .map(|s| capture_unix_recv_queue(s.as_fd(), stype))
            .unwrap_or((None, Vec::new()));
        let (b_blob, b_frames) = pidfd
            .getfd(b.fd, 0)
            .map(|s| capture_unix_recv_queue(s.as_fd(), stype))
            .unwrap_or((None, Vec::new()));

        // Re-inject drained DGRAM frames into the peer end if leaving the original alive.
        if leave_running && stype != libc::SOCK_STREAM {
            if !a_frames.is_empty()
                && let Ok(peer_b) = pidfd.getfd(b.fd, 0)
            {
                for f in &a_frames {
                    let _ = send(peer_b.as_raw_fd(), f, MsgFlags::MSG_DONTWAIT);
                }
            }
            if !b_frames.is_empty()
                && let Ok(peer_a) = pidfd.getfd(a.fd, 0)
            {
                for f in &b_frames {
                    let _ = send(peer_a.as_raw_fd(), f, MsgFlags::MSG_DONTWAIT);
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
            match send(peer_fd, &data[off..], MsgFlags::MSG_NOSIGNAL) {
                Ok(n) => off += n,
                Err(nix::errno::Errno::EINTR) => continue,
                Err(err) => bail!("send to unix stream peer fd {peer_fd} failed: {err}"),
            }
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
        send(peer_fd, frame, MsgFlags::MSG_NOSIGNAL)
            .with_context(|| format!("send dgram frame to unix peer fd {peer_fd} failed"))?;
        off += len;
    }
    Ok(())
}

fn to_sock_type(sock_type: i32) -> Result<SockType> {
    match sock_type {
        libc::SOCK_STREAM => Ok(SockType::Stream),
        libc::SOCK_DGRAM => Ok(SockType::Datagram),
        libc::SOCK_SEQPACKET => Ok(SockType::SeqPacket),
        libc::SOCK_RAW => Ok(SockType::Raw),
        other => bail!("unsupported socket type {other}"),
    }
}

fn to_sock_protocol(protocol: i32) -> Option<SockProtocol> {
    match protocol {
        0 => None,
        libc::IPPROTO_TCP => Some(SockProtocol::Tcp),
        libc::IPPROTO_UDP => Some(SockProtocol::Udp),
        _ => None,
    }
}

/// Restores a listening `AF_INET` or `AF_INET6` socket and returns its `OwnedFd`.
pub fn restore_listening_socket(
    domain: i32,
    sock_type: i32,
    protocol: i32,
    addr: &str,
    port: u16,
    backlog: i32,
    reuse_addr: bool,
) -> Result<OwnedFd> {
    let family = match domain {
        libc::AF_INET => AddressFamily::Inet,
        libc::AF_INET6 => AddressFamily::Inet6,
        other => bail!("unsupported listening socket domain {other}"),
    };
    let sock = socket(
        family,
        to_sock_type(sock_type)?,
        SockFlag::empty(),
        to_sock_protocol(protocol),
    )
    .with_context(|| format!("socket({domain}, {sock_type}, {protocol}) failed"))?;

    if reuse_addr {
        let _ = setsockopt(&sock, sockopt::ReuseAddr, &true);
    }

    match domain {
        libc::AF_INET => {
            let ip: Ipv4Addr = addr.parse().with_context(|| format!("parse IPv4 {addr}"))?;
            let sin = SockaddrIn::from(SocketAddrV4::new(ip, port));
            bind(sock.as_raw_fd(), &sin).with_context(|| format!("bind({addr}:{port}) failed"))?;
        }
        libc::AF_INET6 => {
            let ip: Ipv6Addr = addr.parse().with_context(|| format!("parse IPv6 {addr}"))?;
            let sin6 = SockaddrIn6::from(SocketAddrV6::new(ip, port, 0, 0));
            bind(sock.as_raw_fd(), &sin6).with_context(|| format!("bind({addr}:{port}) failed"))?;
        }
        _ => unreachable!(),
    }

    let bl = Backlog::new(backlog.max(1)).unwrap_or(Backlog::MAXCONN);
    listen(&sock, bl).with_context(|| format!("listen({addr}:{port}) failed"))?;
    Ok(sock)
}

/// Restores an established TCP socket via `TCP_REPAIR` (requires `CAP_NET_ADMIN`,
/// e.g., inside `CLONE_NEWUSER | CLONE_NEWNET`).
#[allow(clippy::too_many_arguments)]
pub fn restore_tcp_repair_socket(
    domain: i32,
    local_addr: &str,
    local_port: u16,
    local_scope_id: u32,
    remote_addr: &str,
    remote_port: u16,
    remote_scope_id: u32,
    recv_seq: u32,
    send_seq: u32,
    recv_data: Option<&[u8]>,
    send_data: Option<&[u8]>,
    options: Option<&TcpRepairOptions>,
    window: Option<&TcpRepairWindow>,
) -> Result<OwnedFd> {
    let family = match domain {
        libc::AF_INET => AddressFamily::Inet,
        libc::AF_INET6 => AddressFamily::Inet6,
        other => bail!("unsupported TCP_REPAIR domain {other}"),
    };
    let sock = socket(
        family,
        SockType::Stream,
        SockFlag::empty(),
        Some(SockProtocol::Tcp),
    )
    .context("socket(TCP_REPAIR) failed")?;

    let set_int = |opt: i32, val: i32| -> Result<()> {
        // Safety: TCP_REPAIR* socket options take a single c_int value.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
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

    set_int(TCP_REPAIR, 1)?;

    // Set queue sequence numbers BEFORE connect() (kernel returns EPERM in TCP_ESTABLISHED).
    // send() advances TCP_QUEUE_SEQ by the injected byte count, so rewind by payload length.
    let recv_start_seq = recv_seq.wrapping_sub(recv_data.map_or(0, |b| b.len() as u32));
    let send_start_seq = send_seq.wrapping_sub(send_data.map_or(0, |b| b.len() as u32));
    set_int(TCP_REPAIR_QUEUE, TCP_RECV_QUEUE).context("select TCP_RECV_QUEUE")?;
    set_int(TCP_QUEUE_SEQ, recv_start_seq as i32).context("set TCP_RECV_QUEUE seq")?;
    set_int(TCP_REPAIR_QUEUE, TCP_SEND_QUEUE).context("select TCP_SEND_QUEUE")?;
    set_int(TCP_QUEUE_SEQ, send_start_seq as i32).context("set TCP_SEND_QUEUE seq")?;

    // Pre-connect TCP_MAXSEG seeds tp->mss_cache (tcpi_snd_mss) across TCP_REPAIR exit.
    // Linux 6.12 reserves 12 bytes of TCP timestamp option space during repair connect()
    // even when TCPOPT_TIMESTAMP is omitted, so add 12 to preserve the exact captured snd_mss.
    if let Some(opt) = options
        && opt.snd_mss > 0
    {
        // Clamp to Linux MAX_TCP_WINDOW (32767); larger values fail TCP_MAXSEG with EINVAL
        // (e.g. loopback snd_mss=32768 -> 32780).
        let pre_mss = opt.snd_mss.saturating_add(12).min(32_767) as i32;
        set_int(libc::TCP_MAXSEG, pre_mss).context("set pre-connect TCP_MAXSEG")?;
    }

    match domain {
        libc::AF_INET => {
            let lip: Ipv4Addr = local_addr.parse().context("parse local IPv4")?;
            let rip: Ipv4Addr = remote_addr.parse().context("parse remote IPv4")?;
            let lsin = SockaddrIn::from(SocketAddrV4::new(lip, local_port));
            let rsin = SockaddrIn::from(SocketAddrV4::new(rip, remote_port));
            bind(sock.as_raw_fd(), &lsin).context("bind TCP repair socket")?;
            connect(sock.as_raw_fd(), &rsin).context("connect TCP repair socket")?;
        }
        libc::AF_INET6 => {
            let lip: Ipv6Addr = local_addr.parse().context("parse local IPv6")?;
            let rip: Ipv6Addr = remote_addr.parse().context("parse remote IPv6")?;
            if lip.to_ipv4_mapped().is_some() || rip.to_ipv4_mapped().is_some() {
                let v6only: libc::c_int = 0;
                // Safety: IPV6_V6ONLY takes a single c_int value.
                let rc = unsafe {
                    libc::setsockopt(
                        sock.as_raw_fd(),
                        libc::IPPROTO_IPV6,
                        libc::IPV6_V6ONLY,
                        (&v6only as *const libc::c_int).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                if rc != 0 {
                    bail!(
                        "setsockopt(IPV6_V6ONLY, 0) failed: {}",
                        std::io::Error::last_os_error()
                    );
                }
            }
            let lsin6 = SockaddrIn6::from(SocketAddrV6::new(lip, local_port, 0, local_scope_id));
            let rsin6 = SockaddrIn6::from(SocketAddrV6::new(rip, remote_port, 0, remote_scope_id));
            bind(sock.as_raw_fd(), &lsin6).context("bind TCP6 repair socket")?;
            connect(sock.as_raw_fd(), &rsin6).context("connect TCP6 repair socket")?;
        }
        other => bail!("unsupported TCP_REPAIR domain {other}"),
    }

    // Inject queued bytes AFTER connect() (send() returns EPIPE in TCP_CLOSE).
    if let Some(buf) = recv_data
        && !buf.is_empty()
    {
        set_int(TCP_REPAIR_QUEUE, TCP_RECV_QUEUE).context("select TCP_RECV_QUEUE for inject")?;
        inject_unix_queue(sock.as_raw_fd(), libc::SOCK_STREAM, buf)
            .context("inject TCP recv queue")?;
    }
    if let Some(buf) = send_data
        && !buf.is_empty()
    {
        set_int(TCP_REPAIR_QUEUE, TCP_SEND_QUEUE).context("select TCP_SEND_QUEUE for inject")?;
        inject_unix_queue(sock.as_raw_fd(), libc::SOCK_STREAM, buf)
            .context("inject TCP send queue")?;
    }

    // TCP_REPAIR_WINDOW requires rcv_wup <= rcv_nxt, so apply AFTER queue injection.
    if let Some(w) = window {
        let lw = LinuxTcpRepairWindow {
            snd_wl1: w.snd_wl1,
            snd_wnd: w.snd_wnd,
            max_window: w.max_window,
            rcv_wnd: w.rcv_wnd,
            rcv_wup: w.rcv_wup,
        };
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                TCP_REPAIR_WINDOW,
                (&lw as *const LinuxTcpRepairWindow).cast(),
                std::mem::size_of::<LinuxTcpRepairWindow>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            bail!(
                "setsockopt(TCP_REPAIR_WINDOW) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }

    // TCP_REPAIR_OPTIONS requires TCP_ESTABLISHED (must be called AFTER connect()).
    if let Some(opt) = options {
        let mut repair_opts: Vec<LinuxTcpRepairOpt> = Vec::with_capacity(4);
        if (opt.tcpi_options & TCPI_OPT_SACK) != 0 {
            repair_opts.push(LinuxTcpRepairOpt {
                opt_code: TCPOPT_SACK_PERMITTED,
                opt_val: 0,
            });
        }
        if (opt.tcpi_options & TCPI_OPT_WSCALE) != 0 {
            repair_opts.push(LinuxTcpRepairOpt {
                opt_code: TCPOPT_WINDOW,
                opt_val: (opt.snd_wscale as u32) | ((opt.rcv_wscale as u32) << 16),
            });
        }
        if (opt.tcpi_options & TCPI_OPT_TIMESTAMPS) != 0 {
            repair_opts.push(LinuxTcpRepairOpt {
                opt_code: TCPOPT_TIMESTAMP,
                opt_val: 0,
            });
        }
        if opt.snd_mss > 0 {
            repair_opts.push(LinuxTcpRepairOpt {
                opt_code: TCPOPT_MAXSEG,
                opt_val: opt.snd_mss,
            });
        }
        if !repair_opts.is_empty() {
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    TCP_REPAIR_OPTIONS,
                    repair_opts.as_ptr().cast(),
                    (repair_opts.len() * std::mem::size_of::<LinuxTcpRepairOpt>())
                        as libc::socklen_t,
                )
            };
            if rc != 0 {
                bail!(
                    "setsockopt(TCP_REPAIR_OPTIONS) failed: {}",
                    std::io::Error::last_os_error()
                );
            }
        }
        if let Some(ts) = opt.timestamp {
            set_int(TCP_TIMESTAMP, ts as i32).context("set TCP_TIMESTAMP")?;
        }
    }

    set_int(TCP_REPAIR_QUEUE, TCP_NO_QUEUE).context("reset TCP_REPAIR_QUEUE")?;
    set_int(TCP_REPAIR, 0).context("exit TCP_REPAIR mode")?;
    Ok(sock)
}
