//! Shared C ABI definitions matching `abi.zig` byte-for-byte.
//!
//! Every struct uses `#[repr(C)]` with zero implicit padding and compile-time
//! size/offset assertions verified against Linux x86_64.

use core::mem::{offset_of, size_of};
use serde::{Deserialize, Serialize};

pub const PARASITE_MAGIC: u64 = 0x5046_5041_5241_5331; // "PFPARAS1"
pub const RESTORER_MAGIC: u64 = 0x5046_5245_5354_5231; // "PFRESTR1"

/// Bitflags for `RestorerVma::flags`.
pub const VMA_FLAG_ANON: u32 = 1 << 0;
pub const VMA_FLAG_FILE: u32 = 1 << 1;
pub const VMA_FLAG_VDSO: u32 = 1 << 2;
pub const VMA_FLAG_VVAR: u32 = 1 << 3;
pub const VMA_FLAG_SHARED: u32 = 1 << 4;
pub const VMA_FLAG_HAS_PAGES: u32 = 1 << 5;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelSigAction {
    pub sa_handler: u64,
    pub sa_flags: u64,
    pub sa_restorer: u64,
    pub sa_mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelSigAltStack {
    pub ss_sp: u64,
    pub ss_flags: i32,
    pub _pad: u32,
    pub ss_size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelITimerVal {
    pub it_interval_sec: i64,
    pub it_interval_usec: i64,
    pub it_value_sec: i64,
    pub it_value_usec: i64,
}

mod sigactions_serde {
    use super::KernelSigAction;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<S>(arr: &[KernelSigAction; 64], s: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        arr.as_slice().serialize(s)
    }

    pub fn deserialize<'de, D>(d: D) -> Result<[KernelSigAction; 64], D::Error>
    where
        D: Deserializer<'de>,
    {
        let vec = Vec::<KernelSigAction>::deserialize(d)?;
        vec.try_into().map_err(|v: Vec<KernelSigAction>| {
            serde::de::Error::invalid_length(v.len(), &"an array of 64 KernelSigAction entries")
        })
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParasiteOutput {
    pub magic: u64,
    pub status: i32,
    pub sig_count: u32,
    #[serde(with = "sigactions_serde")]
    pub sigactions: [KernelSigAction; 64],
    pub altstack: KernelSigAltStack,
    pub itimers: [KernelITimerVal; 3],
    pub fs_base: u64,
    pub gs_base: u64,
    pub brk_addr: u64,
}

impl Default for ParasiteOutput {
    fn default() -> Self {
        Self {
            magic: 0,
            status: 0,
            sig_count: 0,
            sigactions: [KernelSigAction::default(); 64],
            altstack: KernelSigAltStack::default(),
            itimers: [KernelITimerVal::default(); 3],
            fs_base: 0,
            gs_base: 0,
            brk_addr: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorerUnmap {
    pub start: u64,
    pub len: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorerVma {
    pub start: u64,
    pub len: u64,
    pub prot: u32,
    pub flags: u32,
    pub file_fd: i32,
    pub _pad: u32,
    pub file_offset: u64,
    pub pages_img_offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorerPageRun {
    pub dest_addr: u64,
    pub len: u64,
    pub img_offset: u64,
}

/// Exact Linux x86_64 `user_regs_struct` field order (27 x u64 = 216 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorerRegs {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub eflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub ds: u64,
    pub es: u64,
    pub fs: u64,
    pub gs: u64,
}

impl From<libc::user_regs_struct> for RestorerRegs {
    fn from(r: libc::user_regs_struct) -> Self {
        Self {
            r15: r.r15,
            r14: r.r14,
            r13: r.r13,
            r12: r.r12,
            rbp: r.rbp,
            rbx: r.rbx,
            r11: r.r11,
            r10: r.r10,
            r9: r.r9,
            r8: r.r8,
            rax: r.rax,
            rcx: r.rcx,
            rdx: r.rdx,
            rsi: r.rsi,
            rdi: r.rdi,
            orig_rax: r.orig_rax,
            rip: r.rip,
            cs: r.cs,
            eflags: r.eflags,
            rsp: r.rsp,
            ss: r.ss,
            fs_base: r.fs_base,
            gs_base: r.gs_base,
            ds: r.ds,
            es: r.es,
            fs: r.fs,
            gs: r.gs,
        }
    }
}

impl From<RestorerRegs> for libc::user_regs_struct {
    fn from(r: RestorerRegs) -> Self {
        Self {
            r15: r.r15,
            r14: r.r14,
            r13: r.r13,
            r12: r.r12,
            rbp: r.rbp,
            rbx: r.rbx,
            r11: r.r11,
            r10: r.r10,
            r9: r.r9,
            r8: r.r8,
            rax: r.rax,
            rcx: r.rcx,
            rdx: r.rdx,
            rsi: r.rsi,
            rdi: r.rdi,
            orig_rax: r.orig_rax,
            rip: r.rip,
            cs: r.cs,
            eflags: r.eflags,
            rsp: r.rsp,
            ss: r.ss,
            fs_base: r.fs_base,
            gs_base: r.gs_base,
            ds: r.ds,
            es: r.es,
            fs: r.fs,
            gs: r.gs,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestorerArgs {
    pub magic: u64,
    pub pages_fd: i32,
    pub unmap_count: u32,
    pub vma_count: u32,
    pub page_run_count: u32,
    pub unmaps_ptr: u64,
    pub vmas_ptr: u64,
    pub page_runs_ptr: u64,
    pub cur_vdso_addr: u64,
    pub cur_vdso_len: u64,
    pub saved_vdso_addr: u64,
    pub cur_vvar_addr: u64,
    pub cur_vvar_len: u64,
    pub saved_vvar_addr: u64,
    pub regs: RestorerRegs,
    pub sigmask: u64,
    pub sigactions: [KernelSigAction; 64],
    pub altstack: KernelSigAltStack,
    pub itimers: [KernelITimerVal; 3],
    pub xstate_ptr: u64,
    pub xstate_len: u32,
    pub close_fds_count: u32,
    pub close_fds_ptr: u64,
    pub sigframe_scratch: u64,
    pub worker_count: u32,
    pub _mt_pad: u32,
    pub workers_ptr: u64,
    pub barrier_ptr: u64,
    // Phase 4 sandbox re-confinement additions (+40 B -> 2584 B):
    pub sandbox_flags: u32,
    pub landlock_fd: i32,
    pub seccomp_prog_ptr: u64,
    pub seccomp_flags: u32,
    pub _sb_pad: u32,
    pub cap_bset_drop_mask: u64,
    pub capset_data_ptr: u64,
}

pub const SANDBOX_FLAG_NO_NEW_PRIVS: u32 = 1 << 0;
pub const SANDBOX_FLAG_CAPSET_ZERO: u32 = 1 << 1;

/// Kernel `sock_fprog` header passed inside trampoline memory to `SYS_seccomp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SockFprog {
    pub len: u16,
    pub _pad: [u16; 3],
    pub filter_ptr: u64,
}

/// Kernel `__user_cap_data_struct` entry (12 B, covering 32 capabilities).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KernelCapData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

/// Per-worker thread descriptor passed to `restorer.bin` for multi-thread fan-out.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestorerThread {
    pub regs: RestorerRegs,
    pub sigmask: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub xstate_ptr: u64,
    pub xstate_len: u32,
    pub _pad: u32,
    pub sigframe_scratch: u64,
    pub worker_stack_top: u64,
    pub clear_child_tid: u64,
}

impl Default for RestorerArgs {
    fn default() -> Self {
        Self {
            magic: RESTORER_MAGIC,
            pages_fd: -1,
            unmap_count: 0,
            vma_count: 0,
            page_run_count: 0,
            unmaps_ptr: 0,
            vmas_ptr: 0,
            page_runs_ptr: 0,
            cur_vdso_addr: 0,
            cur_vdso_len: 0,
            saved_vdso_addr: 0,
            cur_vvar_addr: 0,
            cur_vvar_len: 0,
            saved_vvar_addr: 0,
            regs: RestorerRegs::default(),
            sigmask: 0,
            sigactions: [KernelSigAction::default(); 64],
            altstack: KernelSigAltStack::default(),
            itimers: [KernelITimerVal::default(); 3],
            xstate_ptr: 0,
            xstate_len: 0,
            close_fds_count: 0,
            close_fds_ptr: 0,
            sigframe_scratch: 0,
            worker_count: 0,
            _mt_pad: 0,
            workers_ptr: 0,
            barrier_ptr: 0,
            sandbox_flags: 0,
            landlock_fd: -1,
            seccomp_prog_ptr: 0,
            seccomp_flags: 0,
            _sb_pad: 0,
            cap_bset_drop_mask: 0,
            capset_data_ptr: 0,
        }
    }
}

// Re-export serde traits unused warnings guard not needed; keep Serialize/Deserialize helper clean.
#[allow(dead_code)]
fn _assert_serde_bounds<T: Serialize + for<'de> Deserialize<'de>>() {}

// Compile-time ABI size and offset assertions matching `abi.zig`.
const _: () = assert!(size_of::<KernelSigAction>() == 32);
const _: () = assert!(offset_of!(KernelSigAction, sa_handler) == 0);
const _: () = assert!(offset_of!(KernelSigAction, sa_flags) == 8);
const _: () = assert!(offset_of!(KernelSigAction, sa_restorer) == 16);
const _: () = assert!(offset_of!(KernelSigAction, sa_mask) == 24);

const _: () = assert!(size_of::<KernelSigAltStack>() == 24);
const _: () = assert!(offset_of!(KernelSigAltStack, ss_sp) == 0);
const _: () = assert!(offset_of!(KernelSigAltStack, ss_flags) == 8);
const _: () = assert!(offset_of!(KernelSigAltStack, _pad) == 12);
const _: () = assert!(offset_of!(KernelSigAltStack, ss_size) == 16);

const _: () = assert!(size_of::<KernelITimerVal>() == 32);
const _: () = assert!(offset_of!(KernelITimerVal, it_interval_sec) == 0);
const _: () = assert!(offset_of!(KernelITimerVal, it_interval_usec) == 8);
const _: () = assert!(offset_of!(KernelITimerVal, it_value_sec) == 16);
const _: () = assert!(offset_of!(KernelITimerVal, it_value_usec) == 24);

const _: () = assert!(size_of::<ParasiteOutput>() == 2208);
const _: () = assert!(offset_of!(ParasiteOutput, magic) == 0);
const _: () = assert!(offset_of!(ParasiteOutput, status) == 8);
const _: () = assert!(offset_of!(ParasiteOutput, sig_count) == 12);
const _: () = assert!(offset_of!(ParasiteOutput, sigactions) == 16);
const _: () = assert!(offset_of!(ParasiteOutput, altstack) == 2064);
const _: () = assert!(offset_of!(ParasiteOutput, itimers) == 2088);
const _: () = assert!(offset_of!(ParasiteOutput, fs_base) == 2184);
const _: () = assert!(offset_of!(ParasiteOutput, gs_base) == 2192);
const _: () = assert!(offset_of!(ParasiteOutput, brk_addr) == 2200);

const _: () = assert!(size_of::<RestorerUnmap>() == 16);
const _: () = assert!(offset_of!(RestorerUnmap, start) == 0);
const _: () = assert!(offset_of!(RestorerUnmap, len) == 8);

const _: () = assert!(size_of::<RestorerVma>() == 48);
const _: () = assert!(offset_of!(RestorerVma, start) == 0);
const _: () = assert!(offset_of!(RestorerVma, len) == 8);
const _: () = assert!(offset_of!(RestorerVma, prot) == 16);
const _: () = assert!(offset_of!(RestorerVma, flags) == 20);
const _: () = assert!(offset_of!(RestorerVma, file_fd) == 24);
const _: () = assert!(offset_of!(RestorerVma, _pad) == 28);
const _: () = assert!(offset_of!(RestorerVma, file_offset) == 32);
const _: () = assert!(offset_of!(RestorerVma, pages_img_offset) == 40);

const _: () = assert!(size_of::<RestorerPageRun>() == 24);
const _: () = assert!(offset_of!(RestorerPageRun, dest_addr) == 0);
const _: () = assert!(offset_of!(RestorerPageRun, len) == 8);
const _: () = assert!(offset_of!(RestorerPageRun, img_offset) == 16);

const _: () = assert!(size_of::<RestorerRegs>() == 216);
const _: () = assert!(size_of::<RestorerRegs>() == size_of::<libc::user_regs_struct>());
const _: () = assert!(offset_of!(RestorerRegs, r15) == offset_of!(libc::user_regs_struct, r15));
const _: () = assert!(offset_of!(RestorerRegs, rbx) == offset_of!(libc::user_regs_struct, rbx));
const _: () = assert!(offset_of!(RestorerRegs, rax) == offset_of!(libc::user_regs_struct, rax));
const _: () =
    assert!(offset_of!(RestorerRegs, orig_rax) == offset_of!(libc::user_regs_struct, orig_rax));
const _: () = assert!(offset_of!(RestorerRegs, rip) == offset_of!(libc::user_regs_struct, rip));
const _: () = assert!(offset_of!(RestorerRegs, rsp) == offset_of!(libc::user_regs_struct, rsp));
const _: () =
    assert!(offset_of!(RestorerRegs, fs_base) == offset_of!(libc::user_regs_struct, fs_base));
const _: () =
    assert!(offset_of!(RestorerRegs, gs_base) == offset_of!(libc::user_regs_struct, gs_base));
const _: () = assert!(offset_of!(RestorerRegs, gs) == offset_of!(libc::user_regs_struct, gs));

const _: () = assert!(size_of::<RestorerThread>() == 280);
const _: () = assert!(offset_of!(RestorerThread, regs) == 0);
const _: () = assert!(offset_of!(RestorerThread, sigmask) == 216);
const _: () = assert!(offset_of!(RestorerThread, fs_base) == 224);
const _: () = assert!(offset_of!(RestorerThread, gs_base) == 232);
const _: () = assert!(offset_of!(RestorerThread, xstate_ptr) == 240);
const _: () = assert!(offset_of!(RestorerThread, xstate_len) == 248);
const _: () = assert!(offset_of!(RestorerThread, _pad) == 252);
const _: () = assert!(offset_of!(RestorerThread, sigframe_scratch) == 256);
const _: () = assert!(offset_of!(RestorerThread, worker_stack_top) == 264);
const _: () = assert!(offset_of!(RestorerThread, clear_child_tid) == 272);

const _: () = assert!(size_of::<RestorerArgs>() == 2584);
const _: () = assert!(offset_of!(RestorerArgs, magic) == 0);
const _: () = assert!(offset_of!(RestorerArgs, pages_fd) == 8);
const _: () = assert!(offset_of!(RestorerArgs, unmap_count) == 12);
const _: () = assert!(offset_of!(RestorerArgs, vma_count) == 16);
const _: () = assert!(offset_of!(RestorerArgs, page_run_count) == 20);
const _: () = assert!(offset_of!(RestorerArgs, unmaps_ptr) == 24);
const _: () = assert!(offset_of!(RestorerArgs, vmas_ptr) == 32);
const _: () = assert!(offset_of!(RestorerArgs, page_runs_ptr) == 40);
const _: () = assert!(offset_of!(RestorerArgs, cur_vdso_addr) == 48);
const _: () = assert!(offset_of!(RestorerArgs, cur_vdso_len) == 56);
const _: () = assert!(offset_of!(RestorerArgs, saved_vdso_addr) == 64);
const _: () = assert!(offset_of!(RestorerArgs, cur_vvar_addr) == 72);
const _: () = assert!(offset_of!(RestorerArgs, cur_vvar_len) == 80);
const _: () = assert!(offset_of!(RestorerArgs, saved_vvar_addr) == 88);
const _: () = assert!(offset_of!(RestorerArgs, regs) == 96);
const _: () = assert!(offset_of!(RestorerArgs, sigmask) == 312);
const _: () = assert!(offset_of!(RestorerArgs, sigactions) == 320);
const _: () = assert!(offset_of!(RestorerArgs, altstack) == 2368);
const _: () = assert!(offset_of!(RestorerArgs, itimers) == 2392);
const _: () = assert!(offset_of!(RestorerArgs, xstate_ptr) == 2488);
const _: () = assert!(offset_of!(RestorerArgs, xstate_len) == 2496);
const _: () = assert!(offset_of!(RestorerArgs, close_fds_count) == 2500);
const _: () = assert!(offset_of!(RestorerArgs, close_fds_ptr) == 2504);
const _: () = assert!(offset_of!(RestorerArgs, sigframe_scratch) == 2512);
const _: () = assert!(offset_of!(RestorerArgs, worker_count) == 2520);
const _: () = assert!(offset_of!(RestorerArgs, _mt_pad) == 2524);
const _: () = assert!(offset_of!(RestorerArgs, workers_ptr) == 2528);
const _: () = assert!(offset_of!(RestorerArgs, barrier_ptr) == 2536);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_constants_match_ascii() {
        assert_eq!(&PARASITE_MAGIC.to_be_bytes(), b"PFPARAS1");
        assert_eq!(&RESTORER_MAGIC.to_be_bytes(), b"PFRESTR1");
    }

    #[test]
    fn struct_sizes_and_defaults() {
        assert_eq!(size_of::<KernelSigAction>(), 32);
        assert_eq!(size_of::<KernelSigAltStack>(), 24);
        assert_eq!(size_of::<KernelITimerVal>(), 32);
        assert_eq!(size_of::<ParasiteOutput>(), 2208);
        assert_eq!(size_of::<RestorerUnmap>(), 16);
        assert_eq!(size_of::<RestorerVma>(), 48);
        assert_eq!(size_of::<RestorerPageRun>(), 24);
        assert_eq!(size_of::<RestorerRegs>(), 216);
        assert_eq!(size_of::<RestorerThread>(), 280);
        assert_eq!(size_of::<RestorerArgs>(), 2584);

        let args = RestorerArgs::default();
        assert_eq!(args.magic, RESTORER_MAGIC);
        assert_eq!(args.pages_fd, -1);
    }

    #[test]
    fn restorer_regs_roundtrip_libc() {
        let r = RestorerRegs {
            rax: 0x11,
            rip: 0x401000,
            rsp: 0x7fff_0000,
            fs_base: 0x7f00_1234,
            gs: 0x33,
            ..Default::default()
        };

        let libc_r: libc::user_regs_struct = r.into();
        let back: RestorerRegs = libc_r.into();
        assert_eq!(r, back);
    }

    #[test]
    fn vma_flags_distinct() {
        let flags = [
            VMA_FLAG_ANON,
            VMA_FLAG_FILE,
            VMA_FLAG_VDSO,
            VMA_FLAG_VVAR,
            VMA_FLAG_SHARED,
            VMA_FLAG_HAS_PAGES,
        ];
        let mut combined = 0u32;
        for f in flags {
            assert_eq!(combined & f, 0, "overlapping VMA flag bit: {f:#x}");
            combined |= f;
        }
        assert_eq!(combined, 0b11_1111);
    }

    #[test]
    fn parasite_output_serde_roundtrip() {
        let mut out = ParasiteOutput {
            magic: PARASITE_MAGIC,
            status: 0,
            sig_count: 2,
            brk_addr: 0x5555_5556_0000,
            fs_base: 0x7f00_0000_0800,
            ..ParasiteOutput::default()
        };
        out.sigactions[15].sa_handler = 0xdead_beef;
        let json = serde_json::to_string(&out).unwrap();
        let decoded: ParasiteOutput = serde_json::from_str(&json).unwrap();
        assert_eq!(out, decoded);
    }
}
