//! Cross-kernel vDSO proxy trampoline generator.
//!
//! When restoring a checkpoint on a different Linux kernel release, the saved
//! `[vdso]` mapping cannot simply be `mremap`ped because kernel-internal vDSO
//! offsets and `vvar` layouts differ. Instead, [`build_vdso_proxy_page`] emits
//! a 4 KiB executable trampoline page to be mapped at `saved_vdso_addr` where
//! every saved symbol offset contains a 14-byte x86_64 indirect absolute jump:
//!
//! ```text
//! ff 25 00 00 00 00   jmp qword ptr [rip + 0]
//! <8-byte host addr>  live host kernel [vdso] symbol address
//! ```
//!
//! The current kernel's live `[vdso]` stays mapped at its original address,
//! so calls from restored code transparently invoke the host kernel's real
//! vDSO implementation without ABI mismatches or syscall fallback overhead.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Size of the generated executable proxy page (4 KiB).
pub const VDSO_PROXY_PAGE_SIZE: usize = 4096;

/// Length of an x86_64 `jmp qword ptr [rip + 0]; .quad target` stub.
pub const VDSO_TRAMPOLINE_STUB_LEN: usize = 14;

/// Standard Linux x86_64 vDSO exports redirected by the proxy trampoline.
pub const STANDARD_VDSO_SYMBOLS: &[&str] = &[
    "__vdso_clock_gettime",
    "__vdso_gettimeofday",
    "__vdso_time",
    "__vdso_getcpu",
    "__vdso_clock_getres",
    "__vdso_getrandom",
];

// ELF64 constants
const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELFCLASS64: u8 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_NULL: u64 = 0;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_SYMENT: u64 = 11;
const DT_GNU_HASH: u64 = 0x6fff_fef5;

/// Symbol offsets relative to the base of a `[vdso]` ELF64 mapping.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VdsoSymbolMap {
    /// Map from symbol name (e.g. `"__vdso_clock_gettime"`) to offset from vDSO base.
    pub offsets: BTreeMap<String, u64>,
}

/// Result of synthesizing a cross-kernel proxy page for a target `saved_vdso_addr`.
#[derive(Debug, Clone)]
pub struct VdsoProxyPage {
    /// 4 KiB machine-code page to map `PROT_READ | PROT_EXEC` at `saved_vdso_addr`.
    pub bytes: Vec<u8>,
    /// Number of symbol trampolines written into `bytes`.
    pub patched_count: usize,
    /// Symbols present in the saved map that were absent in the host vDSO.
    pub missing_on_host: Vec<String>,
}

#[inline]
fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    let slice = buf
        .get(off..off + 2)
        .with_context(|| format!("truncated ELF u16 at offset {off}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let slice = buf
        .get(off..off + 4)
        .with_context(|| format!("truncated ELF u32 at offset {off}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let slice = buf
        .get(off..off + 8)
        .with_context(|| format!("truncated ELF u64 at offset {off}"))?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_cstr(buf: &[u8], off: usize) -> Option<String> {
    let tail = buf.get(off..)?;
    let end = tail.iter().position(|&b| b == 0)?;
    std::str::from_utf8(&tail[..end]).ok().map(str::to_string)
}

/// Converts a dynamic-section virtual address to a file/image offset using `PT_LOAD` segments.
fn vaddr_to_offset(
    elf: &[u8],
    phoff: usize,
    phentsize: usize,
    phnum: usize,
    vaddr: u64,
) -> Option<usize> {
    for i in 0..phnum {
        let ph = phoff + i * phentsize;
        let p_type = read_u32_le(elf, ph).ok()?;
        if p_type != PT_LOAD {
            continue;
        }
        let p_offset = read_u64_le(elf, ph + 8).ok()?;
        let p_vaddr = read_u64_le(elf, ph + 16).ok()?;
        let p_filesz = read_u64_le(elf, ph + 32).ok()?;
        if vaddr >= p_vaddr && vaddr < p_vaddr + p_filesz {
            return usize::try_from(p_offset + (vaddr - p_vaddr)).ok();
        }
    }
    None
}

/// Counts dynamic symbols via `DT_HASH` or `DT_GNU_HASH`.
fn count_dynsyms(
    elf: &[u8],
    hash_off: Option<usize>,
    gnu_hash_off: Option<usize>,
) -> Result<usize> {
    if let Some(h) = hash_off {
        // SysV hash header: [nbucket: u32][nchain: u32]; nchain == symbol count.
        let nchain = read_u32_le(elf, h + 4)? as usize;
        return Ok(nchain);
    }
    if let Some(gh) = gnu_hash_off {
        let nbuckets = read_u32_le(elf, gh)? as usize;
        let symoffset = read_u32_le(elf, gh + 4)? as usize;
        let bloom_size = read_u32_le(elf, gh + 8)? as usize;
        let buckets_off = gh + 16 + bloom_size * 8;
        let mut max_sym = 0usize;
        for b in 0..nbuckets {
            let sym = read_u32_le(elf, buckets_off + b * 4)? as usize;
            if sym > max_sym {
                max_sym = sym;
            }
        }
        if max_sym == 0 {
            return Ok(symoffset);
        }
        let chains_off = buckets_off + nbuckets * 4;
        let mut idx = max_sym;
        while idx < max_sym + 4096 {
            let chain_val = read_u32_le(elf, chains_off + (idx - symoffset) * 4)?;
            idx += 1;
            if (chain_val & 1) != 0 {
                return Ok(idx);
            }
        }
        bail!("DT_GNU_HASH chain did not terminate within bounds");
    }
    bail!("ELF vDSO missing both DT_HASH and DT_GNU_HASH");
}

/// Parses exported dynamic symbol offsets from an in-memory x86_64 ELF64 `[vdso]` image.
pub fn parse_vdso_symbols(elf: &[u8]) -> Result<VdsoSymbolMap> {
    if elf.len() < 64 || &elf[0..4] != ELF_MAGIC {
        bail!("invalid ELF magic in vDSO image");
    }
    if elf[4] != ELFCLASS64 {
        bail!("expected ELF64 vDSO image");
    }
    let e_machine = read_u16_le(elf, 18)?;
    if e_machine != EM_X86_64 {
        bail!("expected EM_X86_64 vDSO image, got {e_machine}");
    }
    let e_phoff = usize::try_from(read_u64_le(elf, 32)?).context("e_phoff overflow")?;
    let e_phentsize = read_u16_le(elf, 54)? as usize;
    let e_phnum = read_u16_le(elf, 56)? as usize;

    let mut dyn_off = None;
    let mut dyn_sz = 0usize;
    let mut load_bias = None;
    for i in 0..e_phnum {
        let ph = e_phoff + i * e_phentsize;
        let p_type = read_u32_le(elf, ph)?;
        if p_type == PT_LOAD && load_bias.is_none() {
            let p_offset = read_u64_le(elf, ph + 8)?;
            let p_vaddr = read_u64_le(elf, ph + 16)?;
            load_bias = Some(p_vaddr.wrapping_sub(p_offset));
        } else if p_type == PT_DYNAMIC {
            dyn_off = Some(
                usize::try_from(read_u64_le(elf, ph + 8)?).context("PT_DYNAMIC offset overflow")?,
            );
            dyn_sz =
                usize::try_from(read_u64_le(elf, ph + 32)?).context("PT_DYNAMIC size overflow")?;
        }
    }
    let dyn_off = dyn_off.context("vDSO ELF missing PT_DYNAMIC segment")?;
    let load_bias = load_bias.context("vDSO ELF missing PT_LOAD segment")?;

    let mut strtab_va = None;
    let mut symtab_va = None;
    let mut syment = 24usize;
    let mut hash_va = None;
    let mut gnu_hash_va = None;

    let mut pos = dyn_off;
    let dyn_end = dyn_off.saturating_add(dyn_sz).min(elf.len());
    while pos + 16 <= dyn_end {
        let tag = read_u64_le(elf, pos)?;
        let val = read_u64_le(elf, pos + 8)?;
        pos += 16;
        match tag {
            DT_NULL => break,
            DT_STRTAB => strtab_va = Some(val),
            DT_SYMTAB => symtab_va = Some(val),
            DT_SYMENT => syment = usize::try_from(val).context("DT_SYMENT overflow")?,
            DT_HASH => hash_va = Some(val),
            DT_GNU_HASH => gnu_hash_va = Some(val),
            _ => {}
        }
    }

    let strtab_off = vaddr_to_offset(
        elf,
        e_phoff,
        e_phentsize,
        e_phnum,
        strtab_va.context("missing DT_STRTAB")?,
    )
    .context("unmappable DT_STRTAB")?;
    let symtab_off = vaddr_to_offset(
        elf,
        e_phoff,
        e_phentsize,
        e_phnum,
        symtab_va.context("missing DT_SYMTAB")?,
    )
    .context("unmappable DT_SYMTAB")?;
    let hash_off = hash_va.and_then(|v| vaddr_to_offset(elf, e_phoff, e_phentsize, e_phnum, v));
    let gnu_hash_off =
        gnu_hash_va.and_then(|v| vaddr_to_offset(elf, e_phoff, e_phentsize, e_phnum, v));

    let num_syms = count_dynsyms(elf, hash_off, gnu_hash_off)?;
    let mut offsets = BTreeMap::new();
    for i in 0..num_syms {
        let sym = symtab_off + i * syment;
        if sym + 24 > elf.len() {
            break;
        }
        let st_name = read_u32_le(elf, sym)? as usize;
        let st_shndx = read_u16_le(elf, sym + 6)?;
        let st_value = read_u64_le(elf, sym + 8)?;
        if st_shndx == 0 || st_value == 0 {
            continue;
        }
        if let Some(name) = read_cstr(elf, strtab_off + st_name)
            && !name.is_empty()
        {
            offsets.insert(name, st_value.wrapping_sub(load_bias));
        }
    }
    Ok(VdsoSymbolMap { offsets })
}

/// Reads the live host process's `[vdso]` mapping address, length, and symbol offsets.
pub fn inspect_host_vdso() -> Result<(u64, u64, VdsoSymbolMap)> {
    let maps = crate::procfs::parse_maps_self()?;
    let vdso = maps
        .into_iter()
        .find(|m| m.kind == crate::procfs::VmaKind::Vdso)
        .context("current process has no [vdso] mapping")?;
    let len = vdso.end.saturating_sub(vdso.start);
    let len_usize = usize::try_from(len).context("vDSO length overflow")?;
    // Safety: `[vdso]` is mapped readable in our own address space for the process lifetime.
    let slice = unsafe { std::slice::from_raw_parts(vdso.start as *const u8, len_usize) };
    let syms = parse_vdso_symbols(slice)?;
    Ok((vdso.start, len, syms))
}

/// Writes a 14-byte x86_64 absolute indirect jump (`jmp qword ptr [rip + 0]; .quad target`).
fn write_abs_jmp_stub(buf: &mut [u8], offset: usize, target_addr: u64) -> Result<()> {
    let end = offset
        .checked_add(VDSO_TRAMPOLINE_STUB_LEN)
        .context("vDSO stub offset overflow")?;
    if end > buf.len() {
        bail!(
            "vDSO stub for offset {offset:#x}..{end:#x} exceeds proxy page size ({})",
            buf.len()
        );
    }
    buf[offset..offset + 6].copy_from_slice(&[0xff, 0x25, 0x00, 0x00, 0x00, 0x00]);
    buf[offset + 6..offset + 14].copy_from_slice(&target_addr.to_le_bytes());
    Ok(())
}

/// Builds a 4 KiB executable trampoline page where each saved vDSO symbol offset
/// jumps directly to the live host kernel's `[vdso]` symbol implementation.
///
/// Unused bytes are filled with `0xCC` (`int3`) so jumping to an unpatched offset
/// traps loudly instead of executing garbage.
pub fn build_vdso_proxy_page(
    saved_symbols: &VdsoSymbolMap,
    host_vdso_base: u64,
    host_symbols: &VdsoSymbolMap,
) -> Result<VdsoProxyPage> {
    // Sort by offset to detect overlapping stubs deterministically.
    let mut entries: Vec<(&String, &u64)> = saved_symbols.offsets.iter().collect();
    entries.sort_by_key(|(_, off)| **off);

    // Linux 6.x [vdso] mappings are often 8 KiB+; size the proxy page to fit the highest stub.
    let mut page_len = VDSO_PROXY_PAGE_SIZE;
    for &(name, &saved_off) in &entries {
        if host_symbols.offsets.contains_key(name) {
            let end = usize::try_from(saved_off)
                .context("saved vDSO offset overflow")?
                .checked_add(VDSO_TRAMPOLINE_STUB_LEN)
                .context("vDSO stub offset overflow")?;
            if end > page_len {
                page_len = end.next_multiple_of(VDSO_PROXY_PAGE_SIZE);
            }
        }
    }

    let mut bytes = vec![0xccu8; page_len];
    let mut patched_count = 0usize;
    let mut missing_on_host = Vec::new();

    let mut last_end = 0usize;
    let mut last_stub: Option<(usize, u64)> = None;
    for (name, &saved_off) in entries {
        let Some(&host_off) = host_symbols.offsets.get(name) else {
            missing_on_host.push(name.clone());
            continue;
        };
        let off = usize::try_from(saved_off).context("saved vDSO offset overflow")?;
        let target = host_vdso_base.wrapping_add(host_off);
        // Linux vDSO exports weak/strong aliases (e.g. `gettimeofday` and `__vdso_gettimeofday`)
        // at the exact same offset; emit the trampoline once per unique (offset, target).
        if last_stub == Some((off, target)) {
            continue;
        }
        if off < last_end {
            bail!(
                "overlapping vDSO proxy stub for '{name}' at {off:#x} (previous stub ended at {last_end:#x})"
            );
        }
        write_abs_jmp_stub(&mut bytes, off, target)?;
        last_end = off + VDSO_TRAMPOLINE_STUB_LEN;
        last_stub = Some((off, target));
        patched_count += 1;
    }

    Ok(VdsoProxyPage {
        bytes,
        patched_count,
        missing_on_host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_host_vdso_parse_and_proxy_execution() {
        let (host_base, host_len, host_syms) = inspect_host_vdso().expect("inspect host vDSO");
        assert!(host_len >= 4096);
        assert!(
            host_syms.offsets.contains_key("__vdso_clock_gettime"),
            "host vDSO symbols: {:?}",
            host_syms.offsets.keys().collect::<Vec<_>>()
        );

        // Build a synthetic saved symbol map with intentionally shifted offsets
        // simulating a checkpoint taken on a different kernel release.
        let mut saved = VdsoSymbolMap::default();
        saved
            .offsets
            .insert("__vdso_clock_gettime".to_string(), 0x100);
        saved.offsets.insert("__vdso_getcpu".to_string(), 0x140);

        let proxy = build_vdso_proxy_page(&saved, host_base, &host_syms).expect("build proxy page");
        assert_eq!(proxy.patched_count, 2);
        assert!(proxy.missing_on_host.is_empty());

        // Map an RW page, copy the proxy trampolines, flip to RX, and call through them.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                VDSO_PROXY_PAGE_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(page, libc::MAP_FAILED);
        unsafe {
            std::ptr::copy_nonoverlapping(
                proxy.bytes.as_ptr(),
                page.cast::<u8>(),
                proxy.bytes.len(),
            );
            assert_eq!(
                libc::mprotect(
                    page,
                    VDSO_PROXY_PAGE_SIZE,
                    libc::PROT_READ | libc::PROT_EXEC
                ),
                0
            );
        }

        type ClockGettimeFn =
            unsafe extern "C" fn(libc::clockid_t, *mut libc::timespec) -> libc::c_int;
        type GetCpuFn = unsafe extern "C" fn(
            *mut libc::c_uint,
            *mut libc::c_uint,
            *mut libc::c_void,
        ) -> libc::c_int;

        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let mut cpu: libc::c_uint = u32::MAX;
        let mut node: libc::c_uint = u32::MAX;
        let rc_clk: libc::c_int;
        let rc_cpu: libc::c_int;
        unsafe {
            let f_clk: ClockGettimeFn = std::mem::transmute((page as usize + 0x100) as *const ());
            let f_cpu: GetCpuFn = std::mem::transmute((page as usize + 0x140) as *const ());
            rc_clk = f_clk(libc::CLOCK_MONOTONIC, &mut ts);
            rc_cpu = f_cpu(&mut cpu, &mut node, std::ptr::null_mut());
            libc::munmap(page, VDSO_PROXY_PAGE_SIZE);
        }

        assert_eq!(rc_clk, 0);
        assert!(ts.tv_sec > 0 || ts.tv_nsec > 0);
        assert_eq!(rc_cpu, 0);
        assert_ne!(cpu, u32::MAX);
    }
}
