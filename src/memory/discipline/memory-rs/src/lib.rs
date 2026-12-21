use nix::sched::{CpuSet, sched_setaffinity};
use nix::unistd::Pid;
use parking_lot::Mutex;
use std::ffi::c_void;
use std::ops::{Deref, DerefMut};
use std::os::raw::c_int;
use std::path::Path;
use std::sync::OnceLock;

unsafe extern "C" {
    fn phantom_ksm_advise_mergeable(addr: *mut c_void, len: usize) -> c_int;
}

/// Thread-safe reusable byte buffer pool backed by safe Rust allocations.
pub struct BufferPool {
    buffer_size: usize,
    capacity: usize,
    buffers: Mutex<Vec<Vec<u8>>>,
}

pub struct BufferGuard<'a> {
    buf: Option<Vec<u8>>,
    pool: &'a BufferPool,
}

impl Deref for BufferGuard<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.buf.as_deref().unwrap_or(&[])
    }
}

impl DerefMut for BufferGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.buf.as_deref_mut().unwrap_or(&mut [])
    }
}

impl Drop for BufferGuard<'_> {
    fn drop(&mut self) {
        if let Some(buf) = self.buf.take()
            && buf.len() == self.pool.buffer_size
        {
            let mut buffers = self.pool.buffers.lock();
            if buffers.len() < self.pool.capacity {
                buffers.push(buf);
            }
        }
    }
}

impl BufferPool {
    pub fn new(buffer_size: usize, initial_capacity: usize) -> Option<Self> {
        let mut buffers = Vec::with_capacity(initial_capacity);
        for _ in 0..initial_capacity {
            buffers.push(vec![0u8; buffer_size]);
        }
        Some(Self {
            buffer_size,
            capacity: initial_capacity,
            buffers: Mutex::new(buffers),
        })
    }

    pub fn get(&self) -> Option<BufferGuard<'_>> {
        let buf = self
            .buffers
            .lock()
            .pop()
            .unwrap_or_else(|| vec![0u8; self.buffer_size]);
        Some(BufferGuard {
            buf: Some(buf),
            pool: self,
        })
    }
}

pub fn enable_ksm() -> Result<(), String> {
    std::fs::write("/sys/kernel/mm/ksm/run", b"1").map_err(|e| format!("Failed to enable KSM: {e}"))
}

/// Advise the kernel that a memory region is eligible for KSM merging.
///
/// # Safety
/// `addr` must be valid for reads of `len` bytes for the duration of the syscall.
pub unsafe fn advise_ksm_mergeable(addr: *mut c_void, len: usize) -> Result<(), String> {
    let rc = unsafe { phantom_ksm_advise_mergeable(addr, len) };
    if rc == 0 {
        Ok(())
    } else {
        Err("Failed to advise KSM mergeable".to_string())
    }
}

pub fn set_cpu_affinity(cpus: &[u32]) -> Result<(), String> {
    if cpus.is_empty() {
        return Err("CPU affinity list must not be empty".to_string());
    }

    let mut cpu_set = CpuSet::new();
    for &cpu in cpus {
        cpu_set
            .set(cpu as usize)
            .map_err(|e| format!("Invalid CPU ID {cpu}: {e}"))?;
    }

    sched_setaffinity(Pid::from_raw(0), &cpu_set)
        .map_err(|e| format!("Failed to set CPU affinity: {e}"))
}

#[cfg(feature = "numa")]
unsafe extern "C" {
    fn phantom_numa_bind_node(node: c_int) -> c_int;
    fn phantom_numa_alloc_on_node(size: usize, node: c_int) -> *mut c_void;
    fn phantom_numa_free(start: *mut c_void, size: usize);
}

#[cfg(feature = "numa")]
#[derive(Clone, Copy)]
struct NumaInfo {
    available: bool,
    max_node: i32,
}

#[cfg(feature = "numa")]
static NUMA_INFO: OnceLock<NumaInfo> = OnceLock::new();

#[cfg(feature = "numa")]
fn read_sysfs(path: &str) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

/// Parse a Linux sysfs node list such as `"0"`, `"0-3"`, or `"0-1,3"`.
#[cfg(feature = "numa")]
fn parse_node_list(content: &str) -> Option<i32> {
    let mut max_node: Option<i32> = None;
    for part in content.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let node = if let Some((_, end)) = part.split_once('-') {
            end.trim().parse::<i32>().ok()?
        } else {
            part.parse::<i32>().ok()?
        };
        if node >= 0 {
            max_node = Some(max_node.map_or(node, |m| m.max(node)));
        }
    }
    max_node
}

/// Parse a Linux sysfs hex `cpumap` (big-endian hex words separated by commas)
/// into a little-endian CPU bitmask where bit 0 of byte 0 is CPU 0.
#[cfg(feature = "numa")]
#[allow(dead_code)]
fn parse_cpumap(content: &str) -> Vec<u8> {
    let mut mask = Vec::new();
    let mut current = 0u8;
    let mut high = false;

    for b in content.bytes().rev() {
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => continue,
        };
        if !high {
            current = nibble;
            high = true;
        } else {
            current |= nibble << 4;
            mask.push(current);
            current = 0;
            high = false;
        }
    }
    if high {
        mask.push(current);
    }
    mask
}

#[cfg(feature = "numa")]
fn numa_info() -> NumaInfo {
    *NUMA_INFO.get_or_init(|| {
        if !Path::new("/sys/devices/system/node").exists() {
            return NumaInfo {
                available: false,
                max_node: 0,
            };
        }
        match read_sysfs("/sys/devices/system/node/online")
            .ok()
            .and_then(|s| parse_node_list(&s))
        {
            Some(max_node) => NumaInfo {
                available: true,
                max_node,
            },
            None => NumaInfo {
                available: false,
                max_node: 0,
            },
        }
    })
}

#[cfg(feature = "numa")]
pub struct NumaManager;

#[cfg(feature = "numa")]
impl NumaManager {
    pub fn is_available() -> bool {
        numa_info().available
    }

    pub fn max_node() -> i32 {
        numa_info().max_node
    }

    pub fn bind_node(node: i32) {
        let info = numa_info();
        if !info.available || node < 0 || node > info.max_node {
            return;
        }
        let _ = unsafe { phantom_numa_bind_node(node) };
    }

    pub fn alloc_on_node(size: usize, node: i32) -> Option<*mut c_void> {
        if size == 0 || node < 0 {
            return None;
        }
        let info = numa_info();
        if !info.available || node > info.max_node {
            return None;
        }
        let ptr = unsafe { phantom_numa_alloc_on_node(size, node) };
        if ptr.is_null() { None } else { Some(ptr) }
    }

    /// # Safety
    ///
    /// - `ptr` must be a valid pointer returned by `alloc_on_node`
    /// - `size` must match the size used during allocation
    /// - The memory must not have already been freed
    pub unsafe fn free(ptr: *mut c_void, size: usize) {
        unsafe { phantom_numa_free(ptr, size) }
    }
}

#[cfg(all(test, feature = "numa"))]
mod tests {
    use super::*;

    #[test]
    fn parse_node_list_handles_ranges_and_lists() {
        assert_eq!(
            parse_node_list(
                "0
"
            ),
            Some(0)
        );
        assert_eq!(
            parse_node_list(
                "0-3
"
            ),
            Some(3)
        );
        assert_eq!(
            parse_node_list(
                "0-1,4-5,7
"
            ),
            Some(7)
        );
        assert_eq!(
            parse_node_list(
                "   
"
            ),
            None
        );
    }

    #[test]
    fn parse_cpumap_is_little_endian_without_nibble_reversal() {
        assert_eq!(
            parse_cpumap(
                "f
"
            ),
            vec![0x0f]
        );
        assert_eq!(
            parse_cpumap(
                "0000000f
"
            ),
            vec![0x0f, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            parse_cpumap(
                "000000ff,0000000f
"
            ),
            vec![0x0f, 0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn buffer_pool_reuses_buffers() {
        let pool = BufferPool::new(1024, 2).expect("pool");
        let b1 = pool.get().expect("b1");
        assert_eq!(b1.len(), 1024);
        drop(b1);
        assert_eq!(pool.buffers.lock().len(), 2);
    }
}
