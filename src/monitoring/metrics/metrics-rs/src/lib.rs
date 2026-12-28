//! Metrics Collector
//!
//! Collects and exports system metrics (CPU, memory, I/O) in Prometheus text format.

use std::sync::atomic::{AtomicU64, Ordering};
use types_rs::PhantomError;

#[cfg(feature = "server")]
pub mod server;

static CONTAINER_COUNT_BITS: AtomicU64 = AtomicU64::new(0);
static MEMORY_USAGE_BITS: AtomicU64 = AtomicU64::new(0);
static IO_OPS_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Metrics Collector
pub struct MetricsCollector;

impl MetricsCollector {
    pub fn new() -> Self {
        Self
    }

    /// Update container count
    pub fn set_container_count(&self, count: f64) {
        CONTAINER_COUNT_BITS.store(count.to_bits(), Ordering::Relaxed);
    }

    /// Update memory usage
    pub fn set_memory_usage(&self, bytes: f64) {
        MEMORY_USAGE_BITS.store(bytes.to_bits(), Ordering::Relaxed);
    }

    /// Increment I/O operations
    pub fn inc_io_ops(&self) {
        IO_OPS_TOTAL.fetch_add(1, Ordering::Relaxed);
    }

    /// Export metrics in Prometheus text format
    pub fn export(&self) -> Result<String, PhantomError> {
        let containers = f64::from_bits(CONTAINER_COUNT_BITS.load(Ordering::Relaxed));
        let memory = f64::from_bits(MEMORY_USAGE_BITS.load(Ordering::Relaxed));
        let io_ops = IO_OPS_TOTAL.load(Ordering::Relaxed);

        Ok(format!(
            "# HELP phantom_container_count Number of active containers\n\
# TYPE phantom_container_count gauge\n\
phantom_container_count {containers}\n\
# HELP phantom_io_ops_total Total I/O operations performed\n\
# TYPE phantom_io_ops_total counter\n\
phantom_io_ops_total {io_ops}\n\
# HELP phantom_memory_usage_bytes Total memory usage in bytes\n\
# TYPE phantom_memory_usage_bytes gauge\n\
phantom_memory_usage_bytes {memory}\n"
        ))
    }
}

impl Default for MetricsCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_metrics_export() {
        let collector = MetricsCollector::new();
        collector.set_container_count(5.0);
        collector.set_memory_usage(1024.0);
        collector.inc_io_ops();

        let output = collector.export().unwrap();
        assert!(output.contains("phantom_container_count 5"));
        assert!(output.contains("phantom_memory_usage_bytes 1024"));
        assert!(output.contains("phantom_io_ops_total"));
        assert!(
            output.lines().all(|line| !line.starts_with(char::is_whitespace)),
            "Prometheus lines must not have leading whitespace:\n{output}"
        );
    }
}
