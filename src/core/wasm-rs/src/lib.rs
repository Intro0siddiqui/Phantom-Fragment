//! WASM Execution Backend
//!
//! Provides WebAssembly execution capabilities for Phantom Fragment using Wasmtime.
//! Supports WASI Preview 1 with configurable resource limits and filesystem access.

use anyhow::{Result, anyhow};
use std::path::Path;
use std::time::Instant;
use wasmtime::error::Context as _;
use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p1::{self, WasiP1Ctx};
use wasmtime_wasi::{FsPerms, I32Exit, WasiCtxBuilder};

/// Default maximum memory in MB
const DEFAULT_MAX_MEMORY_MB: usize = 128;

/// WASM execution backend
pub struct WasmBackend {
    engine: Engine,
    config: WasmConfig,
}

/// Configuration for WASM execution
pub struct WasmConfig {
    /// Maximum memory in megabytes
    pub max_memory_mb: usize,
    /// Directories to preopen (guest_path, host_path)
    pub allowed_dirs: Vec<(String, std::path::PathBuf)>,
    /// When true, preopened directories are mounted read-only.
    pub read_only_dirs: bool,
    /// Environment variables to set
    pub env_vars: Vec<(String, String)>,
}

impl Default for WasmConfig {
    fn default() -> Self {
        Self {
            max_memory_mb: DEFAULT_MAX_MEMORY_MB,
            allowed_dirs: vec![("/tmp".to_string(), std::path::PathBuf::from("/tmp"))],
            read_only_dirs: false,
            env_vars: Vec::new(),
        }
    }
}

struct WasmState {
    wasi: WasiP1Ctx,
    limits: StoreLimits,
}

impl WasmBackend {
    /// Creates a new WASM backend with default configuration
    pub fn new() -> Result<Self> {
        let config = Config::new();
        let engine = Engine::new(&config)
            .context("Failed to create Wasmtime engine")
            .map_err(|e| anyhow!("{e:#}"))?;

        Ok(Self {
            engine,
            config: WasmConfig::default(),
        })
    }

    /// Sets custom configuration
    pub fn with_config(mut self, config: WasmConfig) -> Self {
        self.config = config;
        self
    }

    /// Runs a WASM module with the given arguments
    ///
    /// Returns the exit code from the WASM module
    pub fn run(&self, wasm_path: &Path, args: &[String]) -> Result<i32> {
        let start_time = Instant::now();
        log::info!("Starting WASM execution: {}", wasm_path.display());

        let module = Module::from_file(&self.engine, wasm_path)
            .with_context(|| format!("Failed to load WASM module from {}", wasm_path.display()))
            .map_err(|e| anyhow!("{e:#}"))?;

        let mut wasi_builder = WasiCtxBuilder::new();
        wasi_builder.args(args);

        for (key, value) in &self.config.env_vars {
            wasi_builder.env(key, value);
        }

        let dir_perms = if self.config.read_only_dirs {
            FsPerms::ReadOnly
        } else {
            FsPerms::ReadWrite
        };

        // Preopen directories
        for (guest_path, host_path) in &self.config.allowed_dirs {
            wasi_builder
                .preopened_dir(host_path, guest_path, dir_perms)
                .with_context(|| {
                    format!(
                        "Failed to preopen directory {} -> {}",
                        host_path.display(),
                        guest_path
                    )
                })
                .map_err(|e| anyhow!("{e:#}"))?;
        }

        let max_bytes = self.config.max_memory_mb.saturating_mul(1024 * 1024);
        let state = WasmState {
            wasi: wasi_builder.build_p1(),
            limits: StoreLimitsBuilder::new().memory_size(max_bytes).build(),
        };
        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);

        let mut linker: Linker<WasmState> = Linker::new(&self.engine);
        p1::add_to_linker_sync(&mut linker, |s| &mut s.wasi)
            .context("Failed to add WASI to linker")
            .map_err(|e| anyhow!("{e:#}"))?;

        let instance = linker
            .instantiate(&mut store, &module)
            .context("Failed to instantiate WASM module")
            .map_err(|e| anyhow!("{e:#}"))?;

        let run = instance
            .get_typed_func::<(), ()>(&mut store, "_start")
            .context("Failed to get _start function")
            .map_err(|e| anyhow!("{e:#}"))?;

        let exit_code = match run.call(&mut store, ()) {
            Ok(_) => 0,
            Err(e) => {
                if let Some(exit) = e.downcast_ref::<I32Exit>() {
                    exit.0
                } else {
                    return Err(anyhow!("WASM execution failed: {e:#}"));
                }
            }
        };

        let elapsed = start_time.elapsed();
        log::info!(
            "WASM execution completed: exit_code={}, duration={:.2?}",
            exit_code,
            elapsed
        );

        Ok(exit_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_backend_creation() {
        let backend = WasmBackend::new();
        assert!(backend.is_ok());
    }

    #[test]
    fn test_default_config() {
        let config = WasmConfig::default();
        assert_eq!(config.max_memory_mb, 128);
        assert_eq!(config.allowed_dirs.len(), 1);
        assert!(config.env_vars.is_empty());
    }
}
