//! Execution engines.
//!
//! `sandbox` holds the security stack shared by the warm mother and the native
//! cold executor. `native` is the standalone one-shot sandbox used for image runs.

pub(crate) mod native;
#[deny(unsafe_code)]
pub(crate) mod sandbox;

use clap::ValueEnum;

/// Which backend runs a cold image fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EngineChoice {
    /// Standalone native Linux namespace + overlayfs + seccomp/Landlock engine.
    Native,
}
