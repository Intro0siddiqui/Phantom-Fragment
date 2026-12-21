#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]

//! Types used across the Phantom Fragment system
//!
//! This crate contains shared data structures and type definitions
//! that are used by multiple components in the system.

#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
#[cfg(not(feature = "std"))]
use alloc::string::String;

#[cfg(feature = "std")]
use std::string::String;

use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum PhantomError {
    #[error("IO error: {0:?}")]
    Io(Box<dyn core::fmt::Debug + Send + Sync>),
    #[error("Serialization error: {0:?}")]
    Serialization(Box<dyn core::fmt::Debug + Send + Sync>),
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Out of memory")]
    OutOfMemory,
    #[error("Fragment not found: {0}")]
    FragmentNotFound(String),
    #[error("Internal error: {0}")]
    Internal(String),
    /// Permission denied - elevated privileges required (e.g., for BPF-LSM)
    #[error("Permission denied - sudo required")]
    NeedSudo,
}

// Existing Rust types for internal use
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RustFragmentMetadata {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub enum FragmentState {
    Loaded,
    Running,
    Completed,
    Failed(String),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ExecutionResult {
    pub output: String,
    pub exit_code: i32,
}
