#![cfg_attr(not(feature = "std"), no_std)]

//! Types used across the Phantom Fragment system
//!
//! This crate contains shared data structures and type definitions
//! that are used by multiple components in the system.

#[cfg(not(feature = "std"))]
extern crate alloc;

#[cfg(not(feature = "std"))]
use alloc::boxed::Box;
#[cfg(not(feature = "std"))]
use alloc::ffi::CString;
#[cfg(not(feature = "std"))]
use alloc::string::String;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

#[cfg(feature = "std")]
use std::ffi::CString;
#[cfg(feature = "std")]
use std::string::String;
#[cfg(feature = "std")]
use std::vec::Vec;

use core::ffi::{c_char, CStr};
use core::ptr;
use serde::{Deserialize, Serialize};

#[repr(C)]
pub struct CContainer {
    id: *const c_char,
    workdir: *const c_char,
    binds: *const *const c_char,
    binds_len: usize,
    env_keys: *const *const c_char,
    env_values: *const *const c_char,
    env_len: usize,
}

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

#[repr(C)]
pub struct CPhantomError {
    code: i32,
    message: *const c_char,
}

#[repr(C)]
pub struct FragmentMetadata {
    pub id: *const c_char,
    pub name: *const c_char,
    pub version: *const c_char,
    pub description: *const c_char,
}

// FFI-safe error codes
pub const PHANTOM_ERROR_SUCCESS: i32 = 0;
pub const PHANTOM_ERROR_INVALID_INPUT: i32 = -1;
pub const PHANTOM_ERROR_OUT_OF_MEMORY: i32 = -2;
pub const PHANTOM_ERROR_IO: i32 = -3;
pub const PHANTOM_ERROR_SERIALIZATION: i32 = -4;
pub const PHANTOM_ERROR_FRAGMENT_NOT_FOUND: i32 = -5;

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_container_new(
    id: *const c_char,
    workdir: *const c_char,
    binds: *const *const c_char,
    binds_len: usize,
    env_keys: *const *const c_char,
    env_values: *const *const c_char,
    env_len: usize,
    error_out: *mut *mut CPhantomError,
) -> *mut CContainer {
    let error_msg = if id.is_null() || workdir.is_null() {
        Some(c"Invalid id or workdir")
    } else if binds_len > 0 && binds.is_null() {
        // Validate binds pointer if length is non-zero
        Some(c"Invalid binds pointer")
    } else if env_len > 0 && (env_keys.is_null() || env_values.is_null()) {
        // Validate env pointers if length is non-zero
        Some(c"Invalid env pointers")
    } else {
        None
    };

    if let Some(msg) = error_msg {
        if !error_out.is_null() {
            unsafe {
                *error_out = create_phantom_error(PHANTOM_ERROR_INVALID_INPUT, msg.as_ptr());
            }
        }
        return ptr::null_mut();
    }

    let (id_cstr, workdir_cstr, binds_opt, env_opt) = unsafe {
        let id_cstr = CString::new(CStr::from_ptr(id).to_bytes()).unwrap_or_default();
        let workdir_cstr = CString::new(CStr::from_ptr(workdir).to_bytes()).unwrap_or_default();

        // Copy binds
        let binds_opt = if binds_len > 0 {
            let mut binds_vec: Vec<*const c_char> = Vec::with_capacity(binds_len);
            for i in 0..binds_len {
                let bind_ptr = *binds.add(i);
                if !bind_ptr.is_null() {
                    let owned =
                        CString::new(CStr::from_ptr(bind_ptr).to_bytes()).unwrap_or_default();
                    binds_vec.push(owned.into_raw());
                }
            }
            Some(binds_vec)
        } else {
            None
        };

        // Copy env (keys and values)
        let env_opt = if env_len > 0 {
            let mut keys_vec: Vec<*const c_char> = Vec::with_capacity(env_len);
            let mut values_vec: Vec<*const c_char> = Vec::with_capacity(env_len);
            for i in 0..env_len {
                let key_ptr = *env_keys.add(i);
                let value_ptr = *env_values.add(i);
                if !key_ptr.is_null() && !value_ptr.is_null() {
                    let owned_key =
                        CString::new(CStr::from_ptr(key_ptr).to_bytes()).unwrap_or_default();
                    let owned_value =
                        CString::new(CStr::from_ptr(value_ptr).to_bytes()).unwrap_or_default();
                    keys_vec.push(owned_key.into_raw());
                    values_vec.push(owned_value.into_raw());
                }
            }
            Some((keys_vec, values_vec))
        } else {
            None
        };

        (id_cstr, workdir_cstr, binds_opt, env_opt)
    };

    let mut container = Box::new(CContainer {
        id: id_cstr.into_raw(),
        workdir: workdir_cstr.into_raw(),
        binds: ptr::null(),
        binds_len: 0,
        env_keys: ptr::null(),
        env_values: ptr::null(),
        env_len: 0,
    });

    if let Some(binds_vec) = binds_opt {
        if !binds_vec.is_empty() {
            let boxed = binds_vec.into_boxed_slice();
            container.binds_len = boxed.len();
            container.binds = Box::into_raw(boxed) as *const *const c_char;
        }
    }

    if let Some((keys_vec, values_vec)) = env_opt {
        if !keys_vec.is_empty() {
            let keys_box = keys_vec.into_boxed_slice();
            let values_box = values_vec.into_boxed_slice();
            container.env_len = keys_box.len();
            container.env_keys = Box::into_raw(keys_box) as *const *const c_char;
            container.env_values = Box::into_raw(values_box) as *const *const c_char;
        }
    }

    Box::into_raw(container)
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_container_free(container: *mut CContainer) {
    if container.is_null() {
        return;
    }

    unsafe {
        let cont = Box::from_raw(container);

        // Free id and workdir
        if !cont.id.is_null() {
            drop(CString::from_raw(cont.id as *mut c_char));
        }
        if !cont.workdir.is_null() {
            drop(CString::from_raw(cont.workdir as *mut c_char));
        }

        // Free binds
        if cont.binds_len > 0 && !cont.binds.is_null() {
            let slice_ptr =
                ptr::slice_from_raw_parts_mut(cont.binds as *mut *const c_char, cont.binds_len);
            let binds = Box::from_raw(slice_ptr);
            for &ptr in binds.iter() {
                if !ptr.is_null() {
                    drop(CString::from_raw(ptr as *mut c_char));
                }
            }
        }

        // Free env keys and values
        if cont.env_len > 0 && !cont.env_keys.is_null() && !cont.env_values.is_null() {
            let keys_ptr =
                ptr::slice_from_raw_parts_mut(cont.env_keys as *mut *const c_char, cont.env_len);
            let values_ptr =
                ptr::slice_from_raw_parts_mut(cont.env_values as *mut *const c_char, cont.env_len);
            let keys = Box::from_raw(keys_ptr);
            let values = Box::from_raw(values_ptr);
            for (&key_ptr, &value_ptr) in keys.iter().zip(values.iter()) {
                if !key_ptr.is_null() {
                    drop(CString::from_raw(key_ptr as *mut c_char));
                }
                if !value_ptr.is_null() {
                    drop(CString::from_raw(value_ptr as *mut c_char));
                }
            }
        }
    }
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_container_get_id(container: *const CContainer) -> *const c_char {
    if container.is_null() {
        return ptr::null();
    }
    unsafe { (*container).id }
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_container_get_workdir(
    container: *const CContainer,
) -> *const c_char {
    if container.is_null() {
        return ptr::null();
    }
    unsafe { (*container).workdir }
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_container_get_binds(
    container: *const CContainer,
    len_out: *mut usize,
) -> *const *const c_char {
    unsafe {
        if container.is_null() {
            if !len_out.is_null() {
                *len_out = 0;
            }
            return ptr::null();
        }
        if !len_out.is_null() {
            *len_out = (*container).binds_len;
        }
        (*container).binds
    }
}

#[repr(C)]
pub struct CEnvPair {
    pub keys: *const *const c_char,
    pub values: *const *const c_char,
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_container_get_env(
    container: *const CContainer,
    keys_len_out: *mut usize,
    values_len_out: *mut usize,
) -> CEnvPair {
    unsafe {
        if container.is_null() {
            if !keys_len_out.is_null() {
                *keys_len_out = 0;
            }
            if !values_len_out.is_null() {
                *values_len_out = 0;
            }
            return CEnvPair {
                keys: ptr::null(),
                values: ptr::null(),
            };
        }
        if !keys_len_out.is_null() {
            *keys_len_out = (*container).env_len;
        }
        if !values_len_out.is_null() {
            *values_len_out = (*container).env_len;
        }
        CEnvPair {
            keys: (*container).env_keys,
            values: (*container).env_values,
        }
    }
}

// Error handling functions
#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn create_phantom_error(
    code: i32,
    message: *const c_char,
) -> *mut CPhantomError {
    if message.is_null() {
        return ptr::null_mut();
    }
    let msg = unsafe { CStr::from_ptr(message) };
    let msg_cstr = CString::new(msg.to_bytes()).unwrap_or_default();
    let err = Box::new(CPhantomError {
        code,
        message: msg_cstr.into_raw(),
    });
    Box::into_raw(err)
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_error_get_code(err: *const CPhantomError) -> i32 {
    if err.is_null() {
        PHANTOM_ERROR_INVALID_INPUT
    } else {
        unsafe { (*err).code }
    }
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_error_get_message(err: *const CPhantomError) -> *const c_char {
    if err.is_null() {
        ptr::null()
    } else {
        unsafe { (*err).message }
    }
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_error_free(err: *mut CPhantomError) {
    if err.is_null() {
        return;
    }
    unsafe {
        if !(*err).message.is_null() {
            drop(CString::from_raw((*err).message as *mut c_char));
        }
        drop(Box::from_raw(err));
    }
}

// FragmentMetadata FFI (simplified, assuming string fields)
#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_fragment_metadata_new(
    id: *const c_char,
    name: *const c_char,
    version: *const c_char,
    description: *const c_char,
    error_out: *mut *mut CPhantomError,
) -> *mut FragmentMetadata {
    if id.is_null() || name.is_null() || version.is_null() {
        if !error_out.is_null() {
            let msg = c"Missing required fields".as_ptr();
            unsafe {
                *error_out = create_phantom_error(PHANTOM_ERROR_INVALID_INPUT, msg);
            }
        }
        return ptr::null_mut();
    }

    let (id_owned, name_owned, version_owned, desc_owned) = unsafe {
        let id_owned = CString::new(CStr::from_ptr(id).to_bytes()).unwrap_or_default();
        let name_owned = CString::new(CStr::from_ptr(name).to_bytes()).unwrap_or_default();
        let version_owned = CString::new(CStr::from_ptr(version).to_bytes()).unwrap_or_default();
        let desc_owned = if !description.is_null() {
            Some(CString::new(CStr::from_ptr(description).to_bytes()).unwrap_or_default())
        } else {
            None
        };
        (id_owned, name_owned, version_owned, desc_owned)
    };

    let meta = Box::new(FragmentMetadata {
        id: id_owned.into_raw(),
        name: name_owned.into_raw(),
        version: version_owned.into_raw(),
        description: if let Some(d) = desc_owned {
            d.into_raw()
        } else {
            ptr::null()
        },
    });

    Box::into_raw(meta)
}

#[unsafe(no_mangle)]
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "C" fn phantom_fragment_metadata_free(meta: *mut FragmentMetadata) {
    if meta.is_null() {
        return;
    }
    unsafe {
        drop(CString::from_raw((*meta).id as *mut c_char));
        drop(CString::from_raw((*meta).name as *mut c_char));
        drop(CString::from_raw((*meta).version as *mut c_char));
        if !(*meta).description.is_null() {
            drop(CString::from_raw((*meta).description as *mut c_char));
        }
        drop(Box::from_raw(meta));
    }
}

// Existing Rust types for internal use (non-FFI)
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
