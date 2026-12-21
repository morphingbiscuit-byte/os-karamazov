//! C ABI for `karamazov-ml`. This is the only crate in the workspace that uses `unsafe`.
//!
//! Contract: handles are opaque and owned by the caller until `karamazov_rs_model_free`. A null
//! handle or null pointer argument never crashes; scorers return a negative value on misuse so
//! callers can tell it from a valid score in [0, 1]. A panic never unwinds across the boundary: the
//! release profile aborts, and the entry points that can reach model code also catch unwinds, so a
//! build with `panic = "unwind"` returns an error value instead of undefined behaviour.

use karamazov_ml::model::MAX_FILE_BYTES;
use karamazov_ml::{Model, NUM_FEATURES};
use std::ffi::{c_char, CStr};
use std::os::raw::c_int;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;

pub const ABI_VERSION: u32 = 1;

/// Opaque model handle.
pub struct KaramazovRsModel(Model);

#[no_mangle]
pub extern "C" fn karamazov_rs_abi_version() -> u32 {
    ABI_VERSION
}

/// Load from a buffer. Returns null if the model fails any verification step.
///
/// # Safety
/// `buf` must point to `len` readable bytes (or be null with `len == 0`).
#[no_mangle]
pub unsafe extern "C" fn karamazov_rs_model_load_buffer(buf: *const u8, len: usize) -> *mut KaramazovRsModel {
    // A model file is at most MAX_FILE_BYTES, and a larger length would also risk an invalid slice.
    if buf.is_null() || len > MAX_FILE_BYTES {
        return std::ptr::null_mut();
    }
    let bytes = slice::from_raw_parts(buf, len);
    let loaded = catch_unwind(AssertUnwindSafe(|| Model::from_bytes(bytes)));
    match loaded {
        Ok(Ok(m)) => Box::into_raw(Box::new(KaramazovRsModel(m))),
        _ => std::ptr::null_mut(),
    }
}

/// Load from a NUL-terminated path. Returns null on any failure.
///
/// # Safety
/// `path` must be a valid NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn karamazov_rs_model_load_file(path: *const c_char) -> *mut KaramazovRsModel {
    if path.is_null() {
        return std::ptr::null_mut();
    }
    let Ok(p) = CStr::from_ptr(path).to_str() else {
        return std::ptr::null_mut();
    };
    let loaded = catch_unwind(AssertUnwindSafe(|| Model::from_file(p)));
    match loaded {
        Ok(Ok(m)) => Box::into_raw(Box::new(KaramazovRsModel(m))),
        _ => std::ptr::null_mut(),
    }
}

/// # Safety
/// `m` must be null or a handle from a load function that has not been freed.
#[no_mangle]
pub unsafe extern "C" fn karamazov_rs_model_free(m: *mut KaramazovRsModel) {
    if !m.is_null() {
        drop(Box::from_raw(m));
    }
}

/// Isolation Forest score in [0, 1], or -1.0 if `m` or `features` is null.
///
/// # Safety
/// `features` must point to 16 readable `float` values.
#[no_mangle]
pub unsafe extern "C" fn karamazov_rs_score_iforest(m: *const KaramazovRsModel, features: *const f32) -> f32 {
    match (m.as_ref(), features.is_null()) {
        (Some(h), false) => {
            // Copy the features out: the caller's array need not be 4-byte aligned.
            let x = std::ptr::read_unaligned(features as *const [f32; NUM_FEATURES]);
            catch_unwind(AssertUnwindSafe(|| h.0.score_iforest(&x))).unwrap_or(-1.0)
        }
        _ => -1.0,
    }
}

/// GBDT score in [0, 1], or -1.0 if `m` or `features` is null.
///
/// # Safety
/// `features` must point to 16 readable `float` values.
#[no_mangle]
pub unsafe extern "C" fn karamazov_rs_score_gbdt(m: *const KaramazovRsModel, features: *const f32) -> f32 {
    match (m.as_ref(), features.is_null()) {
        (Some(h), false) => {
            // Copy the features out: the caller's array need not be 4-byte aligned.
            let x = std::ptr::read_unaligned(features as *const [f32; NUM_FEATURES]);
            catch_unwind(AssertUnwindSafe(|| h.0.score_gbdt(&x))).unwrap_or(-1.0)
        }
        _ => -1.0,
    }
}

/// SHA-256 of `len` bytes into `out[32]`. Returns 0 on success, -1 on null arguments.
///
/// # Safety
/// `data` must point to `len` readable bytes and `out` to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn karamazov_rs_sha256(data: *const u8, len: usize, out: *mut u8) -> c_int {
    if out.is_null() || (data.is_null() && len != 0) {
        return -1;
    }
    let input: &[u8] = if len == 0 {
        &[]
    } else {
        slice::from_raw_parts(data, len)
    };
    let digest = karamazov_ml::sha256(input);
    std::ptr::copy_nonoverlapping(digest.as_ptr(), out, 32);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn golden(name: &str) -> CString {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../karamazov-ml/tests/golden")
            .join(name);
        CString::new(p.to_str().unwrap()).unwrap()
    }

    #[test]
    fn load_score_free_matches_rust_api() {
        let path = golden("factory.karamazovml");
        let rust = Model::from_file(path.to_str().unwrap()).unwrap();
        unsafe {
            let h = karamazov_rs_model_load_file(path.as_ptr());
            assert!(!h.is_null());
            let x = [0.25f32; 16];
            assert_eq!(karamazov_rs_score_iforest(h, x.as_ptr()), rust.score_iforest(&x));
            assert_eq!(karamazov_rs_score_gbdt(h, x.as_ptr()), rust.score_gbdt(&x));
            karamazov_rs_model_free(h);
        }
    }

    #[test]
    fn buffer_load_rejects_garbage_and_null() {
        unsafe {
            let junk = [0u8; 200];
            assert!(karamazov_rs_model_load_buffer(junk.as_ptr(), junk.len()).is_null());
            assert!(karamazov_rs_model_load_buffer(std::ptr::null(), 0).is_null());
            assert!(karamazov_rs_model_load_file(std::ptr::null()).is_null());
            let missing = CString::new("definitely/not/here.karamazovml").unwrap();
            assert!(karamazov_rs_model_load_file(missing.as_ptr()).is_null());
            karamazov_rs_model_free(std::ptr::null_mut());
        }
    }

    #[test]
    fn null_scoring_args_return_negative() {
        unsafe {
            let x = [0f32; 16];
            assert_eq!(karamazov_rs_score_iforest(std::ptr::null(), x.as_ptr()), -1.0);
            assert_eq!(karamazov_rs_score_gbdt(std::ptr::null(), std::ptr::null()), -1.0);
        }
    }

    #[test]
    fn sha256_abc() {
        let mut out = [0u8; 32];
        unsafe {
            assert_eq!(karamazov_rs_sha256(b"abc".as_ptr(), 3, out.as_mut_ptr()), 0);
            assert_eq!(karamazov_rs_sha256(std::ptr::null(), 1, out.as_mut_ptr()), -1);
        }
        assert_eq!(out[0], 0xba);
        assert_eq!(out[31], 0xad);
    }
}
