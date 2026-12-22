//! Optional N-API accelerator for the JavaScript API.
//!
//! The pure-JavaScript implementation is the reference and remains the
//! fallback. This crate exposes the same operations through a stable N-API
//! boundary so the JS package can dispatch to the AES-NI Rust core when the
//! addon is built for the host.
//!
//! Nothing here changes the specification or the byte output. It is an
//! experimental, unreviewed implementation of the same unreviewed suite.

#![allow(non_camel_case_types)]

use std::ffi::{c_char, c_void, CString};
use std::ptr::{null, null_mut};
use std::slice;

use xha24::sink::ByteSink;

type napi_env = *mut c_void;
type napi_value = *mut c_void;
type napi_callback_info = *mut c_void;
type napi_status = i32;
type napi_callback =
    unsafe extern "C" fn(env: napi_env, info: napi_callback_info) -> napi_value;

const NAPI_OK: napi_status = 0;
const NAPI_UINT8_ARRAY: i32 = 1;

extern "C" {
    fn napi_get_cb_info(
        env: napi_env,
        cbinfo: napi_callback_info,
        argc: *mut usize,
        argv: *mut napi_value,
        this_arg: *mut napi_value,
        data: *mut *mut c_void,
    ) -> napi_status;
    fn napi_get_undefined(env: napi_env, result: *mut napi_value) -> napi_status;
    fn napi_get_null(env: napi_env, result: *mut napi_value) -> napi_status;
    fn napi_get_boolean(env: napi_env, value: bool, result: *mut napi_value) -> napi_status;
    fn napi_create_function(
        env: napi_env,
        utf8name: *const c_char,
        length: usize,
        cb: napi_callback,
        data: *mut c_void,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_set_named_property(
        env: napi_env,
        object: napi_value,
        utf8name: *const c_char,
        value: napi_value,
    ) -> napi_status;
    fn napi_throw_error(
        env: napi_env,
        code: *const c_char,
        msg: *const c_char,
    ) -> napi_status;
    fn napi_get_value_bool(
        env: napi_env,
        value: napi_value,
        result: *mut bool,
    ) -> napi_status;
    fn napi_get_value_double(
        env: napi_env,
        value: napi_value,
        result: *mut f64,
    ) -> napi_status;
    fn napi_get_value_uint32(
        env: napi_env,
        value: napi_value,
        result: *mut u32,
    ) -> napi_status;
    fn napi_get_typedarray_info(
        env: napi_env,
        typedarray: napi_value,
        type_: *mut i32,
        length: *mut usize,
        data: *mut *mut c_void,
        arraybuffer: *mut napi_value,
        byte_offset: *mut usize,
    ) -> napi_status;
    fn napi_create_arraybuffer(
        env: napi_env,
        byte_length: usize,
        data: *mut *mut c_void,
        result: *mut napi_value,
    ) -> napi_status;
    fn napi_create_typedarray(
        env: napi_env,
        type_: i32,
        length: usize,
        arraybuffer: napi_value,
        byte_offset: usize,
        result: *mut napi_value,
    ) -> napi_status;
}

fn check(status: napi_status, what: &str) -> Result<(), String> {
    if status == NAPI_OK {
        Ok(())
    } else {
        Err(format!("N-API error {status} in {what}"))
    }
}

unsafe fn throw_error(env: napi_env, message: &str) {
    let msg = CString::new(message.replace('\0', " ")).unwrap_or_else(|_| {
        CString::new("native addon error").expect("static string")
    });
    let _ = napi_throw_error(env, null(), msg.as_ptr());
}

unsafe fn undefined(env: napi_env) -> napi_value {
    let mut out: napi_value = null_mut();
    let _ = napi_get_undefined(env, &mut out);
    out
}

unsafe fn null_value(env: napi_env) -> napi_value {
    let mut out: napi_value = null_mut();
    let _ = napi_get_null(env, &mut out);
    out
}

unsafe fn bool_value(env: napi_env, value: bool) -> napi_value {
    let mut out: napi_value = null_mut();
    let _ = napi_get_boolean(env, value, &mut out);
    out
}

struct Args {
    env: napi_env,
    argv: [napi_value; 8],
    argc: usize,
}

impl Args {
    unsafe fn new(env: napi_env, info: napi_callback_info) -> Result<Self, String> {
        let mut argv: [napi_value; 8] = [null_mut(); 8];
        // `argc` is in/out: initialize it to the capacity of `argv`, then read
        // back how many arguments the caller actually supplied.
        let mut argc = argv.len();
        check(
            napi_get_cb_info(
                env,
                info,
                &mut argc,
                argv.as_mut_ptr(),
                null_mut(),
                null_mut(),
            ),
            "napi_get_cb_info",
        )?;
        let argc = argc.min(argv.len());
        Ok(Self { env, argv, argc })
    }

    fn raw(&self, i: usize) -> Result<napi_value, String> {
        if i >= self.argc {
            return Err(format!("missing argument {i}"));
        }
        Ok(self.argv[i])
    }

    unsafe fn u32(&self, i: usize) -> Result<u32, String> {
        let mut value = 0u32;
        check(
            napi_get_value_uint32(self.env, self.raw(i)?, &mut value),
            "napi_get_value_uint32",
        )?;
        Ok(value)
    }

    unsafe fn usize(&self, i: usize) -> Result<usize, String> {
        let mut value = 0.0f64;
        check(
            napi_get_value_double(self.env, self.raw(i)?, &mut value),
            "napi_get_value_double",
        )?;
        if !value.is_finite() || value < 0.0 || value.fract() != 0.0 || value > usize::MAX as f64 {
            return Err("argument must be a non-negative integer".into());
        }
        Ok(value as usize)
    }

    unsafe fn bool(&self, i: usize) -> Result<bool, String> {
        let mut value = false;
        check(
            napi_get_value_bool(self.env, self.raw(i)?, &mut value),
            "napi_get_value_bool",
        )?;
        Ok(value)
    }

    /// A typed-array view. N-API returns `data` already adjusted for the view's
    /// byte offset; `len` is in elements (bytes for a Uint8Array).
    unsafe fn bytes(&self, i: usize) -> Result<(*const u8, usize), String> {
        let mut ty = 0i32;
        let mut len = 0usize;
        let mut data: *mut c_void = null_mut();
        let mut ab: napi_value = null_mut();
        let mut off = 0usize;
        let value = self.raw(i)?;
        check(
            napi_get_typedarray_info(self.env, value, &mut ty, &mut len, &mut data, &mut ab, &mut off),
            "napi_get_typedarray_info",
        )
        .map_err(|_| "expected a Uint8Array".to_string())?;
        if ty != NAPI_UINT8_ARRAY {
            return Err("expected a Uint8Array".into());
        }
        Ok((data as *const u8, len))
    }

    unsafe fn bytes_mut(&self, i: usize) -> Result<(*mut u8, usize), String> {
        let mut ty = 0i32;
        let mut len = 0usize;
        let mut data: *mut c_void = null_mut();
        let mut ab: napi_value = null_mut();
        let mut off = 0usize;
        let value = self.raw(i)?;
        check(
            napi_get_typedarray_info(self.env, value, &mut ty, &mut len, &mut data, &mut ab, &mut off),
            "napi_get_typedarray_info",
        )
        .map_err(|_| "expected a Uint8Array".to_string())?;
        if ty != NAPI_UINT8_ARRAY {
            return Err("expected a Uint8Array".into());
        }
        Ok((data as *mut u8, len))
    }
}

unsafe fn as_slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    }
}

unsafe fn as_mut_slice<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
    if len == 0 {
        &mut []
    } else {
        slice::from_raw_parts_mut(ptr, len)
    }
}

/// RAII wipe guard for the freshly allocated ArrayBuffer backing store.
///
/// Armed from `napi_create_arraybuffer` success until `napi_create_typedarray`
/// succeeds. Any auth rejection, length panic/unwind or N-API error drops the
/// guard and wipes the entire buffer before the exception leaves the addon.
/// On successful hand-off the guard is disarmed so the caller keeps the bytes.
struct OutputGuard {
    ptr: *mut u8,
    len: usize,
    armed: bool,
}

impl OutputGuard {
    unsafe fn new(ptr: *mut u8, len: usize) -> Self {
        Self {
            ptr,
            len,
            armed: len > 0 && !ptr.is_null(),
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for OutputGuard {
    fn drop(&mut self) {
        if self.armed {
            // SAFETY: ptr/len come from napi_create_arraybuffer and the buffer
            // stays alive in the local `ab` handle while this guard exists.
            unsafe {
                let bytes = slice::from_raw_parts_mut(self.ptr, self.len);
                xha24::wipe::wipe(bytes);
            }
        }
    }
}

/// Allocate a JavaScript-owned ArrayBuffer and run an operation that writes
/// its result directly into that backing store.
///
/// Returns `null` when the operation rejects the input (for example a failed
/// authentication tag). `SliceSink::finish` checks that every byte of the
/// destination was written before the view is exposed, so a length error
/// becomes an exception instead of uninitialised bytes. On failure, panic or a
/// typed-array creation error, the output guard wipes the still-local
/// ArrayBuffer backing store before it is discarded.
unsafe fn output<F>(env: napi_env, len: usize, f: F) -> Result<napi_value, String>
where
    F: FnOnce(&mut xha24::sink::SliceSink<'_>) -> bool,
{
    let mut raw: *mut c_void = null_mut();
    let mut ab: napi_value = null_mut();
    check(
        napi_create_arraybuffer(env, len, &mut raw, &mut ab),
        "napi_create_arraybuffer",
    )?;
    let mut guard = OutputGuard::new(raw as *mut u8, len);
    let ok = {
        let mut sink = xha24::sink::SliceSink::new(as_mut_slice(raw as *mut u8, len));
        if f(&mut sink) {
            sink.finish();
            true
        } else {
            sink.wipe_written();
            false
        }
    };
    if !ok {
        return Ok(null_value(env));
    }
    let mut out: napi_value = null_mut();
    check(
        napi_create_typedarray(env, NAPI_UINT8_ARRAY, len, ab, 0, &mut out),
        "napi_create_typedarray",
    )?;
    guard.disarm();
    Ok(out)
}

fn cols_arg(cols: u32) -> Result<usize, String> {
    match cols {
        32 | 64 | 128 => Ok(cols as usize),
        _ => Err("cols must be 32, 64 or 128".into()),
    }
}

fn rounds_arg(rounds: u32) -> Result<usize, String> {
    if rounds == 0 {
        Err("rounds must be a positive integer".into())
    } else {
        Ok(rounds as usize)
    }
}

unsafe fn key_nonce_check(key: &[u8], nonce: &[u8], cols: usize) -> Result<(), String> {
    if key.len() != cols {
        return Err(format!("key must be {cols} bytes"));
    }
    if nonce.len() != cols {
        return Err(format!("nonce must be {cols} bytes"));
    }
    Ok(())
}

macro_rules! napi_fn {
    ($name:ident, $args:ident => $body:block) => {
        unsafe extern "C" fn $name(env: napi_env, info: napi_callback_info) -> napi_value {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> Result<napi_value, String> {
                    let $args = Args::new(env, info)?;
                    $body
                },
            ));
            match result {
                Ok(Ok(value)) => value,
                Ok(Err(message)) => {
                    throw_error(env, &message);
                    undefined(env)
                }
                Err(_) => {
                    throw_error(env, "native XHA-24 addon panicked");
                    undefined(env)
                }
            }
        }
    };
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

napi_fn!(js_permute, a => {
    let table_free = a.bool(3)?;
    let cols = cols_arg(a.u32(1)?)?;
    let rounds = rounds_arg(a.u32(2)?)?;
    let (ptr, len) = a.bytes_mut(0)?;
    if len != 4 * cols {
        return Err(format!("state must be {} bytes", 4 * cols));
    }
    let state = as_mut_slice(ptr, len);
    if table_free {
        xha24::bitslice::permute_keyed(state, cols, rounds);
    } else {
        xha24::bitslice::permute_fast(state, cols, rounds);
    }
    Ok(undefined(a.env))
});

napi_fn!(js_sponge_hash, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let domain = a.u32(1)?;
    if domain == 0 || domain > 0xff {
        return Err("domain byte out of range".into());
    }
    let (ptr, len) = a.bytes(2)?;
    let out_len = a.usize(3)?;
    let rounds = rounds_arg(a.u32(4)?)?;
    let data = as_slice(ptr, len);
    output(a.env, out_len, |sink| {
        xha24::sponge::sponge_hash_r_into(cols, domain as u8, data, out_len, rounds, sink);
        true
    })
});

napi_fn!(js_seal, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (mp, ml) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let plaintext = as_slice(mp, ml);
    key_nonce_check(key, nonce, cols)?;
    output(a.env, plaintext.len() + cols, |sink| {
        xha24::aead::seal_into(cols, key, nonce, ad, plaintext, rounds, sink);
        true
    })
});

napi_fn!(js_open, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (sp, sl) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let sealed = as_slice(sp, sl);
    key_nonce_check(key, nonce, cols)?;
    if sealed.len() < cols {
        return Ok(null_value(a.env));
    }
    output(a.env, sealed.len() - cols, |sink| {
        xha24::aead::open_into(cols, key, nonce, ad, sealed, rounds, sink)
    })
});

napi_fn!(js_encrypt_only, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (mp, ml) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let plaintext = as_slice(mp, ml);
    key_nonce_check(key, nonce, cols)?;
    output(a.env, plaintext.len(), |sink| {
        xha24::aead::encrypt_only_into(cols, key, nonce, ad, plaintext, rounds, sink);
        true
    })
});

napi_fn!(js_decrypt_only, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (cp, cl) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let ciphertext = as_slice(cp, cl);
    key_nonce_check(key, nonce, cols)?;
    output(a.env, ciphertext.len(), |sink| {
        xha24::aead::decrypt_only_into(cols, key, nonce, ad, ciphertext, rounds, sink);
        true
    })
});

napi_fn!(js_siv_seal, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (mp, ml) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let plaintext = as_slice(mp, ml);
    key_nonce_check(key, nonce, cols)?;
    output(a.env, cols + plaintext.len(), |sink| {
        xha24::siv::siv_seal_with_into(cols, key, nonce, ad, plaintext, rounds, xha24::siv::LABEL, sink);
        true
    })
});

napi_fn!(js_siv_open, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (sp, sl) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let sealed = as_slice(sp, sl);
    key_nonce_check(key, nonce, cols)?;
    if sealed.len() < cols {
        return Ok(null_value(a.env));
    }
    output(a.env, sealed.len() - cols, |sink| {
        xha24::siv::siv_open_with_into(cols, key, nonce, ad, sealed, rounds, xha24::siv::LABEL, sink)
    })
});

napi_fn!(js_commit_seal, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (mp, ml) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let plaintext = as_slice(mp, ml);
    key_nonce_check(key, nonce, cols)?;
    output(a.env, plaintext.len() + 3 * cols, |sink| {
        xha24::commit::commit_seal_into(cols, key, nonce, ad, plaintext, rounds, sink);
        true
    })
});

napi_fn!(js_commit_open, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (sp, sl) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let sealed = as_slice(sp, sl);
    key_nonce_check(key, nonce, cols)?;
    if sealed.len() < 3 * cols {
        return Ok(null_value(a.env));
    }
    output(a.env, sealed.len() - 3 * cols, |sink| {
        xha24::commit::commit_open_into(cols, key, nonce, ad, sealed, rounds, sink)
    })
});

napi_fn!(js_sc_seal, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (np, nl) = a.bytes(3)?;
    let (ap, al) = a.bytes(4)?;
    let (mp, ml) = a.bytes(5)?;
    let key = as_slice(kp, kl);
    let nonce = as_slice(np, nl);
    let ad = as_slice(ap, al);
    let plaintext = as_slice(mp, ml);
    key_nonce_check(key, nonce, cols)?;
    output(a.env, 1 + 4 * cols + plaintext.len(), |sink| {
        xha24::sc::sc_seal_into(cols, key, nonce, ad, plaintext, rounds, sink);
        true
    })
});

napi_fn!(js_sc_open, a => {
    let cols = cols_arg(a.u32(0)?)?;
    let rounds = rounds_arg(a.u32(1)?)?;
    let (kp, kl) = a.bytes(2)?;
    let (ap, al) = a.bytes(3)?;
    let (sp, sl) = a.bytes(4)?;
    let key = as_slice(kp, kl);
    let ad = as_slice(ap, al);
    let sealed = as_slice(sp, sl);
    if key.len() != cols {
        return Err(format!("key must be {cols} bytes"));
    }
    if sealed.len() < 1 + 4 * cols {
        return Ok(null_value(a.env));
    }
    output(a.env, sealed.len() - (1 + 4 * cols), |sink| {
        xha24::sc::sc_open_into(cols, key, ad, sealed, rounds, sink)
    })
});

napi_fn!(js_available, a => {
    let available = xha24::aesni::available();
    Ok(bool_value(a.env, available))
});

unsafe fn register(env: napi_env, exports: napi_value, name: &str, cb: napi_callback) -> Result<(), String> {
    let cname = CString::new(name).map_err(|_| "invalid export name")?;
    let mut func: napi_value = null_mut();
    check(
        napi_create_function(env, cname.as_ptr(), cname.as_bytes().len(), cb, null_mut(), &mut func),
        "napi_create_function",
    )?;
    check(
        napi_set_named_property(env, exports, cname.as_ptr(), func),
        "napi_set_named_property",
    )
}

#[no_mangle]
pub unsafe extern "C" fn node_api_module_get_api_version_v1() -> i32 {
    8
}

#[no_mangle]
pub unsafe extern "C" fn napi_register_module_v1(
    env: napi_env,
    exports: napi_value,
) -> napi_value {
    let result = (|| -> Result<(), String> {
        register(env, exports, "available", js_available)?;
        register(env, exports, "permuteInPlace", js_permute)?;
        register(env, exports, "spongeHash", js_sponge_hash)?;
        register(env, exports, "seal", js_seal)?;
        register(env, exports, "open", js_open)?;
        register(env, exports, "encryptOnly", js_encrypt_only)?;
        register(env, exports, "decryptOnly", js_decrypt_only)?;
        register(env, exports, "sivSeal", js_siv_seal)?;
        register(env, exports, "sivOpen", js_siv_open)?;
        register(env, exports, "commitSeal", js_commit_seal)?;
        register(env, exports, "commitOpen", js_commit_open)?;
        register(env, exports, "scSeal", js_sc_seal)?;
        register(env, exports, "scOpen", js_sc_open)?;
        Ok(())
    })();
    if let Err(message) = result {
        throw_error(env, &message);
    }
    exports
}

#[cfg(test)]
mod tests {
    use super::OutputGuard;

    #[test]
    fn output_guard_wipes_when_armed_and_disarms_on_success() {
        let mut buf = *b"secret!!";
        {
            let mut guard = unsafe { OutputGuard::new(buf.as_mut_ptr(), buf.len()) };
            assert!(guard.armed);
            guard.disarm();
        }
        assert_eq!(&buf, b"secret!!");

        {
            let guard = unsafe { OutputGuard::new(buf.as_mut_ptr(), buf.len()) };
            assert!(guard.armed);
        }
        assert_eq!(&buf, &[0u8; 8]);
    }

    #[test]
    fn output_guard_ignores_empty_buffers() {
        let mut empty: [u8; 0] = [];
        let guard = unsafe { OutputGuard::new(empty.as_mut_ptr(), 0) };
        assert!(!guard.armed);
        drop(guard);
        let guard = unsafe { OutputGuard::new(std::ptr::null_mut(), 8) };
        assert!(!guard.armed);
    }
}
