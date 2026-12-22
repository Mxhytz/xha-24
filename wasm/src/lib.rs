//! Optional WebAssembly accelerator for the JavaScript API.
//!
//! The pure-JavaScript implementation is the reference and remains the final
//! fallback. This crate wraps the Rust permutation, sponge and mode core in a
//! small linear-memory ABI so `src/wasm.js` can load it without native
//! binaries. It has no AES-NI path (WebAssembly cannot issue AES round
//! instructions), so it uses the SIMD128 plane-resident table-free permutation
//! for whole-message operations and the table-free ABI path, and the scalar
//! table path when explicitly selected. Output bytes are unchanged.
//!
//! WARNING: experimental and unreviewed, like the rest of this repository.

use std::slice;

use xha24::sink::{ByteSink, SliceSink};

const MAX_COLS: usize = 128;

#[no_mangle]
pub extern "C" fn xha24_alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::NonNull::<u8>::dangling().as_ptr();
    }
    // Zero-initialized and owned as an exact-size boxed slice so dealloc can
    // reconstruct the same layout from `(ptr, len)` and wipe before freeing.
    let buf: Box<[u8]> = vec![0u8; len].into_boxed_slice();
    Box::into_raw(buf) as *mut u8
}

/// # Safety
/// `ptr` must come from `xha24_alloc(len)` and be freed once.
#[no_mangle]
pub unsafe extern "C" fn xha24_dealloc(ptr: *mut u8, len: usize) {
    if len != 0 && !ptr.is_null() {
        let raw = std::ptr::slice_from_raw_parts_mut(ptr, len);
        xha24::wipe::wipe(&mut *raw);
        drop(Box::from_raw(raw));
    }
}

unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        slice::from_raw_parts(ptr, len)
    }
}

unsafe fn output<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
    if len == 0 {
        &mut []
    } else {
        slice::from_raw_parts_mut(ptr, len)
    }
}

fn cols_arg(cols: u32) -> usize {
    match cols as usize {
        32 | 64 | 128 => cols as usize,
        _ => 0,
    }
}

fn rounds_arg(rounds: u32) -> usize {
    if rounds == 0 {
        0
    } else {
        rounds as usize
    }
}

fn valid_key_nonce(cols: usize, key: &[u8], nonce: &[u8]) -> bool {
    cols != 0 && key.len() == cols && nonce.len() == cols
}

unsafe fn write_result(
    out: *mut u8,
    out_len: usize,
    f: impl FnOnce(&mut SliceSink<'_>) -> bool,
) -> i32 {
    let buf = output(out, out_len);
    let ok = {
        let mut sink = SliceSink::new(&mut *buf);
        if f(&mut sink) {
            sink.finish();
            true
        } else {
            sink.wipe_written();
            false
        }
    };
    if ok {
        1
    } else {
        // Wipe the whole output region on failure, including any bytes the
        // operation did not reach, so no unauthenticated prefix or stale
        // scratch survives in the caller-selected linear-memory slice.
        xha24::wipe::wipe(buf);
        0
    }
}

#[no_mangle]
pub unsafe extern "C" fn xha24_permute(
    state: *mut u8,
    len: usize,
    cols: u32,
    rounds: u32,
    table_free: u32,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    if cols == 0 || rounds == 0 || len != 4 * cols || len > 4 * MAX_COLS {
        return 0;
    }
    let state = output(state, len);
    if table_free != 0 {
        xha24::bitslice::permute_keyed(state, cols, rounds);
    } else {
        xha24::bitslice::permute_fast(state, cols, rounds);
    }
    1
}

#[no_mangle]
pub unsafe extern "C" fn xha24_sponge_hash(
    cols: u32,
    domain: u32,
    data: *const u8,
    data_len: usize,
    out: *mut u8,
    out_len: usize,
    rounds: u32,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    if cols == 0 || rounds == 0 || domain == 0 || domain > 0xff {
        return 0;
    }
    let data = input(data, data_len);
    write_result(out, out_len, |sink| {
        xha24::sponge::sponge_hash_r_into(
            cols,
            domain as u8,
            data,
            out_len,
            rounds,
            sink,
        );
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_seal(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let plaintext = input(plaintext, plaintext_len);
    if !valid_key_nonce(cols, key, nonce) || rounds == 0 || out_len != plaintext.len() + cols {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::aead::seal_into(cols, key, nonce, ad, plaintext, rounds, sink);
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_open(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    sealed: *const u8,
    sealed_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let sealed = input(sealed, sealed_len);
    if !valid_key_nonce(cols, key, nonce)
        || rounds == 0
        || sealed.len() < cols
        || out_len != sealed.len() - cols
    {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::aead::open_into(cols, key, nonce, ad, sealed, rounds, sink)
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_encrypt_only(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let plaintext = input(plaintext, plaintext_len);
    if !valid_key_nonce(cols, key, nonce) || rounds == 0 || out_len != plaintext.len() {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::aead::encrypt_only_into(cols, key, nonce, ad, plaintext, rounds, sink);
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_decrypt_only(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    ciphertext: *const u8,
    ciphertext_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let ciphertext = input(ciphertext, ciphertext_len);
    if !valid_key_nonce(cols, key, nonce) || rounds == 0 || out_len != ciphertext.len() {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::aead::decrypt_only_into(cols, key, nonce, ad, ciphertext, rounds, sink);
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_siv_seal(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let plaintext = input(plaintext, plaintext_len);
    if !valid_key_nonce(cols, key, nonce) || rounds == 0 || out_len != cols + plaintext.len() {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::siv::siv_seal_with_into(
            cols,
            key,
            nonce,
            ad,
            plaintext,
            rounds,
            xha24::siv::LABEL,
            sink,
        );
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_siv_open(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    sealed: *const u8,
    sealed_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let sealed = input(sealed, sealed_len);
    if !valid_key_nonce(cols, key, nonce)
        || rounds == 0
        || sealed.len() < cols
        || out_len != sealed.len() - cols
    {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::siv::siv_open_with_into(
            cols,
            key,
            nonce,
            ad,
            sealed,
            rounds,
            xha24::siv::LABEL,
            sink,
        )
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_commit_seal(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let plaintext = input(plaintext, plaintext_len);
    if !valid_key_nonce(cols, key, nonce)
        || rounds == 0
        || out_len != plaintext.len() + 3 * cols
    {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::commit::commit_seal_into(
            cols, key, nonce, ad, plaintext, rounds, sink,
        );
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_commit_open(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    sealed: *const u8,
    sealed_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let sealed = input(sealed, sealed_len);
    if !valid_key_nonce(cols, key, nonce)
        || rounds == 0
        || sealed.len() < 3 * cols
        || out_len != sealed.len() - 3 * cols
    {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::commit::commit_open_into(cols, key, nonce, ad, sealed, rounds, sink)
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_sc_seal(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    ad: *const u8,
    ad_len: usize,
    plaintext: *const u8,
    plaintext_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let nonce = input(nonce, nonce_len);
    let ad = input(ad, ad_len);
    let plaintext = input(plaintext, plaintext_len);
    if !valid_key_nonce(cols, key, nonce)
        || rounds == 0
        || out_len != 1 + 4 * cols + plaintext.len()
    {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::sc::sc_seal_into(cols, key, nonce, ad, plaintext, rounds, sink);
        true
    })
}

#[no_mangle]
pub unsafe extern "C" fn xha24_sc_open(
    cols: u32,
    rounds: u32,
    key: *const u8,
    key_len: usize,
    ad: *const u8,
    ad_len: usize,
    sealed: *const u8,
    sealed_len: usize,
    out: *mut u8,
    out_len: usize,
) -> i32 {
    let cols = cols_arg(cols);
    let rounds = rounds_arg(rounds);
    let key = input(key, key_len);
    let ad = input(ad, ad_len);
    let sealed = input(sealed, sealed_len);
    if cols == 0
        || rounds == 0
        || key.len() != cols
        || sealed.len() < 1 + 4 * cols
        || out_len != sealed.len() - (1 + 4 * cols)
    {
        return 0;
    }
    write_result(out, out_len, |sink| {
        xha24::sc::sc_open_into(cols, key, ad, sealed, rounds, sink)
    })
}
