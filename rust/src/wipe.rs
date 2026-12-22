//! Best-effort zeroization helpers.
//!
//! These helpers use volatile stores plus a compiler fence so source-level
//! cleanup is not folded away by the optimizer. They do not provide a formal
//! constant-time or exhaustive-erasure guarantee: registers, compiler-generated
//! temporaries, allocator copies and JavaScript engine internals can retain
//! values outside the buffers explicitly wiped here.

use core::sync::atomic::{compiler_fence, Ordering};

/// Volatile byte wipe of a raw region.
///
/// # Safety
/// `ptr` must be valid for writes of `len` bytes. `len` must not exceed the
/// allocation or object that `ptr` points into.
#[inline(never)]
pub unsafe fn wipe_raw(ptr: *mut u8, len: usize) {
    for i in 0..len {
        core::ptr::write_volatile(ptr.add(i), 0);
    }
    fence();
}

/// Overwrite a byte slice with zeros using volatile stores.
#[inline(never)]
pub fn wipe(bytes: &mut [u8]) {
    // SAFETY: the slice is valid for writes of exactly `bytes.len()` bytes.
    unsafe { wipe_raw(bytes.as_mut_ptr(), bytes.len()) };
}

/// Overwrite one `u32` with zero using a volatile store.
#[inline(never)]
pub fn wipe_u32(value: &mut u32) {
    // SAFETY: `value` is a valid, aligned pointer to one initialized u32.
    unsafe { core::ptr::write_volatile(value as *mut u32, 0) };
    fence();
}

/// Overwrite one `u64` with zero using a volatile store.
#[inline(never)]
pub fn wipe_u64(value: &mut u64) {
    // SAFETY: `value` is a valid, aligned pointer to one initialized u64.
    unsafe { core::ptr::write_volatile(value as *mut u64, 0) };
    fence();
}

/// Overwrite one `u128` with zero using a volatile store.
#[inline(never)]
pub fn wipe_u128(value: &mut u128) {
    // SAFETY: `value` is a valid, aligned pointer to one initialized u128.
    unsafe { core::ptr::write_volatile(value as *mut u128, 0) };
    fence();
}

/// Compiler barrier for callers that need ordering around volatile stores.
#[inline(always)]
pub fn fence() {
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite a slice of SIMD vectors with zero using volatile stores.
#[cfg(target_arch = "wasm32")]
#[inline(never)]
pub fn wipe_v128(values: &mut [core::arch::wasm32::v128]) {
    let z = core::arch::wasm32::u32x4(0, 0, 0, 0);
    for value in values.iter_mut() {
        // SAFETY: `value` is a valid, aligned pointer to one initialized v128.
        unsafe { core::ptr::write_volatile(value as *mut core::arch::wasm32::v128, z) };
    }
    fence();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wipes_bytes_and_integers() {
        let mut bytes = [0x5au8; 16];
        wipe(&mut bytes);
        assert_eq!(bytes, [0u8; 16]);

        let mut a = 0x1122_3344u32;
        wipe_u32(&mut a);
        assert_eq!(a, 0);

        let mut b = 0x1122_3344_5566_7788u64;
        wipe_u64(&mut b);
        assert_eq!(b, 0);

        let mut c = 0x1122_3344_5566_7788_99aa_bbcc_ddee_ff00u128;
        wipe_u128(&mut c);
        assert_eq!(c, 0);
    }
}
