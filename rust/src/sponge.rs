//! Sponge, hash, XOF, MAC and KDF: the same construction as `src/sponge.js`.

#[cfg(not(target_arch = "wasm32"))]
use crate::bitslice::{permute_fast, permute_keyed};
#[cfg(target_arch = "wasm32")]
use crate::bitslice_wasm::PlaneState;
use crate::sink::ByteSink;
use crate::wipe::wipe;

pub const ROUNDS: usize = 24;

/// Domain-separation bytes. `0x00` is never used: it would collide with the
/// zero padding and break injectivity of the encoding.
pub mod domain {
    pub const HASH: u8 = 0x01;
    pub const XOF: u8 = 0x02;
    pub const MAC: u8 = 0x03;
    pub const KDF: u8 = 0x06;
    pub const COMMIT: u8 = 0x07;
    pub const COMMIT_SC: u8 = 0x08;
}

/// pad10*1 with the domain byte immediately after the message.
///
/// ```text
/// blocks = floor((len + 1) / rate) + 1
/// out[len] = domain, out[last] = 0x80
/// ```
///
/// The domain byte is never overwritten by the terminator, which is what makes
/// the encoding injective.
pub fn pad(data: &[u8], rate: usize, domain_byte: u8) -> Vec<u8> {
    assert_ne!(domain_byte, 0x00, "domain byte must not be 0x00");
    let blocks = (data.len() + 1) / rate + 1;
    let mut out = vec![0u8; blocks * rate];
    out[..data.len()].copy_from_slice(data);
    out[data.len()] = domain_byte;
    let last = out.len() - 1;
    out[last] = 0x80;
    out
}

pub struct Sponge {
    pub cols: usize,
    pub rounds: usize,
    pub rate: usize,
    #[cfg(not(target_arch = "wasm32"))]
    ct: bool,
    #[cfg(not(target_arch = "wasm32"))]
    state: Vec<u8>,
    #[cfg(target_arch = "wasm32")]
    state: PlaneState,
}

impl Sponge {
    pub fn new(cols: usize, rounds: usize) -> Self {
        Self::with_ct(cols, rounds, false)
    }

    /// Keyed use: the table-free permutation, so secret state is never used as
    /// a table index. Output bytes are identical to `new`.
    pub fn new_ct(cols: usize, rounds: usize) -> Self {
        Self::with_ct(cols, rounds, true)
    }

    fn with_ct(cols: usize, rounds: usize, ct: bool) -> Self {
        assert!(
            matches!(cols, 32 | 64 | 128),
            "cols must be 32, 64 or 128"
        );
        #[cfg(target_arch = "wasm32")]
        let _ = ct;
        Self {
            cols,
            rounds,
            rate: 2 * cols,
            #[cfg(not(target_arch = "wasm32"))]
            ct,
            #[cfg(not(target_arch = "wasm32"))]
            state: vec![0u8; 4 * cols],
            #[cfg(target_arch = "wasm32")]
            state: PlaneState::zero(),
        }
    }

    pub fn permute(&mut self) {
        #[cfg(target_arch = "wasm32")]
        self.state.permute(self.cols, self.rounds);
        #[cfg(not(target_arch = "wasm32"))]
        if self.ct {
            permute_keyed(&mut self.state, self.cols, self.rounds);
        } else {
            permute_fast(&mut self.state, self.cols, self.rounds);
        }
    }

    pub fn absorb_block(&mut self, block: &[u8]) {
        assert_eq!(block.len(), self.rate);
        #[cfg(target_arch = "wasm32")]
        self.state.xor_rate(self.cols, block);
        #[cfg(not(target_arch = "wasm32"))]
        for (s, b) in self.state[..self.rate].iter_mut().zip(block) {
            *s ^= *b;
        }
        self.permute();
    }

    pub fn absorb(&mut self, padded: &[u8]) {
        for block in padded.chunks(self.rate) {
            self.absorb_block(block);
        }
    }

    pub fn squeeze(&mut self, out_len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(out_len);
        self.squeeze_into(out_len, &mut out);
        out
    }

    pub fn squeeze_into<S: ByteSink>(&mut self, out_len: usize, out: &mut S) {
        let mut produced = 0usize;
        #[cfg(target_arch = "wasm32")]
        let mut rate_buf = [0u8; 256];
        while produced < out_len {
            let n = self.rate.min(out_len - produced);
            #[cfg(target_arch = "wasm32")]
            {
                self.state.read_rate(self.cols, &mut rate_buf[..self.rate]);
                out.write_from(&rate_buf[..n]);
            }
            #[cfg(not(target_arch = "wasm32"))]
            out.write_from(&self.state[..n]);
            produced += n;
            if produced < out_len {
                self.permute();
            }
        }
        #[cfg(target_arch = "wasm32")]
        wipe(&mut rate_buf);
    }
}

impl Drop for Sponge {
    fn drop(&mut self) {
        #[cfg(not(target_arch = "wasm32"))]
        wipe(&mut self.state);
        #[cfg(target_arch = "wasm32")]
        self.state.wipe();
    }
}

fn sponge_hash_into<S: ByteSink>(
    cols: usize,
    domain_byte: u8,
    data: &[u8],
    out_len: usize,
    rounds: usize,
    ct: bool,
    out: &mut S,
) {
    assert_ne!(domain_byte, 0x00, "domain byte must not be 0x00");
    let mut sp = if ct {
        Sponge::new_ct(cols, rounds)
    } else {
        Sponge::new(cols, rounds)
    };
    let rate = sp.rate;

    // Stream the whole blocks straight out of the caller's buffer. Padding the
    // message first would allocate and copy it once more, which for large
    // inputs is pure overhead: the sponge only ever looks at one rate-sized
    // block at a time.
    let full = data.len() / rate;
    for i in 0..full {
        sp.absorb_block(&data[i * rate..(i + 1) * rate]);
    }

    // The remainder is shorter than one block, and the domain byte plus the
    // terminator always fit in at most two blocks. Keep it on the stack: the
    // largest rate is 256 bytes.
    let rem = &data[full * rate..];
    let tail_blocks = (rem.len() + 1) / rate + 1;
    let mut stack = [0u8; 2 * 256];
    let tail = &mut stack[..tail_blocks * rate];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = domain_byte;
    let last = tail.len() - 1;
    tail[last] = 0x80;
    for block in tail.chunks(rate) {
        sp.absorb_block(block);
    }
    wipe(&mut stack);

    sp.squeeze_into(out_len, out);
}

fn sponge_hash(
    cols: usize,
    domain_byte: u8,
    data: &[u8],
    out_len: usize,
    rounds: usize,
    ct: bool,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    sponge_hash_into(cols, domain_byte, data, out_len, rounds, ct, &mut out);
    out
}

/// One-shot sponge with an explicit domain byte and round count. Used by the
/// commit profiles and by the optional JavaScript accelerator tiers.
pub fn sponge_hash_r(
    cols: usize,
    domain_byte: u8,
    data: &[u8],
    out_len: usize,
    rounds: usize,
) -> Vec<u8> {
    sponge_hash(cols, domain_byte, data, out_len, rounds, true)
}

/// Same as `sponge_hash_r`, writing directly into a caller-provided sink.
pub fn sponge_hash_r_into<S: ByteSink>(
    cols: usize,
    domain_byte: u8,
    data: &[u8],
    out_len: usize,
    rounds: usize,
    out: &mut S,
) {
    sponge_hash_into(cols, domain_byte, data, out_len, rounds, true, out);
}

/// One-shot sponge over the concatenation of several byte slices, without
/// materialising that concatenation. Output is identical to hashing the
/// concatenated buffer with `sponge_hash_r`.
pub fn sponge_hash_parts_r(
    cols: usize,
    domain_byte: u8,
    parts: &[&[u8]],
    out_len: usize,
    rounds: usize,
) -> Vec<u8> {
    assert_ne!(domain_byte, 0x00, "domain byte must not be 0x00");
    let mut sp = Sponge::new_ct(cols, rounds);
    let rate = sp.rate;
    assert!(rate <= 256, "profile rate exceeds the stack buffer");
    let mut pending = [0u8; 256];
    let mut fill = 0usize;

    for part in parts {
        let mut data = *part;
        if fill > 0 {
            let take = (rate - fill).min(data.len());
            pending[fill..fill + take].copy_from_slice(&data[..take]);
            fill += take;
            data = &data[take..];
            if fill == rate {
                sp.absorb_block(&pending[..rate]);
                fill = 0;
            }
        }
        let full = data.len() / rate;
        for i in 0..full {
            sp.absorb_block(&data[i * rate..(i + 1) * rate]);
        }
        let rem = &data[full * rate..];
        if !rem.is_empty() {
            pending[..rem.len()].copy_from_slice(rem);
            fill = rem.len();
        }
    }

    let tail_blocks = (fill + 1) / rate + 1;
    let mut stack = [0u8; 2 * 256];
    let tail = &mut stack[..tail_blocks * rate];
    tail[..fill].copy_from_slice(&pending[..fill]);
    tail[fill] = domain_byte;
    let last = tail.len() - 1;
    tail[last] = 0x80;
    for block in tail.chunks(rate) {
        sp.absorb_block(block);
    }
    wipe(&mut stack);
    wipe(&mut pending);
    sp.squeeze(out_len)
}

pub fn hash(cols: usize, data: &[u8]) -> Vec<u8> {
    sponge_hash(cols, domain::HASH, data, cols, ROUNDS, false)
}

/// Hash with an explicit round count (the `/1024` profile uses 96).
pub fn hash_r(cols: usize, rounds: usize, data: &[u8]) -> Vec<u8> {
    sponge_hash(cols, domain::HASH, data, cols, rounds, false)
}

pub fn xof(cols: usize, data: &[u8], out_len: usize) -> Vec<u8> {
    sponge_hash(cols, domain::XOF, data, out_len, ROUNDS, false)
}

pub fn xof_r(cols: usize, rounds: usize, data: &[u8], out_len: usize) -> Vec<u8> {
    sponge_hash(cols, domain::XOF, data, out_len, rounds, false)
}

/// Keyed sponge; the key is a fixed-length prefix, so `key ‖ message` is
/// injective for a fixed profile. Keyed use defaults to the table-free
/// permutation.
pub fn mac(cols: usize, key: &[u8], message: &[u8], out_len: usize) -> Vec<u8> {
    mac_r(cols, ROUNDS, key, message, out_len)
}

pub fn mac_r(cols: usize, rounds: usize, key: &[u8], message: &[u8], out_len: usize) -> Vec<u8> {
    assert_eq!(key.len(), cols, "key must be cols bytes");
    let mut input = Vec::with_capacity(cols + message.len());
    input.extend_from_slice(key);
    input.extend_from_slice(message);
    let out = sponge_hash(cols, domain::MAC, &input, out_len, rounds, true);
    wipe(&mut input);
    out
}

/// `KDF(key, label)`; the label is length-prefixed so distinct labels cannot
/// collide even when one is a prefix of another. Keyed use defaults to the
/// table-free permutation.
pub fn kdf(cols: usize, key: &[u8], label: &[u8], out_len: usize) -> Vec<u8> {
    kdf_r(cols, key, label, out_len, ROUNDS)
}

pub fn kdf_r(
    cols: usize,
    key: &[u8],
    label: &[u8],
    out_len: usize,
    rounds: usize,
) -> Vec<u8> {
    assert_eq!(key.len(), cols, "key must be cols bytes");
    let mut input = Vec::with_capacity(cols + 8 + label.len());
    input.extend_from_slice(key);
    input.extend_from_slice(&(label.len() as u64).to_be_bytes());
    input.extend_from_slice(label);
    let out = sponge_hash(cols, domain::KDF, &input, out_len, rounds, true);
    wipe(&mut input);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_is_injective_on_edge_lengths() {
        for rate in [64usize, 128, 256] {
            // The domain byte must survive padding even when len + 1 is a
            // multiple of the rate.
            for len in [0, 1, rate - 2, rate - 1, rate, 2 * rate - 1] {
                let data = vec![0xAAu8; len];
                for d in [1u8, 7] {
                    let p = pad(&data, rate, d);
                    assert_eq!(p.len() % rate, 0);
                    assert_eq!(p[len], d);
                    assert_eq!(*p.last().unwrap(), 0x80);
                    assert_eq!(&p[..len], &data[..]);
                }
            }
        }
    }

    #[test]
    fn domain_bytes_separate() {
        let a = sponge_hash(32, domain::HASH, b"same", 32, ROUNDS, false);
        let b = sponge_hash(32, domain::XOF, b"same", 32, ROUNDS, false);
        assert_ne!(a, b);
    }
}
