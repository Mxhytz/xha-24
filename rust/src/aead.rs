//! Duplex AEAD: the same construction as `src/aead.js`.
//!
//! Double-keyed initialisation and finalisation, so the key is present in both
//! the rate and the capacity halves of the state.

#[cfg(not(target_arch = "wasm32"))]
use crate::bitslice::permute_keyed;
#[cfg(target_arch = "wasm32")]
use crate::bitslice_wasm::PlaneState;
use crate::sink::ByteSink;
use crate::wipe::wipe;

pub const INIT_MARK: u8 = 0x11;
pub const AD_MARK: u8 = 0x12;
pub const FINAL_MARK: u8 = 0x13;

pub struct Duplex {
    pub cols: usize,
    pub rate: usize,
    key: Vec<u8>,
    #[cfg(not(target_arch = "wasm32"))]
    state: Vec<u8>,
    #[cfg(target_arch = "wasm32")]
    state: PlaneState,
    rounds: usize,
}

impl Duplex {
    pub fn new(cols: usize, key: &[u8], rounds: usize) -> Self {
        assert!(matches!(cols, 32 | 64 | 128), "cols must be 32, 64 or 128");
        assert_eq!(key.len(), cols, "key must be cols bytes");
        Self {
            cols,
            rate: 2 * cols,
            key: key.to_vec(),
            #[cfg(not(target_arch = "wasm32"))]
            state: vec![0u8; 4 * cols],
            #[cfg(target_arch = "wasm32")]
            state: PlaneState::zero(),
            rounds,
        }
    }

    /// Keyed duplex: always the table-free permutation. The output is
    /// byte-identical to the table path, so vectors do not change.
    fn permute_state(&mut self) {
        #[cfg(target_arch = "wasm32")]
        self.state.permute(self.cols, self.rounds);
        #[cfg(not(target_arch = "wasm32"))]
        permute_keyed(&mut self.state, self.cols, self.rounds);
    }

    fn absorb_block(&mut self, block: &[u8]) {
        assert_eq!(block.len(), self.rate);
        #[cfg(target_arch = "wasm32")]
        self.state.xor_rate(self.cols, block);
        #[cfg(not(target_arch = "wasm32"))]
        for (s, b) in self.state[..self.rate].iter_mut().zip(block) {
            *s ^= *b;
        }
        self.permute_state();
    }

    pub fn init(&mut self, nonce: &[u8]) {
        assert_eq!(nonce.len(), self.cols, "nonce must be cols bytes");
        let (cols, rate) = (self.cols, self.rate);
        #[cfg(target_arch = "wasm32")]
        {
            let mut bytes = [0u8; 4 * 128];
            let state = &mut bytes[..4 * cols];
            state[..cols].copy_from_slice(&self.key);
            state[cols..2 * cols].copy_from_slice(nonce);
            state[rate..rate + cols].copy_from_slice(&self.key);
            state[rate + cols] = INIT_MARK;
            self.state.load_bytes(cols, state);
            wipe(&mut bytes);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.state[..cols].copy_from_slice(&self.key);
            self.state[cols..2 * cols].copy_from_slice(nonce);
            self.state[rate..rate + cols].copy_from_slice(&self.key);
            self.state[rate + cols] = INIT_MARK;
        }
        self.permute_state();
    }

    pub fn absorb_ad(&mut self, ad: &[u8]) {
        let rate = self.rate;
        let mut chunks = ad.chunks_exact(rate);
        for block in &mut chunks {
            self.absorb_block(block);
        }
        // The remainder plus the domain byte and terminator fit in at most two
        // rate blocks. Keep that tail on the stack instead of allocating a
        // padded copy of the whole associated-data buffer.
        let rem = chunks.remainder();
        let tail_blocks = (rem.len() + 1) / rate + 1;
        let mut stack = [0u8; 2 * 256];
        let tail = &mut stack[..tail_blocks * rate];
        tail[..rem.len()].copy_from_slice(rem);
        tail[rem.len()] = AD_MARK;
        let last = tail.len() - 1;
        tail[last] = 0x80;
        for block in tail.chunks(rate) {
            self.absorb_block(block);
        }
        wipe(&mut stack);
    }

    fn encrypt_into<S: ByteSink>(&mut self, plaintext: &[u8], out: &mut S) {
        let rate = self.rate;
        #[cfg(target_arch = "wasm32")]
        {
            let cols = self.cols;
            let mut buf = [0u8; 256];
            for chunk in plaintext.chunks(rate) {
                let n = chunk.len();
                self.state.read_rate(cols, &mut buf[..rate]);
                let dst = out.write_chunk(n);
                for i in 0..n {
                    let c = chunk[i] ^ buf[i];
                    buf[i] = c;
                    dst[i] = c;
                }
                if n < rate {
                    buf[n..rate].fill(0);
                }
                self.state.write_rate(cols, &buf[..rate]);
                self.permute_state();
            }
            wipe(&mut buf);
        }
        #[cfg(not(target_arch = "wasm32"))]
        for chunk in plaintext.chunks(rate) {
            let n = chunk.len();
            let state = &mut self.state[..n];
            let dst = out.write_chunk(n);
            for ((p, s), o) in chunk.iter().zip(state.iter_mut()).zip(dst.iter_mut()) {
                let c = p ^ *s;
                *s = c;
                *o = c;
            }
            if n < rate {
                self.state[n..rate].fill(0);
            }
            self.permute_state();
        }
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(plaintext.len());
        self.encrypt_into(plaintext, &mut out);
        out
    }

    fn decrypt_into<S: ByteSink>(&mut self, ciphertext: &[u8], out: &mut S) {
        let rate = self.rate;
        #[cfg(target_arch = "wasm32")]
        {
            let cols = self.cols;
            let mut buf = [0u8; 256];
            for chunk in ciphertext.chunks(rate) {
                let n = chunk.len();
                self.state.read_rate(cols, &mut buf[..rate]);
                let dst = out.write_chunk(n);
                for i in 0..n {
                    dst[i] = chunk[i] ^ buf[i];
                }
                buf[..n].copy_from_slice(chunk);
                if n < rate {
                    buf[n..rate].fill(0);
                }
                self.state.write_rate(cols, &buf[..rate]);
                self.permute_state();
            }
            wipe(&mut buf);
        }
        #[cfg(not(target_arch = "wasm32"))]
        for chunk in ciphertext.chunks(rate) {
            let n = chunk.len();
            let state = &mut self.state[..n];
            let dst = out.write_chunk(n);
            for ((c, s), o) in chunk.iter().zip(state.iter_mut()).zip(dst.iter_mut()) {
                let old = *s;
                *s = *c;
                *o = *c ^ old;
            }
            if n < rate {
                self.state[n..rate].fill(0);
            }
            self.permute_state();
        }
    }

    pub fn decrypt(&mut self, ciphertext: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(ciphertext.len());
        self.decrypt_into(ciphertext, &mut out);
        out
    }

    fn finalise_state(&mut self) {
        let (cols, rate) = (self.cols, self.rate);
        #[cfg(target_arch = "wasm32")]
        {
            self.finalise_mark(cols, rate);
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            for i in 0..cols {
                self.state[i] ^= self.key[i];
                self.state[rate + i] ^= self.key[i];
            }
            self.state[rate - 1] ^= FINAL_MARK;
        }
        self.permute_state();
    }

    #[cfg(target_arch = "wasm32")]
    fn finalise_mark(&mut self, cols: usize, rate: usize) {
        let mut bytes = [0u8; 4 * 128];
        let state = &mut bytes[..4 * cols];
        self.state.store_bytes(cols, state);
        for i in 0..cols {
            state[i] ^= self.key[i];
            state[rate + i] ^= self.key[i];
        }
        state[rate - 1] ^= FINAL_MARK;
        self.state.load_bytes(cols, state);
        wipe(&mut bytes);
    }

    fn finalise_into<S: ByteSink>(&mut self, out: &mut S) {
        self.finalise_state();
        #[cfg(target_arch = "wasm32")]
        {
            let mut buf = [0u8; 256];
            self.state.read_rate(self.cols, &mut buf[..self.rate]);
            out.write_from(&buf[..self.cols]);
            wipe(&mut buf);
        }
        #[cfg(not(target_arch = "wasm32"))]
        out.write_from(&self.state[..self.cols]);
    }

    fn finalise_tag(&mut self, out: &mut [u8]) {
        self.finalise_state();
        #[cfg(target_arch = "wasm32")]
        {
            let mut buf = [0u8; 256];
            self.state.read_rate(self.cols, &mut buf[..self.rate]);
            out.copy_from_slice(&buf[..self.cols]);
            wipe(&mut buf);
        }
        #[cfg(not(target_arch = "wasm32"))]
        out.copy_from_slice(&self.state[..self.cols]);
    }

    pub fn finalise(&mut self) -> Vec<u8> {
        let mut tag = Vec::with_capacity(self.cols);
        self.finalise_into(&mut tag);
        tag
    }
}

impl Drop for Duplex {
    fn drop(&mut self) {
        wipe(&mut self.key);
        #[cfg(not(target_arch = "wasm32"))]
        wipe(&mut self.state);
        #[cfg(target_arch = "wasm32")]
        self.state.wipe();
    }
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn seal_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
    out: &mut S,
) {
    let mut d = Duplex::new(cols, key, rounds);
    d.init(nonce);
    d.absorb_ad(ad);
    d.encrypt_into(plaintext, out);
    d.finalise_into(out);
}

pub fn seal(cols: usize, key: &[u8], nonce: &[u8], ad: &[u8], plaintext: &[u8], rounds: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + cols);
    seal_into(cols, key, nonce, ad, plaintext, rounds, &mut out);
    out
}

/// Decrypt into a caller-provided sink and verify the trailing tag.
///
/// On failure the written bytes are wiped through `ByteSink::wipe_written`
/// (implemented for `Vec<u8>` and `SliceSink`). Custom sinks keep the default
/// no-op hook and must discard or wipe unauthenticated output themselves.
pub fn open_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
    out: &mut S,
) -> bool {
    if sealed.len() < cols {
        return false;
    }
    let (ct, tag) = sealed.split_at(sealed.len() - cols);
    let mut d = Duplex::new(cols, key, rounds);
    d.init(nonce);
    d.absorb_ad(ad);
    d.decrypt_into(ct, out);
    let mut expected = [0u8; 128];
    d.finalise_tag(&mut expected[..cols]);
    let ok = ct_eq(tag, &expected[..cols]);
    wipe(&mut expected);
    if !ok {
        out.wipe_written();
    }
    ok
}

pub fn open(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
) -> Option<Vec<u8>> {
    if sealed.len() < cols {
        return None;
    }
    let mut pt = Vec::with_capacity(sealed.len() - cols);
    if open_into(cols, key, nonce, ad, sealed, rounds, &mut pt) {
        Some(pt)
    } else {
        wipe(&mut pt);
        None
    }
}

/// Raw duplex encryption without a trailing tag. Used by SIV.
pub fn encrypt_only(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len());
    encrypt_only_into(cols, key, nonce, ad, plaintext, rounds, &mut out);
    out
}

pub fn encrypt_only_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
    out: &mut S,
) {
    let mut d = Duplex::new(cols, key, rounds);
    d.init(nonce);
    d.absorb_ad(ad);
    d.encrypt_into(plaintext, out);
}

pub fn decrypt_only(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    ciphertext: &[u8],
    rounds: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ciphertext.len());
    decrypt_only_into(cols, key, nonce, ad, ciphertext, rounds, &mut out);
    out
}

pub fn decrypt_only_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    ciphertext: &[u8],
    rounds: usize,
    out: &mut S,
) {
    let mut d = Duplex::new(cols, key, rounds);
    d.init(nonce);
    d.absorb_ad(ad);
    d.decrypt_into(ciphertext, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::SliceSink;

    #[test]
    fn round_trip() {
        for cols in [32usize, 64, 128] {
            let key = vec![0x11u8; cols];
            let nonce = vec![0x22u8; cols];
            let ad = b"header";
            for len in [0usize, 1, 2 * cols - 1, 2 * cols, 2 * cols + 1] {
                let msg = vec![0x33u8; len];
                let sealed = seal(cols, &key, &nonce, ad, &msg, 3 * cols / 4);
                assert_eq!(open(cols, &key, &nonce, ad, &sealed, 3 * cols / 4), Some(msg));
            }
        }
    }

    #[test]
    fn failed_open_wipes_written_output() {
        let cols = 32usize;
        let rounds = 24usize;
        let key = vec![0x11u8; cols];
        let nonce = vec![0x22u8; cols];
        let ad = b"header";
        let msg = b"secret plaintext bytes";
        let sealed = seal(cols, &key, &nonce, ad, msg, rounds);
        let mut bad = sealed.clone();
        bad[sealed.len() - 1] ^= 1;

        let mut vec_out = Vec::new();
        assert!(!open_into(cols, &key, &nonce, ad, &bad, rounds, &mut vec_out));
        assert_eq!(vec_out.len(), msg.len());
        assert!(vec_out.iter().all(|&b| b == 0));

        let mut buf = vec![0x5au8; msg.len() + 4];
        {
            let mut sink = SliceSink::new(&mut buf[..msg.len()]);
            assert!(!open_into(cols, &key, &nonce, ad, &bad, rounds, &mut sink));
            assert_eq!(sink.written().len(), msg.len());
            assert!(sink.written().iter().all(|&b| b == 0));
        }
        assert!(buf[msg.len()..].iter().all(|&b| b == 0x5a));

        let mut good = Vec::new();
        assert!(open_into(cols, &key, &nonce, ad, &sealed, rounds, &mut good));
        assert_eq!(good, msg);

        let mut good_buf = vec![0x5au8; msg.len()];
        {
            let mut sink = SliceSink::new(&mut good_buf);
            assert!(open_into(cols, &key, &nonce, ad, &sealed, rounds, &mut sink));
            sink.finish();
        }
        assert_eq!(good_buf, msg);
    }
}
