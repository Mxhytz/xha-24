//! SIV profile: the same construction as `src/siv.js`.
//!
//! ```text
//!     K1 || K2 = KDF(K, "XHA-24-SIV", 2*cols)
//!     T        = MAC(K1, N || len64(AD) || AD || len64(M) || M)
//!     C        = raw-duplex-encrypt(K2, nonce = T, AD, M)
//!     output   = T || C
//! ```

use crate::aead::{ct_eq, decrypt_only_into, encrypt_only_into};
use crate::sink::ByteSink;
use crate::sponge::{domain, kdf_r, sponge_hash_parts_r};
use crate::wipe::wipe;

pub const LABEL: &[u8] = b"XHA-24-SIV";

pub fn split_key(cols: usize, key: &[u8], rounds: usize) -> (Vec<u8>, Vec<u8>) {
    split_key_with(cols, key, rounds, LABEL)
}

pub fn split_key_with(
    cols: usize,
    key: &[u8],
    rounds: usize,
    label: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut derived = kdf_r(cols, key, label, 2 * cols, rounds);
    let out = (derived[..cols].to_vec(), derived[cols..].to_vec());
    wipe(&mut derived);
    out
}

pub fn tag_input(nonce: &[u8], ad: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nonce.len() + 8 + ad.len() + 8 + message.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(ad.len() as u64).to_be_bytes());
    out.extend_from_slice(ad);
    out.extend_from_slice(&(message.len() as u64).to_be_bytes());
    out.extend_from_slice(message);
    out
}

pub fn siv_seal(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
) -> Vec<u8> {
    siv_seal_with(cols, key, nonce, ad, plaintext, rounds, LABEL)
}

pub fn siv_seal_with(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
    label: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(cols + plaintext.len());
    siv_seal_with_into(cols, key, nonce, ad, plaintext, rounds, label, &mut out);
    out
}

pub fn siv_seal_with_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
    label: &[u8],
    out: &mut S,
) {
    assert_eq!(nonce.len(), cols, "nonce must be cols bytes");
    let (mut k_mac, mut k_enc) = split_key_with(cols, key, rounds, label);
    let ad_len = (ad.len() as u64).to_be_bytes();
    let msg_len = (plaintext.len() as u64).to_be_bytes();
    let mut tag = sponge_hash_parts_r(
        cols,
        domain::MAC,
        &[&k_mac, nonce, &ad_len, ad, &msg_len, plaintext],
        cols,
        rounds,
    );
    out.write_from(&tag);
    encrypt_only_into(cols, &k_enc, &tag, ad, plaintext, rounds, out);
    wipe(&mut tag);
    wipe(&mut k_mac);
    wipe(&mut k_enc);
}

pub fn siv_open(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
) -> Option<Vec<u8>> {
    siv_open_with(cols, key, nonce, ad, sealed, rounds, LABEL)
}

pub fn siv_open_with(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
    label: &[u8],
) -> Option<Vec<u8>> {
    if sealed.len() < cols {
        return None;
    }
    let mut msg = Vec::with_capacity(sealed.len() - cols);
    if siv_open_with_into(cols, key, nonce, ad, sealed, rounds, label, &mut msg) {
        Some(msg)
    } else {
        wipe(&mut msg);
        None
    }
}

/// Decrypt into a sink, then authenticate the recovered plaintext in place.
/// On failure the written bytes are wiped through `ByteSink::wipe_written`
/// (`Vec<u8>` and `SliceSink` implement it; custom sinks keep the no-op
/// default and must discard or wipe unauthenticated output themselves).
pub fn siv_open_with_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
    label: &[u8],
    out: &mut S,
) -> bool {
    assert_eq!(nonce.len(), cols, "nonce must be cols bytes");
    if sealed.len() < cols {
        return false;
    }
    let (tag, ct) = sealed.split_at(cols);
    let (mut k_mac, mut k_enc) = split_key_with(cols, key, rounds, label);
    decrypt_only_into(cols, &k_enc, tag, ad, ct, rounds, out);
    let msg = out.written();
    let ad_len = (ad.len() as u64).to_be_bytes();
    let msg_len = (msg.len() as u64).to_be_bytes();
    let mut expected = sponge_hash_parts_r(
        cols,
        domain::MAC,
        &[&k_mac, nonce, &ad_len, ad, &msg_len, msg],
        cols,
        rounds,
    );
    let ok = ct_eq(tag, &expected);
    wipe(&mut expected);
    wipe(&mut k_mac);
    wipe(&mut k_enc);
    if !ok {
        out.wipe_written();
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink::SliceSink;

    #[test]
    fn round_trip_and_tamper() {
        for cols in [32usize, 64, 128] {
            let key = vec![0x44u8; cols];
            let nonce = vec![0x55u8; cols];
            let ad = b"siv ad";
            let msg = b"siv message";
            let sealed = siv_seal(cols, &key, &nonce, ad, msg, 3 * cols / 4);
            assert_eq!(
                siv_open(cols, &key, &nonce, ad, &sealed, 3 * cols / 4),
                Some(msg.to_vec())
            );
            let mut bad = sealed.clone();
            bad[0] ^= 1;
            assert_eq!(siv_open(cols, &key, &nonce, ad, &bad, 3 * cols / 4), None);
        }
    }

    #[test]
    fn failed_open_wipes_written_output() {
        let cols = 32usize;
        let rounds = 24usize;
        let key = vec![0x44u8; cols];
        let nonce = vec![0x55u8; cols];
        let ad = b"siv ad";
        let msg = b"siv secret message";
        let sealed = siv_seal(cols, &key, &nonce, ad, msg, rounds);
        // Tamper the SIV tag. Decryption still writes a candidate plaintext into
        // the sink before the recomputed MAC rejects it.
        let mut bad = sealed.clone();
        bad[0] ^= 1;

        let mut vec_out = Vec::new();
        assert!(!siv_open_with_into(
            cols, &key, &nonce, ad, &bad, rounds, LABEL, &mut vec_out
        ));
        assert_eq!(vec_out.len(), msg.len());
        assert!(vec_out.iter().all(|&b| b == 0));

        let mut buf = vec![0x5au8; msg.len() + 4];
        {
            let mut sink = SliceSink::new(&mut buf[..msg.len()]);
            assert!(!siv_open_with_into(
                cols, &key, &nonce, ad, &bad, rounds, LABEL, &mut sink
            ));
            assert_eq!(sink.written().len(), msg.len());
            assert!(sink.written().iter().all(|&b| b == 0));
        }
        assert!(buf[msg.len()..].iter().all(|&b| b == 0x5a));

        let mut good = Vec::new();
        assert!(siv_open_with_into(
            cols, &key, &nonce, ad, &sealed, rounds, LABEL, &mut good
        ));
        assert_eq!(good, msg);

        let mut good_buf = vec![0x5au8; msg.len()];
        {
            let mut sink = SliceSink::new(&mut good_buf);
            assert!(siv_open_with_into(
                cols, &key, &nonce, ad, &sealed, rounds, LABEL, &mut sink
            ));
            sink.finish();
        }
        assert_eq!(good_buf, msg);
    }
}
