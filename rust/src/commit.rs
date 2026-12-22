//! Committing AEAD: the same construction as `src/commit.js`.
//!
//! ```text
//!     C    = AEAD.Seal(K, N, AD, M)
//!     Kcom = H(0x07, K || N || len64(AD) || AD || len64(M) || M)
//!     out  = C || Kcom
//! ```

use crate::aead::{self, ct_eq};
use crate::sink::ByteSink;
use crate::sponge::{domain, sponge_hash_parts_r};
use crate::wipe::wipe;

pub fn commit_input(key: &[u8], nonce: &[u8], ad: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len() + nonce.len() + 16 + ad.len() + message.len());
    out.extend_from_slice(key);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&(ad.len() as u64).to_be_bytes());
    out.extend_from_slice(ad);
    out.extend_from_slice(&(message.len() as u64).to_be_bytes());
    out.extend_from_slice(message);
    out
}

pub fn commitment(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    message: &[u8],
    rounds: usize,
) -> Vec<u8> {
    assert_eq!(key.len(), cols, "key must be cols bytes");
    assert_eq!(nonce.len(), cols, "nonce must be cols bytes");
    let ad_len = (ad.len() as u64).to_be_bytes();
    let msg_len = (message.len() as u64).to_be_bytes();
    sponge_hash_parts_r(
        cols,
        domain::COMMIT,
        &[key, nonce, &ad_len, ad, &msg_len, message],
        2 * cols,
        rounds,
    )
}

pub fn commit_seal(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(plaintext.len() + 3 * cols);
    commit_seal_into(cols, key, nonce, ad, plaintext, rounds, &mut out);
    out
}

pub fn commit_seal_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
    out: &mut S,
) {
    aead::seal_into(cols, key, nonce, ad, plaintext, rounds, out);
    let mut kcom = commitment(cols, key, nonce, ad, plaintext, rounds);
    out.write_from(&kcom);
    wipe(&mut kcom);
}

pub fn commit_open(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
) -> Option<Vec<u8>> {
    if sealed.len() < 3 * cols {
        return None;
    }
    let mut msg = Vec::with_capacity(sealed.len() - 3 * cols);
    if commit_open_into(cols, key, nonce, ad, sealed, rounds, &mut msg) {
        Some(msg)
    } else {
        wipe(&mut msg);
        None
    }
}

/// Decrypt into a sink, then check the trailing commitment over the recovered
/// plaintext. On failure the written bytes are wiped through
/// `ByteSink::wipe_written` (`Vec<u8>` and `SliceSink` implement it; custom
/// sinks keep the no-op default and must discard unauthenticated output).
pub fn commit_open_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
    out: &mut S,
) -> bool {
    if sealed.len() < 3 * cols {
        return false;
    }
    let (body, kcom) = sealed.split_at(sealed.len() - 2 * cols);
    if !aead::open_into(cols, key, nonce, ad, body, rounds, out) {
        return false;
    }
    let mut expected = commitment(cols, key, nonce, ad, out.written(), rounds);
    let ok = ct_eq(kcom, &expected);
    wipe(&mut expected);
    if !ok {
        out.wipe_written();
    }
    ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aead::open;
    use crate::sink::SliceSink;

    #[test]
    fn round_trip_and_strip() {
        for cols in [32usize, 64, 128] {
            let key = vec![0x66u8; cols];
            let nonce = vec![0x77u8; cols];
            let ad = b"commit ad";
            let msg = b"commit message";
            let sealed = commit_seal(cols, &key, &nonce, ad, msg, 3 * cols / 4);
            assert_eq!(sealed.len(), msg.len() + 3 * cols);
            assert_eq!(
                commit_open(cols, &key, &nonce, ad, &sealed, 3 * cols / 4),
                Some(msg.to_vec())
            );
            let stripped = &sealed[..sealed.len() - 2 * cols];
            assert!(commit_open(cols, &key, &nonce, ad, stripped, 3 * cols / 4).is_none());
            assert_eq!(open(cols, &key, &nonce, ad, stripped, 3 * cols / 4), Some(msg.to_vec()));
        }
    }

    #[test]
    fn failed_open_wipes_written_output() {
        let cols = 32usize;
        let rounds = 24usize;
        let key = vec![0x66u8; cols];
        let nonce = vec![0x77u8; cols];
        let ad = b"commit ad";
        let msg = b"commit secret message";
        let sealed = commit_seal(cols, &key, &nonce, ad, msg, rounds);

        let mut bad_commitment = sealed.clone();
        let last = bad_commitment.len() - 1;
        bad_commitment[last] ^= 1;
        let mut bad_tag = sealed.clone();
        bad_tag[cols + msg.len() - 1] ^= 1;

        for bad in [&bad_commitment, &bad_tag] {
            let mut vec_out = Vec::new();
            assert!(!commit_open_into(
                cols, &key, &nonce, ad, bad, rounds, &mut vec_out
            ));
            assert_eq!(vec_out.len(), msg.len());
            assert!(vec_out.iter().all(|&b| b == 0));

            let mut buf = vec![0x5au8; msg.len() + 4];
            {
                let mut sink = SliceSink::new(&mut buf[..msg.len()]);
                assert!(!commit_open_into(
                    cols, &key, &nonce, ad, bad, rounds, &mut sink
                ));
                assert_eq!(sink.written().len(), msg.len());
                assert!(sink.written().iter().all(|&b| b == 0));
            }
            assert!(buf[msg.len()..].iter().all(|&b| b == 0x5a));
        }

        let mut good = Vec::new();
        assert!(commit_open_into(
            cols, &key, &nonce, ad, &sealed, rounds, &mut good
        ));
        assert_eq!(good, msg);

        let mut good_buf = vec![0x5au8; msg.len()];
        {
            let mut sink = SliceSink::new(&mut good_buf);
            assert!(commit_open_into(
                cols, &key, &nonce, ad, &sealed, rounds, &mut sink
            ));
            sink.finish();
        }
        assert_eq!(good_buf, msg);
    }
}
