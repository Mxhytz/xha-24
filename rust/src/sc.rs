//! XHA-24-SC profile: SIV + commitment + framed nonce, the same as `src/sc.js`.
//!
//! ```text
//!     v      = 0x01
//!     N      = nonce, |N| = cols
//!     T || C = SIV(K, N, AD, M)                     // label "XHA-24-SC"
//!     Kcom   = H(0x08, K || v || N || len64(AD) || AD || len64(M) || M)
//!     out    = v || N || T || C || Kcom
//! ```
//!
//! Misuse resistance, key commitment and a self-contained frame in one call.
//! The label and the commitment domain are distinct from the S and C profiles,
//! so outputs are not interchangeable even for identical inputs.

use crate::sink::ByteSink;
use crate::siv::{siv_open_with_into, siv_seal_with_into};
use crate::sponge::{domain, sponge_hash_parts_r};
use crate::wipe::wipe;

pub const VERSION: u8 = 0x01;
pub const LABEL: &[u8] = b"XHA-24-SC";

pub fn commitment_input(key: &[u8], nonce: &[u8], ad: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + key.len() + nonce.len() + 16 + ad.len() + message.len());
    out.extend_from_slice(key);
    out.push(VERSION);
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
    let ad_len = (ad.len() as u64).to_be_bytes();
    let msg_len = (message.len() as u64).to_be_bytes();
    sponge_hash_parts_r(
        cols,
        domain::COMMIT_SC,
        &[key, &[VERSION], nonce, &ad_len, ad, &msg_len, message],
        2 * cols,
        rounds,
    )
}

pub fn sc_seal(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + cols + cols + plaintext.len() + 2 * cols);
    sc_seal_into(cols, key, nonce, ad, plaintext, rounds, &mut out);
    out
}

pub fn sc_seal_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    plaintext: &[u8],
    rounds: usize,
    out: &mut S,
) {
    assert_eq!(key.len(), cols, "key must be cols bytes");
    assert_eq!(nonce.len(), cols, "nonce must be cols bytes");
    out.push(VERSION);
    out.write_from(nonce);
    siv_seal_with_into(cols, key, nonce, ad, plaintext, rounds, LABEL, out);
    let mut kcom = commitment(cols, key, nonce, ad, plaintext, rounds);
    out.write_from(&kcom);
    wipe(&mut kcom);
}

pub fn sc_open(
    cols: usize,
    key: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
) -> Option<Vec<u8>> {
    if sealed.len() < 1 + 4 * cols {
        return None;
    }
    let mut msg = Vec::with_capacity(sealed.len() - (1 + 4 * cols));
    if sc_open_into(cols, key, ad, sealed, rounds, &mut msg) {
        Some(msg)
    } else {
        wipe(&mut msg);
        None
    }
}

/// Parse the frame, verify the SIV body into `out`, then check the commitment.
/// On failure the written bytes are wiped through `ByteSink::wipe_written`
/// (`Vec<u8>` and `SliceSink` implement it; custom sinks keep the no-op
/// default and must discard unauthenticated output).
pub fn sc_open_into<S: ByteSink>(
    cols: usize,
    key: &[u8],
    ad: &[u8],
    sealed: &[u8],
    rounds: usize,
    out: &mut S,
) -> bool {
    if sealed.len() < 1 + 4 * cols {
        return false;
    }
    if sealed[0] != VERSION {
        return false;
    }
    let nonce = &sealed[1..1 + cols];
    let body = &sealed[1 + cols..sealed.len() - 2 * cols];
    let kcom = &sealed[sealed.len() - 2 * cols..];
    if !siv_open_with_into(cols, key, nonce, ad, body, rounds, LABEL, out) {
        return false;
    }
    let mut expected = commitment(cols, key, nonce, ad, out.written(), rounds);
    let ok = crate::aead::ct_eq(kcom, &expected);
    wipe(&mut expected);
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
    fn round_trip_tamper_and_version() {
        for cols in [32usize, 64, 128] {
            let key = vec![0x88u8; cols];
            let nonce = vec![0x99u8; cols];
            let ad = b"sc ad";
            let msg = b"sc message";
            let sealed = sc_seal(cols, &key, &nonce, ad, msg, 3 * cols / 4);
            assert_eq!(sealed.len(), 1 + msg.len() + 4 * cols);
            assert_eq!(
                sc_open(cols, &key, ad, &sealed, 3 * cols / 4),
                Some(msg.to_vec())
            );
            for i in 0..sealed.len() {
                let mut bad = sealed.clone();
                bad[i] ^= 1;
                assert_eq!(sc_open(cols, &key, ad, &bad, 3 * cols / 4), None);
            }
            let mut wrong_version = sealed.clone();
            wrong_version[0] = 0x02;
            assert_eq!(
                sc_open(cols, &key, ad, &wrong_version, 3 * cols / 4),
                None
            );
        }
    }

    #[test]
    fn failed_open_wipes_written_output() {
        let cols = 32usize;
        let rounds = 24usize;
        let key = vec![0x88u8; cols];
        let nonce = vec![0x99u8; cols];
        let ad = b"sc ad";
        let msg = b"sc secret message";
        let sealed = sc_seal(cols, &key, &nonce, ad, msg, rounds);

        // One tamper fails the trailing commitment after SIV decryption
        // succeeded; the other fails inside SIV after decryption wrote a
        // candidate plaintext.
        let mut bad_commitment = sealed.clone();
        let last = bad_commitment.len() - 1;
        bad_commitment[last] ^= 1;
        let mut bad_body = sealed.clone();
        bad_body[1 + cols] ^= 1;

        for bad in [&bad_commitment, &bad_body] {
            let mut vec_out = Vec::new();
            assert!(!sc_open_into(cols, &key, ad, bad, rounds, &mut vec_out));
            assert_eq!(vec_out.len(), msg.len());
            assert!(vec_out.iter().all(|&b| b == 0));

            let mut buf = vec![0x5au8; msg.len() + 4];
            {
                let mut sink = SliceSink::new(&mut buf[..msg.len()]);
                assert!(!sc_open_into(cols, &key, ad, bad, rounds, &mut sink));
                assert_eq!(sink.written().len(), msg.len());
                assert!(sink.written().iter().all(|&b| b == 0));
            }
            assert!(buf[msg.len()..].iter().all(|&b| b == 0x5a));
        }

        let mut good = Vec::new();
        assert!(sc_open_into(cols, &key, ad, &sealed, rounds, &mut good));
        assert_eq!(good, msg);

        let mut good_buf = vec![0x5au8; msg.len()];
        {
            let mut sink = SliceSink::new(&mut good_buf);
            assert!(sc_open_into(cols, &key, ad, &sealed, rounds, &mut sink));
            sink.finish();
        }
        assert_eq!(good_buf, msg);
    }
}
