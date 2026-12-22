//! XHA-24: experimental sponge-based hash/AEAD suite.
//!
//! ⚠ EXPERIMENTAL, UNREVIEWED. Do not protect real data with this.
//!
//! This crate exists to measure the design, not to be shipped: it is a
//! straight port of the JavaScript reference so that the two can be checked
//! against each other byte for byte, and so that throughput numbers reflect the
//! construction rather than the interpreter.

pub mod aead;
pub mod aesni;
pub mod bitslice;
#[cfg(target_arch = "wasm32")]
pub mod bitslice_wasm;
pub mod commit;
pub mod permutation;
pub mod sbox;
pub mod sbox_bp;
pub mod sc;
pub mod sink;
pub mod siv;
pub mod sponge;
pub mod wipe;

/// A profile: how wide the state is and how many rounds it gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub name: &'static str,
    pub cols: usize,
    pub rounds: usize,
}

impl Profile {
    pub const fn state_bytes(&self) -> usize {
        4 * self.cols
    }
    pub const fn rate_bytes(&self) -> usize {
        2 * self.cols
    }
    pub const fn capacity_bytes(&self) -> usize {
        2 * self.cols
    }
}

pub const P256: Profile = Profile {
    name: "256",
    cols: 32,
    rounds: 24,
};

/// High-margin `/256`: the same state and security level as `P256`, with
/// double the rounds. The integral margin moves from 2.0x to 4.0x.
pub const P256H: Profile = Profile {
    name: "256h",
    cols: 32,
    rounds: 48,
};

pub const P512: Profile = Profile {
    name: "512",
    cols: 64,
    rounds: 48,
};

/// Experimental. Rounds follow the `3 * cols / 4` rule, which keeps the
/// 256-text integral margin above 2x: the integral frontier dies at
/// `4 + (cols - 8) / 3`, i.e. round 44 at `cols = 128`.
pub const P1024: Profile = Profile {
    name: "1024",
    cols: 128,
    rounds: 96,
};

pub const PROFILES: [Profile; 4] = [P256, P512, P1024, P256H];

pub fn profile(spec: &str) -> Option<Profile> {
    PROFILES.iter().copied().find(|p| p.name == spec)
}

/// Hash under a profile.
pub fn hash(p: Profile, data: &[u8]) -> Vec<u8> {
    sponge::hash_r(p.cols, p.rounds, data)
}

/// XOF under a profile.
pub fn xof(p: Profile, data: &[u8], out_len: usize) -> Vec<u8> {
    sponge::xof_r(p.cols, p.rounds, data, out_len)
}

/// MAC under a profile.
pub fn mac(p: Profile, key: &[u8], message: &[u8]) -> Vec<u8> {
    sponge::mac_r(p.cols, p.rounds, key, message, p.cols)
}

/// AEAD under a profile.
pub fn seal(p: Profile, key: &[u8], nonce: &[u8], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    aead::seal(p.cols, key, nonce, ad, plaintext, p.rounds)
}

/// AEAD opening. `None` on tag failure.
pub fn open(p: Profile, key: &[u8], nonce: &[u8], ad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    aead::open(p.cols, key, nonce, ad, sealed, p.rounds)
}

/// SIV seal.
pub fn siv_seal(p: Profile, key: &[u8], nonce: &[u8], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    siv::siv_seal(p.cols, key, nonce, ad, plaintext, p.rounds)
}

/// SIV open. `None` on tag failure.
pub fn siv_open(
    p: Profile,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    siv::siv_open(p.cols, key, nonce, ad, sealed, p.rounds)
}

/// Committing AEAD seal.
pub fn commit_seal(p: Profile, key: &[u8], nonce: &[u8], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    commit::commit_seal(p.cols, key, nonce, ad, plaintext, p.rounds)
}

/// Committing AEAD open. `None` on tag or commitment failure.
pub fn commit_open(
    p: Profile,
    key: &[u8],
    nonce: &[u8],
    ad: &[u8],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    commit::commit_open(p.cols, key, nonce, ad, sealed, p.rounds)
}

/// XHA-24-SC seal: SIV + commitment + framed nonce.
pub fn sc_seal(p: Profile, key: &[u8], nonce: &[u8], ad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    sc::sc_seal(p.cols, key, nonce, ad, plaintext, p.rounds)
}

/// XHA-24-SC open. `None` on tag, frame or commitment failure.
pub fn sc_open(p: Profile, key: &[u8], ad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    sc::sc_open(p.cols, key, ad, sealed, p.rounds)
}

pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length");
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("bad hex"))
        .collect()
}
