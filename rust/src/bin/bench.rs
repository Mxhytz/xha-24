//! Throughput measurement for the XHA-24 permutation, hash and AEAD.
//!
//! Reports MiB/s for:
//!   - the raw permutation (state bytes absorbed per second),
//!   - the hash of a 1 MiB buffer (message bytes per second),
//!   - seal / open of the same buffer.
//!
//! The hash and AEAD numbers are the ones comparable to `npm run bench` and to
//! the Node built-in comparison. AES-NI covers every supported profile width
//! for hash, XOF and keyed modes when available. Without AES-NI, keyed modes
//! fall back to the plane-resident bitsliced path at every supported width,
//! the scalar table-free path remains only for unsupported widths, and
//! hash/XOF use the table path.

use std::time::Instant;
use xha24::{hash, open, seal, PROFILES};

fn bench<F: FnMut()>(bytes_per_op: usize, seconds: f64, mut f: F) -> f64 {
    for _ in 0..2 {
        f();
    }
    let start = Instant::now();
    let mut ops = 0u64;
    while start.elapsed().as_secs_f64() < seconds {
        f();
        ops += 1;
    }
    let secs = start.elapsed().as_secs_f64();
    (ops as f64 * bytes_per_op as f64) / secs / (1024.0 * 1024.0)
}

fn bench_permute(cols: usize, rounds: usize, seconds: f64) -> f64 {
    let mut state = vec![0u8; 4 * cols];
    for (i, b) in state.iter_mut().enumerate() {
        *b = (i * 31 + 7) as u8;
    }
    let state_len = state.len();
    bench(state_len, seconds, || {
        xha24::permutation::permute(&mut state, cols, rounds);
        std::hint::black_box(&state);
    })
}

fn bench_permute_keyed(cols: usize, rounds: usize, seconds: f64) -> f64 {
    let mut state = vec![0u8; 4 * cols];
    for (i, b) in state.iter_mut().enumerate() {
        *b = (i * 53 + 11) as u8;
    }
    let state_len = state.len();
    bench(state_len, seconds, || {
        xha24::bitslice::permute_keyed(&mut state, cols, rounds);
        std::hint::black_box(&state);
    })
}

fn best_of(runs: usize, mut f: impl FnMut() -> f64) -> f64 {
    let mut best = f64::MIN;
    for _ in 0..runs.max(1) {
        best = best.max(f());
    }
    best
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let json = args.iter().any(|a| a == "--json");
    let mut runs: usize = 1;
    let mut seconds: f64 = 0.5;
    let mut keyed_kib: usize = 64;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => {}
            "--runs" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                    runs = v;
                    i += 1;
                }
            }
            "--keyed-kib" => {
                if let Some(v) = args.get(i + 1).and_then(|s| s.parse().ok()) {
                    keyed_kib = v;
                    i += 1;
                }
            }
            other => {
                if let Ok(v) = other.parse() {
                    seconds = v;
                }
            }
        }
        i += 1;
    }

    let mut rows = Vec::new();
    for p in PROFILES {
        let key = vec![0x11u8; p.cols];
        let nonce = vec![0x22u8; p.cols];
        let ad = vec![0x33u8; 64];
        let msg = vec![0x44u8; 1 << 20];
        let keyed_msg = vec![0x44u8; keyed_kib * 1024];
        let sealed = seal(p, &key, &nonce, &ad, &keyed_msg);
        let perm = best_of(runs, || bench_permute(p.cols, p.rounds, seconds));
        let perm_ct = best_of(runs, || bench_permute_keyed(p.cols, p.rounds, seconds));
        let h = best_of(runs, || {
            bench(1 << 20, seconds, || {
                std::hint::black_box(hash(p, &msg));
            })
        });
        let s = best_of(runs, || {
            bench(keyed_msg.len(), seconds, || {
                std::hint::black_box(seal(p, &key, &nonce, &ad, &keyed_msg));
            })
        });
        let o = best_of(runs, || {
            bench(keyed_msg.len(), seconds, || {
                std::hint::black_box(open(p, &key, &nonce, &ad, &sealed));
            })
        });
        rows.push((p.name, p.cols, p.rounds, perm, perm_ct, h, s, o));
    }

    if json {
        println!("[");
        for (i, (name, cols, rounds, perm, perm_ct, h, s, o)) in rows.iter().enumerate() {
            let comma = if i + 1 == rows.len() { "" } else { "," };
            println!(
                "  {{\"profile\":\"{name}\",\"cols\":{cols},\"rounds\":{rounds},\"keyed_kib\":{keyed_kib},\"runs\":{runs},\"permutation\":{perm:.3},\"permutation_keyed\":{perm_ct:.3},\"hash\":{h:.3},\"seal\":{s:.3},\"open\":{o:.3}}}{comma}"
            );
        }
        println!("]");
        return;
    }

    println!("XHA-24 throughput (release build), best of {runs} run(s) per cell");
    println!();
    println!(
        "{:<10} {:>6} {:>7} {:>12} {:>17} {:>10} {:>10} {:>10}",
        "profile", "cols", "rounds", "perm MiB/s", "perm keyed MiB/s", "hash", "seal", "open"
    );
    for (name, cols, rounds, perm, perm_ct, h, s, o) in rows {
        println!(
            "{:<10} {:>6} {:>7} {:>12.1} {:>15.1} {:>10.1} {:>10.1} {:>10.1}",
            name, cols, rounds, perm, perm_ct, h, s, o
        );
    }
    println!();
    println!("perm MiB/s counts state bytes processed per second; hash counts message");
    println!("bytes per second on 1 MiB; seal/open count message bytes per second on");
    println!("{keyed_kib} KiB. On x86-64 with AES-NI, every profile width uses the");
    println!("AES-NI permutation; without it keyed modes fall back to the plane-resident");
    println!("path at every supported width, the scalar table-free path remains for");
    println!("unsupported widths, and unkeyed hash uses the table path.");
}
