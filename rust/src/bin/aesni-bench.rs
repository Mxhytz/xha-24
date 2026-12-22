//! Focused AES-NI `/256` permutation benchmark.
//!
//! Two things this measures that the general benchmark cannot:
//!
//! - the marginal cost of one round (rounds sweep, including `rounds = 0`,
//!   which is load/transpose/store only), and
//! - how much the short-run numbers move under sustained load.
//!
//! Each row is measured `REPEATS` times and the best rate is reported. A 15 W
//! laptop core throttles under sustained AES load, so a single sequential pass
//! lets earlier rows run cooler than later ones; best-of-N is the estimator
//! that is least contaminated by that drift. It is still a laptop
//! measurement, not a claim about a fixed-frequency machine.
//!
//! Usage: `xha24-aesni-bench [seconds] [--json]`

use std::hint::black_box;
use std::time::{Duration, Instant};

const BYTES: usize = 128;
const MIB: f64 = 1024.0 * 1024.0;
const REPEATS: usize = 3;

/// Same shape as the real loop but with the per-round byte blend removed.
///
/// This is a pure AESENC throughput probe: 8 independent `AESENC` per round,
/// 24 rounds, keys read from memory. It establishes this machine's floor for
/// the `/256` round count, so the gap to the real permutation can be attributed
/// either to the blend or to the clock.
#[cfg(target_arch = "x86_64")]
mod floor {
    use std::arch::x86_64::*;

    /// `keys` holds `rounds * 128` bytes in AES layout. The probe passes zeros;
    /// only instruction throughput matters here, not the constant values.
    #[target_feature(enable = "aes,sse4.1,avx")]
    pub unsafe fn run(state: &mut [u8; 128], rounds: usize, keys: *const u8) {
        let mut s = [_mm_setzero_si128(); 8];
        for b in 0..8 {
            s[b] = _mm_loadu_si128(state.as_ptr().add(16 * b) as *const __m128i);
        }
        for i in 0..rounds {
            let key = keys.add(128 * i);
            for b in 0..8 {
                let k = _mm_loadu_si128(key.add(16 * b) as *const __m128i);
                s[b] = _mm_aesenc_si128(s[b], k);
            }
        }
        for b in 0..8 {
            _mm_storeu_si128(state.as_mut_ptr().add(16 * b) as *mut __m128i, s[b]);
        }
    }
}

/// Run `f` for `seconds` and return (operations/second, ns/operation).
fn bench<F: FnMut()>(seconds: f64, mut f: F) -> (f64, f64) {
    for _ in 0..3 {
        f();
    }
    let start = Instant::now();
    let mut ops = 0u64;
    while start.elapsed().as_secs_f64() < seconds {
        f();
        ops += 1;
    }
    let secs = start.elapsed().as_secs_f64();
    let rate = ops as f64 / secs;
    (rate, 1e9 / rate)
}

/// Fit `hash` time against message length.
///
/// A sponge with a fixed rate should be a straight line in the number of
/// absorbed blocks. The slope is the per-permutation cost inside the real hash
/// loop; the intercept is per-message overhead (padding allocation and copy,
/// digest squeeze, output allocation). Separating the two shows whether the
/// remaining time is in the round function or around it.
fn hash_fit(seconds: f64, json: bool) {
    let rate = 64usize; // /256: 2 * cols
    let sizes = [64usize << 10, 256 << 10, 1 << 20, 4 << 20];
    let mut rows: Vec<(usize, usize, f64)> = Vec::new();
    for size in sizes {
        let msg = vec![0x5au8; size];
        let mut best = 0.0f64;
        for _ in 0..REPEATS {
            let (rate_b, _) = bench(seconds, || {
                black_box(xha24::hash(xha24::P256, &msg));
            });
            best = best.max(rate_b * size as f64 / MIB);
            std::thread::sleep(Duration::from_millis(120));
        }
        let blocks = (size + 1) / rate + 1;
        rows.push((size, blocks, best));
    }

    // Least squares on (blocks, ns) over the two largest sizes, which are the
    // least affected by the fixed intercept estimate.
    let pts: Vec<(f64, f64)> = rows
        .iter()
        .map(|&(size, blocks, mib)| (blocks as f64, size as f64 / (mib * MIB) * 1e9))
        .collect();
    let n = pts.len() as f64;
    let sx: f64 = pts.iter().map(|p| p.0).sum();
    let sy: f64 = pts.iter().map(|p| p.1).sum();
    let sxx: f64 = pts.iter().map(|p| p.0 * p.0).sum();
    let sxy: f64 = pts.iter().map(|p| p.0 * p.1).sum();
    let denom = n * sxx - sx * sx;
    let slope = if denom == 0.0 { f64::NAN } else { (n * sxy - sx * sy) / denom };
    let intercept = (sy - slope * sx) / n;

    if json {
        let body = rows
            .iter()
            .map(|&(size, blocks, mib)| {
                format!("{{\"bytes\":{size},\"blocks\":{blocks},\"mib_s\":{mib:.3}}}")
            })
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{{\"profile\":\"256\",\"rate\":{rate},\"seconds\":{seconds},\"rows\":[{body}],\"ns_per_block\":{slope:.2},\"ns_intercept\":{intercept:.0}}}"
        );
        return;
    }

    println!("hash (/256, rate {rate} B) fitted against message length, best of {REPEATS}");
    println!();
    println!("{:<12} {:>10} {:>12} {:>14}", "message", "blocks", "MiB/s", "ns/block");
    for &(size, blocks, mib) in &rows {
        let ns = size as f64 / (mib * MIB) * 1e9;
        println!("{:<12} {blocks:>10} {mib:>12.2} {:>14.2}", kib(size), ns / blocks as f64);
    }
    println!();
    println!("fitted per-block cost: {slope:.2} ns  ({:.1} MiB/s at the rate)", rate as f64 / slope * 1e3);
    println!("fitted per-message overhead: {intercept:.0} ns");
    println!();
    println!("Per-block cost is the permutation plus absorb; the intercept is padding,");
    println!("allocation and squeeze around the loop.");
}

fn kib(bytes: usize) -> String {
    if bytes >= 1 << 20 {
        format!("{} MiB", bytes >> 20)
    } else {
        format!("{} KiB", bytes >> 10)
    }
}

fn main() {
    let mut seconds = 1.0f64;
    let mut json = false;
    let mut only: Option<Vec<usize>> = None;
    let mut hash_mode = false;
    for arg in std::env::args().skip(1) {
        if arg == "--json" {
            json = true;
        } else if arg == "--hash" {
            hash_mode = true;
        } else if let Some(list) = arg.strip_prefix("--rounds=") {
            only = Some(list.split(',').filter_map(|v| v.trim().parse().ok()).collect());
        } else if let Ok(v) = arg.parse() {
            seconds = v;
        }
    }

    if hash_mode {
        hash_fit(seconds, json);
        return;
    }

    let mut input = [0u8; BYTES];
    for (i, b) in input.iter_mut().enumerate() {
        *b = (i * 37 + 11) as u8;
    }

    let available = xha24::aesni::available();
    let mut rounds_list = vec![0usize, 1, 2, 3, 4, 8, 12, 16, 24, 48];
    if let Some(ref o) = only {
        rounds_list = o.clone();
    }
    let mut rows: Vec<(usize, f64, f64)> = Vec::new();

    if available {
        for rounds in rounds_list {
            let mut best = 0.0f64;
            let mut best_ns = f64::INFINITY;
            for _ in 0..REPEATS {
                let (rate, ns) = bench(seconds, || {
                    let mut state = input;
                    assert!(xha24::aesni::permute(&mut state, 32, rounds));
                    // Force the stores: the permutation is in-place, so without
                    // an escape the compiler could drop the whole thing.
                    black_box(&state);
                });
                if rate > best {
                    best = rate;
                    best_ns = ns;
                }
                // Let the core recover between repeats.
                std::thread::sleep(Duration::from_millis(120));
            }
            rows.push((rounds, best * BYTES as f64 / MIB, best_ns));
        }
    }

    // Same loop shape, blend removed: the AESENC-only floor.
    #[cfg(target_arch = "x86_64")]
    let floor_rows: Vec<(usize, f64, f64)> = if available {
        let keys = vec![0u8; 128 * 48];
        let mut out = Vec::new();
        let floor_list: Vec<usize> = match only {
            Some(ref o) => o.clone(),
            None => vec![0, 24, 48],
        };
        for rounds in floor_list {
            let mut best = 0.0f64;
            let mut best_ns = f64::INFINITY;
            for _ in 0..REPEATS {
                let (rate, ns) = bench(seconds, || {
                    let mut state = input;
                    // SAFETY: AES/SSE4.1/AVX checked above; `keys` covers 48 rounds.
                    unsafe { floor::run(&mut state, rounds, keys.as_ptr()) };
                    black_box(&state);
                });
                if rate > best {
                    best = rate;
                    best_ns = ns;
                }
                std::thread::sleep(Duration::from_millis(120));
            }
            out.push((rounds, best * BYTES as f64 / MIB, best_ns));
        }
        out
    } else {
        Vec::new()
    };
    #[cfg(not(target_arch = "x86_64"))]
    let floor_rows: Vec<(usize, f64, f64)> = Vec::new();

    if json {
        let body = rows
            .iter()
            .map(|(r, mib, ns)| format!("{{\"rounds\":{r},\"mib_s\":{mib:.3},\"ns_op\":{ns:.2}}}"))
            .collect::<Vec<_>>()
            .join(",");
        let floor_body = floor_rows
            .iter()
            .map(|(r, mib, ns)| format!("{{\"rounds\":{r},\"mib_s\":{mib:.3},\"ns_op\":{ns:.2}}}"))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{{\"bytes\":{BYTES},\"seconds\":{seconds},\"repeats\":{REPEATS},\"aesni\":{available},\"rows\":[{body}],\"aesenc_floor\":[{floor_body}]}}"
        );
        return;
    }

    println!("AES-NI /256 permutation: {BYTES} bytes per operation, best of {REPEATS}");
    if !available {
        println!("AES-NI/SSE4.1/AVX not available on this CPU; nothing to measure.");
        return;
    }
    println!();
    println!(
        "{:<8} {:>12} {:>12} {:>14}",
        "rounds", "MiB/s", "ns/op", "ns/round"
    );
    let mut base_ns = None;
    for (rounds, mib, ns) in &rows {
        if *rounds == 0 {
            base_ns = Some(*ns);
        }
        let ns_per_round = match base_ns {
            Some(b) if *rounds > 0 => (ns - b) / *rounds as f64,
            _ => f64::NAN,
        };
        println!("{rounds:<8} {mib:>12.2} {ns:>12.2} {ns_per_round:>14.3}");
    }
    println!();
    println!("rounds=0 is the load/transpose/store baseline; ns/round is the marginal");
    println!("cost of one round above it. A permutation of 24 rounds is the last");
    println!("meaningful row for `/256`; 48 rounds is included as a scaling check.");
    if !floor_rows.is_empty() {
        println!();
        println!("AESENC-only floor (same loop shape, blend removed, zero keys):");
        println!("{:<8} {:>12} {:>12}", "rounds", "MiB/s", "ns/op");
        for (rounds, mib, ns) in &floor_rows {
            println!("{rounds:<8} {mib:>12.2} {ns:>12.2}");
        }
        println!("The gap between a floor row and the same-rounds permutation row is");
        println!("the cost of the cross-block byte blend.");
    }
}
