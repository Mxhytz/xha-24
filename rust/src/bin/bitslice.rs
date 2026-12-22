//! Bitsliced S-box and plane-resident permutation spike.
//!
//! The S-box rows measure whether applying the AES S-box to 128 byte positions
//! at once with eight u128 bitplanes is faster than 128 scalar table-free S-box
//! calls. The permutation rows compare the full plane-resident `/256`
//! permutation, which transposes once at each end, with the byte-oriented table
//! and table-free paths.

use std::hint::black_box;
use std::time::Instant;
use xha24::bitslice::permute_planes;
use xha24::permutation::{permute, permute_ct};
use xha24::sbox::{
    sbox_bitsliced_128, sbox_ct, sbox_planes, transpose_128, untranspose_128, SBOX,
};
use xha24::sbox_bp::sbox_planes_bp;

const BYTES: usize = 128;
const MIB: f64 = 1024.0 * 1024.0;

fn bench<F: FnMut() -> u8>(seconds: f64, mut f: F) -> f64 {
    for _ in 0..3 {
        black_box(f());
    }
    let start = Instant::now();
    let mut ops = 0u64;
    while start.elapsed().as_secs_f64() < seconds {
        black_box(f());
        ops += 1;
    }
    let secs = start.elapsed().as_secs_f64();
    ops as f64 / secs
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |a, &b| a ^ b)
}

fn main() {
    let mut seconds = 0.5f64;
    let mut json = false;
    for arg in std::env::args().skip(1) {
        if arg == "--json" {
            json = true;
        } else if let Ok(v) = arg.parse() {
            seconds = v;
        }
    }

    let mut input = [0u8; BYTES];
    for (i, b) in input.iter_mut().enumerate() {
        *b = (i * 37 + 11) as u8;
    }
    let planes = transpose_128(&input);

    let scalar = bench(seconds, || {
        let mut out = [0u8; BYTES];
        for (dst, &src) in out.iter_mut().zip(input.iter()) {
            *dst = sbox_ct(src);
        }
        checksum(&out)
    });

    let table = bench(seconds, || {
        let mut out = [0u8; BYTES];
        for (dst, &src) in out.iter_mut().zip(input.iter()) {
            *dst = SBOX[src as usize];
        }
        checksum(&out)
    });

    let core = bench(seconds, || {
        let out = sbox_planes(&planes);
        let mut acc = 0u8;
        for p in out {
            acc ^= p as u8;
        }
        acc
    });

    let core_bp = bench(seconds, || {
        let out = sbox_planes_bp(&planes);
        let mut acc = 0u8;
        for p in out {
            acc ^= p as u8;
        }
        acc
    });

    let full = bench(seconds, || {
        let out = sbox_bitsliced_128(&input);
        checksum(&out)
    });

    let transpose = bench(seconds, || {
        let p = transpose_128(&input);
        checksum(&untranspose_128(&p))
    });

    let permute_table = bench(seconds, || {
        let mut state = input;
        permute(&mut state, 32, 24);
        checksum(&state)
    });

    let permute_ct = bench(seconds, || {
        let mut state = input;
        permute_ct(&mut state, 32, 24);
        checksum(&state)
    });

    let permute_bs = bench(seconds, || {
        let mut state = input;
        permute_planes(&mut state, 32, 24);
        checksum(&state)
    });

    #[allow(unused_mut)]
    let mut permute_aesni = None;
    #[cfg(target_arch = "x86_64")]
    if xha24::aesni::available() {
        permute_aesni = Some(bench(seconds, || {
            let mut state = input;
            assert!(xha24::aesni::permute(&mut state, 32, 24));
            checksum(&state)
        }));
    }

    let mib = |ops: f64| ops * BYTES as f64 / MIB;
    let aesni_json = match permute_aesni {
        Some(ops) => format!("{:.3}", mib(ops)),
        None => "null".to_string(),
    };
    if json {
        println!(
            "{{\"bytes\":{BYTES},\"seconds\":{seconds},\"scalar_mib_s\":{:.3},\"table_mib_s\":{:.3},\"bitsliced_core_mib_s\":{:.3},\"bitsliced_core_bp_mib_s\":{:.3},\"bitsliced_full_mib_s\":{:.3},\"transpose_mib_s\":{:.3},\"permute_table_mib_s\":{:.3},\"permute_ct_mib_s\":{:.3},\"permute_planes_mib_s\":{:.3},\"permute_aesni_mib_s\":{aesni_json}}}",
            mib(scalar),
            mib(table),
            mib(core),
            mib(core_bp),
            mib(full),
            mib(transpose),
            mib(permute_table),
            mib(permute_ct),
            mib(permute_bs)
        );
    } else {
        println!("bitsliced spike: {BYTES} byte positions per operation");
        println!("{:<32} {:>12} {:>14}", "workload", "MiB/s", "ns/op");
        let mut rows = vec![
            ("scalar table-free S-box", scalar),
            ("table lookup S-box", table),
            ("bitsliced S-box a^254", core),
            ("bitsliced S-box Boyar-Peralta", core_bp),
            ("bitsliced S-box full", full),
            ("transpose round-trip", transpose),
            ("permute table (24 rounds)", permute_table),
            ("permute table-free (24 rounds)", permute_ct),
            ("permute planes (24 rounds)", permute_bs),
        ];
        if let Some(ops) = permute_aesni {
            rows.push(("permute AES-NI (24 rounds)", ops));
        }
        for (name, ops) in rows {
            let mib = ops * BYTES as f64 / MIB;
            let ns = 1e9 / ops;
            println!("{name:<32} {mib:>12.2} {ns:>14.0}");
        }
        println!();
        println!("The table row is a speed reference only; keyed modes use AES-NI when");
        println!("available and a table-free fallback otherwise.");
        println!("The plane permutation uses one transpose at each end, not one per round.");
        if permute_aesni.is_none() {
            println!("This CPU has no AES-NI/SSE4.1/AVX, so the AES-NI row is omitted.");
        }
    }
}
