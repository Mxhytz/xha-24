//! Timing harness for the XHA-24 table-free path.
//!
//! This is a dudect-style fixed-versus-random test, not a proof of
//! constant-time execution. It measures one workload at a time, assigns the
//! input class at random for every sample, and applies Welch's t-test to the
//! trimmed timing distributions.
//!
//! Workloads:
//!   - `control-constant`: the same work for both classes. A well-behaved
//!     harness should report no evidence of a difference.
//!   - `control-leaky`: deliberately does twice the work for class 1. This is
//!     the positive control; if the harness cannot flag it, the run is not
//!     sensitive enough to say anything about the real workloads.
//!   - `permute-table`: the `/256` scalar table S-box path. It indexes memory
//!     with secret state, so it is expected to be the risky path. A null result
//!     here does not make it safe; a cache-eviction or Flush+Reload harness is
//!     needed to test cache attacks directly.
//!   - `permute-keyed`: the `/256` keyed dispatch path (AES-NI on this CPU or
//!     the plane-resident fallback); `permute-keyed-512`, `permute-keyed-1024`
//!     and `permute-keyed-256h` cover the wider profiles and the high-margin
//!     profile at 64, 128 and 32 columns.
//!   - `permute-plane`: the plane-resident permutation called directly, plus
//!     `permute-plane-512`, `permute-plane-1024` and `permute-plane-256h`.
//!     These measure the all-width plane fallback without relying on the host
//!     lacking AES-NI.
//!   - `ct-eq`: the tag comparison, equal versus one-bit-different tags.
//!
//! The sample size is per workload. The default is a smoke run, not a
//! certification. Use a quiet machine, pin the process to one core, and record
//! the CPU and compiler version with the result.
//!
//! Run with `npm run timing`. Self-test with `npm run timing:smoke`.

use std::hint::black_box;
use std::time::Instant;

const TAG_LEN: usize = 32;
const CONTROL_ITERS: u64 = 20_000;
const TRIM_FRACTION: f64 = 0.01;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

struct Config {
    samples: usize,
    warmup: usize,
    batch: usize,
    seed: u64,
    json: bool,
    label: String,
    only: Vec<String>,
    self_test: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            samples: 20_000,
            warmup: 2_000,
            batch: 1,
            seed: 0x9E37_79B9_7F4A_7C15,
            json: false,
            label: String::new(),
            only: Vec::new(),
            self_test: false,
        }
    }
}

fn usage() -> &'static str {
    "XHA-24 timing harness

Usage: xha24-timing [options]

  --samples N       samples per workload (default 20000, minimum 100)
  --warmup N        discarded warm-up samples per workload (default 2000)
  --batch N         workload executions per timed sample (default 1)
  --seed N          class-order seed, decimal or 0x-prefixed (default 0x9e3779b97f4a7c15)
  --label TEXT      machine or run label recorded in the output
  --only LIST       comma-separated workload name substrings, e.g. permute-keyed-512,ct-eq
  --json            machine-readable output
  --quick           --samples 2000 --warmup 200
  --self-test       run the controls and fail if the synthetic leak is missed
  -h, --help        show this help

Workloads: control-constant, control-leaky, permute-table, permute-keyed,
  permute-keyed-512, permute-keyed-1024, permute-keyed-256h, permute-plane,
  permute-plane-512, permute-plane-1024, permute-plane-256h, ct-eq

Workload suffixes: base name = cols 32, 24 rounds; -512 = cols 64, 48 rounds;
-1024 = cols 128, 96 rounds; -256h = cols 32, 48 rounds.

This is a local measurement, not a constant-time guarantee. Pin the process to
one core and close other work before recording a result."
}

impl Config {
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut samples_set = false;
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    println!("{}", usage());
                    std::process::exit(0);
                }
                "--json" => cfg.json = true,
                "--quick" => {
                    cfg.samples = 2_000;
                    cfg.warmup = 200;
                    samples_set = true;
                }
                "--self-test" => cfg.self_test = true,
                "--samples" => {
                    cfg.samples = parse_usize(next_value(&mut args, "--samples")?, "--samples")?;
                    samples_set = true;
                }
                "--warmup" => {
                    cfg.warmup = parse_usize(next_value(&mut args, "--warmup")?, "--warmup")?;
                }
                "--batch" => {
                    cfg.batch = parse_usize(next_value(&mut args, "--batch")?, "--batch")?;
                }
                "--seed" => {
                    cfg.seed = parse_u64(next_value(&mut args, "--seed")?, "--seed")?;
                }
                "--label" => {
                    cfg.label = next_value(&mut args, "--label")?;
                }
                "--only" => {
                    let value = next_value(&mut args, "--only")?;
                    for part in value.split(',') {
                        let part = part.trim();
                        if !part.is_empty() {
                            cfg.only.push(part.to_string());
                        }
                    }
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }

        if cfg.samples < 100 {
            return Err("--samples must be at least 100".to_string());
        }
        if cfg.batch == 0 {
            return Err("--batch must be at least 1".to_string());
        }
        if cfg.self_test {
            cfg.only = vec!["control".to_string()];
            if !samples_set {
                cfg.samples = 5_000;
                cfg.warmup = 500;
            }
        }
        Ok(cfg)
    }

    fn wants(&self, name: &str) -> bool {
        self.only.is_empty() || self.only.iter().any(|needle| name.contains(needle))
    }
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} needs a value"))
}

fn parse_usize(value: String, flag: &str) -> Result<usize, String> {
    value
        .parse::<usize>()
        .map_err(|_| format!("{flag} expects a non-negative integer, got {value:?}"))
}

fn parse_u64(value: String, flag: &str) -> Result<u64, String> {
    if let Some(hex) = value.strip_prefix("0x").or_else(|| value.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("{flag} expects a 64-bit integer, got {value:?}"))
    } else {
        value
            .parse::<u64>()
            .map_err(|_| format!("{flag} expects a 64-bit integer, got {value:?}"))
    }
}

// ---------------------------------------------------------------------------
// Reproducible PRNG (splitmix64)
// ---------------------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, n: usize) -> usize {
        debug_assert!(n > 0);
        (self.next_u64() % n as u64) as usize
    }

    fn next_bool(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
}

// ---------------------------------------------------------------------------
// Statistics
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct SampleSet {
    zero: Vec<f64>,
    one: Vec<f64>,
}

impl SampleSet {
    fn new(capacity: usize) -> Self {
        Self {
            zero: Vec::with_capacity(capacity / 2 + 16),
            one: Vec::with_capacity(capacity / 2 + 16),
        }
    }

    fn push(&mut self, class: bool, ns: f64) {
        if class {
            self.one.push(ns);
        } else {
            self.zero.push(ns);
        }
    }

    fn summary(&self) -> Summary {
        let zero = trimmed(&self.zero, TRIM_FRACTION);
        let one = trimmed(&self.one, TRIM_FRACTION);
        let mean0 = mean(&zero);
        let mean1 = mean(&one);
        let sd0 = variance(&zero, mean0).sqrt();
        let sd1 = variance(&one, mean1).sqrt();
        let t = welch_t(&zero, &one);
        let diff_pct = if mean0 > 0.0 {
            (mean1 - mean0) / mean0 * 100.0
        } else {
            0.0
        };
        let verdict = if !t.is_finite() || t.abs() >= 10.0 {
            "LEAK"
        } else if t.abs() >= 4.5 {
            "suspicious"
        } else {
            "no evidence"
        };
        Summary {
            cols: None,
            rounds: None,
            n0: self.zero.len(),
            n1: self.one.len(),
            mean0,
            mean1,
            sd0,
            sd1,
            t,
            diff_pct,
            verdict,
        }
    }
}

struct Summary {
    cols: Option<usize>,
    rounds: Option<usize>,
    n0: usize,
    n1: usize,
    mean0: f64,
    mean1: f64,
    sd0: f64,
    sd1: f64,
    t: f64,
    diff_pct: f64,
    verdict: &'static str,
}

fn trimmed(xs: &[f64], fraction: f64) -> Vec<f64> {
    let mut v = xs.to_vec();
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let cut = ((v.len() as f64) * fraction).floor() as usize;
    let cut = cut.min(v.len().saturating_sub(2) / 2);
    if cut == 0 {
        v
    } else {
        v[cut..v.len() - cut].to_vec()
    }
}

fn mean(xs: &[f64]) -> f64 {
    if xs.is_empty() {
        return 0.0;
    }
    xs.iter().sum::<f64>() / xs.len() as f64
}

fn variance(xs: &[f64], m: f64) -> f64 {
    if xs.len() < 2 {
        return 0.0;
    }
    xs.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (xs.len() - 1) as f64
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    if a.len() < 2 || b.len() < 2 {
        return 0.0;
    }
    let ma = mean(a);
    let mb = mean(b);
    let va = variance(a, ma);
    let vb = variance(b, mb);
    let denom = (va / a.len() as f64 + vb / b.len() as f64).sqrt();
    if denom == 0.0 {
        if (ma - mb).abs() <= f64::EPSILON {
            0.0
        } else {
            f64::INFINITY
        }
    } else {
        (ma - mb) / denom
    }
}

// ---------------------------------------------------------------------------
// Workloads
// ---------------------------------------------------------------------------

trait Workload {
    fn name(&self) -> &'static str;
    fn profile(&self) -> Option<(usize, usize)> {
        None
    }
    fn prepare(&mut self, class: bool, rng: &mut Rng);
    fn run(&mut self);
}

struct ControlConstant {
    seed: u64,
    work: u64,
}

impl ControlConstant {
    fn new() -> Self {
        Self {
            seed: 0x0123_4567_89AB_CDEF,
            work: 0,
        }
    }
}

impl Workload for ControlConstant {
    fn name(&self) -> &'static str {
        "control-constant"
    }

    fn prepare(&mut self, _class: bool, _rng: &mut Rng) {
        self.work = self.seed;
    }

    fn run(&mut self) {
        let mut x = black_box(self.work);
        for _ in 0..CONTROL_ITERS {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            black_box(x);
        }
        self.work = black_box(x);
    }
}

struct ControlLeaky {
    seed: u64,
    secret: bool,
    work: u64,
}

impl ControlLeaky {
    fn new() -> Self {
        Self {
            seed: 0x0123_4567_89AB_CDEF,
            secret: false,
            work: 0,
        }
    }
}

impl Workload for ControlLeaky {
    fn name(&self) -> &'static str {
        "control-leaky"
    }

    fn prepare(&mut self, class: bool, _rng: &mut Rng) {
        self.secret = class;
        self.work = self.seed;
    }

    fn run(&mut self) {
        let mut x = black_box(self.work);
        let iters = if black_box(self.secret) {
            CONTROL_ITERS * 2
        } else {
            CONTROL_ITERS
        };
        for _ in 0..iters {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            black_box(x);
        }
        self.work = black_box(x);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PermuteKind {
    Table,
    Keyed,
    Plane,
}

struct PermuteWorkload {
    kind: PermuteKind,
    name: &'static str,
    cols: usize,
    rounds: usize,
    fixed: Vec<u8>,
    random: Vec<Vec<u8>>,
    work: Vec<u8>,
}

impl PermuteWorkload {
    fn new(kind: PermuteKind, cols: usize, rounds: usize, name: &'static str) -> Self {
        let mut rng = Rng::new(0xC0FF_EE12_3456_789A);
        let len = 4 * cols;
        let fixed: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let random = (0..64)
            .map(|_| (0..len).map(|_| rng.next_u64() as u8).collect())
            .collect();
        Self {
            kind,
            name,
            cols,
            rounds,
            fixed,
            random,
            work: vec![0u8; len],
        }
    }
}

impl Workload for PermuteWorkload {
    fn name(&self) -> &'static str {
        self.name
    }

    fn profile(&self) -> Option<(usize, usize)> {
        Some((self.cols, self.rounds))
    }

    fn prepare(&mut self, class: bool, rng: &mut Rng) {
        let src = if class {
            &self.random[rng.next_usize(self.random.len())]
        } else {
            &self.fixed
        };
        self.work.copy_from_slice(src);
    }

    fn run(&mut self) {
        match self.kind {
            PermuteKind::Table => {
                xha24::permutation::permute(&mut self.work, self.cols, self.rounds)
            }
            PermuteKind::Keyed => {
                xha24::bitslice::permute_keyed(&mut self.work, self.cols, self.rounds)
            }
            PermuteKind::Plane => {
                xha24::bitslice::permute_planes(&mut self.work, self.cols, self.rounds)
            }
        }
        // Consume the whole state, not just the reference: otherwise the
        // compiler may treat the permutation as dead after the reset in
        // `prepare`. The checksum is a fixed XOR over the state, identical for
        // both classes, and is included in the timed region for every sample.
        let mut acc = 0u8;
        for &byte in &self.work {
            acc ^= byte;
        }
        black_box(acc);
    }
}

struct CtEqWorkload {
    a: Vec<u8>,
    equal: Vec<u8>,
    different: Vec<u8>,
    tag: Vec<u8>,
}

impl CtEqWorkload {
    fn new() -> Self {
        let a: Vec<u8> = (0..TAG_LEN).map(|i| (i * 29 + 7) as u8).collect();
        let equal = a.clone();
        let mut different = a.clone();
        different[0] ^= 0x01;
        Self {
            a,
            equal,
            different,
            tag: vec![0u8; TAG_LEN],
        }
    }
}

impl Workload for CtEqWorkload {
    fn name(&self) -> &'static str {
        "ct-eq"
    }

    fn prepare(&mut self, class: bool, _rng: &mut Rng) {
        let src = if class { &self.different } else { &self.equal };
        self.tag.copy_from_slice(src);
    }

    fn run(&mut self) {
        let mut acc = 0u8;
        for _ in 0..1_000 {
            acc ^= xha24::aead::ct_eq(&self.a, &self.tag) as u8;
        }
        black_box(acc);
    }
}

// ---------------------------------------------------------------------------
// Measurement and output
// ---------------------------------------------------------------------------

fn measure(workload: &mut dyn Workload, cfg: &Config, rng: &mut Rng) -> Summary {
    let total = cfg.warmup.saturating_add(cfg.samples);
    let mut set = SampleSet::new(cfg.samples);
    for i in 0..total {
        let class = rng.next_bool();
        workload.prepare(class, rng);
        let start = Instant::now();
        for _ in 0..cfg.batch {
            workload.run();
        }
        let elapsed = start.elapsed().as_nanos() as f64 / cfg.batch as f64;
        if i >= cfg.warmup {
            set.push(class, elapsed);
        }
    }
    let mut summary = set.summary();
    if let Some((cols, rounds)) = workload.profile() {
        summary.cols = Some(cols);
        summary.rounds = Some(rounds);
    }
    summary
}

fn rustc_version() -> String {
    std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn print_human(cfg: &Config, results: &[(&'static str, Summary)]) {
    println!("XHA-24 timing harness (dudect-style Welch t-test)");
    println!(
        "samples={} warmup={} batch={} seed=0x{:016x} trim={:.0}% os={} arch={}",
        cfg.samples,
        cfg.warmup,
        cfg.batch,
        cfg.seed,
        TRIM_FRACTION * 100.0,
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("rustc={}", rustc_version());
    if !cfg.label.is_empty() {
        println!("label={}", cfg.label);
    }
    println!();
    println!(
        "{:<22} {:>7} {:>7} {:>12} {:>12} {:>9} {:>9}  {}",
        "workload", "n0", "n1", "mean0_ns", "mean1_ns", "diff", "t", "verdict"
    );
    for (name, r) in results {
        println!(
            "{:<22} {:>7} {:>7} {:>12.1} {:>12.1} {:>8.2}% {:>9.2}  {}",
            name, r.n0, r.n1, r.mean0, r.mean1, r.diff_pct, r.t, r.verdict
        );
    }
    println!();
    println!("|t| >= 10: timing depends on the class; 4.5 <= |t| < 10: suspicious;");
    println!("|t| < 4.5: no evidence at this sample size. Means are 1% trimmed.");
    println!("Base names use cols 32 and 24 rounds; -512 is cols 64/48 rounds,");
    println!("-1024 is cols 128/96 rounds, and -256h is cols 32/48 rounds.");
    println!("A null result is not a proof of constant-time execution. The table");
    println!("workload is not a cache-eviction or Flush+Reload test.");
}

fn print_json(cfg: &Config, results: &[(&'static str, Summary)]) {
    let mut profiles: Vec<(usize, usize)> = results
        .iter()
        .filter_map(|(_, r)| match (r.cols, r.rounds) {
            (Some(cols), Some(rounds)) => Some((cols, rounds)),
            _ => None,
        })
        .collect();
    profiles.sort_unstable();
    profiles.dedup();

    println!("{{");
    println!("  \"label\": \"{}\",", json_escape(&cfg.label));
    println!("  \"rustc\": \"{}\",", json_escape(&rustc_version()));
    println!("  \"os\": \"{}\",", std::env::consts::OS);
    println!("  \"arch\": \"{}\",", std::env::consts::ARCH);
    println!("  \"profiles\": [");
    for (i, (cols, rounds)) in profiles.iter().enumerate() {
        println!(
            "    {{\"cols\": {cols}, \"rounds\": {rounds}}}{}",
            if i + 1 < profiles.len() { "," } else { "" }
        );
    }
    println!("  ],");
    println!("  \"samples\": {},", cfg.samples);
    println!("  \"warmup\": {},", cfg.warmup);
    println!("  \"batch\": {},", cfg.batch);
    println!("  \"seed\": \"0x{:016x}\",", cfg.seed);
    println!("  \"trim_fraction\": {TRIM_FRACTION},");
    println!("  \"results\": [");
    for (i, (name, r)) in results.iter().enumerate() {
        let t = if r.t.is_finite() {
            format!("{:.6}", r.t)
        } else {
            "null".to_string()
        };
        let cols = r.cols.map(|v| v.to_string()).unwrap_or_else(|| "null".to_string());
        let rounds = r
            .rounds
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_string());
        println!("    {{");
        println!("      \"name\": \"{}\",", json_escape(name));
        println!("      \"cols\": {cols},");
        println!("      \"rounds\": {rounds},");
        println!("      \"n0\": {},", r.n0);
        println!("      \"n1\": {},", r.n1);
        println!("      \"mean0_ns\": {:.3},", r.mean0);
        println!("      \"mean1_ns\": {:.3},", r.mean1);
        println!("      \"sd0_ns\": {:.3},", r.sd0);
        println!("      \"sd1_ns\": {:.3},", r.sd1);
        println!("      \"diff_pct\": {:.6},", r.diff_pct);
        println!("      \"t\": {t},");
        println!("      \"verdict\": \"{}\"", r.verdict);
        println!("    }}{}", if i + 1 < results.len() { "," } else { "" });
    }
    println!("  ]");
    println!("}}");
}

fn main() {
    let cfg = match Config::parse(std::env::args().skip(1)) {
        Ok(cfg) => cfg,
        Err(message) => {
            eprintln!("error: {message}");
            eprintln!();
            eprintln!("{}", usage());
            std::process::exit(2);
        }
    };

    let mut workloads: Vec<Box<dyn Workload>> = vec![
        Box::new(ControlConstant::new()),
        Box::new(ControlLeaky::new()),
        Box::new(PermuteWorkload::new(PermuteKind::Table, 32, 24, "permute-table")),
        Box::new(PermuteWorkload::new(PermuteKind::Keyed, 32, 24, "permute-keyed")),
        Box::new(PermuteWorkload::new(PermuteKind::Keyed, 64, 48, "permute-keyed-512")),
        Box::new(PermuteWorkload::new(PermuteKind::Keyed, 128, 96, "permute-keyed-1024")),
        Box::new(PermuteWorkload::new(PermuteKind::Keyed, 32, 48, "permute-keyed-256h")),
        Box::new(PermuteWorkload::new(PermuteKind::Plane, 32, 24, "permute-plane")),
        Box::new(PermuteWorkload::new(PermuteKind::Plane, 64, 48, "permute-plane-512")),
        Box::new(PermuteWorkload::new(PermuteKind::Plane, 128, 96, "permute-plane-1024")),
        Box::new(PermuteWorkload::new(PermuteKind::Plane, 32, 48, "permute-plane-256h")),
        Box::new(CtEqWorkload::new()),
    ];
    workloads.retain(|w| cfg.wants(w.name()));
    if workloads.is_empty() {
        eprintln!("error: no workload matches --only {:?}", cfg.only);
        std::process::exit(2);
    }

    let mut rng = Rng::new(cfg.seed);
    let mut results: Vec<(&'static str, Summary)> = Vec::with_capacity(workloads.len());
    for workload in workloads.iter_mut() {
        let summary = measure(workload.as_mut(), &cfg, &mut rng);
        results.push((workload.name(), summary));
    }

    if cfg.json {
        print_json(&cfg, &results);
    } else {
        print_human(&cfg, &results);
    }

    if cfg.self_test {
        let leaky = results.iter().find(|(name, _)| *name == "control-leaky");
        let constant = results.iter().find(|(name, _)| *name == "control-constant");
        let mut failed = false;
        match leaky {
            Some((_, summary)) if summary.t.abs() >= 10.0 => {
                eprintln!(
                    "timing self-test: synthetic leak detected (|t| = {:.1})",
                    summary.t.abs()
                );
            }
            Some((_, summary)) => {
                eprintln!(
                    "timing self-test FAILED: synthetic leak not detected (|t| = {:.2}); run on a quieter machine or with more samples",
                    summary.t.abs()
                );
                failed = true;
            }
            None => {
                eprintln!("timing self-test FAILED: control-leaky did not run");
                failed = true;
            }
        }
        match constant {
            Some((_, summary)) if summary.t.abs() >= 10.0 => {
                eprintln!(
                    "timing self-test FAILED: negative control reported a leak (|t| = {:.1}); the harness or machine is biased",
                    summary.t.abs()
                );
                failed = true;
            }
            Some((_, summary)) => {
                eprintln!(
                    "timing self-test: negative control clean (|t| = {:.2})",
                    summary.t.abs()
                );
            }
            None => {
                eprintln!("timing self-test FAILED: control-constant did not run");
                failed = true;
            }
        }
        if failed {
            std::process::exit(1);
        }
        eprintln!("timing self-test passed");
    }
}
