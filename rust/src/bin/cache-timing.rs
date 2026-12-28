//! Flush+Reload cache-timing test for the S-box table.
//!
//! This is a targeted cache test, not a dudect-style whole-operation timing
//! harness and not a proof of constant-time execution. For each sample it
//! flushes one cache line, runs the workload, and times a volatile reload of
//! that line with `RDTSC`. A cache hit after the workload indicates that the
//! workload touched the line; a miss indicates that it did not.
//!
//! The target is selected with `--line N` (`0..3`, default `2`, which is the
//! 64-byte S-box line starting at `SBOX + 128`). The baseline line is line 0
//! unless line 0 is the target, in which case it is line 2.
//!
//! Workloads:
//!   - `control-constant`: both classes read the control table's baseline
//!     line, then reload the target line. The target line should stay
//!     uncached for both classes.
//!   - `control-leaky`: the positive control reads the baseline line for class
//!     0 and the target line for class 1, then reloads the target line. It
//!     fails if the harness cannot tell a cached line from an uncached one.
//!   - `table-round`, `table-round-512`, `table-round-1024`: one
//!     `apply_round` at 32, 64 or 128 columns, using the table S-box. Class 0
//!     supplies a state that leaves every S-box index on the baseline line.
//!     Class 1 XORs in random bytes, so its 128, 256 or 512 lookups cover the
//!     whole S-box. The target line is never touched by class 0 and is almost
//!     certainly touched by class 1.
//!   - `ct-round`, `ct-round-512`, `ct-round-1024`: the same one-round inputs
//!     through the scalar table-free `apply_round_ct` at each width. Neither
//!     class touches the S-box table.
//!   - `ct-permute`, `ct-permute-512`, `ct-permute-1024`: the full scalar
//!     table-free `permute_ct` at 32, 64 or 128 columns (24, 48 or 96 rounds).
//!     Neither class touches the S-box table.
//!   - `plane-permute`, `plane-permute-512`, `plane-permute-1024`: the full
//!     plane-resident bitsliced permutation at 32, 64 or 128 columns. Neither
//!     class touches the S-box table.
//!
//! On an x86-64 host with CLFLUSH and a serialising timestamp read, the
//! expected signatures are:
//!   - `control-leaky` and the `table-round*` workloads: a large class
//!     difference in reload cycles, because class 1 touches the target line
//!     and class 0 does not;
//!   - `control-constant`, the `ct-round*`, `ct-permute*` and
//!     `plane-permute*` workloads: reload cycles with no class difference at
//!     this sample size, because neither class touches the target line.
//!
//! Those expectations come from the source and are confirmed or rejected on
//! one machine. The test does not show how much key material a real
//! cache-timing attack could recover, does not test Prime+Probe, does not test
//! other CPUs or engines, and does not make the table path safe. The table
//! path is expected to leak; this harness is meant to observe that leak
//! directly rather than infer it from whole-permutation timing.
//!
//! Run with `npm run timing:cache`. Self-test with
//! `npm run timing:cache:smoke`.

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    eprintln!("xha24-cache-timing requires x86-64 with CLFLUSH and RDTSC");
    std::process::exit(2);
}

#[cfg(target_arch = "x86_64")]
fn main() {
    imp::run();
}

#[cfg(target_arch = "x86_64")]
mod imp {
    use std::arch::x86_64::{_mm_clflush, _mm_lfence, _mm_mfence, _rdtsc};
    use std::hint::black_box;
    use std::ptr::read_volatile;
    use std::process;

    use xha24::permutation::{
        apply_round, apply_round_ct, permute_ct, round_constants,
    };
    use xha24::sbox::SBOX;

    const TRIM_FRACTION: f64 = 0.01;
    const SBOX_LINE_BYTES: usize = 64;
    const SBOX_LINES: usize = 4;
    const DEFAULT_TARGET_LINE: usize = 2;

    const CONTROL_ITERS: usize = 1;

    struct Config {
        samples: usize,
        warmup: usize,
        seed: u64,
        json: bool,
        label: String,
        only: Vec<String>,
        line: usize,
        self_test: bool,
    }

    impl Default for Config {
        fn default() -> Self {
            Self {
                samples: 20_000,
                warmup: 2_000,
                seed: 0x9E37_79B9_7F4A_7C15,
                json: false,
                label: String::new(),
                only: Vec::new(),
                line: DEFAULT_TARGET_LINE,
                self_test: false,
            }
        }
    }

    #[derive(Clone, Copy)]
    struct Target {
        offset: usize,
        baseline: usize,
    }

    impl Target {
        fn from_config(cfg: &Config) -> Self {
            let offset = cfg.line * SBOX_LINE_BYTES;
            let baseline = if cfg.line == 0 { 2 * SBOX_LINE_BYTES } else { 0 };
            Self { offset, baseline }
        }
    }

    fn usage() -> &'static str {
        "XHA-24 Flush+Reload cache timing harness

Usage: xha24-cache-timing [options]

  --samples N       samples per workload (default 20000, minimum 100)
  --warmup N        discarded warm-up samples per workload (default 2000)
  --seed N          class-order seed, decimal or 0x-prefixed u64
                    (default 0x9e3779b97f4a7c15)
  --line N          S-box cache line to target, 0..3 (default 2 = SBOX+128)
  --label TEXT      machine or run label recorded in the output
  --only LIST       comma-separated workload name substrings
  --json            machine-readable output
  --quick           --samples 2000 --warmup 500
  --self-test       run the controls and fail if the synthetic leak is missed
  -h, --help        show this help

Workloads: control-constant, control-leaky, table-round, ct-round,
  ct-permute, plane-permute, plus -512 (64 columns) and -1024 (128 columns)
  variants of table-round, ct-round, ct-permute and plane-permute.

The metric is one volatile reload of the target 64-byte cache line after the
workload, in CPU timestamp cycles. The baseline is line 0 unless line 0 is the
target, then it is line 2. Trimming and the Welch t-test match the timing
harnesses. This is a local cache measurement, not a constant-time proof."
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
                        process::exit(0);
                    }
                    "--json" => cfg.json = true,
                    "--quick" => {
                        cfg.samples = 2_000;
                        cfg.warmup = 500;
                        samples_set = true;
                    }
                    "--self-test" => cfg.self_test = true,
                    "--samples" => {
                        cfg.samples = parse_usize(
                            next_value(&mut args, "--samples")?,
                            "--samples",
                        )?;
                        samples_set = true;
                    }
                    "--warmup" => {
                        cfg.warmup = parse_usize(
                            next_value(&mut args, "--warmup")?,
                            "--warmup",
                        )?;
                    }
                    "--seed" => {
                        cfg.seed = parse_u64(next_value(&mut args, "--seed")?, "--seed")?;
                    }
                    "--line" => {
                        let line = parse_usize(
                            next_value(&mut args, "--line")?,
                            "--line",
                        )?;
                        if line >= SBOX_LINES {
                            return Err(format!(
                                "--line must be between 0 and {}, got {line}",
                                SBOX_LINES - 1
                            ));
                        }
                        cfg.line = line;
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
            if cfg.self_test {
                cfg.only = vec!["control".to_string()];
                if !samples_set {
                    cfg.samples = 5_000;
                    cfg.warmup = 1_000;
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
            u64::from_str_radix(hex, 16)
                .map_err(|_| format!("{flag} expects a 64-bit integer, got {value:?}"))
        } else {
            value
                .parse::<u64>()
                .map_err(|_| format!("{flag} expects a 64-bit integer, got {value:?}"))
        }
    }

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

        fn next_bool(&mut self) -> bool {
            self.next_u64() & 1 == 1
        }

        fn fill(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                let word = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        }
    }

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

        fn push(&mut self, class: bool, cycles: f64) {
            if class {
                self.one.push(cycles);
            } else {
                self.zero.push(cycles);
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
        v.sort_by(|a, b| a.total_cmp(b));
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
            } else if ma > mb {
                f64::INFINITY
            } else {
                f64::NEG_INFINITY
            }
        } else {
            (ma - mb) / denom
        }
    }

    #[repr(align(64))]
    struct ControlTable([u8; 256]);

    static CONTROL_TABLE: ControlTable = ControlTable([0; 256]);

    #[inline(always)]
    unsafe fn flush_line(ptr: *const u8) {
        _mm_clflush(ptr);
        _mm_mfence();
    }

    #[inline(always)]
    unsafe fn reload_cycles(ptr: *const u8) -> f64 {
        _mm_lfence();
        let start = _rdtsc();
        _mm_lfence();
        let _ = read_volatile(ptr);
        _mm_lfence();
        let end = _rdtsc();
        _mm_lfence();
        end.wrapping_sub(start) as f64
    }

    trait CacheWorkload {
        fn name(&self) -> &'static str;
        fn target(&self) -> *const u8;
        fn prepare(&mut self, class: bool, rng: &mut Rng);
        fn access(&mut self);
    }

    struct ControlConstant {
        baseline: usize,
        target_offset: usize,
        offset: usize,
    }

    impl ControlConstant {
        fn new(target: Target) -> Self {
            Self {
                baseline: target.baseline,
                target_offset: target.offset,
                offset: target.baseline,
            }
        }
    }

    impl CacheWorkload for ControlConstant {
        fn name(&self) -> &'static str {
            "control-constant"
        }

        fn target(&self) -> *const u8 {
            unsafe { CONTROL_TABLE.0.as_ptr().add(self.target_offset) }
        }

        fn prepare(&mut self, _class: bool, _rng: &mut Rng) {
            self.offset = self.baseline;
        }

        fn access(&mut self) {
            for _ in 0..CONTROL_ITERS {
                unsafe {
                    black_box(read_volatile(CONTROL_TABLE.0.as_ptr().add(self.offset)));
                }
            }
        }
    }

    struct ControlLeaky {
        baseline: usize,
        target_offset: usize,
        offset: usize,
    }

    impl ControlLeaky {
        fn new(target: Target) -> Self {
            Self {
                baseline: target.baseline,
                target_offset: target.offset,
                offset: target.baseline,
            }
        }
    }

    impl CacheWorkload for ControlLeaky {
        fn name(&self) -> &'static str {
            "control-leaky"
        }

        fn target(&self) -> *const u8 {
            unsafe { CONTROL_TABLE.0.as_ptr().add(self.target_offset) }
        }

        fn prepare(&mut self, class: bool, _rng: &mut Rng) {
            self.offset = if class {
                self.target_offset
            } else {
                self.baseline
            };
        }

        fn access(&mut self) {
            for _ in 0..CONTROL_ITERS {
                unsafe {
                    black_box(read_volatile(CONTROL_TABLE.0.as_ptr().add(self.offset)));
                }
            }
        }
    }

    fn fixed_state(cols: usize) -> Vec<u8> {
        (0..4 * cols).map(|i| (i * 37 + 11) as u8).collect()
    }

    fn random_state(cols: usize) -> Vec<u8> {
        let mut rng = Rng::new(0xC0FF_EE12_3456_789A);
        let mut random = vec![0u8; 4 * cols];
        rng.fill(&mut random);
        random
    }

    struct TableRound {
        name: &'static str,
        cols: usize,
        rc: &'static [u8],
        target_offset: usize,
        state: Vec<u8>,
        fixed: Vec<u8>,
        random: Vec<u8>,
    }

    impl TableRound {
        fn new(name: &'static str, cols: usize, rounds: usize, target: Target) -> Self {
            let rcs = round_constants(rounds, cols);
            let rc = &rcs[0];
            let baseline_byte = target.baseline as u8;
            let fixed: Vec<u8> = rc.iter().map(|b| *b ^ baseline_byte).collect();
            let random = random_state(cols);
            Self {
                name,
                cols,
                rc,
                target_offset: target.offset,
                state: vec![0u8; 4 * cols],
                fixed,
                random,
            }
        }
    }

    impl CacheWorkload for TableRound {
        fn name(&self) -> &'static str {
            self.name
        }

        fn target(&self) -> *const u8 {
            unsafe { SBOX.as_ptr().add(self.target_offset) }
        }

        fn prepare(&mut self, class: bool, _rng: &mut Rng) {
            if class {
                for i in 0..self.fixed.len() {
                    self.state[i] = self.fixed[i] ^ self.random[i];
                }
            } else {
                self.state.copy_from_slice(&self.fixed);
            }
        }

        fn access(&mut self) {
            apply_round(&mut self.state, self.cols, self.rc);
            let mut acc = 0u8;
            for &byte in &self.state {
                acc ^= byte;
            }
            black_box(acc);
        }
    }

    struct CtRound {
        name: &'static str,
        cols: usize,
        rc: &'static [u8],
        target_offset: usize,
        state: Vec<u8>,
        fixed: Vec<u8>,
        random: Vec<u8>,
    }

    impl CtRound {
        fn new(name: &'static str, cols: usize, rounds: usize, target: Target) -> Self {
            let rcs = round_constants(rounds, cols);
            let rc = &rcs[0];
            let baseline_byte = target.baseline as u8;
            let fixed: Vec<u8> = rc.iter().map(|b| *b ^ baseline_byte).collect();
            let random = random_state(cols);
            Self {
                name,
                cols,
                rc,
                target_offset: target.offset,
                state: vec![0u8; 4 * cols],
                fixed,
                random,
            }
        }
    }

    impl CacheWorkload for CtRound {
        fn name(&self) -> &'static str {
            self.name
        }

        fn target(&self) -> *const u8 {
            unsafe { SBOX.as_ptr().add(self.target_offset) }
        }

        fn prepare(&mut self, class: bool, _rng: &mut Rng) {
            if class {
                for i in 0..self.fixed.len() {
                    self.state[i] = self.fixed[i] ^ self.random[i];
                }
            } else {
                self.state.copy_from_slice(&self.fixed);
            }
        }

        fn access(&mut self) {
            apply_round_ct(&mut self.state, self.cols, self.rc);
            let mut acc = 0u8;
            for &byte in &self.state {
                acc ^= byte;
            }
            black_box(acc);
        }
    }

    struct CtPermute {
        name: &'static str,
        cols: usize,
        rounds: usize,
        target_offset: usize,
        state: Vec<u8>,
        fixed: Vec<u8>,
        random: Vec<u8>,
    }

    impl CtPermute {
        fn new(name: &'static str, cols: usize, rounds: usize, target: Target) -> Self {
            Self {
                name,
                cols,
                rounds,
                target_offset: target.offset,
                state: vec![0u8; 4 * cols],
                fixed: fixed_state(cols),
                random: random_state(cols),
            }
        }
    }

    impl CacheWorkload for CtPermute {
        fn name(&self) -> &'static str {
            self.name
        }

        fn target(&self) -> *const u8 {
            unsafe { SBOX.as_ptr().add(self.target_offset) }
        }

        fn prepare(&mut self, class: bool, _rng: &mut Rng) {
            if class {
                self.state.copy_from_slice(&self.random);
            } else {
                self.state.copy_from_slice(&self.fixed);
            }
        }

        fn access(&mut self) {
            permute_ct(&mut self.state, self.cols, self.rounds);
            let mut acc = 0u8;
            for &byte in &self.state {
                acc ^= byte;
            }
            black_box(acc);
        }
    }

    struct PlanePermute {
        name: &'static str,
        cols: usize,
        rounds: usize,
        target_offset: usize,
        state: Vec<u8>,
        fixed: Vec<u8>,
        random: Vec<u8>,
    }

    impl PlanePermute {
        fn new(name: &'static str, cols: usize, rounds: usize, target: Target) -> Self {
            Self {
                name,
                cols,
                rounds,
                target_offset: target.offset,
                state: vec![0u8; 4 * cols],
                fixed: fixed_state(cols),
                random: random_state(cols),
            }
        }
    }

    impl CacheWorkload for PlanePermute {
        fn name(&self) -> &'static str {
            self.name
        }

        fn target(&self) -> *const u8 {
            unsafe { SBOX.as_ptr().add(self.target_offset) }
        }

        fn prepare(&mut self, class: bool, _rng: &mut Rng) {
            if class {
                self.state.copy_from_slice(&self.random);
            } else {
                self.state.copy_from_slice(&self.fixed);
            }
        }

        fn access(&mut self) {
            xha24::bitslice::permute_planes(&mut self.state, self.cols, self.rounds);
            let mut acc = 0u8;
            for &byte in &self.state {
                acc ^= byte;
            }
            black_box(acc);
        }
    }

    fn measure(workload: &mut dyn CacheWorkload, cfg: &Config, rng: &mut Rng) -> Summary {
        let total = cfg.warmup.saturating_add(cfg.samples);
        let mut set = SampleSet::new(cfg.samples);
        let target = workload.target();
        for i in 0..total {
            let class = rng.next_bool();
            workload.prepare(class, rng);
            unsafe {
                flush_line(target);
            }
            workload.access();
            let cycles = unsafe { reload_cycles(target) };
            if i >= cfg.warmup {
                set.push(class, cycles);
            }
        }
        set.summary()
    }

    fn rustc_version() -> String {
        process::Command::new("rustc")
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
        let target = Target::from_config(cfg);
        println!("XHA-24 Flush+Reload cache timing harness");
        println!(
            "samples={} warmup={} seed=0x{:016x} trim={:.0}% os={} arch={}",
            cfg.samples,
            cfg.warmup,
            cfg.seed,
            TRIM_FRACTION * 100.0,
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        println!(
            "target_line={} target_offset={} baseline_offset={} target_line_bytes={}",
            cfg.line, target.offset, target.baseline, SBOX_LINE_BYTES
        );
        println!("rustc={}", rustc_version());
        if !cfg.label.is_empty() {
            println!("label={}", cfg.label);
        }
        println!();
        println!(
            "{:<20} {:>7} {:>7} {:>14} {:>14} {:>9} {:>9}  {}",
            "workload", "n0", "n1", "mean0_cyc", "mean1_cyc", "diff", "t", "verdict"
        );
        for (name, r) in results {
            println!(
                "{:<20} {:>7} {:>7} {:>14.1} {:>14.1} {:>8.2}% {:>9.2}  {}",
                name, r.n0, r.n1, r.mean0, r.mean1, r.diff_pct, r.t, r.verdict
            );
        }
        println!();
        println!("Metric: cycles for one volatile reload of the 64-byte target line");
        println!("after the workload. |t| >= 10: class-dependent cache state;");
        println!("4.5 <= |t| < 10: suspicious; |t| < 4.5: no evidence at this sample");
        println!("size. Means are 1% trimmed. control-leaky must show a difference.");
        println!("table-round* is expected to show one; control-constant, ct-round*,");
        println!("ct-permute* and plane-permute* are expected not to. A null result is");
        println!("not a constant-time proof.");
    }

    fn print_json(cfg: &Config, results: &[(&'static str, Summary)]) {
        let target = Target::from_config(cfg);
        println!("{{");
        println!("  \"label\": \"{}\",", json_escape(&cfg.label));
        println!("  \"rustc\": \"{}\",", json_escape(&rustc_version()));
        println!("  \"os\": \"{}\",", std::env::consts::OS);
        println!("  \"arch\": \"{}\",", std::env::consts::ARCH);
        println!("  \"metric\": \"reload_cycles\",");
        println!("  \"target_line\": {},", cfg.line);
        println!("  \"target_offset\": {},", target.offset);
        println!("  \"baseline_offset\": {},", target.baseline);
        println!("  \"target_line_bytes\": {},", SBOX_LINE_BYTES);
        println!("  \"samples\": {},", cfg.samples);
        println!("  \"warmup\": {},", cfg.warmup);
        println!("  \"seed\": \"0x{:016x}\",", cfg.seed);
        println!("  \"trim_fraction\": {TRIM_FRACTION},");
        println!("  \"results\": [");
        for (i, (name, r)) in results.iter().enumerate() {
            let t = if r.t.is_finite() {
                format!("{:.6}", r.t)
            } else {
                "null".to_string()
            };
            println!("    {{");
            println!("      \"name\": \"{}\",", json_escape(name));
            println!("      \"n0\": {},", r.n0);
            println!("      \"n1\": {},", r.n1);
            println!("      \"mean0_cycles\": {:.3},", r.mean0);
            println!("      \"mean1_cycles\": {:.3},", r.mean1);
            println!("      \"sd0_cycles\": {:.3},", r.sd0);
            println!("      \"sd1_cycles\": {:.3},", r.sd1);
            println!("      \"diff_pct\": {:.6},", r.diff_pct);
            println!("      \"t\": {t},");
            println!("      \"verdict\": \"{}\"", r.verdict);
            println!("    }}{}", if i + 1 < results.len() { "," } else { "" });
        }
        println!("  ]");
        println!("}}");
    }

    fn build_workloads(target: Target) -> Vec<Box<dyn CacheWorkload>> {
        vec![
            Box::new(ControlConstant::new(target)),
            Box::new(ControlLeaky::new(target)),
            Box::new(TableRound::new("table-round", 32, 24, target)),
            Box::new(CtRound::new("ct-round", 32, 24, target)),
            Box::new(CtPermute::new("ct-permute", 32, 24, target)),
            Box::new(PlanePermute::new("plane-permute", 32, 24, target)),
            Box::new(TableRound::new("table-round-512", 64, 48, target)),
            Box::new(CtRound::new("ct-round-512", 64, 48, target)),
            Box::new(CtPermute::new("ct-permute-512", 64, 48, target)),
            Box::new(PlanePermute::new("plane-permute-512", 64, 48, target)),
            Box::new(TableRound::new("table-round-1024", 128, 96, target)),
            Box::new(CtRound::new("ct-round-1024", 128, 96, target)),
            Box::new(CtPermute::new("ct-permute-1024", 128, 96, target)),
            Box::new(PlanePermute::new("plane-permute-1024", 128, 96, target)),
        ]
    }

    pub fn run() {
        let cfg = match Config::parse(std::env::args().skip(1)) {
            Ok(cfg) => cfg,
            Err(message) => {
                eprintln!("error: {message}");
                eprintln!();
                eprintln!("{}", usage());
                process::exit(2);
            }
        };

        let target = Target::from_config(&cfg);
        let mut workloads = build_workloads(target);
        workloads.retain(|w| cfg.wants(w.name()));
        if workloads.is_empty() {
            eprintln!("error: no workload matches --only {:?}", cfg.only);
            process::exit(2);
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
            let mut failed = false;
            let leaky = results.iter().find(|(name, _)| *name == "control-leaky");
            let constant = results.iter().find(|(name, _)| *name == "control-constant");
            match leaky {
                Some((_, summary)) if summary.t.abs() >= 10.0 => {
                    eprintln!(
                        "cache timing self-test: synthetic cache leak detected (|t| = {:.1})",
                        summary.t.abs()
                    );
                }
                Some((_, summary)) => {
                    eprintln!(
                        "cache timing self-test FAILED: synthetic cache leak not detected (|t| = {:.2}); run on a quieter machine or with more samples",
                        summary.t.abs()
                    );
                    failed = true;
                }
                None => {
                    eprintln!("cache timing self-test FAILED: control-leaky did not run");
                    failed = true;
                }
            }
            match constant {
                Some((_, summary)) if summary.t.abs() >= 10.0 => {
                    eprintln!(
                        "cache timing self-test FAILED: negative control reported a difference (|t| = {:.1}); the harness or machine is biased",
                        summary.t.abs()
                    );
                    failed = true;
                }
                Some((_, summary)) => {
                    eprintln!(
                        "cache timing self-test: negative control clean (|t| = {:.2})",
                        summary.t.abs()
                    );
                }
                None => {
                    eprintln!("cache timing self-test FAILED: control-constant did not run");
                    failed = true;
                }
            }
            if failed {
                process::exit(1);
            }
            eprintln!("cache timing self-test passed");
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn default_config_targets_line_two() {
            let cfg = Config::parse(std::iter::empty()).expect("default config");
            assert_eq!(cfg.line, DEFAULT_TARGET_LINE);
            let target = Target::from_config(&cfg);
            assert_eq!(target.offset, 128);
            assert_eq!(target.baseline, 0);
        }

        #[test]
        fn line_offsets_and_baseline() {
            for (line, offset, baseline) in [
                (0usize, 0usize, 128usize),
                (1, 64, 0),
                (2, 128, 0),
                (3, 192, 0),
            ] {
                let cfg = Config::parse(
                    ["--line".to_string(), line.to_string()].into_iter(),
                )
                .expect("valid line");
                assert_eq!(cfg.line, line);
                let target = Target::from_config(&cfg);
                assert_eq!(target.offset, offset);
                assert_eq!(target.baseline, baseline);
            }
        }

        #[test]
        fn invalid_line_is_rejected() {
            let err = match Config::parse(
                ["--line".to_string(), "4".to_string()].into_iter(),
            ) {
                Ok(_) => panic!("line 4 should be rejected"),
                Err(err) => err,
            };
            assert!(err.contains("--line"), "unexpected error: {err}");
            assert!(Config::parse(
                ["--line".to_string(), "nope".to_string()].into_iter(),
            )
            .is_err());
        }

        #[test]
        fn class_zero_state_lands_on_baseline_line() {
            for line in 0..SBOX_LINES {
                let cfg = Config::parse(
                    ["--line".to_string(), line.to_string()].into_iter(),
                )
                .expect("valid line");
                let target = Target::from_config(&cfg);
                for cols in [32, 64, 128] {
                    let rounds = match cols {
                        32 => 24,
                        64 => 48,
                        _ => 96,
                    };
                    let workload = TableRound::new("table-round", cols, rounds, target);
                    assert_eq!(workload.fixed.len(), 4 * cols);
                    for (fixed, rc) in workload.fixed.iter().zip(workload.rc.iter()) {
                        assert_eq!(
                            *fixed ^ *rc,
                            target.baseline as u8,
                            "line {line}, cols {cols}"
                        );
                    }
                }
            }
        }

        #[test]
        fn workload_set_covers_widths_and_target_line() {
            let target = Target {
                offset: 128,
                baseline: 0,
            };
            let workloads = build_workloads(target);
            let names: Vec<&str> = workloads.iter().map(|w| w.name()).collect();
            assert_eq!(
                names,
                [
                    "control-constant",
                    "control-leaky",
                    "table-round",
                    "ct-round",
                    "ct-permute",
                    "plane-permute",
                    "table-round-512",
                    "ct-round-512",
                    "ct-permute-512",
                    "plane-permute-512",
                    "table-round-1024",
                    "ct-round-1024",
                    "ct-permute-1024",
                    "plane-permute-1024",
                ]
            );
            let sbox_base = SBOX.as_ptr() as usize;
            let control_base = CONTROL_TABLE.0.as_ptr() as usize;
            for workload in &workloads {
                let base = if workload.name().starts_with("control-") {
                    control_base
                } else {
                    sbox_base
                };
                assert_eq!(
                    workload.target() as usize,
                    base + target.offset,
                    "wrong target for {}",
                    workload.name()
                );
            }
        }
    }
}
