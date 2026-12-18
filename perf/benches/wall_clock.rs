//! **Wall clock**, per workload, at two sizes, and the **count mode** the instruction counts read.
//!
//! Ported from smear's `smear/benches/solo/wall_clock.rs` (commit `2e5535b9`). The two modes, the
//! batch calibration and the min-of-N reduction are smear's, unchanged. What is gone is smear's
//! execute family, a second table of rows this binary alone read; every row here is in
//! [`WORKLOADS`], which both binaries read.
//!
//! # What this sees that a peak-byte reading cannot
//!
//! Cache locality, branch prediction and data movement. A change that keeps the same allocations
//! and arranges them worse costs a clock and costs an allocator counter nothing. Most rows here
//! allocate nothing at all, so for them the clock and the count are the only readings.
//!
//! # And what it cannot see
//!
//! **Roughly a 10% regression, and no better**, on a shared CI runner. That is not a property of
//! this harness but of the runner's spread, which `ci/perf/run.sh` sets the threshold against and
//! the `perf-floor` job re-measures on every push to `main`. The instruction counts are the reading
//! to act on; this one is the coarse layer beside them.
//!
//! # Min-of-N, not mean
//!
//! Noise on a shared runner is one-directional: a co-tenant can only make a measurement slower. The
//! fastest observation of an identical computation is therefore the one least contaminated, and
//! averaging mixes the signal with however much of the runner somebody else was using. Each size is
//! timed in `--rounds` batches and the fastest batch is what is reported. `ci/perf/run.sh` adds the
//! other half: it interleaves whole invocations of the base and head binaries, so a drift in the
//! runner's throughput over the job lands on both sides instead of on whichever ran second.
//!
//! # The count mode, which times nothing
//!
//! `--only <name> --size lo|hi --iterations <n>` runs one workload's measured region `n` times at
//! one of its two sizes and never enters `measure`, whose loop is sized from `Instant`: a count
//! that depended on how fast the machine was would not be a count. The instrument is outside the
//! process. `ci/perf/icount.py` runs the mode under callgrind at `n`, `2n` and `3n`, and the
//! difference of two totals is the cost of `n` iterations, so every once-per-process cost, the
//! loader and the workload's own setup among them, is in both totals and cancels. `--list` prints
//! the rows that script reads.
//!
//! The mode lives here and not in `peak_alloc`, whose counting allocator would add its own
//! bookkeeping to every count, and not in a third bench target, which a merge-base without one
//! could not build: `ci/perf/run.sh` declines to compare two revisions whose instruments differ in
//! their targets.
//!
//! # Usage
//!
//! ```text
//! cargo bench -p perf --bench wall_clock
//! cargo bench -p perf --bench wall_clock -- --rounds 7 --json out.json
//! <binary> --list
//! <binary> --only h1_recv_get --size hi --iterations 10
//! ```

mod workloads;

use std::{
  hint::black_box,
  time::{Duration, Instant},
};

use workloads::{Reading, Region, Request, Size, WORKLOADS, Workload};

/// How long one timed batch should take. Long enough that `Instant`'s own resolution and the call
/// overhead are noise beside it, short enough that the whole binary takes seconds.
const BATCH: Duration = Duration::from_millis(20);

/// The ceiling on the calibrated iteration count, so a workload that turns out to be far cheaper
/// than expected cannot turn one batch into a minute.
const MAX_ITERS: u64 = 100_000;

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let rows: Vec<&'static Workload> = WORKLOADS.iter().collect();
  match workloads::request(&args, Some(rows.as_slice())) {
    Request::Measure { json, rounds } => clock(&rows, json, rounds.unwrap_or(5)),
    Request::List => workloads::list(&rows),
    Request::Count {
      workload,
      size,
      iterations,
    } => count(workload, size, iterations),
  }
}

/// The count mode: `workload`'s region, `iterations` times at `size`, untimed.
///
/// The last line names what ran, `<name> <lo|hi> <n>`, so the script can refuse a run that did
/// something else. The script reads three values of `n` written with one digit count, so the line
/// is as long at each of them, costs the same and cancels with the rest.
fn count(workload: &Workload, size: Size, iterations: u64) {
  workloads::assert_doubling(workload);
  (workload.run)(size.of(workload), &mut |body: &mut dyn FnMut()| {
    for _ in 0..iterations {
      body();
    }
  });
  println!("{} {} {iterations}", workload.name, size.name());
}

/// The measuring mode: every one of `rows` at both sizes, by wall clock.
fn clock(rows: &[&'static Workload], destination: Option<String>, rounds: usize) {
  let readings: Vec<Reading> = rows
    .iter()
    .map(|&workload| {
      workloads::assert_doubling(workload);
      Reading {
        name: workload.name,
        family: workload.family,
        lo_size: workload.lo,
        hi_size: workload.hi,
        lo: measure(workload.run, workload.lo, rounds),
        hi: measure(workload.run, workload.hi, rounds),
      }
    })
    .collect();

  workloads::print_table("ns/iter", &readings);

  if let Some(path) = destination {
    let json = workloads::emit_json("wall_clock", "ns", rounds, &readings);
    std::fs::write(&path, json).unwrap_or_else(|error| panic!("cannot write {path}: {error}"));
    println!("wall_clock: wrote {path}");
  }
}

/// Nanoseconds per run of the measured region: the fastest of `rounds` batches.
///
/// The iteration count is calibrated from one untimed run rather than fixed, because the workloads
/// here span four orders of magnitude and a count that suits the cheapest would take minutes on
/// the dearest. The count is per (workload, size) and is reported per iteration, so the base and
/// head sides remain comparable even where they calibrate to different counts.
fn measure(run: fn(usize, &mut Region<'_>), size: usize, rounds: usize) -> f64 {
  let mut best = f64::INFINITY;
  run(size, &mut |body: &mut dyn FnMut()| {
    let probe = Instant::now();
    body();
    let single = probe.elapsed().as_nanos().max(1) as u64;

    let iters = (BATCH.as_nanos() as u64 / single).clamp(1, MAX_ITERS);

    for _ in 0..rounds {
      let started = Instant::now();
      for _ in 0..iters {
        body();
      }
      let elapsed = started.elapsed();
      black_box(&elapsed);
      let per_iter = elapsed.as_nanos() as f64 / iters as f64;
      if per_iter < best {
        best = per_iter;
      }
    }
  });
  best
}
