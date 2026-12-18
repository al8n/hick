//! **Peak live bytes**, per workload, at two sizes: the perf lane's allocation reading.
//!
//! Ported from smear's `smear/benches/solo/peak_alloc.rs` (commit `2e5535b9`), unchanged in what
//! it reads and how it writes it down. smear's header argues allocation from that tree's history
//! of defects no clock saw. Here the reading is what a heap tier allocates inside a region,
//! websocket-proto's inflater and compressor first among them. A row whose path writes into memory
//! its caller owns, every head h1-proto reads or writes among them, should read zero, and a zero
//! that turns into anything is a path that started allocating.
//!
//! # Exact, and checked to be
//!
//! A peak-byte reading is a property of what the program does, not of the machine it does it on:
//! it has no run-to-run spread, so a machine under load returns the same number as an idle one.
//! `ci/perf/run.sh` runs this binary twice on the head and says whether the two JSON files are
//! identical before it compares anything.
//!
//! # Usage
//!
//! ```text
//! cargo bench -p perf --bench peak_alloc
//! cargo bench -p perf --bench peak_alloc -- --json out.json
//! ```
//!
//! `workloads/mod.rs` carries the workloads, the two sizes each declares, and what the ratio
//! between them reads.

mod counting;
mod workloads;

use counting::peak_bytes;
use workloads::{Reading, Region, WORKLOADS};

fn main() {
  let args: Vec<String> = std::env::args().skip(1).collect();
  let destination = workloads::json_destination(&args);

  // Let the thread-local counters be touched once before any window opens.
  let _ = peak_bytes(|| {});

  let readings: Vec<Reading> = WORKLOADS
    .iter()
    .map(|workload| {
      workloads::assert_doubling(workload);
      let lo = measure(workload.run, workload.lo);
      let hi = measure(workload.run, workload.hi);
      Reading {
        name: workload.name,
        family: workload.family,
        lo_size: workload.lo,
        hi_size: workload.hi,
        lo: lo as f64,
        hi: hi as f64,
      }
    })
    .collect();

  workloads::print_table("bytes", &readings);

  if let Some(path) = destination {
    let json = workloads::emit_json("peak_alloc", "bytes", 1, &readings);
    std::fs::write(&path, json).unwrap_or_else(|error| panic!("cannot write {path}: {error}"));
    println!("peak_alloc: wrote {path}");
  }
}

/// Runs one workload at one size and returns the high-water mark of its measured region.
///
/// The region runs **once**. Repeating it would not raise the peak, a high-water mark being a
/// maximum and not a sum, and would only add the chance that a second run reuses an allocation the
/// first one freed, which is a property of the allocator rather than of the subject.
fn measure(run: fn(usize, &mut Region<'_>), size: usize) -> usize {
  let mut peak = 0usize;
  run(size, &mut |body: &mut dyn FnMut()| {
    peak = peak_bytes(body);
  });
  peak
}
