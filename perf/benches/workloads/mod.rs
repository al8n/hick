//! The workloads the perf lane reads (peak allocation, wall clock, and
//! Callgrind instruction counts), the two doubling sizes each declares, and the
//! shared harness plumbing.
//!
//! # The rows
//!
//! | Family | Row | What one measured region does |
//! |---|---|---|
//! | M1 | `mdns_parse_response` | zero-copy parse of a full DNS-SD response + all 4 sections + RDATA + labels + TXT segments |
//! | M2 | `mdns_encode_bundle` | bare bounded-buffer encode of a full DNS-SD response bundle (PTR + SRV + TXT + A + AAAA + NSEC) |
//! | M3 | `mdns_cache_churn` | `Cache::try_insert` + `next_expiration` + `sweep_expired` across `lo = 128 / hi = 256` entries |
//! | M4 | `mdns_endpoint_handle` | `Endpoint::handle` response burst with registered service + active query + route/event drain |

#![allow(dead_code)]

mod mdns;

use std::fmt::Write as _;

/// A closure the instrument wraps: it receives the measured body and decides
/// how to observe it (single peak-alloc window, repeated wall-clock batches, or
/// exact untimed iterations under Callgrind).
pub type Region<'a> = dyn FnMut(&mut dyn FnMut()) + 'a;

/// Workload family identifier printed in comparison tables.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Family {
  /// M1: full DNS-SD wire response parse.
  WireParse,
  /// M2: full DNS-SD response bundle wire encode.
  WireEncode,
  /// M3: passive cache insert + expiration sweep.
  CacheChurn,
  /// M4: endpoint inbound response burst handling.
  EndpointHandle,
}

impl Family {
  /// Short table identifier for this family.
  pub fn name(self) -> &'static str {
    match self {
      Self::WireParse => "M1",
      Self::WireEncode => "M2",
      Self::CacheChurn => "M3",
      Self::EndpointHandle => "M4",
    }
  }
}

pub struct Workload {
  pub name: &'static str,
  pub family: Family,
  /// Small input size; also the denominator of `hi / lo`.
  pub lo: usize,
  /// Large input size. Always `2 * lo`.
  pub hi: usize,
  pub run: fn(usize, &mut Region<'_>),
}

pub const WORKLOADS: &[Workload] = &[
  Workload {
    name: "mdns_parse_response",
    family: Family::WireParse,
    lo: 16,
    hi: 32,
    run: mdns::parse_response,
  },
  Workload {
    name: "mdns_encode_bundle",
    family: Family::WireEncode,
    lo: 8,
    hi: 16,
    run: mdns::encode_bundle,
  },
  Workload {
    name: "mdns_cache_churn",
    family: Family::CacheChurn,
    lo: 128,
    hi: 256,
    run: mdns::cache_churn,
  },
  Workload {
    name: "mdns_endpoint_handle",
    family: Family::EndpointHandle,
    lo: 16,
    hi: 32,
    run: mdns::endpoint_handle,
  },
];

/// One workload's pair of readings in the instrument's unit.
pub struct Reading {
  pub name: &'static str,
  pub family: Family,
  pub lo_size: usize,
  pub hi_size: usize,
  pub lo: f64,
  pub hi: f64,
}

impl Reading {
  /// Per-doubling ratio `hi / lo`, or `None` when `lo == 0`.
  pub fn ratio(&self) -> Option<f64> {
    if self.lo > 0.0 {
      Some(self.hi / self.lo)
    } else {
      None
    }
  }
}

/// Emits readings in the JSON schema expected by `ci/perf/compare.py`.
pub fn emit_json(instrument: &str, unit: &str, rounds: usize, readings: &[Reading]) -> String {
  let mut out = String::with_capacity(readings.len() * 160 + 128);
  let _ = writeln!(
    out,
    "{{\n  \"instrument\": \"{instrument}\",\n  \"unit\": \"{unit}\",\n  \"rounds\": {rounds},\n  \"workloads\": {{"
  );
  for (index, reading) in readings.iter().enumerate() {
    let comma = if index + 1 == readings.len() { "" } else { "," };
    let _ = writeln!(
      out,
      "    \"{name}\": {{ \"family\": \"{family}\", \"lo_size\": {lo_size}, \"hi_size\": {hi_size}, \"lo\": {lo:.6}, \"hi\": {hi:.6} }}{comma}",
      name = reading.name,
      family = reading.family.name(),
      lo_size = reading.lo_size,
      hi_size = reading.hi_size,
      lo = reading.lo,
      hi = reading.hi,
    );
  }
  out.push_str("  }\n}\n");
  out
}

/// Prints readings as an aligned table for local inspection.
pub fn print_table(unit: &str, readings: &[Reading]) {
  let width = readings.iter().map(|r| r.name.len()).max().unwrap_or(8);
  let (workload, family, ratio) = ("workload", "family", "hi/lo");
  let (lo, hi) = (format!("lo ({unit})"), format!("hi ({unit})"));
  println!("\n{workload:<width$}  {family:>8}  {lo:>16}  {hi:>16}  {ratio:>7}");
  println!("{}", "-".repeat(width + 56));
  for reading in readings {
    let ratio = match reading.ratio() {
      Some(value) => format!("{value:.3}"),
      None => "-".to_owned(),
    };
    println!(
      "{:<width$}  {:>8}  {:>16.0}  {:>16.0}  {ratio:>7}",
      reading.name,
      reading.family.name(),
      reading.lo,
      reading.hi,
    );
  }
  println!();
}

/// Workload size selector for Callgrind count mode.
#[derive(Clone, Copy)]
pub enum Size {
  Lo,
  Hi,
}

impl Size {
  pub fn name(self) -> &'static str {
    match self {
      Self::Lo => "lo",
      Self::Hi => "hi",
    }
  }

  pub fn of(self, workload: &Workload) -> usize {
    match self {
      Self::Lo => workload.lo,
      Self::Hi => workload.hi,
    }
  }
}

/// Parsed command-line mode for a perf harness binary.
pub enum Request {
  Measure {
    json: Option<String>,
    rounds: Option<usize>,
  },
  List,
  Count {
    workload: &'static Workload,
    size: Size,
    iterations: u64,
  },
}

/// Parses perf binary arguments; refuses unknown flags or invalid combinations.
pub fn request(args: &[String], rows: Option<&[&'static Workload]>) -> Request {
  let counting = rows.is_some();
  let mut json = None;
  let mut rounds = None;
  let mut list = false;
  let mut only = None;
  let mut size = None;
  let mut iterations = None;
  let mut index = 0;
  while index < args.len() {
    let flag = args[index].as_str();
    match flag {
      "--json" => json = Some(value(args, &mut index, flag).to_owned()),
      "--rounds" => {
        rounds = Some(
          value(args, &mut index, flag)
            .parse::<usize>()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| panic!("--rounds needs a positive integer")),
        );
      }
      "--bench" | "--nocapture" => {}
      "--list" if counting => list = true,
      "--only" if counting => only = Some(value(args, &mut index, flag)),
      "--size" if counting => {
        size = Some(match value(args, &mut index, flag) {
          "lo" => Size::Lo,
          "hi" => Size::Hi,
          other => panic!("--size takes `lo` or `hi`, not `{other}`"),
        });
      }
      "--iterations" if counting => {
        iterations = Some(
          value(args, &mut index, flag)
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or_else(|| panic!("--iterations needs a positive integer")),
        );
      }
      other => panic!("unrecognised argument: {other}"),
    }
    index += 1;
  }

  let measuring = json.is_some() || rounds.is_some();
  if list {
    assert!(
      !measuring && only.is_none() && size.is_none() && iterations.is_none(),
      "--list takes no other argument"
    );
    return Request::List;
  }
  let Some(name) = only else {
    assert!(
      size.is_none() && iterations.is_none(),
      "--size and --iterations belong to the count mode, which --only <name> selects"
    );
    return Request::Measure { json, rounds };
  };
  assert!(
    !measuring,
    "--only counts one workload; --json and --rounds belong to the measuring mode"
  );
  let workload = rows
    .into_iter()
    .flatten()
    .copied()
    .find(|workload| workload.name == name)
    .unwrap_or_else(|| panic!("--only: no workload is named `{name}`; --list names them"));
  Request::Count {
    workload,
    size: size.unwrap_or_else(|| panic!("--only needs --size lo|hi")),
    iterations: iterations.unwrap_or_else(|| panic!("--only needs --iterations <n>")),
  }
}

fn value<'a>(args: &'a [String], index: &mut usize, flag: &str) -> &'a str {
  *index += 1;
  match args.get(*index) {
    Some(value) => value.as_str(),
    None => panic!("{flag} needs a value"),
  }
}

pub fn json_destination(args: &[String]) -> Option<String> {
  match request(args, None) {
    Request::Measure { json, .. } => json,
    Request::List | Request::Count { .. } => {
      unreachable!("`request` refuses the count mode's flags where the mode is not offered")
    }
  }
}

pub fn assert_doubling(workload: &Workload) {
  assert_eq!(
    workload.hi,
    workload.lo * 2,
    "`{}` declares sizes that are not a doubling, so its ratio would not be a per-doubling \
     reading",
    workload.name
  );
}

pub fn list(rows: &[&'static Workload]) {
  for &workload in rows {
    assert_doubling(workload);
    println!(
      "{} {} {} {}",
      workload.name,
      workload.family.name(),
      workload.lo,
      workload.hi
    );
  }
}
