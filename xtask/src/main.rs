mod changelog_check;
mod doc_check;
mod miri_test;
mod quote_check;
mod report;
mod shim_check;
mod symbols;
mod unsafe_check;

use std::{
  env,
  path::{Path, PathBuf},
  process,
};

/// Shared error type for every `xtask` subcommand.
type Error = Box<dyn std::error::Error>;

fn main() {
  if let Err(err) = run() {
    eprintln!("xtask: {err}");
    process::exit(1);
  }
}

fn run() -> Result<(), Error> {
  let mut args = env::args().skip(1);
  let Some(command) = args.next() else {
    print_help();
    return Ok(());
  };

  match command.as_str() {
    "changelog-check" => {
      let mut require_tags = false;
      for arg in args {
        match arg.as_str() {
          "--require-tags" => require_tags = true,
          other => return Err(format!("unexpected changelog-check argument: {other}").into()),
        }
      }
      changelog_check::run(require_tags)?;
    }
    "quote-check" => {
      let mut fetch = false;
      let mut include_ignored = false;
      let mut dir = None;
      for arg in args {
        match arg.as_str() {
          "--fetch" => fetch = true,
          "--include-ignored" => include_ignored = true,
          other if other.starts_with('-') => {
            return Err(format!("unexpected quote-check argument: {other}").into());
          }
          other if dir.is_none() => dir = Some(other.to_string()),
          _ => return Err("too many quote-check arguments".into()),
        }
      }
      quote_check::run(dir.as_deref(), fetch, include_ignored)?;
    }
    "doc-check" => {
      let mut require_all = false;
      let mut bless = false;
      for arg in args {
        match arg.as_str() {
          "--require-all" => require_all = true,
          "--bless" => bless = true,
          other => return Err(format!("unexpected doc-check argument: {other}").into()),
        }
      }
      doc_check::run(require_all, bless)?;
    }
    "shim-check" => {
      if args.next().is_some() {
        return Err("shim-check takes no arguments".into());
      }
      shim_check::run()?;
    }
    "miri-test" => {
      let mut borrows = None;
      let mut canary = None;
      let mut positional = Vec::new();
      while let Some(arg) = args.next() {
        if arg == "--borrows" {
          borrows = Some(args.next().ok_or("--borrows needs `stacked` or `tree`")?);
        } else if arg == "--canary" {
          canary = Some(args.next().ok_or("--canary needs a `canary-…` feature")?);
        } else if arg.starts_with("--") {
          return Err(format!("unexpected miri-test argument: {arg}").into());
        } else {
          positional.push(arg);
        }
      }
      let gate = match borrows {
        Some(borrows) => Some(miri_test::Gate::new(&borrows, canary)?),
        None if canary.is_some() => {
          return Err("--canary needs --borrows: a canary runs under a borrow model".into());
        }
        None => None,
      };
      let mut positional = positional.into_iter();
      let Some(crate_name) = positional.next() else {
        return Err("miri-test needs a crate name".into());
      };
      let filter = positional.next();
      if positional.next().is_some() {
        return Err("too many miri-test arguments".into());
      }
      miri_test::run(&crate_name, filter.as_deref(), gate.as_ref())?;
    }
    "unsafe-check" => {
      if args.next().is_some() {
        return Err("unsafe-check takes no arguments".into());
      }
      unsafe_check::run()?;
    }
    "gate-crates" => {
      let miri = match args.next().as_deref() {
        None => false,
        Some("--miri") => true,
        Some(other) => return Err(format!("unexpected gate-crates argument: {other}").into()),
      };
      if args.next().is_some() {
        return Err("too many gate-crates arguments".into());
      }
      unsafe_check::print_gate_crates(miri)?;
    }
    "-h" | "--help" | "help" => print_help(),
    other => return Err(format!("unknown command: {other}").into()),
  }

  Ok(())
}

fn print_help() {
  println!(
    "\
Usage:
  cargo run -p xtask -- changelog-check [--require-tags]
  cargo run -p xtask -- quote-check [--fetch] [--include-ignored] [<spec-dir>]
  cargo run -p xtask -- doc-check [--require-all] [--bless]
  cargo run -p xtask -- shim-check
  cargo run -p xtask -- miri-test <crate> [test-name-filter]
  cargo run -p xtask -- miri-test --borrows <stacked|tree> [--canary <feature>] <crate> [test-name-filter]
  cargo run -p xtask -- unsafe-check
  cargo run -p xtask -- gate-crates [--miri]

`changelog-check` verifies `CHANGELOG.md` heading structure and checks that
released entries do not claim versions ahead of the repository's `v*` git tags.
Pass `--require-tags` to fail if no `v*` git tags are present locally.

`quote-check` verifies RFC quotations in workspace `.rs` and `.md` comments
against cached RFC texts in `{}` (pass `--fetch` to download missing RFCs).

`doc-check` verifies workspace documentation invariants: unclaimed snapshots,
doc continuity, path-qualified callees, and private intra-doc links. Pass
`--require-all` to turn skipped checks into failures and `--bless` to refresh
snapshots.

`shim-check` verifies every `no-panic` link proof: that every shim call passes
arguments through `core::hint::black_box`, consumes its return value, and
materialises a defined function symbol in the release test binary.

`miri-test` runs `cargo miri test -p <crate>` under per-test and per-crate
time budgets and optional Stacked/Tree Borrows strict-provenance flags.

`unsafe-check` verifies workspace `unsafe_code` policy, allowlisted modules,
required root lints, and cargo-fuzz wiring.

`gate-crates` prints the crates covered by the sanitizer/valgrind (`--miri`
for Miri) unsafe gates, one crate per line.
",
    quote_check::DEFAULT_DIR
  );
}

fn workspace_root() -> Result<PathBuf, Error> {
  let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  manifest_dir
    .parent()
    .map(Path::to_path_buf)
    .ok_or_else(|| "xtask manifest has no parent directory".into())
}
