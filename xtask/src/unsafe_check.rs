//! `cargo run -p xtask -- unsafe-check`, and the `gate-crates` that shares its
//! reading: where `unsafe` may be written in this workspace, and which crates
//! the gates that test `unsafe` run on.
//!
//! # The policy
//!
//! - **Every library crate root** carries `#![forbid(unsafe_code)]` or
//!   `#![deny(unsafe_code)]`, unconditionally or as
//!   `#![cfg_attr(not(test), …)]`. Those are the only two forms read as
//!   holding the lint: any other `cfg_attr` condition leaves some build that is
//!   not a test build without it.
//! - **`unsafe_code` is lowered only on an allowlisted module.** An attribute
//!   that lowers it (`allow`, `expect` or `warn`, bare or inside a `cfg_attr`)
//!   sits on a `mod` item, or at the top of a module's own file, whose module
//!   [`ALLOWLIST`] lists. Anything else fails, naming the file and the line,
//!   and so does an allowlist entry that no attribute uses.
//! - **A crate with a listed module** also carries
//!   `#![deny(unsafe_op_in_unsafe_fn)]` and
//!   `#![deny(clippy::undocumented_unsafe_blocks)]`, so every `unsafe` block
//!   states its proof in a `SAFETY:` comment.
//! - **A listed crate has cargo-fuzz targets that `fuzz-smoke` runs**: a
//!   `fuzz/Cargo.toml` beside its manifest that declares a target whose source
//!   exists, and a step of that job whose `working-directory` is the crate's
//!   directory and whose script runs `cargo fuzz run`. cargo-fuzz builds with
//!   AddressSanitizer by default, which is the point.
//!
//! # The gate set
//!
//! The sanitizer and valgrind jobs run over the UNION of the allowlisted crates
//! and the library crates whose manifests depend on a crate in [`SIMD_DEPS`]:
//! fulmar's own `unsafe`, and the `unsafe` a SIMD dependency brings onto a
//! decode path. miri runs over the allowlisted crates alone; a dependency's
//! code is its own to keep miri-clean. `gate-crates` prints the first set and
//! `gate-crates --miri` the second, one crate per line, and the jobs loop over
//! what it prints, so a crate cannot be listed and left out of a gate.
//!
//! # How it reads the source
//!
//! By tokens, not by lines. Comments and string literals are dropped before
//! anything is matched, so prose about the attribute this looks for, or a doc
//! comment that quotes it, is not an attribute. The module an attribute sits on
//! is found by walking each crate's module tree from its root the way rustc
//! does (`name.rs`, `name/mod.rs`, a `#[path]` on the declaration), through
//! inline modules and through the bodies of macro invocations, such as
//! `cfg_heap! { mod backend; }`. Every `.rs` file under the root's directory
//! that the walk never reaches is read too, and an attribute found in one
//! fails, because no module path names it.
//!
//! # What this cannot see
//!
//! - An attribute a macro BUILDS, `#[$level(unsafe_code)]` or one a proc macro
//!   emits, is not in the source to be read. Nor is the `unsafe` block that a
//!   macro from another crate expands in its caller, which rustc's
//!   `unsafe_code` lint does not report either: fearless_simd's `kernel!` is
//!   the known case, and the crate that adopts it has to police it.
//! - Integration tests, benches, examples and build scripts are crates of their
//!   own that a library root's attribute does not reach, and they are not read.
//! - A `#[path]` inside a `cfg_attr`, which the walk does not evaluate, and a
//!   lint level set in a manifest's `[lints]` table rather than in the source.

use crate::{
  Error,
  doc_check::json,
  report::{Report, site},
};
use std::{
  collections::BTreeSet,
  fs,
  path::{Path, PathBuf},
  process::Command,
};

/// The modules allowed to lower `unsafe_code`, relative to the workspace
/// root: one `<crate> <module path>` per line, `#` starting a comment.
pub const ALLOWLIST: &str = "xtask/unsafe-allowlist.txt";

/// The SIMD dependencies whose own `unsafe` puts a crate in the gate set,
/// relative to the workspace root: one package name per line.
const SIMD_DEPS: &str = "xtask/simd-deps.txt";

/// The workflow whose `fuzz-smoke` job the fuzz rule reads.
const WORKFLOW: &str = ".github/workflows/ci.yml";

/// The job that runs every crate's cargo-fuzz targets.
const FUZZ_JOB: &str = "fuzz-smoke";

/// The lint every library crate root holds.
const UNSAFE_CODE: &str = "unsafe_code";

/// The two lints a crate with an allowlisted module holds at its root.
const LISTED_LINTS: [&str; 2] = [
  "unsafe_op_in_unsafe_fn",
  "clippy::undocumented_unsafe_blocks",
];

/// The one `cfg_attr` condition under which a root lint still counts as held:
/// every build that is not a test build.
const NOT_TEST: &str = "not(test)";

/// The target kinds `cargo metadata` gives a library.
const LIB_KINDS: [&str; 6] = ["lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro"];

/// Why an attribute that lowers `unsafe_code` on something other than a
/// module is refused.
const NOT_A_MODULE: &str =
  "it sits on an item that is not a module, and only a module is allowlisted";

/// Why one inside a function body or another non-module body is refused.
const IN_A_BODY: &str =
  "it sits inside a body that is not a module's, where no module path names it";

/// Why one at the top of a crate root is refused.
const ROOT: &str = "it sits on the crate root, which would let `unsafe` into every module";

/// Why one in a file the module walk never reached is refused.
const UNREACHED: &str =
  "its file is reached by no `mod` from the crate root, so no module path names it";

/// The module an attribute that lowers `unsafe_code` sits on, as its path's
/// segments, or why it sits on none.
type Placement = Result<Vec<String>, &'static str>;

/// Holds the workspace to the policy in the module doc, and prints what it
/// examined.
pub fn run() -> Result<(), Error> {
  let workspace = crate::workspace_root()?;
  let packages = packages(&workspace)?;
  let entries = read_allowlist(&workspace)?;
  let simd = read_simd_deps(&workspace)?;
  let workflow = read(&workspace.join(WORKFLOW))?;
  let mut report = Report::new("unsafe-check");
  check(
    &workspace,
    &packages,
    &entries,
    &simd,
    &workflow,
    &mut report,
  )?;
  report.finish(false)
}

/// Prints the gate set, or with `miri` the miri set, one crate per line, for
/// the jobs to loop over.
///
/// Every allowlisted crate is checked to be a library of this workspace first,
/// as `unsafe-check` also checks: a job that looped over a name cargo has no
/// library for would fail on cargo's message rather than on this one.
pub fn print_gate_crates(miri: bool) -> Result<(), Error> {
  let workspace = crate::workspace_root()?;
  let packages = packages(&workspace)?;
  let entries = read_allowlist(&workspace)?;
  let simd = read_simd_deps(&workspace)?;
  for entry in &entries {
    if !packages
      .iter()
      .any(|package| package.name == entry.krate && package.lib.is_some())
    {
      return Err(
        format!(
          "{ALLOWLIST}:{}: `{}` is not a library crate of this workspace",
          entry.line, entry.krate
        )
        .into(),
      );
    }
  }
  let sets = gate_sets(&packages, &entries, &simd);
  for name in if miri { &sets.miri } else { &sets.gate } {
    println!("{name}");
  }
  Ok(())
}

/// The allowlisted crates, each once: miri's set, read for `miri-test`'s
/// arithmetic without the rest of the check.
pub fn allowlisted_crates(workspace: &Path) -> Result<Vec<String>, Error> {
  let crates: BTreeSet<String> = read_allowlist(workspace)?
    .into_iter()
    .map(|entry| entry.krate)
    .collect();
  Ok(crates.into_iter().collect())
}

/// One workspace package, as `cargo metadata` describes it.
struct Package {
  name: String,
  /// The directory holding its manifest.
  dir: PathBuf,
  /// Its library target's root, when it has one.
  lib: Option<PathBuf>,
  /// The package names of its normal dependencies, on every target.
  deps: Vec<String>,
}

/// One allowlist line: a crate and a module in it.
#[derive(Debug, PartialEq)]
struct Entry {
  krate: String,
  module: Vec<String>,
  line: usize,
}

/// The crates each gate runs on.
struct Sets {
  /// The sanitizer and valgrind jobs' set.
  gate: Vec<String>,
  /// miri's set: the allowlisted crates.
  miri: Vec<String>,
}

/// Holds `packages` to the policy, reporting into `report` what it found and
/// what it examined.
fn check(
  workspace: &Path,
  packages: &[Package],
  entries: &[Entry],
  simd: &[String],
  workflow: &str,
  report: &mut Report,
) -> Result<(), Error> {
  let libraries: Vec<(&Package, &Path)> = packages
    .iter()
    .filter_map(|package| package.lib.as_deref().map(|lib| (package, lib)))
    .collect();
  for entry in entries {
    if !libraries
      .iter()
      .any(|(package, _)| package.name == entry.krate)
    {
      report.fail(format!(
        "{ALLOWLIST}:{}: `{}` is not a library crate of this workspace.\n  An entry names the \
         package whose library target holds the module.",
        entry.line, entry.krate
      ));
    }
  }

  let mut used = vec![false; entries.len()];
  let mut forbid = 0usize;
  let mut deny = 0usize;
  let mut reached = 0usize;
  let mut unreached = 0usize;
  let mut lowered = 0usize;
  for (package, lib) in &libraries {
    let walked = walk(workspace, lib)?;
    reached += walked.reached;
    unreached += walked.unreached;
    for why in &walked.unresolved {
      report.fail(format!(
        "{why}\n  The module walk cannot follow this declaration, so it cannot say what that \
         module holds."
      ));
    }

    match held(&walked.root, UNSAFE_CODE) {
      Some(Level::Forbid) => forbid += 1,
      Some(_) => deny += 1,
      None => report.fail(format!(
        "{}: the root of `{}` carries neither `#![forbid(unsafe_code)]` nor \
         `#![deny(unsafe_code)]`.\n  Every library crate root holds one, unconditionally or as \
         `#![cfg_attr(not(test), …)]`; no other condition counts, because it leaves some build \
         that is not a test build without the lint.",
        shown(workspace, lib),
        package.name
      )),
    }

    for (file, line, on) in &walked.lowered {
      lowered += 1;
      let at = format!("{}:{line}", shown(workspace, file));
      match on {
        Err(why) => report.fail(format!(
          "{at}: an attribute lowers `unsafe_code`, and {why}.\n  `allow`, `expect` and `warn` of \
           it may sit only on a `mod` item, or at the top of a module's own file, whose module \
           {ALLOWLIST} lists."
        )),
        Ok(module) => {
          let listed = entries
            .iter()
            .position(|entry| entry.krate == package.name && entry.module == *module);
          match listed {
            Some(index) => used[index] = true,
            None => report.fail(format!(
              "{at}: an attribute lowers `unsafe_code` on `{}::{}`, which {ALLOWLIST} does not \
               list.\n  List the module there in the PR that brings its `unsafe`, which puts the \
               crate in every gate, or remove the attribute.",
              package.name,
              module.join("::")
            )),
          }
        }
      }
    }

    if entries.iter().any(|entry| entry.krate == package.name) {
      for lint in LISTED_LINTS {
        if held(&walked.root, lint).is_none() {
          report.fail(format!(
            "{}: `{}` has an allowlisted module, and its root does not carry \
             `#![deny({lint})]`.\n  A crate with `unsafe` in it holds both \
             `unsafe_op_in_unsafe_fn` and `clippy::undocumented_unsafe_blocks` at `deny`, so \
             every `unsafe` block states its proof.",
            shown(workspace, lib),
            package.name
          ));
        }
      }
    }
  }
  for (entry, used) in entries.iter().zip(&used) {
    if !used {
      report.fail(format!(
        "{ALLOWLIST}:{}: `{} {}` is listed, and no attribute lowers `unsafe_code` on that \
         module.\n  Delete the entry: it keeps the crate in every gate and vouches for nothing.",
        entry.line,
        entry.krate,
        entry.module.join("::")
      ));
    }
  }

  let carrying: Vec<&str> = libraries
    .iter()
    .filter(|(package, _)| depends_on_any(package, simd))
    .map(|(package, _)| package.name.as_str())
    .collect();
  let sets = gate_sets(packages, entries, simd);

  let fuzzed = fuzzed_dirs(workflow, FUZZ_JOB);
  let mut targets = 0usize;
  for name in &sets.miri {
    // A name that is not a library was reported above.
    let Some((package, _)) = libraries.iter().find(|(package, _)| package.name == *name) else {
      continue;
    };
    let dir = shown(workspace, &package.dir);
    let fuzz = package.dir.join("fuzz");
    let declared = fs::read_to_string(fuzz.join("Cargo.toml"))
      .map(|manifest| fuzz_paths(&manifest))
      .unwrap_or_default();
    let present = declared
      .iter()
      .filter(|path| fuzz.join(path).is_file())
      .count();
    if present == 0 {
      report.fail(format!(
        "`{name}` has an allowlisted module and no cargo-fuzz target: {dir}/fuzz/Cargo.toml \
         declares no `[[bin]]` whose `path` exists.\n  A listed crate is fuzzed under \
         AddressSanitizer in `{FUZZ_JOB}`; give it targets in the PR that lists it."
      ));
    }
    if !fuzzed.contains(&dir) {
      report.fail(format!(
        "`{name}` has an allowlisted module, and no step of {WORKFLOW}'s `{FUZZ_JOB}` job has \
         `working-directory: {dir}` and runs `cargo fuzz run`.\n  Targets that `{FUZZ_JOB}` \
         never runs fuzz nothing."
      ));
    }
    targets += present;
  }

  report.checked(format!(
    "crate roots: {} library crate(s), {forbid} at forbid and {deny} at deny",
    libraries.len()
  ));
  report.checked(format!(
    "allowlist: {reached} file(s) walked from the crate roots and {unreached} more under their \
     directories that no `mod` reaches; {lowered} attribute(s) lower `unsafe_code`, against {} \
     entr{} for {} crate(s)",
    entries.len(),
    if entries.len() == 1 { "y" } else { "ies" },
    sets.miri.len()
  ));
  report.checked(format!(
    "simd_deps: {}; library crates that depend on one: {}",
    simd.join(", "),
    if carrying.is_empty() {
      "none".to_string()
    } else {
      carrying.join(", ")
    }
  ));
  report.checked(format!(
    "gate set: {}; miri set: {}",
    sets.gate.join(", "),
    sets.miri.join(", ")
  ));
  report.checked(format!(
    "fuzz rule: {} allowlisted crate(s), {targets} cargo-fuzz target(s) between them",
    sets.miri.len()
  ));
  Ok(())
}

/// Every workspace package, asked of `cargo metadata --no-deps`.
fn packages(workspace: &Path) -> Result<Vec<Package>, Error> {
  let output = Command::new("cargo")
    .current_dir(workspace)
    .args(["metadata", "--no-deps", "--format-version", "1"])
    .output()
    .map_err(|err| format!("could not run cargo metadata: {err}"))?;
  if !output.status.success() {
    return Err(
      format!(
        "`cargo metadata --no-deps` failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
      )
      .into(),
    );
  }
  let text = String::from_utf8_lossy(&output.stdout);
  let value = json::parse(&text).map_err(|err| format!("could not parse cargo metadata: {err}"))?;
  value
    .get("packages")
    .and_then(json::Value::as_array)
    .ok_or("cargo metadata has no `packages` array")?
    .iter()
    .map(package)
    .collect()
}

/// One entry of `cargo metadata`'s `packages`.
///
/// A dependency counts when its `kind` is null, which is a normal dependency;
/// `dev` and `build` dependencies put no code on the library's own path. Its
/// `target` is not read, so a dependency on one platform counts as one on all.
fn package(value: &json::Value) -> Result<Package, Error> {
  let name = value
    .get("name")
    .and_then(json::Value::as_str)
    .ok_or("cargo metadata named a package without a name")?
    .to_string();
  let manifest = value
    .get("manifest_path")
    .and_then(json::Value::as_str)
    .ok_or_else(|| format!("cargo metadata gave `{name}` no manifest_path"))?;
  let dir = Path::new(manifest)
    .parent()
    .ok_or_else(|| format!("the manifest of `{name}`, {manifest}, has no directory"))?
    .to_path_buf();
  let lib = value
    .get("targets")
    .and_then(json::Value::as_array)
    .into_iter()
    .flatten()
    .find(|target| {
      target
        .get("kind")
        .and_then(json::Value::as_array)
        .is_some_and(|kinds| {
          kinds
            .iter()
            .any(|kind| kind.as_str().is_some_and(|kind| LIB_KINDS.contains(&kind)))
        })
    })
    .and_then(|target| target.get("src_path").and_then(json::Value::as_str))
    .map(PathBuf::from);
  let deps = value
    .get("dependencies")
    .and_then(json::Value::as_array)
    .into_iter()
    .flatten()
    .filter(|dependency| matches!(dependency.get("kind"), None | Some(json::Value::Null)))
    .filter_map(|dependency| dependency.get("name").and_then(json::Value::as_str))
    .map(str::to_string)
    .collect();
  Ok(Package {
    name,
    dir,
    lib,
    deps,
  })
}

/// The allowlist, parsed.
fn read_allowlist(workspace: &Path) -> Result<Vec<Entry>, Error> {
  parse_allowlist(&read(&workspace.join(ALLOWLIST))?)
    .map_err(|why| format!("{ALLOWLIST}: {why}").into())
}

/// The SIMD dependencies, parsed.
fn read_simd_deps(workspace: &Path) -> Result<Vec<String>, Error> {
  parse_names(&read(&workspace.join(SIMD_DEPS))?)
    .map_err(|why| format!("{SIMD_DEPS}: {why}").into())
}

/// The allowlist's entries: `<crate> <module path>` per line, `#` to the end of
/// a line a comment, blank lines skipped.
///
/// The module path is written as `a::b`, with no leading `crate::`. An entry
/// listed twice is refused rather than merged, because one of the two lines is
/// a mistake about something.
fn parse_allowlist(text: &str) -> Result<Vec<Entry>, String> {
  let mut entries: Vec<Entry> = Vec::new();
  for (index, raw) in text.lines().enumerate() {
    let line = index + 1;
    let content = raw.split('#').next().unwrap_or_default().trim();
    if content.is_empty() {
      continue;
    }
    let fields: Vec<&str> = content.split_whitespace().collect();
    let [krate, module] = fields.as_slice() else {
      return Err(format!(
        "line {line}: expected `<crate> <module path>`, found `{content}`"
      ));
    };
    if !is_package_name(krate) {
      return Err(format!("line {line}: `{krate}` is not a package name"));
    }
    let module: Vec<String> = module.split("::").map(str::to_string).collect();
    if !module.iter().all(|part| is_identifier(part)) {
      return Err(format!(
        "line {line}: `{}` is not a module path of the form `a::b`, with no leading `crate::`",
        module.join("::")
      ));
    }
    if entries
      .iter()
      .any(|entry| entry.krate == *krate && entry.module == module)
    {
      return Err(format!(
        "line {line}: `{krate} {}` is listed twice",
        module.join("::")
      ));
    }
    entries.push(Entry {
      krate: krate.to_string(),
      module,
      line,
    });
  }
  Ok(entries)
}

/// A list of package names, one per line, read as [`parse_allowlist`] reads
/// its lines. `-` and `_` are one character here, as they are to crates.io.
fn parse_names(text: &str) -> Result<Vec<String>, String> {
  let mut names: Vec<String> = Vec::new();
  for (index, raw) in text.lines().enumerate() {
    let line = index + 1;
    let content = raw.split('#').next().unwrap_or_default().trim();
    if content.is_empty() {
      continue;
    }
    if !is_package_name(content) {
      return Err(format!("line {line}: `{content}` is not a package name"));
    }
    if names
      .iter()
      .any(|name| normalized(name) == normalized(content))
    {
      return Err(format!("line {line}: `{content}` is listed twice"));
    }
    names.push(content.to_string());
  }
  Ok(names)
}

/// Whether `name` can be a cargo package name.
fn is_package_name(name: &str) -> bool {
  !name.is_empty()
    && name
      .chars()
      .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Whether `part` is one segment of a module path: an identifier, and not a
/// path keyword.
fn is_identifier(part: &str) -> bool {
  !matches!(part, "" | "crate" | "self" | "super")
    && part
      .chars()
      .next()
      .is_some_and(|c| c == '_' || c.is_alphabetic())
    && part.chars().all(|c| c == '_' || c.is_alphanumeric())
}

/// `name` with `-` spelled `_`, so `fearless-simd` and `fearless_simd` are one.
fn normalized(name: &str) -> String {
  name.replace('-', "_")
}

/// Whether `package` depends, as a normal dependency, on a crate in `simd`.
fn depends_on_any(package: &Package, simd: &[String]) -> bool {
  package
    .deps
    .iter()
    .any(|dep| simd.iter().any(|name| normalized(name) == normalized(dep)))
}

/// The gate set and the miri set: see the module doc.
fn gate_sets(packages: &[Package], entries: &[Entry], simd: &[String]) -> Sets {
  let miri: BTreeSet<String> = entries.iter().map(|entry| entry.krate.clone()).collect();
  let mut gate = miri.clone();
  for package in packages {
    if package.lib.is_some() && depends_on_any(package, simd) {
      gate.insert(package.name.clone());
    }
  }
  Sets {
    gate: gate.into_iter().collect(),
    miri: miri.into_iter().collect(),
  }
}

/// The `working-directory` of each step of `job` in `workflow` whose script
/// runs `cargo fuzz run`.
///
/// Reads the YAML by indentation, which is all this needs: the job is the block
/// under `  <job>:`, up to the next line indented two spaces or less, and its
/// steps are the `- ` items at the shallowest indentation inside it. A step
/// that only lists targets, or that runs them from another directory, does not
/// count.
fn fuzzed_dirs(workflow: &str, job: &str) -> Vec<String> {
  let header = format!("  {job}:");
  let mut lines = workflow
    .lines()
    .skip_while(|line| line.trim_end() != header);
  if lines.next().is_none() {
    return Vec::new();
  }
  let body: Vec<&str> = lines
    .take_while(|line| line.trim().is_empty() || indentation(line) > 2)
    .collect();
  let Some(item) = body
    .iter()
    .filter(|line| line.trim_start().starts_with("- "))
    .map(|line| indentation(line))
    .min()
  else {
    return Vec::new();
  };
  let mut steps: Vec<Vec<&str>> = Vec::new();
  for line in body {
    if indentation(line) == item && line.trim_start().starts_with("- ") {
      steps.push(Vec::new());
    }
    if let Some(step) = steps.last_mut() {
      step.push(line);
    }
  }
  steps
    .iter()
    .filter(|step| step.iter().any(|line| line.contains("cargo fuzz run")))
    .filter_map(|step| {
      step.iter().find_map(|line| {
        line
          .trim_start()
          .trim_start_matches("- ")
          .strip_prefix("working-directory:")
          .map(|dir| {
            dir
              .trim()
              .trim_matches(|c: char| c == '"' || c == '\'')
              .to_string()
          })
      })
    })
    .collect()
}

/// How many bytes of leading whitespace `line` has.
fn indentation(line: &str) -> usize {
  line.len() - line.trim_start().len()
}

/// The `path` of every `[[bin]]` table in a cargo-fuzz manifest: the targets
/// it declares.
fn fuzz_paths(manifest: &str) -> Vec<String> {
  let mut paths = Vec::new();
  let mut in_bin = false;
  for line in manifest.lines() {
    let line = line.trim();
    if line.starts_with('[') {
      in_bin = line == "[[bin]]";
    } else if in_bin && let Some(path) = toml_string(line, "path") {
      paths.push(path);
    }
  }
  paths
}

/// The string that `line` assigns to `key`, when `line` is `key = "…"`.
fn toml_string(line: &str, key: &str) -> Option<String> {
  let value = line
    .strip_prefix(key)?
    .trim_start()
    .strip_prefix('=')?
    .trim();
  Some(value.strip_prefix('"')?.strip_suffix('"')?.to_string())
}

/// `path` as a repo-relative site, or as it is when it lies outside
/// `workspace`.
fn shown(workspace: &Path, path: &Path) -> String {
  site(path.strip_prefix(workspace).unwrap_or(path))
}

/// The text of `path`.
fn read(path: &Path) -> Result<String, Error> {
  fs::read_to_string(path).map_err(|err| format!("could not read {}: {err}", path.display()).into())
}

/// `path` resolved, for telling whether two spellings name one file; `path`
/// itself when it cannot be resolved.
fn canonical(path: &Path) -> PathBuf {
  fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Every `.rs` file under `dir`, at any depth.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
  let entries =
    fs::read_dir(dir).map_err(|err| format!("could not read {}: {err}", dir.display()))?;
  for entry in entries {
    let path = entry?.path();
    if path.is_dir() {
      rust_files(&path, out)?;
    } else if path.extension().is_some_and(|extension| extension == "rs") {
      out.push(path);
    }
  }
  Ok(())
}

/// One library crate's source, as [`walk`] found it.
struct Walked {
  /// The lint levels the crate root's own inner attributes set.
  root: Vec<Setting>,
  /// Each attribute that lowers `unsafe_code`: its file, its line, and where
  /// it sits.
  lowered: Vec<(PathBuf, usize, Placement)>,
  /// Each `mod` declaration whose file could not be found, described.
  unresolved: Vec<String>,
  /// How many files the module walk read.
  reached: usize,
  /// How many more `.rs` files under the root's directory it did not reach.
  unreached: usize,
}

/// Walks one crate's module tree from `crate_root`, then reads every `.rs`
/// file under the root's directory that the walk did not reach.
///
/// A file loaded as `name.rs` keeps its submodules in a directory of its own
/// name; the root, a `mod.rs` and a file named by `#[path]` keep theirs beside
/// them. That is rustc's rule, and the one [`resolve`] follows.
fn walk(workspace: &Path, crate_root: &Path) -> Result<Walked, Error> {
  let mut walked = Walked {
    root: Vec::new(),
    lowered: Vec::new(),
    unresolved: Vec::new(),
    reached: 0,
    unreached: 0,
  };
  let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
  let mut queue: Vec<(PathBuf, Vec<String>, bool)> =
    vec![(crate_root.to_path_buf(), Vec::new(), true)];
  while let Some((file, module, owns_dir)) = queue.pop() {
    if !seen.insert(canonical(&file)) {
      continue;
    }
    let scanned = scan(&tokenize(&read(&file)?));
    walked.reached += 1;
    if file == crate_root {
      walked.root = scanned.inner;
    }
    for lowered in scanned.lowered {
      let on = lowered.on.and_then(|relative| {
        let full: Vec<String> = module.iter().cloned().chain(relative).collect();
        if full.is_empty() { Err(ROOT) } else { Ok(full) }
      });
      walked.lowered.push((file.clone(), lowered.line, on));
    }
    for declared in &scanned.declared {
      match resolve(&file, owns_dir, declared) {
        Ok((child, child_owns_dir)) => {
          let path: Vec<String> = module
            .iter()
            .chain(&declared.inline)
            .cloned()
            .chain([declared.name.clone()])
            .collect();
          queue.push((child, path, child_owns_dir));
        }
        Err(why) => walked.unresolved.push(format!(
          "{}:{}: {why}",
          shown(workspace, &file),
          declared.line
        )),
      }
    }
  }
  if let Some(dir) = crate_root.parent() {
    let mut files = Vec::new();
    rust_files(dir, &mut files)?;
    files.sort();
    for file in files {
      if seen.contains(&canonical(&file)) {
        continue;
      }
      walked.unreached += 1;
      for lowered in scan(&tokenize(&read(&file)?)).lowered {
        walked
          .lowered
          .push((file.clone(), lowered.line, Err(UNREACHED)));
      }
    }
  }
  Ok(walked)
}

/// The file `declared`, a `mod name;` in `file`, names, and whether that file
/// keeps its own submodules beside it.
fn resolve(file: &Path, owns_dir: bool, declared: &Declared) -> Result<(PathBuf, bool), String> {
  let dir = file.parent().unwrap_or(Path::new(""));
  if let Some(path) = &declared.path {
    if !declared.inline.is_empty() {
      return Err(format!(
        "`#[path]` on `mod {}` inside an inline module, which unsafe-check does not follow",
        declared.name
      ));
    }
    return Ok((dir.join(path), true));
  }
  let mut base = dir.to_path_buf();
  if !owns_dir {
    base.push(file.file_stem().unwrap_or_default());
  }
  base.extend(&declared.inline);
  let flat = base.join(format!("{}.rs", declared.name));
  if flat.is_file() {
    return Ok((flat, false));
  }
  let nested = base.join(&declared.name).join("mod.rs");
  if nested.is_file() {
    return Ok((nested, true));
  }
  Err(format!(
    "`mod {}` is neither {} nor {}",
    declared.name,
    flat.display(),
    nested.display()
  ))
}

/// One token of Rust source: as much of the lexical grammar as finding
/// attributes and `mod` items needs, and no more.
#[derive(Clone, Debug, PartialEq)]
enum Tok {
  /// An identifier or a keyword; a raw identifier without its `r#`.
  Ident(String),
  /// The body of a plain or raw string literal, escapes as written. A
  /// `#[path]` value is the only one read.
  Str(String),
  /// Every other literal, and lifetimes and labels.
  Lit,
  /// One punctuation character, delimiters among them.
  Punct(char),
}

/// A [`Tok`] and the line it starts on.
#[derive(Debug)]
struct Token {
  tok: Tok,
  line: usize,
}

/// `source` as [`Token`]s, with comments and whitespace dropped.
fn tokenize(source: &str) -> Vec<Token> {
  let chars: Vec<char> = source.chars().collect();
  let at = |index: usize| chars.get(index).copied();
  let mut tokens = Vec::new();
  let mut line = 1;
  let mut i = 0;
  while let Some(c) = at(i) {
    let start = line;
    if c == '\n' {
      line += 1;
      i += 1;
    } else if c.is_whitespace() {
      i += 1;
    } else if c == '/' && at(i + 1) == Some('/') {
      while at(i).is_some_and(|next| next != '\n') {
        i += 1;
      }
    } else if c == '/' && at(i + 1) == Some('*') {
      let (end, newlines) = block_comment(&chars, i);
      line += newlines;
      i = end;
    } else if c == '"' {
      let (body, end, newlines) = cooked(&chars, i + 1);
      tokens.push(Token {
        tok: Tok::Str(body),
        line: start,
      });
      line += newlines;
      i = end;
    } else if c == '\'' {
      i = char_end(&chars, i).unwrap_or_else(|| ident_end(&chars, i + 1));
      tokens.push(Token {
        tok: Tok::Lit,
        line: start,
      });
    } else if c.is_ascii_digit() {
      i = number_end(&chars, i);
      tokens.push(Token {
        tok: Tok::Lit,
        line: start,
      });
    } else if c == '_' || c.is_alphabetic() {
      let end = ident_end(&chars, i);
      let word: String = chars[i..end].iter().collect();
      let (tok, next, newlines) = word_token(&chars, word, end);
      tokens.push(Token { tok, line: start });
      line += newlines;
      i = next;
    } else {
      tokens.push(Token {
        tok: Tok::Punct(c),
        line: start,
      });
      i += 1;
    }
  }
  tokens
}

/// The token that an identifier-shaped `word`, ending at `end`, starts: the
/// word itself, the literal it prefixes (`r"…"`, `br#"…"#`, `b"…"`, `c"…"`,
/// `b'…'`), or the raw identifier `r#word`. With the index just past it and
/// the newlines it spans.
fn word_token(chars: &[char], word: String, end: usize) -> (Tok, usize, usize) {
  let next = chars.get(end).copied();
  if matches!(word.as_str(), "r" | "br" | "cr")
    && matches!(next, Some('"' | '#'))
    && let Some((body, after, newlines)) = raw(chars, end)
  {
    let tok = if word == "r" {
      Tok::Str(body)
    } else {
      Tok::Lit
    };
    return (tok, after, newlines);
  }
  if word == "r" && next == Some('#') {
    let after = ident_end(chars, end + 1);
    let name: String = chars
      .get(end + 1..after)
      .unwrap_or_default()
      .iter()
      .collect();
    return (Tok::Ident(name), after, 0);
  }
  if matches!(word.as_str(), "b" | "c") && next == Some('"') {
    let (_, after, newlines) = cooked(chars, end + 1);
    return (Tok::Lit, after, newlines);
  }
  if word == "b"
    && next == Some('\'')
    && let Some(after) = char_end(chars, end)
  {
    return (Tok::Lit, after, 0);
  }
  (Tok::Ident(word), end, 0)
}

/// The index just past the identifier characters from `start`.
fn ident_end(chars: &[char], start: usize) -> usize {
  let mut i = start;
  while chars
    .get(i)
    .is_some_and(|c| *c == '_' || c.is_alphanumeric())
  {
    i += 1;
  }
  i
}

/// The index just past the numeric literal starting at `start`, suffix and
/// fraction included, stopping short of a `..` range.
fn number_end(chars: &[char], start: usize) -> usize {
  let mut i = start + 1;
  while let Some(&c) = chars.get(i) {
    let fraction = c == '.' && chars.get(i + 1).is_some_and(char::is_ascii_digit);
    if c.is_ascii_alphanumeric() || c == '_' || fraction {
      i += 1;
    } else {
      break;
    }
  }
  i
}

/// The index just past the block comment opening at `start`, nested comments
/// included, and the newlines it spans.
fn block_comment(chars: &[char], start: usize) -> (usize, usize) {
  let mut depth = 0usize;
  let mut newlines = 0;
  let mut i = start;
  while i < chars.len() {
    match (chars.get(i), chars.get(i + 1)) {
      (Some('/'), Some('*')) => {
        depth += 1;
        i += 2;
      }
      (Some('*'), Some('/')) => {
        depth = depth.saturating_sub(1);
        i += 2;
        if depth == 0 {
          return (i, newlines);
        }
      }
      (Some('\n'), _) => {
        newlines += 1;
        i += 1;
      }
      _ => i += 1,
    }
  }
  (i, newlines)
}

/// A `"…"` literal's body from `start`, just past its opening quote: the body,
/// the index just past the closing quote, and the newlines it spans.
fn cooked(chars: &[char], start: usize) -> (String, usize, usize) {
  let mut body = String::new();
  let mut newlines = 0;
  let mut i = start;
  while let Some(&c) = chars.get(i) {
    match c {
      '"' => return (body, i + 1, newlines),
      '\\' => {
        body.push(c);
        i += 1;
        if let Some(&escaped) = chars.get(i) {
          if escaped == '\n' {
            newlines += 1;
          }
          body.push(escaped);
          i += 1;
        }
      }
      _ => {
        if c == '\n' {
          newlines += 1;
        }
        body.push(c);
        i += 1;
      }
    }
  }
  (body, i, newlines)
}

/// A raw literal from `start`, at its first `#` or its opening quote: the body,
/// the index just past it, and the newlines it spans. `None` when `start` does
/// not open one.
fn raw(chars: &[char], start: usize) -> Option<(String, usize, usize)> {
  let mut i = start;
  let mut hashes = 0;
  while chars.get(i) == Some(&'#') {
    hashes += 1;
    i += 1;
  }
  if chars.get(i) != Some(&'"') {
    return None;
  }
  i += 1;
  let mut body = String::new();
  let mut newlines = 0;
  while let Some(&c) = chars.get(i) {
    if c == '"' && (1..=hashes).all(|offset| chars.get(i + offset) == Some(&'#')) {
      return Some((body, i + 1 + hashes, newlines));
    }
    if c == '\n' {
      newlines += 1;
    }
    body.push(c);
    i += 1;
  }
  Some((body, i, newlines))
}

/// The index just past the character literal whose opening quote is at
/// `quote`, or `None` when that quote opens a lifetime or a label instead.
fn char_end(chars: &[char], quote: usize) -> Option<usize> {
  match (chars.get(quote + 1), chars.get(quote + 2)) {
    (Some('\\'), _) => {
      let mut i = quote + 3;
      while let Some(&c) = chars.get(i) {
        if c == '\'' {
          return Some(i + 1);
        }
        i += 1;
      }
      Some(i)
    }
    (Some(_), Some('\'')) => Some(quote + 3),
    _ => None,
  }
}

/// A lint level an attribute sets, weakest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
  Allow,
  Expect,
  Warn,
  Deny,
  Forbid,
}

impl Level {
  /// The level an attribute named `word` sets, if it sets one.
  fn named(word: &str) -> Option<Self> {
    match word {
      "allow" => Some(Self::Allow),
      "expect" => Some(Self::Expect),
      "warn" => Some(Self::Warn),
      "deny" => Some(Self::Deny),
      "forbid" => Some(Self::Forbid),
      _ => None,
    }
  }

  /// Whether this level lets `unsafe` compile under a root's `deny`.
  fn lowers(self) -> bool {
    matches!(self, Self::Allow | Self::Expect | Self::Warn)
  }
}

/// One lint level one attribute sets, under the `cfg_attr` conditions it sits
/// in, outermost first.
#[derive(Debug)]
struct Setting {
  level: Level,
  /// The lint's path as written, without whitespace: `clippy::name`.
  lint: String,
  conditions: Vec<String>,
}

/// Every lint level `attribute`, the tokens between an attribute's brackets,
/// sets.
fn settings(attribute: &[Token]) -> Vec<Setting> {
  let mut found = Vec::new();
  collect_settings(attribute, &mut Vec::new(), &mut found);
  found
}

/// [`settings`], with the `cfg_attr` conditions entered so far.
fn collect_settings(attribute: &[Token], conditions: &mut Vec<String>, found: &mut Vec<Setting>) {
  if let Some(inner) = call(attribute, "cfg_attr") {
    let pieces = split_commas(inner);
    if let Some((condition, attributes)) = pieces.split_first() {
      conditions.push(spelled(condition));
      for nested in attributes {
        collect_settings(nested, conditions, found);
      }
      conditions.pop();
    }
    return;
  }
  let Some(Token {
    tok: Tok::Ident(word),
    ..
  }) = attribute.first()
  else {
    return;
  };
  let (Some(level), Some(inner)) = (Level::named(word), call(attribute, word)) else {
    return;
  };
  for piece in split_commas(inner) {
    // `reason = "…"`, which names no lint.
    if piece.iter().any(|token| token.tok == Tok::Punct('=')) {
      continue;
    }
    found.push(Setting {
      level,
      lint: spelled(piece),
      conditions: conditions.clone(),
    });
  }
}

/// The strongest level at which `settings` holds `lint` in every build that is
/// not a test build, when that level is `deny` or `forbid`: set
/// unconditionally, or under `cfg_attr(not(test), …)` and no other condition.
fn held(settings: &[Setting], lint: &str) -> Option<Level> {
  settings
    .iter()
    .filter(|setting| {
      setting.lint == lint && (setting.conditions.is_empty() || setting.conditions == [NOT_TEST])
    })
    .map(|setting| setting.level)
    .filter(|level| matches!(level, Level::Deny | Level::Forbid))
    .max()
}

/// The tokens inside `name(…)` when `tokens` is exactly that.
fn call<'a>(tokens: &'a [Token], name: &str) -> Option<&'a [Token]> {
  let first = tokens.first()?;
  if !matches!(&first.tok, Tok::Ident(word) if word == name) {
    return None;
  }
  if tokens.get(1)?.tok != Tok::Punct('(') {
    return None;
  }
  let close = closing(tokens, 1)?;
  if close + 1 != tokens.len() {
    return None;
  }
  tokens.get(2..close)
}

/// The index of the delimiter that closes the one at `open`. Every kind of
/// delimiter is counted, so a `]` inside parentheses does not close a bracket.
fn closing(tokens: &[Token], open: usize) -> Option<usize> {
  let mut depth = 0usize;
  for (index, token) in tokens.iter().enumerate().skip(open) {
    match &token.tok {
      Tok::Punct('(' | '[' | '{') => depth += 1,
      Tok::Punct(')' | ']' | '}') => {
        depth = depth.checked_sub(1)?;
        if depth == 0 {
          return Some(index);
        }
      }
      _ => {}
    }
  }
  None
}

/// `tokens` split at the commas outside any delimiter, with empty pieces
/// dropped.
fn split_commas(tokens: &[Token]) -> Vec<&[Token]> {
  let mut pieces = Vec::new();
  let mut depth = 0usize;
  let mut start = 0;
  for (index, token) in tokens.iter().enumerate() {
    match &token.tok {
      Tok::Punct('(' | '[' | '{') => depth += 1,
      Tok::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
      Tok::Punct(',') if depth == 0 => {
        pieces.push(&tokens[start..index]);
        start = index + 1;
      }
      _ => {}
    }
  }
  pieces.push(&tokens[start..]);
  pieces.retain(|piece| !piece.is_empty());
  pieces
}

/// `tokens` written back without whitespace: enough to compare a `cfg_attr`
/// condition or a lint path, and nothing more.
fn spelled(tokens: &[Token]) -> String {
  let mut text = String::new();
  for token in tokens {
    match &token.tok {
      Tok::Ident(word) => text.push_str(word),
      Tok::Str(body) => {
        text.push('"');
        text.push_str(body);
        text.push('"');
      }
      Tok::Lit => text.push('?'),
      Tok::Punct(c) => text.push(*c),
    }
  }
  text
}

/// What one file says, as [`scan`] reads it.
#[derive(Default)]
struct Scan {
  /// Its out-of-line `mod name;` items.
  declared: Vec<Declared>,
  /// Each attribute in it that lowers `unsafe_code`.
  lowered: Vec<Lowered>,
  /// The lint levels its top-level inner attributes set. Only a crate root's
  /// are read.
  inner: Vec<Setting>,
}

/// A `mod name;` item.
struct Declared {
  /// The inline modules it sits in, outermost first.
  inline: Vec<String>,
  name: String,
  /// The value of a `#[path = "…"]` on it.
  path: Option<String>,
  line: usize,
}

/// An attribute that lowers `unsafe_code`.
struct Lowered {
  line: usize,
  /// Where it sits, with the module path relative to the file's own module:
  /// empty for that module itself.
  on: Placement,
}

/// An enclosing delimiter, by what opened it.
#[derive(PartialEq)]
enum Frame {
  /// `mod name {`.
  Module(String),
  /// `name! {`, `name!(` or `name![`. Transparent: the body of a macro
  /// invoked in item position holds items of the module around it.
  Macro,
  /// Anything else: a function body, an `impl`, an expression.
  Other,
}

/// An outer attribute waiting for the item it sits on.
struct Pending {
  line: usize,
  lowers: bool,
  path: Option<String>,
}

/// Reads one file's tokens: its `mod` declarations, the attributes in it that
/// lower `unsafe_code` and what each sits on, and its inner attributes.
///
/// An outer attribute sits on the first token after it that is neither another
/// attribute nor a visibility: a `mod` there makes the attribute a module's,
/// and anything else does not.
fn scan(tokens: &[Token]) -> Scan {
  let mut out = Scan::default();
  let mut frames: Vec<Frame> = Vec::new();
  let mut pending: Vec<Pending> = Vec::new();
  let mut i = 0;
  while let Some(token) = tokens.get(i) {
    if let Some((attribute, inner, next)) = attribute_at(tokens, i) {
      let found = settings(attribute);
      let lowers = found
        .iter()
        .any(|setting| setting.lint == UNSAFE_CODE && setting.level.lowers());
      if inner {
        if lowers {
          out.lowered.push(Lowered {
            line: token.line,
            on: inner_target(&frames),
          });
        }
        if frames.is_empty() {
          out.inner.extend(found);
        }
      } else {
        pending.push(Pending {
          line: token.line,
          lowers,
          path: path_value(attribute),
        });
      }
      i = next;
      continue;
    }
    if is_word(token, "pub") {
      i += 1;
      if tokens
        .get(i)
        .is_some_and(|next| next.tok == Tok::Punct('('))
      {
        i = closing(tokens, i).map_or(tokens.len(), |close| close + 1);
      }
      continue;
    }
    let module = if is_word(token, "mod") {
      word_at(tokens, i + 1)
    } else {
      None
    };
    if !pending.is_empty() || module.is_some() {
      let item_level = frames.iter().all(|frame| *frame != Frame::Other);
      let inline = inline_modules(&frames);
      let path = pending.iter().find_map(|attribute| attribute.path.clone());
      for attribute in pending.drain(..) {
        if attribute.lowers {
          let on: Placement = match &module {
            Some(name) if item_level => Ok(inline.iter().cloned().chain([name.clone()]).collect()),
            Some(_) => Err(IN_A_BODY),
            None => Err(NOT_A_MODULE),
          };
          out.lowered.push(Lowered {
            line: attribute.line,
            on,
          });
        }
      }
      if let Some(name) = module {
        match tokens.get(i + 2).map(|next| &next.tok) {
          Some(Tok::Punct(';')) => {
            if item_level {
              out.declared.push(Declared {
                inline,
                name,
                path,
                line: token.line,
              });
            }
            i += 3;
          }
          Some(Tok::Punct('{')) => {
            frames.push(Frame::Module(name));
            i += 3;
          }
          _ => i += 2,
        }
        continue;
      }
    }
    match &token.tok {
      Tok::Punct('{' | '(' | '[') => {
        let invoked = i > 0 && tokens[i - 1].tok == Tok::Punct('!');
        frames.push(if invoked { Frame::Macro } else { Frame::Other });
      }
      Tok::Punct('}' | ')' | ']') => {
        frames.pop();
      }
      _ => {}
    }
    i += 1;
  }
  out
}

/// The attribute starting at `index`, if one does: the tokens between its
/// brackets, whether it is an inner attribute, and the index just past it.
fn attribute_at(tokens: &[Token], index: usize) -> Option<(&[Token], bool, usize)> {
  if tokens.get(index)?.tok != Tok::Punct('#') {
    return None;
  }
  let inner = tokens.get(index + 1)?.tok == Tok::Punct('!');
  let open = if inner { index + 2 } else { index + 1 };
  if tokens.get(open)?.tok != Tok::Punct('[') {
    return None;
  }
  let close = closing(tokens, open)?;
  Some((tokens.get(open + 1..close)?, inner, close + 1))
}

/// The module an inner attribute inside `frames` sits on, relative to the
/// file's own module.
fn inner_target(frames: &[Frame]) -> Placement {
  match frames.last() {
    None => Ok(Vec::new()),
    Some(Frame::Module(_)) if frames.iter().all(|frame| *frame != Frame::Other) => {
      Ok(inline_modules(frames))
    }
    Some(_) => Err(IN_A_BODY),
  }
}

/// The names of the inline modules in `frames`, outermost first.
fn inline_modules(frames: &[Frame]) -> Vec<String> {
  frames
    .iter()
    .filter_map(|frame| match frame {
      Frame::Module(name) => Some(name.clone()),
      Frame::Macro | Frame::Other => None,
    })
    .collect()
}

/// The value of `path = "…"`, when `attribute` is exactly that.
fn path_value(attribute: &[Token]) -> Option<String> {
  match attribute {
    [
      Token {
        tok: Tok::Ident(key),
        ..
      },
      Token {
        tok: Tok::Punct('='),
        ..
      },
      Token {
        tok: Tok::Str(path),
        ..
      },
    ] if key == "path" => Some(path.clone()),
    _ => None,
  }
}

/// Whether `token` is the identifier `word`.
fn is_word(token: &Token, word: &str) -> bool {
  matches!(&token.tok, Tok::Ident(found) if found == word)
}

/// The identifier at `index`, if there is one.
fn word_at(tokens: &[Token], index: usize) -> Option<String> {
  match tokens.get(index).map(|token| &token.tok) {
    Some(Tok::Ident(word)) => Some(word.clone()),
    _ => None,
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Each attribute in `source` that lowers `unsafe_code`: its line, and the
  /// module it sits on or why it sits on none.
  fn lowered(source: &str) -> Vec<(usize, Placement)> {
    scan(&tokenize(source))
      .lowered
      .into_iter()
      .map(|lowered| (lowered.line, lowered.on))
      .collect()
  }

  /// A module path from its segments.
  fn path(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| part.to_string()).collect()
  }

  // The reason this reads tokens rather than lines. Every one of these spells
  // the attribute, and none of them is one: a scanner that matched text would
  // flag this file's own prose, the doc comments that explain the rule, and
  // any string that quotes it.
  #[test]
  fn an_attribute_in_a_comment_or_a_literal_is_not_one() {
    let source = r###"
// #[allow(unsafe_code)] mod a;
/* #[allow(unsafe_code)] /* nested */ mod b; */
/// #[allow(unsafe_code)]
const C: &str = "#[allow(unsafe_code)] mod c;";
const D: &str = r#"#[allow(unsafe_code)] mod d;"#;
const E: &[u8] = b"#[allow(unsafe_code)]";
const F: char = '#';
const G: char = '\'';
fn f<'a>(x: &'a str) -> &'a str { x }
"###;
    assert_eq!(lowered(source), Vec::new());
    assert!(scan(&tokenize(source)).declared.is_empty());
  }

  // Every way an allowed module is written in this workspace: bare, among
  // other lints with a reason, behind a visibility and other attributes,
  // nested inline, and inside a macro invocation, as websocket-proto's
  // `cfg_heap! { mod backend; }` is.
  #[test]
  fn an_attribute_names_the_module_it_sits_on() {
    let source = "\
#[allow(unsafe_code)]
mod flat;
#[cfg(feature = \"x\")]
#[allow(dead_code, unsafe_code, reason = \"why\")]
pub(crate) mod with_others;
mod outer {
  #[expect(unsafe_code)]
  pub mod inner {}
}
cfg_heap! {
  #[cfg_attr(test, allow(unsafe_code))]
  mod behind_a_macro;
}
";
    assert_eq!(
      lowered(source),
      vec![
        (1, Ok(path(&["flat"]))),
        (4, Ok(path(&["with_others"]))),
        (7, Ok(path(&["outer", "inner"]))),
        (11, Ok(path(&["behind_a_macro"]))),
      ]
    );
  }

  #[test]
  fn an_attribute_on_anything_but_a_module_is_refused() {
    let source = "\
#[allow(unsafe_code)]
fn f() {
  #[allow(unsafe_code)]
  let x = 1;
  #[allow(unsafe_code)]
  mod in_a_body {}
}
#[warn(unsafe_code)]
impl T {}
";
    assert_eq!(
      lowered(source),
      vec![
        (1, Err(NOT_A_MODULE)),
        (3, Err(NOT_A_MODULE)),
        (5, Err(IN_A_BODY)),
        (8, Err(NOT_A_MODULE)),
      ]
    );
  }

  // The file's own module: what `walk` turns into the module the file is, or
  // into a refusal when that module is the crate root.
  #[test]
  fn an_inner_attribute_names_its_own_module() {
    assert_eq!(
      lowered("#![allow(unsafe_code)]\n"),
      vec![(1, Ok(Vec::new()))]
    );
    assert_eq!(
      lowered("mod a {\n  #![allow(unsafe_code)]\n}\n"),
      vec![(2, Ok(path(&["a"])))]
    );
    assert_eq!(
      lowered("fn f() {\n  #![allow(unsafe_code)]\n}\n"),
      vec![(2, Err(IN_A_BODY))]
    );
  }

  // The refuting side: levels that RAISE the lint, other lints, and a tool lint
  // that only shares the name are not lowering it, and must not be reported.
  #[test]
  fn only_a_level_that_lets_unsafe_compile_counts() {
    let source = "\
#[deny(unsafe_code)]
mod a;
#[forbid(unsafe_code)]
mod b;
#[allow(dead_code)]
mod c;
#[allow(clippy::unsafe_code)]
mod d;
#[cfg_attr(test, deny(unsafe_code))]
mod e;
";
    assert_eq!(lowered(source), Vec::new());
    assert_eq!(scan(&tokenize(source)).declared.len(), 5);
  }

  #[test]
  fn a_root_holds_the_lint_unconditionally_or_outside_tests() {
    for (source, expected) in [
      ("#![forbid(unsafe_code)]", Some(Level::Forbid)),
      ("#![deny(unsafe_code)]", Some(Level::Deny)),
      (
        "#![cfg_attr(not(test), forbid(unsafe_code))]\n#![cfg_attr(test, deny(unsafe_code))]",
        Some(Level::Forbid),
      ),
      (
        "#![cfg_attr(\n  not( test ),\n  deny(\n    unsafe_code,\n  )\n)]",
        Some(Level::Deny),
      ),
      ("#![cfg_attr(test, deny(unsafe_code))]", None),
      ("#![cfg_attr(feature = \"std\", forbid(unsafe_code))]", None),
      ("#![allow(unsafe_code)]", None),
      ("//! #![forbid(unsafe_code)]", None),
      ("", None),
    ] {
      assert_eq!(
        held(&scan(&tokenize(source)).inner, UNSAFE_CODE),
        expected,
        "{source}"
      );
    }
  }

  #[test]
  fn a_listed_crate_holds_both_unsafe_lints() {
    let root = scan(&tokenize(
      "#![deny(unsafe_code)]\n#![deny(unsafe_op_in_unsafe_fn)]\n\
       #![deny(clippy::undocumented_unsafe_blocks)]\n",
    ))
    .inner;
    for lint in LISTED_LINTS {
      assert_eq!(held(&root, lint), Some(Level::Deny), "{lint}");
    }
    let root = scan(&tokenize("#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]\n")).inner;
    assert_eq!(held(&root, LISTED_LINTS[0]), Some(Level::Deny));
    assert_eq!(held(&root, LISTED_LINTS[1]), None);
  }

  // The module tree on disk: a `name.rs` keeps its submodules in `name/`, a
  // `mod.rs` and a `#[path]` file beside themselves, an inline module adds a
  // directory, and a macro's body is transparent. A file no `mod` reaches is
  // still read, and an attribute in it fails; a declaration with no file is
  // reported rather than skipped.
  #[test]
  fn the_walk_follows_mod_files_paths_and_macros_and_reads_the_rest() {
    let dir = std::env::temp_dir().join(format!("xtask-unsafe-check-walk-{}", std::process::id()));
    fs::remove_dir_all(&dir).ok();
    let src = dir.join("src");
    for (file, text) in [
      (
        "lib.rs",
        "#![deny(unsafe_code)]\nmod a;\n#[path = \"elsewhere.rs\"]\nmod b;\ncfg_heap! {\n  \
         mod c;\n}\nmod d {\n  mod e;\n}\nmod missing;\n",
      ),
      ("a.rs", "#[allow(unsafe_code)]\nmod nested;\n"),
      ("a/nested.rs", "fn f() {}\n"),
      ("elsewhere.rs", "#![allow(unsafe_code)]\n"),
      ("c/mod.rs", "#[allow(unsafe_code)]\nmod deeper;\n"),
      ("c/deeper.rs", ""),
      ("d/e.rs", "#![expect(unsafe_code)]\n"),
      ("orphan.rs", "#[allow(unsafe_code)]\nmod nowhere;\n"),
    ] {
      let target = src.join(file);
      fs::create_dir_all(target.parent().expect("a parent directory"))
        .expect("a scratch directory");
      fs::write(target, text).expect("a scratch file");
    }
    let walked = walk(&dir, &src.join("lib.rs"));
    fs::remove_dir_all(&dir).ok();
    let walked = walked.expect("the walk");
    let mut found: Vec<(String, usize, Result<String, &str>)> = walked
      .lowered
      .iter()
      .map(|(file, line, on)| {
        (
          site(file.strip_prefix(&dir).unwrap_or(file)),
          *line,
          on.clone().map(|module| module.join("::")),
        )
      })
      .collect();
    found.sort();
    assert_eq!(
      found,
      vec![
        ("src/a.rs".to_string(), 1, Ok("a::nested".to_string())),
        ("src/c/mod.rs".to_string(), 1, Ok("c::deeper".to_string())),
        ("src/d/e.rs".to_string(), 1, Ok("d::e".to_string())),
        ("src/elsewhere.rs".to_string(), 1, Ok("b".to_string())),
        ("src/orphan.rs".to_string(), 1, Err(UNREACHED)),
      ]
    );
    assert_eq!(walked.root.len(), 1, "the root's own inner attribute");
    assert_eq!((walked.reached, walked.unreached), (7, 1));
    assert_eq!(walked.unresolved.len(), 1, "{:?}", walked.unresolved);
  }

  #[test]
  fn the_allowlist_is_a_crate_and_a_module_per_line() {
    let parsed =
      parse_allowlist("# a comment\n\nunsafe-canary defects # why\nh1-proto head::scan\n")
        .expect("a valid list");
    assert_eq!(
      parsed,
      vec![
        Entry {
          krate: "unsafe-canary".to_string(),
          module: path(&["defects"]),
          line: 3,
        },
        Entry {
          krate: "h1-proto".to_string(),
          module: path(&["head", "scan"]),
          line: 4,
        },
      ]
    );
    for refused in [
      "unsafe-canary",
      "unsafe-canary defects extra",
      "unsafe-canary crate::defects",
      "unsafe-canary a::::b",
      "unsafe-canary 1a",
      "un$afe defects",
      "a b\na b",
    ] {
      assert!(parse_allowlist(refused).is_err(), "{refused}");
    }
  }

  fn library(name: &str, lib: bool, deps: &[&str]) -> Package {
    Package {
      name: name.to_string(),
      dir: PathBuf::from(name),
      lib: lib.then(|| PathBuf::from(name).join("src").join("lib.rs")),
      deps: deps.iter().map(|dep| dep.to_string()).collect(),
    }
  }

  // The union the sanitizer and valgrind jobs run over. A dependency counts
  // by its package name under either spelling, only a LIBRARY joins, and only
  // a DIRECT dependency puts a crate in: `formdata-proto` reaches `memchr`
  // only through `http-semantics`, whose own run covers that code.
  #[test]
  fn the_gate_set_adds_every_library_that_depends_on_a_simd_crate() {
    let packages = [
      library("unsafe-canary", true, &[]),
      library("h1-proto", true, &["fearless-simd", "http-semantics"]),
      library("http-semantics", true, &["memchr"]),
      library("formdata-proto", true, &["http-semantics"]),
      library("xtask", false, &["memchr"]),
    ];
    let entries = parse_allowlist("unsafe-canary defects\n").expect("a valid list");
    let simd = parse_names("fearless_simd\nmemchr\n").expect("a valid list");
    let sets = gate_sets(&packages, &entries, &simd);
    assert_eq!(sets.gate, ["h1-proto", "http-semantics", "unsafe-canary"]);
    assert_eq!(sets.miri, ["unsafe-canary"]);
    assert!(parse_names("memchr\nmemchr\n").is_err());
    assert!(parse_names("fearless_simd\nfearless-simd\n").is_err());
  }

  #[test]
  fn a_package_keeps_its_library_root_and_its_normal_dependencies() {
    let value = json::parse(
      r#"{
        "name": "h1-proto",
        "manifest_path": "/w/h1-proto/Cargo.toml",
        "targets": [
          {"kind": ["test"], "src_path": "/w/h1-proto/tests/a.rs"},
          {"kind": ["lib"], "src_path": "/w/h1-proto/src/lib.rs"}
        ],
        "dependencies": [
          {"name": "memchr", "kind": null, "target": "cfg(target_arch = \"x86_64\")"},
          {"name": "httparse", "kind": "dev", "target": null},
          {"name": "cc", "kind": "build", "target": null},
          {"name": "fearless_simd", "kind": null, "target": null, "rename": "simd"}
        ]
      }"#,
    )
    .expect("valid JSON");
    let package = package(&value).expect("a package");
    assert_eq!(package.name, "h1-proto");
    assert_eq!(package.dir, PathBuf::from("/w/h1-proto"));
    assert_eq!(package.lib, Some(PathBuf::from("/w/h1-proto/src/lib.rs")));
    assert_eq!(package.deps, ["memchr", "fearless_simd"]);
  }

  // A step counts when it runs the targets AND runs them from the crate's
  // directory; listing them, or running another job's, does not.
  #[test]
  fn a_fuzz_step_is_found_by_its_working_directory_and_its_command() {
    let workflow = "\
jobs:
  fuzz-smoke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: one
        working-directory: websocket-proto
        run: |
          for target in $(cargo fuzz list); do
            cargo fuzz run \"$target\"
          done
      - name: listed only
        working-directory: h1-proto
        run: cargo fuzz list
      - name: a canary
        working-directory: tests/unsafe-canary
        run: cargo fuzz run oob
  # the next job's comment
  no-panic:
    steps:
      - working-directory: h3-proto
        run: cargo fuzz run x
";
    assert_eq!(
      fuzzed_dirs(workflow, FUZZ_JOB),
      ["websocket-proto", "tests/unsafe-canary"]
    );

    let root = crate::workspace_root().expect("workspace root");
    let real = fs::read_to_string(root.join(WORKFLOW)).expect("the workflow");
    let dirs = fuzzed_dirs(&real, FUZZ_JOB);
    for dir in ["mdns-proto", "hick-udp", "hick-compio"] {
      assert!(dirs.iter().any(|found| found == dir), "{dir}: {dirs:?}");
    }
  }

  #[test]
  fn a_fuzz_manifest_declares_its_targets_in_bin_tables() {
    let manifest = "\
[package]
name = \"x-fuzz\"

[[bin]]
name = \"a\"
path = \"fuzz_targets/a.rs\"
test = false

[[bin]]
name = \"b\"
path = \"fuzz_targets/b.rs\"

[workspace]
";
    assert_eq!(
      fuzz_paths(manifest),
      ["fuzz_targets/a.rs", "fuzz_targets/b.rs"]
    );
    assert!(fuzz_paths("[package]\nname = \"x\"\npath = \"not-a-bin.rs\"\n").is_empty());
  }

  // The whole check against the real tree.
  #[test]
  fn this_workspace_meets_its_own_unsafe_policy() {
    let root = crate::workspace_root().expect("workspace root");
    let packages = packages(&root).expect("cargo metadata");
    let entries = read_allowlist(&root).expect("the allowlist");
    let simd = read_simd_deps(&root).expect("the SIMD dependencies");
    let workflow = fs::read_to_string(root.join(WORKFLOW)).expect("the workflow");
    let mut report = Report::new("unsafe-check");
    check(&root, &packages, &entries, &simd, &workflow, &mut report).expect("the check runs");
    assert!(report.failures.is_empty(), "{:#?}", report.failures);
    let sets = gate_sets(&packages, &entries, &simd);
    assert!(sets.miri.iter().any(|name| name == "hick-udp"));
    assert!(sets.miri.iter().any(|name| name == "hick-compio"));
  }
}
