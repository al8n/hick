//! `cargo run -p xtask -- changelog-check [--require-tags]` — verifies
//! `CHANGELOG.md` structure and prevents unreleased versions from being claimed
//! under `# RELEASED` without matching git tags.

use crate::{Error, report::Report};
use std::{collections::BTreeSet, fs, path::Path, process::Command};

/// A `major.minor.patch` semantic version triple.
type Semver = (u64, u64, u64);

/// Verifies `CHANGELOG.md` in the workspace root against local git release tags.
pub fn run(require_tags: bool) -> Result<(), Error> {
  let root = crate::workspace_root()?;
  let path = root.join("CHANGELOG.md");
  let text =
    fs::read_to_string(&path).map_err(|err| format!("could not read {}: {err}", path.display()))?;
  let tags = read_git_tags(&root)?;
  let mut report = Report::new("changelog-check");
  check_changelog(&text, &tags, &mut report);
  report.finish(require_tags)
}

/// Reads `git tag --list` from `workspace`.
fn read_git_tags(workspace: &Path) -> Result<Vec<String>, Error> {
  let output = Command::new("git")
    .current_dir(workspace)
    .args(["tag", "--list"])
    .output()
    .map_err(|err| format!("could not run `git tag --list`: {err}"))?;
  if !output.status.success() {
    return Err(
      format!(
        "`git tag --list` failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
      )
      .into(),
    );
  }
  let text = String::from_utf8_lossy(&output.stdout);
  Ok(
    text
      .lines()
      .map(str::trim)
      .filter(|line| !line.is_empty())
      .map(str::to_string)
      .collect(),
  )
}

/// Parses a `major.minor.patch` triple without trailing punctuation.
fn parse_semver(token: &str) -> Option<Semver> {
  let clean = token.trim_matches(|c: char| matches!(c, ',' | '.' | ';' | ')' | '(' | ':'));
  let mut parts = clean.split('.');
  let major = parts.next()?.parse::<u64>().ok()?;
  let minor = parts.next()?.parse::<u64>().ok()?;
  let patch = parts.next()?.parse::<u64>().ok()?;
  if parts.next().is_some() {
    return None;
  }
  Some((major, minor, patch))
}

/// Extracts all `v<major>.<minor>.<patch>` release tags.
fn parse_release_tags(tags: &[String]) -> BTreeSet<Semver> {
  tags
    .iter()
    .filter_map(|tag| tag.strip_prefix('v').and_then(parse_semver))
    .collect()
}

/// Extracts every `` `hick` <X.Y.Z> `` version mentioned inside a
/// `Published crates:` paragraph.
fn extract_published_hick_versions(paragraph: &str) -> Vec<Semver> {
  let mut out = Vec::new();
  let mut tokens = paragraph.split_whitespace().peekable();
  while let Some(tok) = tokens.next() {
    if tok == "`hick`"
      && let Some(next) = tokens.peek()
      && let Some(ver) = parse_semver(next)
    {
      out.push(ver);
      tokens.next();
    }
  }
  out
}

/// Formats a semver triple as `major.minor.patch`.
fn fmt_semver((major, minor, patch): Semver) -> String {
  format!("{major}.{minor}.{patch}")
}

/// One `## …` section parsed beneath `# RELEASED`.
struct ReleasedSection {
  line: usize,
  title: String,
  has_published: bool,
  hick_versions: Vec<Semver>,
}

/// Pure changelog validator, tested independently of live git state.
fn check_changelog(text: &str, tags: &[String], report: &mut Report) {
  let mut in_fence = false;
  let mut unreleased_lines: Vec<usize> = Vec::new();
  let mut released_lines: Vec<usize> = Vec::new();
  let mut in_released = false;
  let mut released_sections: Vec<ReleasedSection> = Vec::new();
  let mut reading_published = false;
  let mut published_buf = String::new();

  let flush_published = |reading: &mut bool, buf: &mut String, sections: &mut [ReleasedSection]| {
    if *reading {
      if let Some(last) = sections.last_mut() {
        last.has_published = true;
        last
          .hick_versions
          .extend(extract_published_hick_versions(buf));
      }
      buf.clear();
      *reading = false;
    }
  };

  for (idx, raw) in text.lines().enumerate() {
    let line_no = idx + 1;
    let trimmed = raw.trim();
    if trimmed.starts_with("```") {
      in_fence = !in_fence;
      continue;
    }
    if in_fence {
      continue;
    }

    if let Some(h1) = raw.strip_prefix("# ") {
      flush_published(
        &mut reading_published,
        &mut published_buf,
        &mut released_sections,
      );
      let title = h1.trim();
      match title {
        "UNRELEASED" => {
          unreleased_lines.push(line_no);
          in_released = false;
        }
        "RELEASED" => {
          released_lines.push(line_no);
          in_released = true;
        }
        other => {
          report.fail(format!(
            "CHANGELOG.md:{line_no}: unexpected H1 heading `# {other}`.\n  \
             Only `# UNRELEASED` and `# RELEASED` are valid top-level headings."
          ));
          in_released = other.starts_with("RELEASED");
        }
      }
      continue;
    }

    if !in_released {
      continue;
    }

    if let Some(h2) = raw.strip_prefix("## ") {
      flush_published(
        &mut reading_published,
        &mut published_buf,
        &mut released_sections,
      );
      released_sections.push(ReleasedSection {
        line: line_no,
        title: h2.trim().to_string(),
        has_published: false,
        hick_versions: Vec::new(),
      });
      continue;
    }

    if trimmed.starts_with("Published crates:") {
      reading_published = true;
      published_buf.clear();
      published_buf.push_str(trimmed);
      published_buf.push(' ');
    } else if reading_published {
      if trimmed.is_empty() {
        flush_published(
          &mut reading_published,
          &mut published_buf,
          &mut released_sections,
        );
      } else {
        published_buf.push_str(trimmed);
        published_buf.push(' ');
      }
    }
  }
  flush_published(
    &mut reading_published,
    &mut published_buf,
    &mut released_sections,
  );

  if unreleased_lines.len() != 1 {
    report.fail(format!(
      "CHANGELOG.md: expected exactly one `# UNRELEASED` heading, found {}.",
      unreleased_lines.len()
    ));
  }
  if released_lines.len() > 1 {
    report.fail(format!(
      "CHANGELOG.md: expected at most one `# RELEASED` heading, found {}.",
      released_lines.len()
    ));
  }
  if let (Some(&unrel), Some(&rel)) = (unreleased_lines.first(), released_lines.first())
    && rel < unrel
  {
    report.fail(format!(
      "CHANGELOG.md:{rel}: `# RELEASED` appears before `# UNRELEASED` (line {unrel}).\n  \
       Keep pending changes at the top under `# UNRELEASED` and published releases below `# RELEASED`."
    ));
  }

  let release_tags = parse_release_tags(tags);
  let max_tag = release_tags.iter().copied().max();
  if release_tags.is_empty() {
    report.skip(
      "changelog-tags",
      "no `vX.Y.Z` git tags found in local checkout (run `git fetch --tags`)",
    );
  }

  for section in &released_sections {
    if !section.has_published {
      report.fail(format!(
        "CHANGELOG.md:{}: released section `## {}` has no `Published crates:` line.",
        section.line, section.title
      ));
    }
    if let Some(first_token) = section.title.split_whitespace().next()
      && let Some(ver) = parse_semver(first_token)
      && !release_tags.is_empty()
      && !release_tags.contains(&ver)
    {
      report.fail(format!(
        "CHANGELOG.md:{}: released section `## {}` has no matching git tag `v{}`.",
        section.line,
        section.title,
        fmt_semver(ver)
      ));
    }
    if let Some(highest) = max_tag {
      for &ver in &section.hick_versions {
        if ver > highest {
          report.fail(format!(
            "CHANGELOG.md:{}: `## {}` claims `hick` {} is released, \
             but the highest git release tag is `v{}`.",
            section.line,
            section.title,
            fmt_semver(ver),
            fmt_semver(highest)
          ));
        }
      }
    }
  }

  report.checked(format!(
    "headings: {} `# UNRELEASED`, {} `# RELEASED`, {} released section(s), {} `v*` git tag(s)",
    unreleased_lines.len(),
    released_lines.len(),
    released_sections.len(),
    release_tags.len()
  ));
}

#[cfg(test)]
mod tests {
  use super::*;

  fn sample_tags() -> Vec<String> {
    vec!["v0.1.0".to_string(), "v0.2.0".to_string()]
  }

  #[test]
  fn valid_changelog_passes() {
    let text = "\
# UNRELEASED

## Pending work

- Something staged for 0.3.0.

# RELEASED

## Drop the heapless tier (June 8th, 2026)

Published crates: `mdns-proto` 0.3.0, `hick` 0.2.0.

## 0.1.0 (June 6th, 2026)

Published crates: `hick` 0.1.0, `mdns-proto` 0.2.0.
";
    let mut report = Report::new("changelog-check");
    check_changelog(text, &sample_tags(), &mut report);
    assert!(report.failures.is_empty(), "{:?}", report.failures);
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
  }

  #[test]
  fn rejects_annotated_released_heading_and_untagged_version() {
    let text = "\
# RELEASED — Dual-stack partial delivery (July 30th, 2026)

## Dual-stack partial delivery

Published crates: `mdns-proto` 0.4.0, `hick` 0.3.0.

# UNRELEASED
";
    let mut report = Report::new("changelog-check");
    check_changelog(text, &sample_tags(), &mut report);
    assert!(
      report
        .failures
        .iter()
        .any(|f| f.contains("unexpected H1 heading")),
      "expected unexpected H1 heading failure, got {:?}",
      report.failures
    );
    assert!(
      report
        .failures
        .iter()
        .any(|f| f.contains("claims `hick` 0.3.0 is released")),
      "expected untagged version failure, got {:?}",
      report.failures
    );
  }

  #[test]
  fn rejects_released_above_unreleased() {
    let text = "\
# RELEASED

## 0.1.0 (June 6th, 2026)

Published crates: `hick` 0.1.0.

# UNRELEASED
";
    let mut report = Report::new("changelog-check");
    check_changelog(text, &sample_tags(), &mut report);
    assert!(
      report
        .failures
        .iter()
        .any(|f| f.contains("appears before `# UNRELEASED`")),
      "{:?}",
      report.failures
    );
  }

  #[test]
  fn rejects_untagged_semver_section_heading_under_released() {
    let text = "\
# UNRELEASED

# RELEASED

## 0.3.0 (July 30th, 2026)

Published crates: `hick` 0.3.0.
";
    let mut report = Report::new("changelog-check");
    check_changelog(text, &sample_tags(), &mut report);
    assert!(
      report
        .failures
        .iter()
        .any(|f| f.contains("no matching git tag `v0.3.0`")),
      "{:?}",
      report.failures
    );
  }

  #[test]
  fn rejects_released_section_without_published_crates_line() {
    let text = "\
# UNRELEASED

# RELEASED

## Unreleased note accidentally placed under released

- Oops.
";
    let mut report = Report::new("changelog-check");
    check_changelog(text, &sample_tags(), &mut report);
    assert!(
      report
        .failures
        .iter()
        .any(|f| f.contains("has no `Published crates:` line")),
      "{:?}",
      report.failures
    );
  }

  #[test]
  fn real_workspace_changelog_passes_structure_check() {
    let root = crate::workspace_root().expect("workspace root");
    let text = fs::read_to_string(root.join("CHANGELOG.md")).expect("CHANGELOG.md");
    let mut report = Report::new("changelog-check");
    check_changelog(&text, &sample_tags(), &mut report);
    assert!(report.failures.is_empty(), "{:?}", report.failures);
  }
}
