//! `smart-env scan [--staged | --history]` (F06 10,
//! [[Plany/scan - Plan wdrożenia]]): `.env` files, known key formats and
//! exact values from the vault in the repository. Reports file, line and
//! variable name, never a value or the matched line.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::json;
use smart_env_vault::{DeviceKey, EnvironmentInfo, SecretValue, Vault};
use zeroize::Zeroizing;

use crate::hook::display;
use crate::init::{EXCLUDED, environment_of};
use crate::keys::device_key;
use crate::target::{self, no_current_directory};
use crate::variables::print_json;
use crate::{CliError, Context, EnvRef, Exit, ProjectFile};

/// Values shorter than this many characters are not searched for: `true`,
/// `3000` or `dev` would only give false alarms.
const MIN_VALUE_CHARS: usize = 8;

/// Like git: a file with a zero byte this early is binary and skipped.
const BINARY_PROBE: usize = 8000;

/// Where `scan` looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Files of the work tree (or of the project directory without git).
    Tree,
    /// Content staged for the next commit.
    Staged,
    /// Every blob any commit added.
    History,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Staged => "staged",
            Self::History => "history",
        }
    }
}

/// One value to look for, with every variable that holds it.
struct Needle {
    value: SecretValue,
    names: Vec<String>,
    environments: Vec<String>,
}

/// A file (or blob) to search, with what git knows about it.
struct Source {
    path: String,
    content: Zeroizing<Vec<u8>>,
    /// Commit that added this content (`--history`), abbreviated.
    commit: Option<String>,
    tracked: Option<bool>,
    ignored: Option<bool>,
}

enum Kind {
    /// A plaintext `.env` file; `commits` in history.
    EnvFile { commits: Option<usize> },
    /// An exact value from the vault (index into the needles).
    Value(usize),
    /// A known key format, by label.
    Pattern(&'static str),
}

struct Finding {
    path: String,
    line: Option<usize>,
    commit: Option<String>,
    tracked: Option<bool>,
    ignored: Option<bool>,
    kind: Kind,
}

/// `smart-env scan [--env [PROJECT/]ENV] [--staged | --history]`.
///
/// Values: current values of every environment of the project (or of
/// `--env`). Files: the work tree (default), the index (`--staged`) or every
/// commit (`--history`). Exit 1 when something is found.
pub(crate) fn scan(
    ctx: &mut Context<'_>,
    json: bool,
    env: Option<&EnvRef>,
    staged: bool,
    history: bool,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let mode = if staged {
        Mode::Staged
    } else if history {
        Mode::History
    } else {
        Mode::Tree
    };
    let (vault, target) = target::resolve(ctx, env)?;
    let environments: Vec<EnvironmentInfo> = match env {
        Some(_) => vec![target.environment.clone()],
        None => vault.environments(target.project_id)?,
    };
    let cwd = ctx.current_dir.clone().ok_or_else(no_current_directory)?;
    let repository = git_root(&cwd);
    let root = match (repository.is_some(), mode) {
        (true, _) => repository.clone().unwrap_or_default(),
        (false, Mode::Tree) => project_root(&cwd),
        (false, Mode::Staged | Mode::History) => return Err(not_a_repository(mode)),
    };
    let key = device_key(ctx)?;
    let values = Values::read(&vault, &environments, &key)?;
    drop(vault);

    let in_repository = repository.is_some();
    let (sources, mut findings) = match mode {
        Mode::Tree if in_repository => work_tree(&root),
        Mode::Tree => (directory(&root), Vec::new()),
        Mode::Staged => (staged_files(&root), Vec::new()),
        Mode::History => history_blobs(&root),
    };
    for source in &sources {
        if mode != Mode::History && is_env_file(&source.path) {
            findings.push(Finding {
                path: source.path.clone(),
                line: None,
                commit: None,
                tracked: source.tracked,
                ignored: source.ignored,
                kind: Kind::EnvFile { commits: None },
            });
        }
        findings.extend(search(source, &values.needles));
    }
    findings.sort_by(|a, b| {
        (&a.path, a.line, a.commit.as_deref(), kind_rank(&a.kind)).cmp(&(
            &b.path,
            b.line,
            b.commit.as_deref(),
            kind_rank(&b.kind),
        ))
    });

    let report = Report {
        mode,
        root: &root,
        shown_root: display(&root, ctx.shell.home.as_deref()),
        project: &target.project,
        environments: environments.iter().map(|env| env.name.as_str()).collect(),
        files: sources.len(),
        values: &values,
        findings: &findings,
    };
    if json {
        print_json(out, report.json());
    } else {
        report.print(out);
    }
    Ok(if findings.is_empty() {
        Exit::Success
    } else {
        Exit::Failure
    })
}

// --- values ---

struct Values {
    needles: Vec<Needle>,
    /// Checked (environment, name) pairs.
    checked: usize,
    /// Values too short to check.
    short: usize,
}

impl Values {
    /// Current values of `environments`, grouped by value.
    fn read(
        vault: &Vault,
        environments: &[EnvironmentInfo],
        key: &DeviceKey,
    ) -> Result<Self, CliError> {
        let mut values = Self {
            needles: Vec::new(),
            checked: 0,
            short: 0,
        };
        for env in environments {
            for (meta, value) in vault.read_all(env.id, key)? {
                if value.expose().chars().count() < MIN_VALUE_CHARS {
                    values.short += 1;
                    continue;
                }
                values.checked += 1;
                let name = meta.name.as_str().to_owned();
                let index = match values
                    .needles
                    .iter()
                    .position(|needle| needle.value.expose() == value.expose())
                {
                    Some(index) => index,
                    None => {
                        values.needles.push(Needle {
                            value,
                            names: Vec::new(),
                            environments: Vec::new(),
                        });
                        values.needles.len() - 1
                    }
                };
                let needle = &mut values.needles[index];
                if !needle.names.contains(&name) {
                    needle.names.push(name);
                }
                if !needle.environments.contains(&env.name) {
                    needle.environments.push(env.name.clone());
                }
            }
        }
        Ok(values)
    }
}

// --- files ---

/// Files git would commit (tracked, and untracked but not ignored), plus
/// ignored `.env` files: plaintext left on disk.
fn work_tree(root: &Path) -> (Vec<Source>, Vec<Finding>) {
    let tracked: HashSet<String> = git_list(root, &["ls-files", "-z", "--cached"])
        .into_iter()
        .collect();
    let listed: BTreeSet<String> = git_list(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )
    .into_iter()
    .collect();
    let ignored_env_files: BTreeSet<String> = git_list(
        root,
        &[
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
        ],
    )
    .into_iter()
    .filter(|path| is_env_file(path))
    .collect();

    let mut sources = Vec::new();
    for path in listed {
        let is_tracked = tracked.contains(&path);
        if let Some(source) = read_file(root, path, Some(is_tracked), Some(false)) {
            sources.push(source);
        }
    }
    for path in ignored_env_files {
        if let Some(source) = read_file(root, path, Some(false), Some(true)) {
            sources.push(source);
        }
    }
    (sources, Vec::new())
}

/// Every file under `root` outside a git repository, without the
/// directories `init` never searches (`node_modules`, `target`, …).
fn directory(root: &Path) -> Vec<Source> {
    let mut sources = Vec::new();
    walk(root, "", &mut sources);
    sources
}

fn walk(root: &Path, rel: &str, sources: &mut Vec<Source>) {
    let Ok(entries) = fs::read_dir(root.join(rel)) else {
        return;
    };
    let mut entries: Vec<_> = entries.filter_map(Result::ok).collect();
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let child = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if kind.is_dir() {
            if !EXCLUDED.contains(&name.as_str()) {
                walk(root, &child, sources);
            }
        } else if kind.is_file()
            && let Some(source) = read_file(root, child, Some(false), Some(false))
        {
            sources.push(source);
        }
    }
}

/// A regular file below `root`; symbolic links and unreadable files are
/// skipped.
fn read_file(
    root: &Path,
    path: String,
    tracked: Option<bool>,
    ignored: Option<bool>,
) -> Option<Source> {
    let full = root.join(&path);
    let metadata = fs::symlink_metadata(&full).ok()?;
    if !metadata.is_file() {
        return None;
    }
    let content = Zeroizing::new(fs::read(&full).ok()?);
    Some(Source {
        path,
        content,
        commit: None,
        tracked,
        ignored,
    })
}

/// Content of the index for files added or changed in it.
fn staged_files(root: &Path) -> Vec<Source> {
    git_list(
        root,
        &[
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--diff-filter=ACMR",
        ],
    )
    .into_iter()
    .filter_map(|path| {
        let content = git(root, &["cat-file", "blob", &format!(":{path}")])?;
        Some(Source {
            path,
            content: Zeroizing::new(content),
            commit: None,
            tracked: Some(true),
            ignored: Some(false),
        })
    })
    .collect()
}

/// Every blob added by any commit of any branch, once, with the commit that
/// added it first; `.env` files that were ever committed, with the number
/// of commits that touched them.
fn history_blobs(root: &Path) -> (Vec<Source>, Vec<Finding>) {
    let commits = git(root, &["rev-list", "--all", "--reverse", "--topo-order"])
        .map(|out| {
            String::from_utf8_lossy(&out)
                .lines()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let mut seen = HashSet::new();
    // (commit, path, blob)
    let mut added: Vec<(String, String, String)> = Vec::new();
    let mut env_files = BTreeSet::new();
    for commit in &commits {
        let Some(raw) = git(
            root,
            &["diff-tree", "--root", "-r", "-z", "--no-commit-id", commit],
        ) else {
            continue;
        };
        for (meta, path) in raw_changes(&raw) {
            if is_env_file(&path) {
                env_files.insert(path.clone());
            }
            // :old_mode new_mode old_blob new_blob status
            let fields: Vec<&str> = meta.trim_start_matches(':').split(' ').collect();
            let [_, new_mode, _, blob, status] = fields[..] else {
                continue;
            };
            let regular = matches!(new_mode, "100644" | "100755");
            if regular && status != "D" && seen.insert(blob.to_owned()) {
                added.push((commit.clone(), path, blob.to_owned()));
            }
        }
    }

    let blobs: Vec<&str> = added.iter().map(|(_, _, blob)| blob.as_str()).collect();
    let contents = cat_blobs(root, &blobs);
    let sources = added
        .into_iter()
        .zip(contents)
        .map(|((commit, path, _), content)| Source {
            path,
            content,
            commit: Some(short(&commit)),
            tracked: None,
            ignored: None,
        })
        .collect();

    let index: HashSet<String> = git_list(root, &["ls-files", "-z", "--cached"])
        .into_iter()
        .collect();
    let findings = env_files
        .into_iter()
        .map(|path| {
            let commits = git(root, &["log", "--all", "--format=%H", "--", &path])
                .map_or(0, |out| String::from_utf8_lossy(&out).lines().count());
            Finding {
                tracked: Some(index.contains(&path)),
                path,
                line: None,
                commit: None,
                ignored: None,
                kind: Kind::EnvFile {
                    commits: Some(commits),
                },
            }
        })
        .collect();
    (sources, findings)
}

/// (meta, path) pairs of `git diff-tree -z` output.
fn raw_changes(raw: &[u8]) -> Vec<(String, String)> {
    let fields: Vec<String> = raw
        .split(|&byte| byte == 0)
        .map(|field| String::from_utf8_lossy(field).into_owned())
        .collect();
    fields
        .as_chunks::<2>()
        .0
        .iter()
        .filter(|[meta, _]| meta.starts_with(':'))
        .map(|[meta, path]| (meta.clone(), path.clone()))
        .collect()
}

/// Contents of `blobs`, in order, through one `git cat-file --batch`.
fn cat_blobs(root: &Path, blobs: &[&str]) -> Vec<Zeroizing<Vec<u8>>> {
    let empty = || blobs.iter().map(|_| Zeroizing::new(Vec::new())).collect();
    if blobs.is_empty() {
        return Vec::new();
    }
    let Ok(mut child) = Command::new("git")
        .current_dir(root)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return empty();
    };
    let request: String = blobs.iter().map(|blob| format!("{blob}\n")).collect();
    let Some(mut stdin) = child.stdin.take() else {
        return empty();
    };
    // Written from another thread: git answers while it reads.
    let writer = std::thread::spawn(move || stdin.write_all(request.as_bytes()));
    let mut output = Zeroizing::new(Vec::new());
    let read = child
        .stdout
        .take()
        .map(|mut stdout| stdout.read_to_end(&mut output));
    let _ = writer.join();
    let _ = child.wait();
    if !matches!(read, Some(Ok(_))) {
        return empty();
    }

    // "<blob> blob <size>\n<content>\n" for each, in order.
    let mut contents = Vec::with_capacity(blobs.len());
    let mut rest: &[u8] = &output;
    for _ in blobs {
        let Some(end) = rest.iter().position(|&byte| byte == b'\n') else {
            break;
        };
        let header = String::from_utf8_lossy(&rest[..end]).into_owned();
        rest = &rest[end + 1..];
        let size = header
            .split(' ')
            .nth(2)
            .and_then(|size| size.parse::<usize>().ok());
        match size {
            Some(size) if size <= rest.len() => {
                contents.push(Zeroizing::new(rest[..size].to_vec()));
                rest = rest.get(size + 1..).unwrap_or_default();
            }
            // "<blob> missing"
            _ => contents.push(Zeroizing::new(Vec::new())),
        }
    }
    contents.resize_with(blobs.len(), || Zeroizing::new(Vec::new()));
    contents
}

fn short(commit: &str) -> String {
    commit.chars().take(7).collect()
}

/// A name `init` would import as an environment (`.env`, `.env.local`,
/// `.env.staging`, …); templates are not.
fn is_env_file(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    environment_of(name).is_some()
}

// --- search ---

/// Exact values and key formats in one file. A line with a value is not
/// reported again for a key format.
fn search(source: &Source, needles: &[Needle]) -> Vec<Finding> {
    let content: &[u8] = &source.content;
    if content[..content.len().min(BINARY_PROBE)].contains(&0) {
        return Vec::new();
    }
    let finding = |line, kind| Finding {
        path: source.path.clone(),
        line: Some(line),
        commit: source.commit.clone(),
        tracked: source.tracked,
        ignored: source.ignored,
        kind,
    };

    let mut values = BTreeSet::new();
    for (index, needle) in needles.iter().enumerate() {
        for at in occurrences(content, needle.value.expose().as_bytes()) {
            values.insert((line_of(content, at), index));
        }
    }
    let value_lines: HashSet<usize> = values.iter().map(|(line, _)| *line).collect();
    let mut patterns = BTreeSet::new();
    for (at, label) in key_formats(content) {
        let line = line_of(content, at);
        if !value_lines.contains(&line) {
            patterns.insert((line, label));
        }
    }

    values
        .into_iter()
        .map(|(line, index)| finding(line, Kind::Value(index)))
        .chain(
            patterns
                .into_iter()
                .map(|(line, label)| finding(line, Kind::Pattern(label))),
        )
        .collect()
}

fn occurrences<'a>(haystack: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    haystack
        .windows(needle.len().max(1))
        .enumerate()
        .filter(move |(_, window)| *window == needle)
        .map(|(at, _)| at)
}

/// 1-based line of byte `at`.
fn line_of(content: &[u8], at: usize) -> usize {
    content[..at].iter().filter(|&&byte| byte == b'\n').count() + 1
}

/// A key format: one of `prefixes`, then `min..=max` characters of
/// `charset`, with no letter or digit right before the prefix.
struct Format {
    label: &'static str,
    prefixes: &'static [&'static str],
    charset: fn(u8) -> bool,
    min: usize,
    max: usize,
}

fn alphanumeric(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn upper_or_digit(byte: u8) -> bool {
    byte.is_ascii_uppercase() || byte.is_ascii_digit()
}

fn word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn word_or_dash(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn alphanumeric_or_dash(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-'
}

const FORMATS: &[Format] = &[
    Format {
        label: "AWS access key",
        prefixes: &["AKIA", "ASIA"],
        charset: upper_or_digit,
        min: 16,
        max: 16,
    },
    Format {
        label: "GitHub token",
        prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        charset: alphanumeric,
        min: 36,
        max: 36,
    },
    Format {
        label: "GitHub token",
        prefixes: &["github_pat_"],
        charset: word,
        min: 82,
        max: 82,
    },
    Format {
        label: "Stripe live key",
        prefixes: &["sk_live_", "rk_live_"],
        charset: alphanumeric,
        min: 24,
        max: 255,
    },
    Format {
        label: "Slack token",
        prefixes: &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"],
        charset: alphanumeric_or_dash,
        min: 10,
        max: 255,
    },
    Format {
        label: "Google API key",
        prefixes: &["AIza"],
        charset: word_or_dash,
        min: 35,
        max: 35,
    },
];

/// (byte offset, label) of every known key format in `content`.
fn key_formats(content: &[u8]) -> Vec<(usize, &'static str)> {
    let mut found = Vec::new();
    for format in FORMATS {
        for prefix in format.prefixes {
            for at in occurrences(content, prefix.as_bytes()) {
                if at > 0 && content[at - 1].is_ascii_alphanumeric() {
                    continue;
                }
                let length = content[at + prefix.len()..]
                    .iter()
                    .take_while(|&&byte| (format.charset)(byte))
                    .count();
                if (format.min..=format.max).contains(&length) {
                    found.push((at, format.label));
                }
            }
        }
    }
    for at in occurrences(content, b"-----BEGIN ") {
        let line_end = content[at..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(content.len(), |end| at + end);
        let line = &content[at..line_end];
        if occurrences(line, b"PRIVATE KEY-----").next().is_some() {
            found.push((at, "Private key"));
        }
    }
    found
}

fn kind_rank(kind: &Kind) -> u8 {
    match kind {
        Kind::EnvFile { .. } => 0,
        Kind::Value(_) => 1,
        Kind::Pattern(_) => 2,
    }
}

// --- report ---

struct Report<'a> {
    mode: Mode,
    root: &'a Path,
    shown_root: String,
    project: &'a str,
    environments: Vec<&'a str>,
    files: usize,
    values: &'a Values,
    findings: &'a [Finding],
}

impl Report<'_> {
    fn json(&self) -> serde_json::Value {
        let findings: Vec<_> = self
            .findings
            .iter()
            .map(|finding| {
                let (kind, name, environments, pattern, commits) = match &finding.kind {
                    Kind::EnvFile { commits } => ("env_file", None, None, None, *commits),
                    Kind::Value(index) => {
                        let needle = &self.values.needles[*index];
                        (
                            "value",
                            Some(needle.names.join(", ")),
                            Some(needle.environments.clone()),
                            None,
                            None,
                        )
                    }
                    Kind::Pattern(label) => ("pattern", None, None, Some(*label), None),
                };
                json!({
                    "kind": kind,
                    "path": finding.path,
                    "line": finding.line,
                    "name": name,
                    "environments": environments,
                    "pattern": pattern,
                    "commit": finding.commit,
                    "tracked": finding.tracked,
                    "ignored": finding.ignored,
                    "commits": commits,
                })
            })
            .collect();
        json!({
            "status": if self.findings.is_empty() { "clean" } else { "found" },
            "root": self.root.display().to_string(),
            "project": self.project,
            "mode": self.mode.name(),
            "files": self.files,
            "values": self.values.checked,
            "short_values": self.values.short,
            "findings": findings,
        })
    }

    fn print(&self, out: &mut dyn Write) {
        let place = match self.mode {
            Mode::Tree => self.shown_root.clone(),
            Mode::Staged => format!("staged changes of {}", self.shown_root),
            Mode::History => format!("git history of {}", self.shown_root),
        };
        let checked = format!(
            "values of {}: {}",
            self.project,
            self.environments.join(", ")
        );
        if self.findings.is_empty() {
            let _ = writeln!(
                out,
                "✓ No secrets found in {place} ({}, {} of {})",
                plural(self.files, "file"),
                plural(self.values.checked, "value"),
                self.project,
            );
            self.print_short(out);
            return;
        }

        let _ = writeln!(
            out,
            "✗ {} in {place} ({checked})",
            plural(self.findings.len(), "problem")
        );
        let rows: Vec<(String, String)> = self
            .findings
            .iter()
            .map(|finding| (location(finding), self.describe(finding)))
            .collect();
        let width = rows
            .iter()
            .map(|(at, _)| at.chars().count())
            .max()
            .unwrap_or(0);
        for (at, what) in &rows {
            let _ = writeln!(out, "  {at:<width$}  {what}");
        }
        self.print_short(out);
        let _ = writeln!(
            out,
            "Remove it from the file. A committed value should be treated as known: change it (smart-env set NAME)."
        );
    }

    fn print_short(&self, out: &mut dyn Write) {
        match self.values.short {
            0 => {}
            1 => {
                let _ = writeln!(
                    out,
                    "  1 value shorter than {MIN_VALUE_CHARS} characters was not checked"
                );
            }
            n => {
                let _ = writeln!(
                    out,
                    "  {n} values shorter than {MIN_VALUE_CHARS} characters were not checked"
                );
            }
        }
    }

    fn describe(&self, finding: &Finding) -> String {
        match &finding.kind {
            Kind::EnvFile {
                commits: Some(commits),
            } => format!("plaintext .env file, in {}", plural(*commits, "commit")),
            Kind::EnvFile { commits: None } => {
                let git = match (finding.tracked, finding.ignored) {
                    (Some(true), _) => " (tracked by git)",
                    (_, Some(true)) => " (ignored by git)",
                    _ => "",
                };
                format!("plaintext .env file{git}")
            }
            Kind::Value(index) => {
                let needle = &self.values.needles[*index];
                format!(
                    "value of {} ({})",
                    needle.names.join(", "),
                    needle.environments.join(", ")
                )
            }
            Kind::Pattern(label) => (*label).to_owned(),
        }
    }
}

/// `path:line`, with the commit first in history.
fn location(finding: &Finding) -> String {
    let at = match finding.line {
        Some(line) => format!("{}:{line}", finding.path),
        None => finding.path.clone(),
    };
    match &finding.commit {
        Some(commit) => format!("{commit} {at}"),
        None => at,
    }
}

/// `1 file`, `2 files`.
fn plural(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

// --- git ---

/// Output of a successful git command run in `dir`.
fn git(dir: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = Command::new("git")
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output.status.success().then_some(output.stdout)
}

/// NUL-separated paths printed by a git command (`-z`).
fn git_list(dir: &Path, args: &[&str]) -> Vec<String> {
    git(dir, args)
        .map(|out| {
            out.split(|&byte| byte == 0)
                .filter(|path| !path.is_empty())
                .map(|path| String::from_utf8_lossy(path).into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The top directory of the git work tree around `dir`, if any.
fn git_root(dir: &Path) -> Option<PathBuf> {
    let out = git(dir, &["rev-parse", "--show-toplevel"])?;
    let text = String::from_utf8(out).ok()?;
    let root = text.trim_end_matches(['\n', '\r']);
    (!root.is_empty()).then(|| PathBuf::from(root))
}

/// Outside git: the directory of `smart-env.toml`, else `dir`.
fn project_root(dir: &Path) -> PathBuf {
    match ProjectFile::find(dir) {
        Ok((path, _)) => target::project_dir(&path),
        Err(_) => fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()),
    }
}

fn not_a_repository(mode: Mode) -> CliError {
    let flag = match mode {
        Mode::Staged => "--staged",
        Mode::History | Mode::Tree => "--history",
    };
    CliError::new(
        "not_a_repository",
        Exit::Usage,
        format!("smart-env scan {flag} needs a git repository, and this directory is not in one."),
    )
    .with_hint("Scan the files here instead: smart-env scan")
}
