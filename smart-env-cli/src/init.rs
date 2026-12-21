//! `smart-env init`: imports the project's `.env` files into the vault in one
//! transaction, verifies every value, writes `smart-env.toml` and
//! `.gitignore`, warns about git history and reserved names, and only then
//! offers to delete the plaintext ([[05 - Kontrakt DX]] Scenario 1, F06 3).
//!
//! File mapping: `.env` → `dev`, `.env.<x>` → `x` (`development` → `dev`,
//! `production` → `prod`); `*.local` files override their base file;
//! templates (`.env.example`, `.sample`, `.template`, `.dist`) are skipped.
//!
//! Directory tree ([[Plany/init dla drzewa katalogów - Plan wdrożenia]]):
//! subdirectories are searched too, except package and build directories,
//! and not past a directory with its own `smart-env.toml` or `.git`. Each
//! subdirectory with `.env` files is one yes / no question; the default is
//! "no" when it (or a parent below the root) has a project marker. Equal
//! values from several directories are imported once; different ones are
//! asked about, or all kept with a directory prefix on the farther ones.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::json;
use smart_env_vault::{EnvKind, NewEnvironment, SecretValue, VarName, Vault};
use zeroize::Zeroizing;

use crate::audit::Trail;
use crate::env_ref::is_valid_part;
use crate::keys::{device_key, no_data_directory};
use crate::reserved::is_reserved;
use crate::{
    CliError, Context, Dotenv, DotenvWarning, EnvRef, Exit, FILE_NAME, Interaction, setup,
};

/// Template files: names only, never imported or deleted.
const TEMPLATES: &[&str] = &["example", "sample", "template", "dist"];
/// Environment of `.env` and `.env.local`.
const DEV: &str = "dev";

/// Runs `init` in [`Context::current_dir`]. `env` (`--env`) overrides the
/// project name (project part) and the default environment written to
/// `smart-env.toml` (environment part).
pub(crate) fn run(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let dir = ctx.current_dir.clone().ok_or_else(no_current_directory)?;
    if dir.join(FILE_NAME).exists() {
        return Err(already_initialized());
    }
    let project = match env.and_then(|env| env.project.clone()) {
        Some(project) => project,
        None => dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default()
            .to_owned(),
    };
    if !is_valid_part(&project) {
        return Err(invalid_project_name());
    }
    let default_env = env.map_or_else(|| DEV.to_owned(), |env| env.environment.clone());

    let data = ctx.data.clone().ok_or_else(no_data_directory)?;
    if !data.vault_db().exists() {
        // Same path and output as `smart-env setup`; with --json only the
        // init report is printed.
        if json {
            setup::run(ctx, interaction, true, trail, &mut io::sink())?;
        } else {
            setup::run(ctx, interaction, false, trail, out)?;
        }
    }
    let key = device_key(ctx)?;

    let tree = discover(&dir)?;
    let parsed = tree
        .groups
        .iter()
        .map(|group| {
            group
                .sources
                .iter()
                .map(|source| parse_source(&dir, source))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut vault = Vault::open(data.vault_db())?;
    if vault.find_project(&project)?.is_some() {
        return Err(project_name_taken());
    }

    let mut report = Report::new(json, out);
    if !tree.groups.is_empty() {
        let rows: Vec<(String, &str, usize)> = tree
            .groups
            .iter()
            .zip(&parsed)
            .flat_map(|(group, imports)| group.sources.iter().zip(imports))
            .map(|(source, import)| {
                (
                    source.files.join(" + "),
                    source.environment.as_str(),
                    import.entries.len(),
                )
            })
            .collect();
        report.listing(&project, &rows, &tree.skipped);
    }
    let mut not_imported: Vec<(String, &'static str)> = Vec::new();
    for boundary in &tree.boundaries {
        report.line(&boundary.text());
        not_imported.push((boundary.dir.clone(), boundary.kind.code()));
    }

    // Top level: one question, "no" ends init as before.
    let top_level = tree
        .groups
        .first()
        .is_some_and(|group| group.dir.is_empty());
    if top_level {
        let import =
            interaction.confirm("import .env files", || ask_yes(ctx, "? Import? [Y/n] "))?;
        if !import {
            report.line("✓ Nothing imported");
            report.finish_json(json!({ "status": "declined" }));
            return Ok(Exit::Success);
        }
    }

    // Subdirectories: one question each, the default from project markers.
    let mut accepted = Vec::with_capacity(tree.groups.len());
    for group in &tree.groups {
        if group.dir.is_empty() {
            accepted.push(true);
            continue;
        }
        let default = group.marker.is_none();
        let question = format!(
            "? Import {} into {project}? {} ",
            group.files().join(", "),
            if default { "[Y/n]" } else { "[y/N]" }
        );
        let yes = match interaction {
            Interaction::Interactive => ask_default(ctx, &question, default),
            Interaction::AssumeYes => default,
            Interaction::NonInteractive => {
                return Err(CliError::confirmation_required("import .env files"));
            }
        };
        accepted.push(yes);
        if !yes {
            let reason = if interaction == Interaction::AssumeYes {
                "separate_project"
            } else {
                "declined"
            };
            not_imported.push((group.dir.clone(), reason));
            report.line(&match &group.marker {
                Some(marker) => format!(
                    "! {} was not imported. It looks like a separate project: run smart-env init in {marker}",
                    group.dir
                ),
                None => format!(
                    "! {} was not imported. If it is a separate project: run smart-env init in {}",
                    group.dir, group.dir
                ),
            });
        }
    }
    not_imported.sort();

    let merged = merge(
        ctx,
        interaction,
        &mut report,
        &tree.groups,
        parsed,
        &accepted,
    )?;

    // One transaction: the project, every environment and every value.
    let mut environments: Vec<NewEnvironment<'_>> = merged
        .environments
        .iter()
        .map(|merged| NewEnvironment {
            name: &merged.name,
            kind: kind_of(&merged.name),
            entries: &merged.entries,
        })
        .collect();
    let has_default = merged
        .environments
        .iter()
        .any(|merged| merged.name == default_env);
    if !has_default {
        environments.push(NewEnvironment {
            name: &default_env,
            kind: kind_of(&default_env),
            entries: &[],
        });
    }
    let (project_id, ids) = vault.import_project(&project, &environments)?;
    for (id, merged) in ids.iter().zip(&merged.environments) {
        verify(&vault.read_all(*id, &key)?, &merged.entries)?;
        trail.record_environment(
            "init",
            project_id,
            *id,
            format!("{project}/{}", merged.name),
            merged
                .entries
                .iter()
                .map(|(name, _)| name.clone())
                .collect(),
        );
    }

    let total: usize = merged
        .environments
        .iter()
        .map(|merged| merged.entries.len())
        .sum();
    if merged.environments.is_empty() {
        let why = if tree.groups.is_empty() {
            "found"
        } else {
            "imported"
        };
        report.line(&format!(
            "✓ Created {project}/{default_env} (no .env files {why})"
        ));
    } else {
        report.line(&format!(
            "✓ Imported and verified {}",
            count(total, "variable")
        ));
    }

    write_project_file(&dir, &project, &project_id.to_string(), &default_env)?;
    report.line("✓ Created smart-env.toml (no secrets, safe to commit)");
    // ADR-005: init is consent for this directory. A failure here must not
    // fail an import that already succeeded.
    match crate::trust::allow_project_dir(ctx, &dir) {
        Ok(()) => report.line("✓ Allowed this directory for the shell hook"),
        Err(_) => {
            report.line("! Could not allow this directory for the shell hook. Run: smart-env allow")
        }
    }

    let files: Vec<String> = merged
        .environments
        .iter()
        .flat_map(|merged| merged.files.iter().cloned())
        .collect();
    let repository = is_repository(&dir);
    let added = add_to_gitignore(&dir, &files, repository)?;
    if !added.is_empty() {
        report.line(&format!("✓ Added {} to .gitignore", added.join(", ")));
    }

    let history = if repository {
        git_history(&dir, &files)
    } else {
        Vec::new()
    };
    for entry in &history {
        if entry.commits > 0 {
            report.line(&format!(
                "! {} was in git history ({}), so values may be known. Consider rotating: smart-env scan --history",
                entry.file,
                count(entry.commits, "commit")
            ));
        }
        if entry.tracked {
            report.line(&format!(
                "! {} is tracked by git. Stop tracking it: git rm --cached {}",
                entry.file, entry.file
            ));
        }
    }

    let reserved: BTreeSet<String> = merged
        .environments
        .iter()
        .flat_map(|merged| merged.entries.iter())
        .map(|(name, _)| name.to_string())
        .filter(|name| is_reserved(name))
        .collect();
    let reserved: Vec<String> = reserved.into_iter().collect();
    if !reserved.is_empty() {
        let verb = if reserved.len() == 1 {
            "is a reserved name"
        } else {
            "are reserved names"
        };
        report.line(&format!(
            "! {} {verb}. The shell hook skips them until allowed: smart-env allow --var NAME",
            reserved.join(", ")
        ));
    }
    for warning in &merged.warnings {
        report.line(&format!("! {warning}"));
    }

    let mut deleted = Vec::new();
    if !files.is_empty() {
        let question = format!("? Delete plaintext files {}? [Y/n] ", files.join(", "));
        let delete =
            interaction.confirm("delete plaintext .env files", || ask_yes(ctx, &question))?;
        if delete {
            let mut failed = Vec::new();
            for file in &files {
                match fs::remove_file(dir.join(file)) {
                    Ok(()) => deleted.push(file.clone()),
                    Err(_) => failed.push(file.clone()),
                }
            }
            report.line(&format!("✓ Deleted {}", count(deleted.len(), "file")));
            if !failed.is_empty() {
                report.line(&format!(
                    "! Could not delete {}. Delete them yourself",
                    failed.join(", ")
                ));
            }
        } else {
            report.line(&format!(
                "! Plaintext files kept: {}. Delete them when ready",
                files.join(", ")
            ));
        }
    }
    report.line("Next: smart-env run -- <your command>");

    let mut listed: Vec<serde_json::Value> = merged
        .environments
        .iter()
        .map(|merged| {
            json!({
                "name": merged.name,
                "files": merged.files,
                "variables": merged.entries.len(),
                "protected": kind_of(&merged.name) == EnvKind::Prod,
            })
        })
        .collect();
    if !has_default {
        listed.push(json!({
            "name": default_env,
            "files": [],
            "variables": 0,
            "protected": kind_of(&default_env) == EnvKind::Prod,
        }));
    }
    report.finish_json(json!({
        "status": "initialized",
        "project": project,
        "project_id": project_id.to_string(),
        "environments": listed,
        "skipped": tree.skipped
            .iter()
            .map(|skip| json!({ "file": skip.file, "reason": skip.reason.code() }))
            .collect::<Vec<_>>(),
        "not_imported": not_imported
            .iter()
            .map(|(directory, reason)| json!({ "directory": directory, "reason": reason }))
            .collect::<Vec<_>>(),
        "renamed": merged.renamed
            .iter()
            .map(|renamed| json!({
                "file": renamed.file,
                "environment": renamed.environment,
                "from": renamed.from,
                "to": renamed.to,
            }))
            .collect::<Vec<_>>(),
        "gitignore": added,
        "git_history": history
            .iter()
            .map(|entry| json!({
                "file": entry.file,
                "commits": entry.commits,
                "tracked": entry.tracked,
            }))
            .collect::<Vec<_>>(),
        "reserved": reserved,
        "warnings": merged.warnings,
        "deleted": deleted,
    }));
    Ok(Exit::Success)
}

// --- discovery ---

/// Directories never searched: packages, build output, caches.
pub(crate) const EXCLUDED: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "target",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "venv",
    "site-packages",
    ".tox",
];

/// Files that mark a directory as a separate project.
const MARKERS: &[&str] = &[
    "package.json",
    "pyproject.toml",
    "setup.py",
    "go.mod",
    "Cargo.toml",
    "manage.py",
    "composer.json",
    "Gemfile",
];

/// One environment and its files (paths relative to the project root),
/// base first (later files override).
struct Source {
    environment: String,
    files: Vec<String>,
}

struct Skipped {
    file: String,
    reason: SkipReason,
}

enum SkipReason {
    Template,
    InvalidEnvironmentName,
}

impl SkipReason {
    fn code(&self) -> &'static str {
        match self {
            Self::Template => "template",
            Self::InvalidEnvironmentName => "invalid_environment_name",
        }
    }

    fn text(&self) -> &'static str {
        match self {
            Self::Template => "skipped (template)",
            Self::InvalidEnvironmentName => "skipped (invalid environment name)",
        }
    }
}

/// The `.env` files of one directory.
struct Group {
    /// Relative to the project root, `/`-separated; empty for the root.
    dir: String,
    /// The directory (this one or a parent below the root) with a project
    /// marker, if any.
    marker: Option<String>,
    /// Environments in display order.
    sources: Vec<Source>,
}

impl Group {
    fn files(&self) -> Vec<&str> {
        self.sources
            .iter()
            .flat_map(|source| source.files.iter().map(String::as_str))
            .collect()
    }
}

/// A directory that is already a project or a repository of its own.
struct Boundary {
    dir: String,
    kind: BoundaryKind,
}

enum BoundaryKind {
    ProjectFile,
    Repository,
}

impl BoundaryKind {
    fn code(&self) -> &'static str {
        match self {
            Self::ProjectFile => "project_file",
            Self::Repository => "repository",
        }
    }
}

impl Boundary {
    fn text(&self) -> String {
        let dir = &self.dir;
        match self.kind {
            BoundaryKind::ProjectFile => {
                format!("! {dir} has its own {FILE_NAME}, its .env files were not imported")
            }
            BoundaryKind::Repository => format!(
                "! {dir} is a separate git repository. If it is a separate project: run smart-env init in {dir}"
            ),
        }
    }
}

/// What a project tree holds: groups (root first, then by depth and path),
/// skipped files and boundaries with `.env` files.
struct Tree {
    groups: Vec<Group>,
    skipped: Vec<Skipped>,
    boundaries: Vec<Boundary>,
}

/// Entries of one directory: file names (symlinks to files included) and
/// real subdirectories (symlinks to directories are not followed).
struct Listing {
    files: Vec<String>,
    dirs: Vec<String>,
}

fn scan(dir: &Path) -> io::Result<Listing> {
    let mut listing = Listing {
        files: Vec::new(),
        dirs: Vec::new(),
    };
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            listing.dirs.push(name);
        } else if kind.is_file() || (kind.is_symlink() && entry.path().is_file()) {
            listing.files.push(name);
        }
    }
    listing.dirs.sort();
    Ok(listing)
}

/// `.env` files under `root`, without excluded directories and without
/// going into boundaries. Unreadable subdirectories are skipped.
fn discover(root: &Path) -> Result<Tree, CliError> {
    let listing = scan(root).map_err(|_| directory_unreadable())?;
    let mut tree = Tree {
        groups: Vec::new(),
        skipped: Vec::new(),
        boundaries: Vec::new(),
    };
    walk(root, "", None, listing, &mut tree);
    tree.groups
        .sort_by(|a, b| (depth(&a.dir), &a.dir).cmp(&(depth(&b.dir), &b.dir)));
    tree.skipped.sort_by(|a, b| a.file.cmp(&b.file));
    tree.boundaries.sort_by(|a, b| a.dir.cmp(&b.dir));
    Ok(tree)
}

fn walk(root: &Path, rel: &str, marker: Option<&str>, listing: Listing, tree: &mut Tree) {
    let (sources, skipped) = group_files(rel, &listing.files);
    tree.skipped.extend(skipped);
    if !sources.is_empty() {
        tree.groups.push(Group {
            dir: rel.to_owned(),
            marker: marker.map(str::to_owned),
            sources,
        });
    }
    for name in listing.dirs {
        if EXCLUDED.contains(&name.as_str()) {
            continue;
        }
        let child_rel = join(rel, &name);
        let path = root.join(&child_rel);
        let Ok(child) = scan(&path) else {
            continue;
        };
        let boundary = if child.files.iter().any(|file| file == FILE_NAME) {
            Some(BoundaryKind::ProjectFile)
        } else if fs::symlink_metadata(path.join(".git")).is_ok() {
            Some(BoundaryKind::Repository)
        } else {
            None
        };
        if let Some(kind) = boundary {
            let has_env_files = child
                .files
                .iter()
                .any(|file| matches!(classify(file), Class::Layer { .. }));
            if has_env_files {
                tree.boundaries.push(Boundary {
                    dir: child_rel,
                    kind,
                });
            }
            continue;
        }
        let child_marker = match marker {
            Some(marker) => Some(marker.to_owned()),
            None => child
                .files
                .iter()
                .any(|file| MARKERS.contains(&file.as_str()))
                .then(|| child_rel.clone()),
        };
        walk(root, &child_rel, child_marker.as_deref(), child, tree);
    }
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_owned()
    } else {
        format!("{dir}/{name}")
    }
}

fn depth(dir: &str) -> usize {
    if dir.is_empty() {
        0
    } else {
        dir.split('/').count()
    }
}

/// `.env` files of one directory (`files` are names in `dir`), grouped by
/// environment in display order.
fn group_files(dir: &str, files: &[String]) -> (Vec<Source>, Vec<Skipped>) {
    // environment → (rank, file)
    let mut groups: BTreeMap<String, Vec<(u8, String)>> = BTreeMap::new();
    let mut skipped = Vec::new();
    for file in files {
        match classify(file) {
            Class::Ignored => {}
            Class::Skipped(reason) => skipped.push(Skipped {
                file: join(dir, file),
                reason,
            }),
            Class::Layer { environment, rank } => {
                groups
                    .entry(environment)
                    .or_default()
                    .push((rank, join(dir, file)));
            }
        }
    }

    let mut sources: Vec<Source> = groups
        .into_iter()
        .map(|(environment, mut layers)| {
            layers.sort();
            Source {
                files: layers.into_iter().map(|(_, file)| file).collect(),
                environment,
            }
        })
        .collect();
    sources.sort_by(|a, b| {
        (display_rank(&a.environment), &a.environment)
            .cmp(&(display_rank(&b.environment), &b.environment))
    });
    (sources, skipped)
}

enum Class {
    Ignored,
    Skipped(SkipReason),
    /// Part of `environment`; higher `rank` overrides lower.
    Layer {
        environment: String,
        rank: u8,
    },
}

/// The environment a `.env` file name maps to (`.env` → `dev`,
/// `.env.production` → `prod`); `None` for templates and other names.
pub(crate) fn environment_of(file: &str) -> Option<String> {
    match classify(file) {
        Class::Layer { environment, .. } => Some(environment),
        Class::Ignored | Class::Skipped(_) => None,
    }
}

/// Framework order: `.env` < `.env.<x>` < `.env.local` < `.env.<x>.local`
/// for `dev`; `.env.<x>` < `.env.<x>.local` elsewhere.
fn classify(file: &str) -> Class {
    if file == ".env" {
        return Class::Layer {
            environment: DEV.to_owned(),
            rank: 0,
        };
    }
    let Some(rest) = file.strip_prefix(".env.") else {
        return Class::Ignored;
    };
    if rest == "local" {
        return Class::Layer {
            environment: DEV.to_owned(),
            rank: 2,
        };
    }
    let (part, local) = match rest.strip_suffix(".local") {
        Some(part) => (part, true),
        None => (rest, false),
    };
    if TEMPLATES.contains(&part) {
        return Class::Skipped(SkipReason::Template);
    }
    let environment = match part {
        "development" => DEV,
        "production" => "prod",
        other => other,
    };
    if !is_valid_part(environment) {
        return Class::Skipped(SkipReason::InvalidEnvironmentName);
    }
    let rank = match (environment == DEV, local) {
        (true, false) => 1,
        (true, true) => 3,
        (false, false) => 0,
        (false, true) => 1,
    };
    Class::Layer {
        environment: environment.to_owned(),
        rank,
    }
}

pub(crate) fn kind_of(environment: &str) -> EnvKind {
    match environment {
        "dev" => EnvKind::Dev,
        "staging" => EnvKind::Staging,
        "prod" => EnvKind::Prod,
        _ => EnvKind::Custom,
    }
}

fn display_rank(environment: &str) -> u8 {
    match environment {
        "dev" => 0,
        "staging" => 1,
        "prod" => 2,
        _ => 3,
    }
}

// --- parsing ---

/// Variables of one environment of one directory after applying its
/// layers, in first-seen order, each with the file its value comes from,
/// plus parser warnings with file names.
struct Import {
    entries: Vec<(VarName, SecretValue, String)>,
    warnings: Vec<String>,
}

fn parse_source(dir: &Path, source: &Source) -> Result<Import, CliError> {
    let mut entries: Vec<(VarName, SecretValue, String)> = Vec::new();
    let mut positions: HashMap<VarName, usize> = HashMap::new();
    let mut warnings = Vec::new();
    for file in &source.files {
        let bytes =
            Zeroizing::new(fs::read(dir.join(file)).map_err(|_| env_file_unreadable(file))?);
        let parsed = Dotenv::parse(&bytes).map_err(|error| env_file_invalid(file, &error))?;
        warnings.extend(
            parsed
                .warnings
                .iter()
                .map(|warning| warning_text(file, warning)),
        );
        for entry in parsed.entries {
            match positions.get(&entry.name) {
                Some(&index) => {
                    entries[index].1 = entry.value;
                    entries[index].2.clone_from(file);
                }
                None => {
                    positions.insert(entry.name.clone(), entries.len());
                    entries.push((entry.name, entry.value, file.clone()));
                }
            }
        }
    }
    Ok(Import { entries, warnings })
}

/// A parser warning with the file name, shared with `import`.
pub(crate) fn warning_text(file: &str, warning: &DotenvWarning) -> String {
    match warning {
        DotenvWarning::Interpolation { name, line } => format!(
            "{file} line {line}: {name} contains ${{…}} or $NAME, kept literally (smart-env does not substitute)"
        ),
    }
}

// --- merging directories ---

/// One environment after merging every accepted directory.
struct Merged {
    name: String,
    /// Files of every accepted directory, in directory order.
    files: Vec<String>,
    entries: Vec<(VarName, SecretValue)>,
}

struct Renamed {
    file: String,
    environment: String,
    from: String,
    to: String,
}

struct Merge {
    environments: Vec<Merged>,
    renamed: Vec<Renamed>,
    warnings: Vec<String>,
}

/// One distinct value of a name and where it comes from.
struct Candidate {
    dir: String,
    label: String,
    value: SecretValue,
}

/// Merges accepted directories per environment. Equal values are imported
/// once; different values are asked about (interactive) or all kept, the
/// nearest under its name and the others with a directory prefix.
fn merge(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    report: &mut Report<'_>,
    groups: &[Group],
    parsed: Vec<Vec<Import>>,
    accepted: &[bool],
) -> Result<Merge, CliError> {
    struct Building {
        name: String,
        files: Vec<String>,
        vars: Vec<(VarName, Vec<Candidate>)>,
        positions: HashMap<VarName, usize>,
    }

    let mut building: Vec<Building> = Vec::new();
    let mut warnings = Vec::new();
    for ((group, imports), &accepted) in groups.iter().zip(parsed).zip(accepted) {
        if !accepted {
            continue;
        }
        for (source, import) in group.sources.iter().zip(imports) {
            let index = match building
                .iter()
                .position(|env| env.name == source.environment)
            {
                Some(index) => index,
                None => {
                    building.push(Building {
                        name: source.environment.clone(),
                        files: Vec::new(),
                        vars: Vec::new(),
                        positions: HashMap::new(),
                    });
                    building.len() - 1
                }
            };
            let env = &mut building[index];
            env.files.extend(source.files.iter().cloned());
            warnings.extend(import.warnings);
            for (name, value, label) in import.entries {
                let candidate = Candidate {
                    dir: group.dir.clone(),
                    label,
                    value,
                };
                match env.positions.get(&name) {
                    Some(&position) => {
                        let candidates = &mut env.vars[position].1;
                        let known = candidates
                            .iter()
                            .any(|known| known.value.expose() == candidate.value.expose());
                        if !known {
                            candidates.push(candidate);
                        }
                    }
                    None => {
                        env.positions.insert(name.clone(), env.vars.len());
                        env.vars.push((name, vec![candidate]));
                    }
                }
            }
        }
    }
    building
        .sort_by(|a, b| (display_rank(&a.name), &a.name).cmp(&(display_rank(&b.name), &b.name)));

    let mut warned = false;
    let mut renamed = Vec::new();
    let mut environments = Vec::with_capacity(building.len());
    for env in building {
        let mut taken: HashSet<String> =
            env.vars.iter().map(|(name, _)| name.to_string()).collect();
        let mut entries = Vec::with_capacity(env.vars.len());
        for (name, candidates) in env.vars {
            if candidates.len() == 1 {
                entries.extend(candidates.into_iter().map(|c| (name.clone(), c.value)));
                continue;
            }
            let choice = if interaction == Interaction::Interactive {
                if !warned {
                    report.line(
                        "! Keeping one value drops the others from the import; their files are still offered for deletion",
                    );
                    warned = true;
                }
                ask_choice(
                    ctx,
                    &collision_question(&name, &candidates),
                    candidates.len(),
                )
            } else {
                None
            };
            let mut candidates = candidates.into_iter();
            if let Some(index) = choice {
                if let Some(kept) = candidates.nth(index) {
                    entries.push((name, kept.value));
                }
                continue;
            }
            let Some(nearest) = candidates.next() else {
                continue;
            };
            let nearest_label = nearest.label;
            entries.push((name.clone(), nearest.value));
            for other in candidates {
                let to = free_name(&prefix(&other.dir), &name, &mut taken)?;
                report.line(&format!(
                    "! {}: {name} saved as {to} (same name, other value in {nearest_label})",
                    other.label
                ));
                renamed.push(Renamed {
                    file: other.label,
                    environment: env.name.clone(),
                    from: name.to_string(),
                    to: to.to_string(),
                });
                entries.push((to, other.value));
            }
        }
        environments.push(Merged {
            name: env.name,
            files: env.files,
            entries,
        });
    }
    Ok(Merge {
        environments,
        renamed,
        warnings,
    })
}

/// `? A differs in .env and config/.env. Keep [1] .env, [2] config/.env, [b] both: `
fn collision_question(name: &VarName, candidates: &[Candidate]) -> String {
    let labels: Vec<&str> = candidates.iter().map(|c| c.label.as_str()).collect();
    let listed = match labels.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => labels.join(""),
    };
    let mut options: Vec<String> = labels
        .iter()
        .enumerate()
        .map(|(i, label)| format!("[{}] {label}", i + 1))
        .collect();
    options.push(if labels.len() == 2 {
        "[b] both".to_owned()
    } else {
        "[a] all".to_owned()
    });
    format!(
        "? {name} differs in {listed}. Keep {}: ",
        options.join(", ")
    )
}

/// `config` → `CONFIG`, `docker/dev` → `DOCKER_DEV`, `my-app.v2` →
/// `MY_APP_V2`, `2fa` → `_2FA`.
fn prefix(dir: &str) -> String {
    let mut prefix: String = dir
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    if prefix.starts_with(|c: char| c.is_ascii_digit()) {
        prefix.insert(0, '_');
    }
    prefix
}

/// `<prefix>_<name>`, then `_2`, `_3`… while the name is taken.
fn free_name(
    prefix: &str,
    name: &VarName,
    taken: &mut HashSet<String>,
) -> Result<VarName, CliError> {
    let base = format!("{prefix}_{name}");
    let mut candidate = base.clone();
    let mut n = 2;
    while taken.contains(&candidate) {
        candidate = format!("{base}_{n}");
        n += 1;
    }
    let renamed = VarName::parse(&candidate).map_err(|_| renamed_name_invalid(name))?;
    taken.insert(candidate);
    Ok(renamed)
}

/// Every imported name with exactly its value, nothing more.
fn verify(
    stored: &[(smart_env_vault::SecretMeta, SecretValue)],
    expected: &[(VarName, SecretValue)],
) -> Result<(), CliError> {
    let stored: HashMap<&VarName, &str> = stored
        .iter()
        .map(|(meta, value)| (&meta.name, value.expose()))
        .collect();
    let matches = stored.len() == expected.len()
        && expected
            .iter()
            .all(|(name, value)| stored.get(name) == Some(&value.expose()));
    if matches {
        Ok(())
    } else {
        Err(import_verification_failed())
    }
}

// --- files ---

/// `smart-env.toml` via a temporary file and `rename`, so a crash never
/// leaves half a file.
fn write_project_file(
    dir: &Path,
    project: &str,
    project_id: &str,
    environment: &str,
) -> Result<(), CliError> {
    let mut document = toml_edit::DocumentMut::new();
    document["project"] = toml_edit::value(project);
    document["project_id"] = toml_edit::value(project_id);
    document["environment"] = toml_edit::value(environment);

    let path = dir.join(FILE_NAME);
    let temporary = dir.join(format!(".{FILE_NAME}.{}.tmp", std::process::id()));
    let written = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(document.to_string().as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| fs::rename(&temporary, &path));
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
        return Err(file_not_written(FILE_NAME));
    }
    Ok(())
}

/// Appends `/<file>` for every file not ignored yet; returns the added names.
fn add_to_gitignore(
    dir: &Path,
    files: &[String],
    repository: bool,
) -> Result<Vec<String>, CliError> {
    let path = dir.join(".gitignore");
    let existing = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(_) => return Err(file_not_written(".gitignore")),
    };
    let listed: BTreeSet<&str> = existing
        .lines()
        .map(str::trim)
        .map(|line| line.strip_prefix('/').unwrap_or(line))
        .collect();
    let added: Vec<String> = files
        .iter()
        .filter(|file| !listed.contains(file.as_str()))
        .filter(|file| !(repository && git_ignores(dir, file)))
        .cloned()
        .collect();
    if added.is_empty() {
        return Ok(added);
    }

    let mut text = existing;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    for file in &added {
        text.push('/');
        text.push_str(file);
        text.push('\n');
    }
    fs::write(&path, text).map_err(|_| file_not_written(".gitignore"))?;
    Ok(added)
}

// --- git ---

struct History {
    file: String,
    commits: usize,
    tracked: bool,
}

fn git(dir: &Path, args: &[&str]) -> Option<std::process::Output> {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
}

/// Inside a git work tree and git is installed.
fn is_repository(dir: &Path) -> bool {
    git(dir, &["rev-parse", "--is-inside-work-tree"])
        .is_some_and(|output| output.status.success() && output.stdout.starts_with(b"true"))
}

fn git_ignores(dir: &Path, file: &str) -> bool {
    git(dir, &["check-ignore", "-q", "--", file]).is_some_and(|output| output.status.success())
}

/// Files that are or were in git (commit counts over all refs).
fn git_history(dir: &Path, files: &[String]) -> Vec<History> {
    files
        .iter()
        .filter_map(|file| {
            let commits = git(dir, &["log", "--all", "--format=%H", "--", file])
                .filter(|output| output.status.success())
                .map_or(0, |output| {
                    output
                        .stdout
                        .split(|&byte| byte == b'\n')
                        .filter(|line| !line.is_empty())
                        .count()
                });
            let tracked = git(dir, &["ls-files", "--error-unmatch", "--", file])
                .is_some_and(|output| output.status.success());
            (commits > 0 || tracked).then(|| History {
                file: file.clone(),
                commits,
                tracked,
            })
        })
        .collect()
}

// --- interaction and output ---

/// `[Y/n]` or `[y/N]`: an empty or unknown answer is `default`, `y` / `yes`
/// is yes, `n` / `no` is no; a closed terminal is no.
fn ask_default(ctx: &mut Context<'_>, question: &str, default: bool) -> bool {
    let Some(terminal) = ctx.terminal.as_deref_mut() else {
        return false;
    };
    terminal
        .ask(question)
        .is_ok_and(|answer| match answer.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => true,
            "n" | "no" => false,
            _ => default,
        })
}

/// `[1]`…`[n]` picks one value (0-based index); anything else, or a closed
/// terminal, keeps all of them.
fn ask_choice(ctx: &mut Context<'_>, question: &str, n: usize) -> Option<usize> {
    let terminal = ctx.terminal.as_deref_mut()?;
    let answer = terminal.ask(question).ok()?;
    let choice: usize = answer.trim().parse().ok()?;
    (1..=n).contains(&choice).then(|| choice - 1)
}

/// `[Y/n]`: an empty answer, `y` or `yes` is yes; a closed terminal is no.
pub(crate) fn ask_yes(ctx: &mut Context<'_>, question: &str) -> bool {
    let Some(terminal) = ctx.terminal.as_deref_mut() else {
        return false;
    };
    terminal.ask(question).is_ok_and(|answer| {
        matches!(
            answer.trim().to_ascii_lowercase().as_str(),
            "" | "y" | "yes"
        )
    })
}

/// Human lines as they happen, or one JSON object at the end.
struct Report<'a> {
    json: bool,
    out: &'a mut dyn Write,
}

impl<'a> Report<'a> {
    fn new(json: bool, out: &'a mut dyn Write) -> Self {
        Self { json, out }
    }

    fn line(&mut self, line: &str) {
        if !self.json {
            let _ = writeln!(self.out, "{line}");
        }
    }

    fn finish_json(&mut self, value: serde_json::Value) {
        if self.json {
            let _ = writeln!(self.out, "{value}");
        }
    }

    /// `rows`: (files, environment, variable count) per source.
    fn listing(&mut self, project: &str, rows: &[(String, &str, usize)], skipped: &[Skipped]) {
        let width = rows
            .iter()
            .map(|(label, _, _)| label.len())
            .chain(skipped.iter().map(|skip| skip.file.len()))
            .max()
            .unwrap_or(0);
        self.line("Found files:");
        for (label, environment, variables) in rows {
            // New `prod` environments start protected (F03).
            let protected = if kind_of(environment) == EnvKind::Prod {
                ", protected"
            } else {
                ""
            };
            self.line(&format!(
                "  {label:<width$} → {project}/{environment} ({}{protected})",
                count(*variables, "variable")
            ));
        }
        for skip in skipped {
            self.line(&format!("  {:<width$} → {}", skip.file, skip.reason.text()));
        }
    }
}

/// `1 variable`, `2 variables`.
fn count(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

// --- errors ---

fn no_current_directory() -> CliError {
    CliError::new(
        "no_current_directory",
        Exit::Failure,
        "The current directory is not available.",
    )
    .with_hint("Run smart-env init from the project directory")
}

fn directory_unreadable() -> CliError {
    CliError::new(
        "directory_unreadable",
        Exit::Failure,
        "The current directory cannot be read.",
    )
    .with_hint("Check the directory permissions and run: smart-env init")
}

fn already_initialized() -> CliError {
    CliError::new(
        "already_initialized",
        Exit::Conflict,
        "This directory already has smart-env.toml.",
    )
    .with_hint("Add variables with: smart-env set NAME --env <environment>")
}

fn invalid_project_name() -> CliError {
    CliError::new(
        "invalid_project_name",
        Exit::Failure,
        "The directory name cannot be used as a project name (whitespace, control characters or /).",
    )
    .with_hint("Choose a name: smart-env init --env <name>/dev")
}

fn project_name_taken() -> CliError {
    CliError::new(
        "project_name_taken",
        Exit::Conflict,
        "A project with this name already exists in the vault.",
    )
    .with_hint("Choose another name: smart-env init --env <other-name>/dev")
}

fn env_file_unreadable(file: &str) -> CliError {
    CliError::new(
        "env_file_unreadable",
        Exit::Failure,
        format!("{file} cannot be read."),
    )
    .with_hint(format!(
        "Check the permissions of {file} and run: smart-env init"
    ))
}

fn env_file_invalid(file: &str, error: &crate::DotenvError) -> CliError {
    CliError::new(
        "env_file_invalid",
        Exit::Failure,
        format!("{file}: {error}"),
    )
    .with_hint(format!("Fix {file} and run: smart-env init"))
}

fn renamed_name_invalid(name: &VarName) -> CliError {
    CliError::new(
        "renamed_name_invalid",
        Exit::Failure,
        format!("{name} differs between directories and its prefixed name is not a valid name (too long)."),
    )
    .with_hint("Rename it in one of the files and run: smart-env init")
}

fn import_verification_failed() -> CliError {
    CliError::new(
        "import_verification_failed",
        Exit::Failure,
        "Values read back from the vault differ from the files; the files were not touched.",
    )
    .with_hint("Diagnose: smart-env doctor")
}

fn file_not_written(file: &str) -> CliError {
    CliError::new(
        "file_not_written",
        Exit::Failure,
        format!("{file} could not be written; the variables are already in the vault."),
    )
    .with_hint("Check the directory permissions; the .env files were not touched")
}
