//! `smart-env import FILE`: one `.env` file into an existing environment, for
//! files found after `init` or skipped by it ([[Plany/init dla drzewa
//! katalogów - Plan wdrożenia]]).
//!
//! Environment: `--env`, else from the file name as in `init` (`.env` →
//! `dev`, `.env.production` → `prod`), else from `smart-env.toml`. A name
//! with the same value stays as it is; another value becomes a new version
//! after one confirmation. Everything is written in one transaction and
//! read back before the plaintext file is offered for deletion.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::Path;

use serde_json::json;
use smart_env_vault::{SecretValue, VarName};
use zeroize::Zeroizing;

use crate::audit::Trail;
use crate::init::{ask_yes, environment_of, warning_text};
use crate::keys::device_key;
use crate::reserved::is_reserved;
use crate::target;
use crate::{CliError, Context, Dotenv, EnvRef, Exit, Interaction};

/// Runs `import` for `file` (relative to [`Context::current_dir`]).
pub(crate) fn run(
    ctx: &mut Context<'_>,
    interaction: Interaction,
    json: bool,
    env: Option<&EnvRef>,
    file: &Path,
    trail: &mut Trail,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let label = file.to_string_lossy().into_owned();
    let from_name = env.is_none().then(|| {
        file.file_name()
            .and_then(|name| name.to_str())
            .and_then(environment_of)
            .map(|environment| EnvRef {
                project: None,
                environment,
            })
    });
    let env = env.or(from_name.as_ref().and_then(Option::as_ref));
    let (mut vault, target) = target::resolve(ctx, env)?;

    let path = match &ctx.current_dir {
        Some(dir) => dir.join(file),
        None => file.to_path_buf(),
    };
    let bytes = Zeroizing::new(fs::read(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            env_file_not_found(&label)
        } else {
            env_file_unreadable(&label)
        }
    })?);
    let parsed = Dotenv::parse(&bytes).map_err(|error| env_file_invalid(&label, &error))?;
    trail.begin(
        "import",
        Some(&target),
        parsed
            .entries
            .iter()
            .map(|entry| entry.name.clone())
            .collect(),
    );
    target::confirm_protected(ctx, interaction, &target)?;
    if interaction == Interaction::NonInteractive {
        return Err(CliError::confirmation_required(
            "delete the plaintext .env file",
        ));
    }
    let key = device_key(ctx)?;
    let env_id = target.environment.id;
    let destination = target.label();

    let current: HashMap<VarName, SecretValue> = vault
        .read_all(env_id, &key)?
        .into_iter()
        .map(|(meta, value)| (meta.name, value))
        .collect();
    let mut added: Vec<(VarName, SecretValue)> = Vec::new();
    let mut changed: Vec<(VarName, SecretValue)> = Vec::new();
    let mut unchanged: Vec<String> = Vec::new();
    for entry in parsed.entries {
        match current.get(&entry.name) {
            None => added.push((entry.name, entry.value)),
            Some(value) if value.expose() == entry.value.expose() => {
                unchanged.push(entry.name.to_string());
            }
            Some(_) => changed.push((entry.name, entry.value)),
        }
    }
    drop(current);

    let mut lines: Vec<String> = target.warnings.iter().map(|w| format!("! {w}")).collect();
    let changed_names: Vec<String> = changed.iter().map(|(name, _)| name.to_string()).collect();
    let mut kept: Vec<String> = Vec::new();
    if !changed.is_empty() {
        let question = format!(
            "? Other values already in {destination}: {}. Save the values from {label} as new versions? [Y/n] ",
            changed_names.join(", ")
        );
        let save = interaction.confirm("save new versions", || ask_yes(ctx, &question))?;
        if !save {
            kept.clone_from(&changed_names);
            changed.clear();
            lines.push(format!("! Kept the current values of {}", kept.join(", ")));
        }
    }
    let added_names: Vec<String> = added.iter().map(|(name, _)| name.to_string()).collect();
    let updated: Vec<String> = changed.iter().map(|(name, _)| name.to_string()).collect();

    let mut entries = added;
    entries.append(&mut changed);
    trail.names(entries.iter().map(|(name, _)| name.clone()).collect());
    if !entries.is_empty() {
        vault.import(env_id, &entries, &key)?;
        let stored: HashMap<VarName, SecretValue> = vault
            .read_all(env_id, &key)?
            .into_iter()
            .map(|(meta, value)| (meta.name, value))
            .collect();
        let verified = entries.iter().all(|(name, value)| {
            stored
                .get(name)
                .is_some_and(|stored| stored.expose() == value.expose())
        });
        if !verified {
            return Err(import_verification_failed());
        }
    }

    let reserved: Vec<String> = entries
        .iter()
        .map(|(name, _)| name.to_string())
        .filter(|name| is_reserved(name))
        .collect();
    let warnings: Vec<String> = parsed
        .warnings
        .iter()
        .map(|warning| warning_text(&label, warning))
        .collect();

    let mut report = Report { json, out };
    for line in &lines {
        report.line(line);
    }
    report.line(&format!(
        "✓ Imported {label} into {destination}: {} new, {} updated, {} unchanged",
        added_names.len(),
        updated.len(),
        unchanged.len()
    ));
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
    for warning in &warnings {
        report.line(&format!("! {warning}"));
    }

    if !kept.is_empty() {
        report.line(&format!(
            "! {label} has other values of {}; deleting it drops them",
            kept.join(", ")
        ));
    }
    let question = format!("? Delete plaintext file {label}? [Y/n] ");
    let delete =
        interaction.confirm("delete the plaintext .env file", || ask_yes(ctx, &question))?;
    let mut deleted = false;
    if delete {
        if fs::remove_file(&path).is_ok() {
            deleted = true;
            report.line(&format!("✓ Deleted {label}"));
        } else {
            report.line(&format!("! Could not delete {label}. Delete it yourself"));
        }
    } else {
        report.line(&format!(
            "! Plaintext file kept: {label}. Delete it when ready"
        ));
    }

    if json {
        let _ = writeln!(
            report.out,
            "{}",
            json!({
                "status": "imported",
                "project": target.project,
                "environment": target.environment.name,
                "file": label,
                "added": added_names,
                "updated": updated,
                "unchanged": unchanged,
                "kept": kept,
                "reserved": reserved,
                "warnings": warnings,
                "deleted": deleted,
            })
        );
    }
    Ok(Exit::Success)
}

/// Human lines, nothing with `--json`.
struct Report<'a> {
    json: bool,
    out: &'a mut dyn Write,
}

impl Report<'_> {
    fn line(&mut self, line: &str) {
        if !self.json {
            let _ = writeln!(self.out, "{line}");
        }
    }
}

// --- errors ---

fn env_file_not_found(file: &str) -> CliError {
    CliError::new(
        "env_file_not_found",
        Exit::NotFound,
        format!("{file} does not exist."),
    )
    .with_hint("Check the path and run: smart-env import <file>")
}

fn env_file_unreadable(file: &str) -> CliError {
    CliError::new(
        "env_file_unreadable",
        Exit::Failure,
        format!("{file} cannot be read."),
    )
    .with_hint(format!(
        "Check the permissions of {file} and run: smart-env import {file}"
    ))
}

fn env_file_invalid(file: &str, error: &crate::DotenvError) -> CliError {
    CliError::new(
        "env_file_invalid",
        Exit::Failure,
        format!("{file}: {error}"),
    )
    .with_hint(format!("Fix {file} and run: smart-env import {file}"))
}

fn import_verification_failed() -> CliError {
    CliError::new(
        "import_verification_failed",
        Exit::Failure,
        "Values read back from the vault differ from the file; the file was not touched.",
    )
    .with_hint("Diagnose: smart-env doctor")
}
