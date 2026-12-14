//! `smart-env check [FILE]`: syntax of a `.env` file with the import
//! parser, without importing it and without values (ADR-007).

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;

use serde_json::json;
use zeroize::Zeroizing;

use crate::init::warning_text;
use crate::reserved::is_reserved;
use crate::variables::{count, print_json};
use crate::{CliError, Context, Dotenv, DotenvError, Exit};

/// Parses `file` (default `.env` in the current directory).
pub(crate) fn check(
    ctx: &mut Context<'_>,
    json: bool,
    file: Option<&Path>,
    out: &mut dyn Write,
) -> Result<Exit, CliError> {
    let file = file.unwrap_or(Path::new(".env"));
    let label = file.to_string_lossy().into_owned();
    let path = match &ctx.current_dir {
        Some(dir) => dir.join(file),
        None => file.to_path_buf(),
    };
    let bytes = Zeroizing::new(std::fs::read(&path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            env_file_not_found(&label)
        } else {
            env_file_unreadable(&label)
        }
    })?);
    let parsed = Dotenv::parse(&bytes).map_err(|error| env_file_invalid(&label, &error))?;

    // A name set twice is one variable (the last value wins on import).
    let names: BTreeSet<String> = parsed
        .entries
        .iter()
        .map(|entry| entry.name.to_string())
        .collect();
    let mut warnings: Vec<String> = parsed
        .warnings
        .iter()
        .map(|warning| warning_text(&label, warning))
        .collect();
    warnings.extend(names.iter().filter(|name| is_reserved(name)).map(|name| {
        format!(
            "{name} is a reserved name: smart-env run and the shell hook skip it until allowed: smart-env allow --var {name}"
        )
    }));

    if json {
        print_json(
            out,
            json!({
                "status": "valid",
                "file": label,
                "variables": names.len(),
                "warnings": warnings,
            }),
        );
    } else {
        let _ = writeln!(
            out,
            "✓ {label} is valid: {}",
            count(names.len(), "variable")
        );
        for warning in &warnings {
            let _ = writeln!(out, "! {warning}");
        }
    }
    Ok(Exit::Success)
}

// --- errors ---

fn env_file_not_found(file: &str) -> CliError {
    CliError::new(
        "env_file_not_found",
        Exit::NotFound,
        format!("{file} does not exist."),
    )
    .with_hint("Check the path: smart-env check <file>")
}

fn env_file_unreadable(file: &str) -> CliError {
    CliError::new(
        "env_file_unreadable",
        Exit::Failure,
        format!("{file} cannot be read."),
    )
    .with_hint(format!("Check the permissions of {file}"))
}

fn env_file_invalid(file: &str, error: &DotenvError) -> CliError {
    CliError::new(
        "env_file_invalid",
        Exit::Failure,
        format!("{file}: {error}"),
    )
    .with_hint(format!("Fix {file} and run: smart-env check {file}"))
}
